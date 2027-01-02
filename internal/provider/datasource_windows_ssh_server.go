// Package provider: windows_ssh_server data source implementation.
//
// Twin data source of the windows_ssh_server resource (singleton): a
// read-only view of the OpenSSH Server (sshd) state on a remote Windows
// host — the full effective sshd_config (legacy five plus advanced
// gap-4 directives, all Match blocks managed and unmanaged, global
// directives and the raw effective config), subsystems, discovered host
// keys with public keys, managed authorized_keys with their file paths,
// service state/startup, and the inbound firewall rule.
//
// The configuration is a singleton: the host has exactly one sshd_config
// ($env:ProgramData\ssh\sshd_config), so there are no lookup keys. The
// data source reuses the twin resource's winclient.SSHServerClient Read
// path as-is — no new winclient file. Unlike the resource (managed views
// only, so destroy cannot delete out-of-band config), the data source
// surfaces ALL effective Match blocks (st.AllMatchBlocks) and the raw
// effective_config for drift detection; it stays strictly read-only
// (no Create/Update/Delete/ImportState, no plan modifiers or defaults).
//
// Spec alignment: windows_ssh_server datasource spec (issue #520 gap 5,
// extending the delivered #515 data source).
package provider

import (
	"context"
	"time"

	dstimeouts "github.com/hashicorp/terraform-plugin-framework-timeouts/datasource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	datasourceschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ datasource.DataSource              = (*windowsSSHServerDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*windowsSSHServerDataSource)(nil)
)

// NewWindowsSSHServerDataSource is the constructor registered in provider.go.
func NewWindowsSSHServerDataSource() datasource.DataSource {
	return &windowsSSHServerDataSource{}
}

// windowsSSHServerDataSource is the TPF data source type for
// windows_ssh_server. It reuses the twin resource's SSHServerClient
// interface as-is.
type windowsSSHServerDataSource struct {
	ssh winclient.SSHServerClient
}

// sshServerDSDefaultTimeout bounds the data source Read when the
// configuration omits the `timeouts` block, so a stalled session surfaces
// a timeout diagnostic instead of blocking plan forever (issue #197).
const sshServerDSDefaultTimeout = 10 * time.Minute

// windowsSSHServerDataSourceModel is the Terraform state model for the
// windows_ssh_server data source. Every attribute is computed-only: the
// data source has no lookup keys and never writes. Absent lists project
// to known empty lists and absent maps to known empty maps (the
// effective read, unlike the resource's null-vs-[] hint rules).
type windowsSSHServerDataSourceModel struct {
	ID                   types.String `tfsdk:"id"`
	Port                 types.Int64  `tfsdk:"port"`
	PasswordAuth         types.Bool   `tfsdk:"password_authentication"`
	PubkeyAuth           types.Bool   `tfsdk:"pubkey_authentication"`
	PermitEmptyPasswords types.Bool   `tfsdk:"permit_empty_passwords"`
	StrictModes          types.Bool   `tfsdk:"strict_modes"`
	ServiceStartup       types.String `tfsdk:"service_startup"`
	ServiceState         types.String `tfsdk:"service_state"`
	FirewallEnabled      types.Bool   `tfsdk:"firewall_enabled"`
	AuthorizedKeys       types.Map    `tfsdk:"authorized_keys"`
	HostKeyFingerprints  types.List   `tfsdk:"host_key_fingerprints"`
	ConfigHash           types.String `tfsdk:"config_hash"`

	// Gap-4 mirrors: effective values, absent lists -> [].
	KexAlgorithms         types.List   `tfsdk:"kex_algorithms"`
	Ciphers               types.List   `tfsdk:"ciphers"`
	MACs                  types.List   `tfsdk:"macs"`
	HostKeyAlgorithms     types.List   `tfsdk:"host_key_algorithms"`
	AuthenticationMethods types.List   `tfsdk:"authentication_methods"`
	ListenAddresses       types.List   `tfsdk:"listen_addresses"`
	AddressFamily         types.String `tfsdk:"address_family"`
	Protocol              types.String `tfsdk:"protocol"`
	LogLevel              types.String `tfsdk:"log_level"`
	SyslogFacility        types.String `tfsdk:"syslog_facility"`
	MaxAuthTries          types.Int64  `tfsdk:"max_auth_tries"`
	MaxSessions           types.Int64  `tfsdk:"max_sessions"`
	MaxStartups           types.String `tfsdk:"max_startups"`
	LoginGraceTime        types.Int64  `tfsdk:"login_grace_time"`
	ClientAliveInterval   types.Int64  `tfsdk:"client_alive_interval"`
	ClientAliveCountMax   types.Int64  `tfsdk:"client_alive_count_max"`
	Subsystems            types.List   `tfsdk:"subsystems"`

	// Gap-3 views: managed extra lines, ALL effective Match blocks.
	ExtraConfigLines types.List `tfsdk:"extra_config_lines"`
	MatchBlocks      types.List `tfsdk:"match_blocks"`

	// Gap-2 views: discovered host keys and their public keys.
	HostKeys       types.List `tfsdk:"host_keys"`
	HostPublicKeys types.List `tfsdk:"host_public_keys"`

	// Gap-5 views: managed authorized_keys paths, structured global
	// directives, and the raw effective config.
	AuthorizedKeysPaths types.Map    `tfsdk:"authorized_keys_paths"`
	GlobalDirectives    types.Map    `tfsdk:"global_directives"`
	EffectiveConfig     types.String `tfsdk:"effective_config"`

	Timeouts dstimeouts.Value `tfsdk:"timeouts"`
}

// Metadata sets the data source type name ("windows_ssh_server").
func (d *windowsSSHServerDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_ssh_server"
}

// Schema returns the TPF schema for the windows_ssh_server data source.
func (d *windowsSSHServerDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = datasourceschema.Schema{
		MarkdownDescription: "Reads the OpenSSH Server (sshd) state of a remote Windows machine over SSH/PowerShell without " +
			"managing it. This is a **singleton** data source — no lookup keys are required; the single host-wide sshd " +
			"instance is always returned.\n\n" +
			"Exposes the full effective `sshd_config`: the legacy directives (`port`, `password_authentication`, " +
			"`pubkey_authentication`, `permit_empty_passwords`, `strict_modes`), the advanced gap-4 directives " +
			"(`kex_algorithms`, `ciphers`, `macs`, `host_key_algorithms`, `authentication_methods`, `listen_addresses`, " +
			"`address_family`, `protocol`, `log_level`, `syslog_facility`, `max_auth_tries`, `max_sessions`, " +
			"`max_startups`, `login_grace_time`, `client_alive_interval`, `client_alive_count_max`), `subsystems`, " +
			"managed `extra_config_lines`, **all** effective `match_blocks` (managed and unmanaged — unlike the twin " +
			"resource, which surfaces managed blocks only), `global_directives`, the raw `effective_config`, discovered " +
			"`host_keys` and `host_public_keys`, the SHA256 `host_key_fingerprints` (fingerprint tokens, changes iff the key material changes), " +
			"managed `authorized_keys` with `authorized_keys_paths`, the `sshd` service `service_startup` " +
			"(`Automatic`|`Manual`|`Disabled`) and `service_state` (`running`|`stopped`), whether the inbound firewall " +
			"rule for the sshd port exists (`firewall_enabled`), and the `config_hash` (SHA256 of the canonical " +
			"effective config, shared with the twin resource) for drift detection.\n\n" +
			"**Provisioning is delegated:** `windows_ssh_server` never installs or uninstalls OpenSSH Server — use " +
			"`windows_capability` (`name = \"OpenSSH.Server~~~~0.0.1.0\"`) or `windows_feature` to own the capability " +
			"lifecycle, and the capability must be present before this provider can connect over SSH at all.\n\n" +
			"The Terraform data source ID is the fixed singleton identifier `\"sshd\"`. " +
			"Returns a Terraform error when OpenSSH Server is not installed on the target host.",
		Attributes: map[string]datasourceschema.Attribute{
			"id": datasourceschema.StringAttribute{
				Computed:            true,
				Description:         "Data source ID. Fixed singleton marker \"sshd\", mirroring the twin resource. Kept for backward compatibility (ADR-0017): migrating to the preferred MachineGuid identity would break existing state and import blocks, so this is a documented grandfathered exception.",
				MarkdownDescription: "Data source ID. Fixed singleton marker `\"sshd\"`, mirroring the twin resource. Kept for backward compatibility (ADR-0017): migrating to the preferred `MachineGuid` identity would break existing state and import blocks, so this is a documented grandfathered exception.",
			},
			"port": datasourceschema.Int64Attribute{
				Computed:            true,
				Description:         "TCP port sshd listens on. Effective Port (FIRST Port occurrence wins).",
				MarkdownDescription: "TCP port sshd listens on. Effective `Port` (FIRST `Port` occurrence wins).",
			},
			"password_authentication": datasourceschema.BoolAttribute{
				Computed:            true,
				Description:         "Whether password authentication is allowed. Effective PasswordAuthentication (default yes when absent).",
				MarkdownDescription: "Whether password authentication is allowed. Effective `PasswordAuthentication` (default `yes` when absent).",
			},
			"pubkey_authentication": datasourceschema.BoolAttribute{
				Computed:            true,
				Description:         "Whether public key authentication is allowed. Effective PubkeyAuthentication (default yes when absent).",
				MarkdownDescription: "Whether public key authentication is allowed. Effective `PubkeyAuthentication` (default `yes` when absent).",
			},
			"permit_empty_passwords": datasourceschema.BoolAttribute{
				Computed:            true,
				Description:         "Whether empty passwords are permitted. Effective PermitEmptyPasswords (default no).",
				MarkdownDescription: "Whether empty passwords are permitted. Effective `PermitEmptyPasswords` (default `no`).",
			},
			"strict_modes": datasourceschema.BoolAttribute{
				Computed:            true,
				Description:         "StrictModes directive for user key files. Effective StrictModes (default yes).",
				MarkdownDescription: "`StrictModes` directive for user key files. Effective `StrictModes` (default `yes`).",
			},
			"service_startup": datasourceschema.StringAttribute{
				Computed:            true,
				Description:         "sshd service startup type. One of Automatic, Manual, Disabled.",
				MarkdownDescription: "sshd service startup type. One of `Automatic`, `Manual`, `Disabled`.",
			},
			"service_state": datasourceschema.StringAttribute{
				Computed:            true,
				Description:         "Current sshd service state. One of running, stopped.",
				MarkdownDescription: "Current sshd service state. One of `running`, `stopped`.",
			},
			"firewall_enabled": datasourceschema.BoolAttribute{
				Computed:            true,
				Description:         "Whether the managed inbound firewall rule for the effective port exists. false also means the managed rule exists but is interface-alias or security scoped: presence requires the strict unscoped shape (Any interface alias; NotRequired authentication/encryption with Any local/remote user and remote-machine principals), so a rule scoped to a specific interface or to specific users/computers reads false. On the twin resource, the resulting diff and repair materialise when firewall_enabled=true is declared; when undeclared (Optional+Computed), the planned value comes from the refreshed state.",
				MarkdownDescription: "Whether the managed inbound firewall rule for the effective port exists. `false` also means the managed rule exists but is interface-alias or security scoped: presence requires the strict unscoped shape (`Any` interface alias; `NotRequired` authentication/encryption with `Any` local/remote user and remote-machine principals), so a rule scoped to a specific interface or to specific users/computers reads `false`. On the twin resource, the resulting diff and repair materialise when `firewall_enabled=true` is declared; when undeclared (Optional+Computed), the planned value comes from the refreshed state.",
			},
			"authorized_keys": datasourceschema.MapAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				Description:         "Managed per-user authorized_keys contents (marker blocks only, identical parse to the resource — unmanaged out-of-band keys are never exposed here). Empty map when none.",
				MarkdownDescription: "Managed per-user `authorized_keys` contents (marker blocks only, identical parse to the resource — unmanaged out-of-band keys are never exposed here). Empty map when none.",
			},
			"host_key_fingerprints": datasourceschema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				Description:         "SHA256 fingerprint tokens of the host public keys (e.g. \"SHA256:...\"), parsed from ssh-keygen -l output for ssh_host_*_key.pub files in the ssh directory (empty list when none). Changes iff the key material changes; .pub comment-only changes do not affect it. Prefer host_keys[].fingerprint for managed/custom-path keys.",
				MarkdownDescription: "SHA256 fingerprint tokens of the host public keys (e.g. `\"SHA256:...\"`), parsed from `ssh-keygen -l` output for `ssh_host_*_key.pub` files in the ssh directory (empty list when none). Changes iff the key material changes; `.pub` comment-only changes do not affect it. Prefer `host_keys[].fingerprint` for managed/custom-path keys.",
			},
			"config_hash": datasourceschema.StringAttribute{
				Computed:            true,
				Description:         "SHA256 of the effective global sshd_config directives (canonical v2 string, computed from the same managed/effective inputs as the twin resource, so resource and datasource hashes agree on an unchanged host).",
				MarkdownDescription: "SHA256 of the effective global `sshd_config` directives (canonical v2 string, computed from the same managed/effective inputs as the twin resource, so resource and datasource hashes agree on an unchanged host).",
			},
			// --- Gap-4 mirrors (effective values; absent lists -> []) ---
			"kex_algorithms": datasourceschema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				Description:         "Effective KexAlgorithms tokens in file order; empty list when the directive is absent (built-in default applies).",
				MarkdownDescription: "Effective `KexAlgorithms` tokens in file order; empty list when the directive is absent (built-in default applies).",
			},
			"ciphers": datasourceschema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				Description:         "Effective Ciphers tokens; empty list when absent.",
				MarkdownDescription: "Effective `Ciphers` tokens; empty list when absent.",
			},
			"macs": datasourceschema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				Description:         "Effective MACs tokens; empty list when absent.",
				MarkdownDescription: "Effective `MACs` tokens; empty list when absent.",
			},
			"host_key_algorithms": datasourceschema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				Description:         "Effective HostKeyAlgorithms tokens; empty list when absent.",
				MarkdownDescription: "Effective `HostKeyAlgorithms` tokens; empty list when absent.",
			},
			"authentication_methods": datasourceschema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				Description:         "Effective AuthenticationMethods alternatives (one element per space-separated combo); empty list when absent (sshd default semantics).",
				MarkdownDescription: "Effective `AuthenticationMethods` alternatives (one element per space-separated combo); empty list when absent (sshd default semantics).",
			},
			"listen_addresses": datasourceschema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				Description:         "All ListenAddress values in file order (multi-value directive); empty list when absent (wildcard default).",
				MarkdownDescription: "All `ListenAddress` values in file order (multi-value directive); empty list when absent (wildcard default).",
			},
			"address_family": datasourceschema.StringAttribute{
				Computed:            true,
				Description:         "Effective AddressFamily (default any when absent), normalized lowercase.",
				MarkdownDescription: "Effective `AddressFamily` (default `any` when absent), normalized lowercase.",
			},
			"protocol": datasourceschema.StringAttribute{
				Computed:            true,
				Description:         "Effective Protocol (default \"2\" when absent).",
				MarkdownDescription: "Effective `Protocol` (default `\"2\"` when absent).",
			},
			"log_level": datasourceschema.StringAttribute{
				Computed:            true,
				Description:         "Effective LogLevel (default INFO), normalized uppercase.",
				MarkdownDescription: "Effective `LogLevel` (default `INFO`), normalized uppercase.",
			},
			"syslog_facility": datasourceschema.StringAttribute{
				Computed:            true,
				Description:         "Effective SyslogFacility (default AUTH), normalized uppercase.",
				MarkdownDescription: "Effective `SyslogFacility` (default `AUTH`), normalized uppercase.",
			},
			"max_auth_tries": datasourceschema.Int64Attribute{
				Computed:            true,
				Description:         "Effective MaxAuthTries (default 6).",
				MarkdownDescription: "Effective `MaxAuthTries` (default `6`).",
			},
			"max_sessions": datasourceschema.Int64Attribute{
				Computed:            true,
				Description:         "Effective sshd MaxSessions (default 10). Not the provider client-pool setting.",
				MarkdownDescription: "Effective sshd `MaxSessions` (default `10`). Not the provider client-pool setting.",
			},
			"max_startups": datasourceschema.StringAttribute{
				Computed:            true,
				Description:         "Effective MaxStartups verbatim (default \"10:30:100\").",
				MarkdownDescription: "Effective `MaxStartups` verbatim (default `\"10:30:100\"`).",
			},
			"login_grace_time": datasourceschema.Int64Attribute{
				Computed:            true,
				Description:         "Effective LoginGraceTime in seconds (default 120); sshd time formats (s/m/h/d/w composites) are converted; an unparsable on-disk value falls back to 120 here and stays verbatim in effective_config/global_directives.",
				MarkdownDescription: "Effective `LoginGraceTime` in seconds (default `120`); sshd time formats (`s`/`m`/`h`/`d`/`w` composites) are converted; an unparsable on-disk value falls back to `120` here and stays verbatim in `effective_config`/`global_directives`.",
			},
			"client_alive_interval": datasourceschema.Int64Attribute{
				Computed:            true,
				Description:         "Effective ClientAliveInterval seconds (default 0).",
				MarkdownDescription: "Effective `ClientAliveInterval` seconds (default `0`).",
			},
			"client_alive_count_max": datasourceschema.Int64Attribute{
				Computed:            true,
				Description:         "Effective ClientAliveCountMax (default 3).",
				MarkdownDescription: "Effective `ClientAliveCountMax` (default `3`).",
			},
			"subsystems": datasourceschema.ListNestedAttribute{
				Computed:            true,
				Description:         "All Subsystem directives in file order as {name, command}; empty list when none.",
				MarkdownDescription: "All `Subsystem` directives in file order as `{name, command}`; empty list when none.",
				NestedObject: datasourceschema.NestedAttributeObject{
					Attributes: map[string]datasourceschema.Attribute{
						"name": datasourceschema.StringAttribute{
							Computed:            true,
							Description:         "Subsystem name as written in the file.",
							MarkdownDescription: "Subsystem name as written in the file.",
						},
						"command": datasourceschema.StringAttribute{
							Computed:            true,
							Description:         "Subsystem command remainder verbatim (trimmed).",
							MarkdownDescription: "Subsystem command remainder verbatim (trimmed).",
						},
					},
				},
			},
			// --- Gap-3 views ---
			"extra_config_lines": datasourceschema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				Description:         "Lines inside the Terraform-managed extra_config marker block; empty list when no marker block exists. Unmarked global lines are NOT included here (see global_directives/effective_config).",
				MarkdownDescription: "Lines inside the Terraform-managed `extra_config` marker block; empty list when no marker block exists. Unmarked global lines are **NOT** included here (see `global_directives`/`effective_config`).",
			},
			"match_blocks": datasourceschema.ListNestedAttribute{
				Computed:            true,
				Description:         "ALL effective Match blocks in file order (managed marker blocks AND unmanaged blocks): {criteria, directives}. Only directives recognized through the match_directive_names allowlist are exposed in directives (snake_case keys, first occurrence per key wins); a directive inside a block that is not on the allowlist is NOT surfaced in directives — it remains visible verbatim in effective_config. Empty list when the file has no Match blocks.",
				MarkdownDescription: "**ALL** effective `Match` blocks in file order (managed marker blocks **AND** unmanaged blocks): `{criteria, directives}`. Only directives recognized through the `match_directive_names` allowlist are exposed in `directives` (snake_case keys, first occurrence per key wins); a directive inside a block that is not on the allowlist is **NOT** surfaced in `directives` — it remains visible verbatim in `effective_config`. Empty list when the file has no `Match` blocks.",
				NestedObject: datasourceschema.NestedAttributeObject{
					Attributes: map[string]datasourceschema.Attribute{
						"criteria": datasourceschema.StringAttribute{
							Computed:            true,
							Description:         "Criteria text after Match, trimmed, as written (case and interior whitespace preserved, e.g. a doubled space stays doubled).",
							MarkdownDescription: "Criteria text after `Match`, trimmed, as written (case and interior whitespace preserved, e.g. a doubled space stays doubled).",
						},
						"directives": datasourceschema.MapAttribute{
							Computed:            true,
							ElementType:         types.StringType,
							Description:         "Map directive-key -> raw value string (first occurrence per key wins).",
							MarkdownDescription: "Map directive-key -> raw value string (first occurrence per key wins).",
						},
					},
				},
			},
			// --- Gap-2 views ---
			"host_keys": datasourceschema.ListNestedAttribute{
				Computed:            true,
				Description:         "Discovered host keys in deterministic order: HostKey-directive paths in file order when HostKey lines exist, else default ssh_host_{rsa,ecdsa,ed25519}_key files sorted by path. Each entry reports type, bits and SHA256 fingerprint parsed from ssh-keygen -l, the absolute private-key path and the full public key line. Empty list when no key files exist.",
				MarkdownDescription: "Discovered host keys in deterministic order: `HostKey`-directive paths in file order when `HostKey` lines exist, else default `ssh_host_{rsa,ecdsa,ed25519}_key` files sorted by path. Each entry reports type, bits and SHA256 fingerprint parsed from `ssh-keygen -l`, the absolute private-key path and the full public key line. Empty list when no key files exist.",
				NestedObject: datasourceschema.NestedAttributeObject{
					Attributes: map[string]datasourceschema.Attribute{
						"type": datasourceschema.StringAttribute{
							Computed:            true,
							Description:         "Key type from ssh-keygen -l (rsa|ecdsa|ed25519|… as reported, normalized lowercase where mappable).",
							MarkdownDescription: "Key type from `ssh-keygen -l` (`rsa`|`ecdsa`|`ed25519`|… as reported, normalized lowercase where mappable).",
						},
						"bits": datasourceschema.Int64Attribute{
							Computed:            true,
							Description:         "Bit size as reported by ssh-keygen -l (first field).",
							MarkdownDescription: "Bit size as reported by `ssh-keygen -l` (first field).",
						},
						"path": datasourceschema.StringAttribute{
							Computed:            true,
							Description:         "Absolute private-key path (.pub sibling holds the public key).",
							MarkdownDescription: "Absolute private-key path (`.pub` sibling holds the public key).",
						},
						"fingerprint": datasourceschema.StringAttribute{
							Computed:            true,
							Description:         "SHA256 token parsed from ssh-keygen -l.",
							MarkdownDescription: "SHA256 token parsed from `ssh-keygen -l`.",
						},
						"public_key": datasourceschema.StringAttribute{
							Computed:            true,
							Description:         "Contents of the .pub file (public material, not sensitive).",
							MarkdownDescription: "Contents of the `.pub` file (public material, not sensitive).",
						},
					},
				},
			},
			"host_public_keys": datasourceschema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				Description:         "Convenience list of full .pub contents for every discovered host key, in the same order as host_keys. Empty list when none.",
				MarkdownDescription: "Convenience list of full `.pub` contents for every discovered host key, in the same order as `host_keys`. Empty list when none.",
			},
			// --- Gap-5 views ---
			"authorized_keys_paths": datasourceschema.MapAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				Description:         "Map username -> absolute authorized_keys file path for every user with a managed marker block (admins -> shared administrators_authorized_keys path; others -> <profile>\\.ssh\\authorized_keys). Empty map when none.",
				MarkdownDescription: "Map username -> absolute `authorized_keys` file path for every user with a managed marker block (admins -> shared `administrators_authorized_keys` path; others -> `<profile>\\.ssh\\authorized_keys`). Empty map when none.",
			},
			"global_directives": datasourceschema.MapAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				Description:         "Structured view of ALL global directives above the first Match (first occurrence wins for singletons; Port/ListenAddress/HostKey occurrences joined with \",\" in file order; Subsystem excluded — see subsystems). Keys: the directive keyword exactly as written in the file (trimmed), for known and unknown directives alike — names are NOT canonicalized to PascalCase (a lowercase `port` line stays key `port`, and the first occurrence's spelling wins). Values: remainder trimmed. Comments/blanks skipped. Empty map when the globals section has no directives.",
				MarkdownDescription: "Structured view of **ALL** global directives above the first `Match` (first occurrence wins for singletons; `Port`/`ListenAddress`/`HostKey` occurrences joined with `\",\"` in file order; `Subsystem` excluded — see `subsystems`). Keys: the directive keyword exactly as written in the file (trimmed), for known and unknown directives alike — names are **NOT** canonicalized to PascalCase (a lowercase `port` line stays key `port`, and the first occurrence's spelling wins). Values: remainder trimmed. Comments/blanks skipped. Empty map when the globals section has no directives.",
			},
			"effective_config": datasourceschema.StringAttribute{
				Computed:            true,
				Description:         "Raw sshd_config contents with line endings normalized to LF and trailing newlines trimmed (interior bytes/comments/order/duplicates preserved verbatim). Lossless drift signal; not sensitive (sshd_config holds no credentials).",
				MarkdownDescription: "Raw `sshd_config` contents with line endings normalized to LF and trailing newlines trimmed (interior bytes/comments/order/duplicates preserved verbatim). Lossless drift signal; not sensitive (`sshd_config` holds no credentials).",
			},
			// Read timeout (terraform-plugin-framework-timeouts): bounds the
			// remote lookup so a stalled session surfaces a timeout
			// diagnostic instead of blocking plan forever (issue #197).
			// Absent configuration falls back to sshServerDSDefaultTimeout.
			"timeouts": dsTimeoutsAttribute(ctx),
		},
	}
}

// Configure extracts the shared *winclient.Client from provider data and
// wraps it in the twin resource's SSHServerClient.
func (d *windowsSSHServerDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	d.ssh = winclient.NewSSHServerClient(c)
}

// sshServerDSListOrEmpty converts a null/unknown list projected by a
// resource hint helper (null hint from the data source) into a known
// empty list of the same element type. The data source has no hint
// intent: absent collections are [] per the datasource spec, never
// null. Non-null values pass through unchanged.
func sshServerDSListOrEmpty(v types.List, elemType attr.Type, diags *diag.Diagnostics) types.List {
	if !v.IsNull() && !v.IsUnknown() {
		return v
	}
	empty, d := types.ListValue(elemType, []attr.Value{})
	diags.Append(d...)
	return empty
}

// sshServerDSStringMapValue projects an observed string map as a known
// map (empty map when the observed map is nil/absent).
func sshServerDSStringMapValue(ctx context.Context, observed map[string]string, diags *diag.Diagnostics) types.Map {
	if observed == nil {
		observed = map[string]string{}
	}
	v, d := types.MapValueFrom(ctx, types.StringType, observed)
	diags.Append(d...)
	return v
}

// sshServerDSStringListValue projects an observed string list as a known
// list (empty list when the observed list is nil/absent), reusing the
// resource hint helper with a null hint and normalizing its null
// projection to [].
func sshServerDSStringListValue(ctx context.Context, observed []string, diags *diag.Diagnostics) types.List {
	v := sshServerStringListValue(ctx, observed, types.ListNull(types.StringType), diags)
	return sshServerDSListOrEmpty(v, types.StringType, diags)
}

// Read fetches the live sshd state from the remote Windows host and
// projects the full effective read onto the data source model.
//
// A missing sshd installation surfaces a Terraform error (not an empty
// state), because a data source that silently succeeds for a missing sshd
// would create phantom data. Match blocks are projected from
// st.AllMatchBlocks (managed AND unmanaged) — the resource twin projects
// st.MatchBlocks (managed only) instead.
func (d *windowsSSHServerDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config windowsSSHServerDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := config.Timeouts.Read(ctx, sshServerDSDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	tflog.Debug(ctx, "windows_ssh_server data source Read", map[string]interface{}{
		"id": winclient.SSHServerSingletonID,
	})

	if d.ssh == nil {
		resp.Diagnostics.AddError("Provider not configured", "The windows_ssh_server data source has no SSH client. Configure the provider first.")
		return
	}
	st, err := d.ssh.Read(ctx)
	if err != nil {
		addSSHServerDiag(&resp.Diagnostics, "data source Read", err)
		return
	}
	if st == nil {
		resp.Diagnostics.AddError(
			"OpenSSH Server not found during data source Read",
			"sshd (service or sshd_config) does not exist on the target host. Install OpenSSH Server first, e.g. via "+
				"windows_capability (name = \"OpenSSH.Server~~~~0.0.1.0\") or windows_feature; windows_ssh_server never "+
				"provisions OpenSSH and requires sshd present before this provider can connect over SSH at all.",
		)
		return
	}

	// Nested projections reuse the resource helpers with a null hint
	// (no plan/prior-state intent on a data source); a null result
	// (absent collection) normalizes to a known empty list.
	subsystems := sshServerDSListOrEmpty(
		sshServerSubsystemsValue(st.Subsystems, types.ListNull(types.ObjectType{AttrTypes: sshServerSubsystemAttrTypes()}), &resp.Diagnostics),
		types.ObjectType{AttrTypes: sshServerSubsystemAttrTypes()}, &resp.Diagnostics)
	matchBlocks := sshServerDSListOrEmpty(
		sshServerMatchBlocksValue(ctx, st.AllMatchBlocks, types.ListNull(types.ObjectType{AttrTypes: sshServerMatchBlockAttrTypes()}), &resp.Diagnostics),
		types.ObjectType{AttrTypes: sshServerMatchBlockAttrTypes()}, &resp.Diagnostics)
	hostKeys := sshServerDSListOrEmpty(
		sshServerDSHostKeysValue(st.HostKeys, types.ListNull(types.ObjectType{AttrTypes: sshServerHostKeyAttrTypes()}), &resp.Diagnostics),
		types.ObjectType{AttrTypes: sshServerHostKeyAttrTypes()}, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	state := windowsSSHServerDataSourceModel{
		ID:                    types.StringValue(winclient.SSHServerSingletonID),
		Port:                  types.Int64Value(st.Port),
		PasswordAuth:          types.BoolValue(st.PasswordAuthentication),
		PubkeyAuth:            types.BoolValue(st.PubkeyAuthentication),
		PermitEmptyPasswords:  types.BoolValue(st.PermitEmptyPasswords),
		StrictModes:           types.BoolValue(st.StrictModes),
		ServiceStartup:        types.StringValue(st.ServiceStartup),
		ServiceState:          types.StringValue(st.ServiceState),
		FirewallEnabled:       types.BoolValue(st.FirewallEnabled),
		AuthorizedKeys:        sshServerDSStringMapValue(ctx, st.AuthorizedKeys, &resp.Diagnostics),
		HostKeyFingerprints:   sshServerDSStringListValue(ctx, st.HostKeyFingerprints, &resp.Diagnostics),
		ConfigHash:            types.StringValue(st.ConfigHash),
		KexAlgorithms:         sshServerDSStringListValue(ctx, st.KexAlgorithms, &resp.Diagnostics),
		Ciphers:               sshServerDSStringListValue(ctx, st.Ciphers, &resp.Diagnostics),
		MACs:                  sshServerDSStringListValue(ctx, st.MACs, &resp.Diagnostics),
		HostKeyAlgorithms:     sshServerDSStringListValue(ctx, st.HostKeyAlgorithms, &resp.Diagnostics),
		AuthenticationMethods: sshServerDSStringListValue(ctx, st.AuthenticationMethods, &resp.Diagnostics),
		ListenAddresses:       sshServerDSStringListValue(ctx, st.ListenAddresses, &resp.Diagnostics),
		AddressFamily:         types.StringValue(st.AddressFamily),
		Protocol:              types.StringValue(st.Protocol),
		LogLevel:              types.StringValue(st.LogLevel),
		SyslogFacility:        types.StringValue(st.SyslogFacility),
		MaxAuthTries:          types.Int64Value(st.MaxAuthTries),
		MaxSessions:           types.Int64Value(st.MaxSessions),
		MaxStartups:           types.StringValue(st.MaxStartups),
		LoginGraceTime:        types.Int64Value(st.LoginGraceTime),
		ClientAliveInterval:   types.Int64Value(st.ClientAliveInterval),
		ClientAliveCountMax:   types.Int64Value(st.ClientAliveCountMax),
		Subsystems:            subsystems,
		ExtraConfigLines:      sshServerDSStringListValue(ctx, st.ExtraConfigLines, &resp.Diagnostics),
		MatchBlocks:           matchBlocks,
		HostKeys:              hostKeys,
		HostPublicKeys:        sshServerDSStringListValue(ctx, st.HostPublicKeys, &resp.Diagnostics),
		AuthorizedKeysPaths:   sshServerDSStringMapValue(ctx, st.AuthorizedKeysPaths, &resp.Diagnostics),
		GlobalDirectives:      sshServerDSStringMapValue(ctx, st.GlobalDirectives, &resp.Diagnostics),
		EffectiveConfig:       types.StringValue(st.EffectiveConfig),
		Timeouts:              config.Timeouts,
	}
	if resp.Diagnostics.HasError() {
		return
	}

	tflog.Debug(ctx, "windows_ssh_server data source Read end", map[string]interface{}{
		"id":   state.ID.ValueString(),
		"port": state.Port.ValueInt64(),
	})

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}
