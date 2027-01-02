// Package provider: windows_ssh_server resource implementation.
//
// This file contains the TPF schema, model and CRUD + ImportState handlers
// for the windows_ssh_server resource. All SSH interaction is delegated to
// winclient.SSHServerClient (internal/winclient).
//
// The OpenSSH Server configuration is a singleton: the host always has
// exactly one sshd_config ($env:ProgramData\ssh\sshd_config), so Create
// and Update both apply in place (atomic temp-file write, `sshd -t`
// validation, restart only on effective config change), Read refreshes
// from the live host, and Delete never uninstalls OpenSSH (it removes
// managed authorized_keys entries and the managed firewall rule, restores
// Port 22 + pubkey defaults, and leaves sshd running). The Terraform
// resource ID is the fixed string "sshd".
//
// Spec alignment: windows_ssh_server enhancement spec (issue #520) on the
// delivered #515 baseline (issue #494).
// Framework:       terraform-plugin-framework v1.13.0.
//
// Singleton teardown: Delete never uninstalls OpenSSH — it removes managed
// authorized_keys entries and the managed firewall rule, restores Port 22 +
// pubkey defaults, starts sshd if stopped, and leaves sshd running.
package provider

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ resource.Resource                     = (*windowsSSHServerResource)(nil)
	_ resource.ResourceWithConfigure        = (*windowsSSHServerResource)(nil)
	_ resource.ResourceWithImportState      = (*windowsSSHServerResource)(nil)
	_ resource.ResourceWithConfigValidators = (*windowsSSHServerResource)(nil)
	_ resource.ResourceWithModifyPlan       = (*windowsSSHServerResource)(nil)
)

// NewWindowsSSHServerResource is the constructor registered in provider.go.
func NewWindowsSSHServerResource() resource.Resource { return &windowsSSHServerResource{} }

// windowsSSHServerResource is the TPF resource type for windows_ssh_server.
type windowsSSHServerResource struct {
	ssh winclient.SSHServerClient
}

// windowsSSHServerSubsystemModel is one element of the subsystems list.
type windowsSSHServerSubsystemModel struct {
	Name    types.String `tfsdk:"name"`
	Command types.String `tfsdk:"command"`
}

// windowsSSHServerMatchBlockModel is one element of the match_blocks list.
type windowsSSHServerMatchBlockModel struct {
	Criteria   types.String `tfsdk:"criteria"`
	Directives types.Map    `tfsdk:"directives"`
}

// windowsSSHServerHostKeyModel is one element of the host_keys list.
type windowsSSHServerHostKeyModel struct {
	Type        types.String `tfsdk:"type"`
	Bits        types.Int64  `tfsdk:"bits"`
	Path        types.String `tfsdk:"path"`
	Fingerprint types.String `tfsdk:"fingerprint"`
	PublicKey   types.String `tfsdk:"public_key"`
}

// windowsSSHServerModel is the Terraform state/plan model for the
// windows_ssh_server resource. Field tags match the snake_case attribute
// names declared in the schema below.
type windowsSSHServerModel struct {
	ID                   types.String `tfsdk:"id"`
	Port                 types.Int64  `tfsdk:"port"`
	PasswordAuth         types.Bool   `tfsdk:"password_authentication"`
	PubkeyAuth           types.Bool   `tfsdk:"pubkey_authentication"`
	PermitEmptyPasswords types.Bool   `tfsdk:"permit_empty_passwords"`
	StrictModes          types.Bool   `tfsdk:"strict_modes"`
	ServiceStartup       types.String `tfsdk:"service_startup"`
	ServiceState         types.String `tfsdk:"service_state"`
	FirewallEnabled      types.Bool   `tfsdk:"firewall_enabled"`
	// MigrateLegacyFirewallRule is the issue-#654 sweep opt-out:
	// Optional-only (no Computed), projected from plan/prior state
	// (never host-observed); null = migrate, false = never sweep.
	MigrateLegacyFirewallRule types.Bool   `tfsdk:"migrate_legacy_firewall_rule"`
	AuthorizedKeys            types.Map    `tfsdk:"authorized_keys"`
	HostKeyFingerprints       types.List   `tfsdk:"host_key_fingerprints"`
	ConfigHash                types.String `tfsdk:"config_hash"`

	// Enhanced surface (issue #520 gaps 2-5, additive on #515).
	KexAlgorithms             types.List   `tfsdk:"kex_algorithms"`
	Ciphers                   types.List   `tfsdk:"ciphers"`
	MACs                      types.List   `tfsdk:"macs"`
	HostKeyAlgorithms         types.List   `tfsdk:"host_key_algorithms"`
	AuthenticationMethods     types.List   `tfsdk:"authentication_methods"`
	ListenAddresses           types.List   `tfsdk:"listen_addresses"`
	AddressFamily             types.String `tfsdk:"address_family"`
	Protocol                  types.String `tfsdk:"protocol"`
	LogLevel                  types.String `tfsdk:"log_level"`
	SyslogFacility            types.String `tfsdk:"syslog_facility"`
	MaxAuthTries              types.Int64  `tfsdk:"max_auth_tries"`
	MaxSessions               types.Int64  `tfsdk:"max_sessions"`
	MaxStartups               types.String `tfsdk:"max_startups"`
	LoginGraceTime            types.Int64  `tfsdk:"login_grace_time"`
	ClientAliveInterval       types.Int64  `tfsdk:"client_alive_interval"`
	ClientAliveCountMax       types.Int64  `tfsdk:"client_alive_count_max"`
	Subsystems                types.List   `tfsdk:"subsystems"`
	ExtraConfigLines          types.List   `tfsdk:"extra_config_lines"`
	MatchBlocks               types.List   `tfsdk:"match_blocks"`
	HostKeys                  types.List   `tfsdk:"host_keys"`
	HostKeyRegenerateOnChange types.String `tfsdk:"host_key_regenerate_on_change"`
	AuthorizedKeysPaths       types.Map    `tfsdk:"authorized_keys_paths"`

	Timeouts timeouts.Value `tfsdk:"timeouts"`
}

// sshServerSubsystemAttrTypes returns the attribute types of one
// subsystems list element.
func sshServerSubsystemAttrTypes() map[string]attr.Type {
	return map[string]attr.Type{
		"name":    types.StringType,
		"command": types.StringType,
	}
}

// sshServerMatchBlockAttrTypes returns the attribute types of one
// match_blocks list element.
func sshServerMatchBlockAttrTypes() map[string]attr.Type {
	return map[string]attr.Type{
		"criteria":   types.StringType,
		"directives": types.MapType{ElemType: types.StringType},
	}
}

// sshServerHostKeyAttrTypes returns the attribute types of one host_keys
// list element.
func sshServerHostKeyAttrTypes() map[string]attr.Type {
	return map[string]attr.Type{
		"type":        types.StringType,
		"bits":        types.Int64Type,
		"path":        types.StringType,
		"fingerprint": types.StringType,
		"public_key":  types.StringType,
	}
}

// Schema element patterns for the enhanced surface. The winclient
// enforces the full pre-flight matrix (duplicates, cross-checks,
// marker/keyword rejection); these schema validators catch malformed
// tokens at plan time.
var (
	sshServerAlgoTokenSchemaRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._\-+@]*$`)
	sshServerAuthMethodSchemaRe    = regexp.MustCompile(`^[a-z][a-z0-9\-]*(,[a-z][a-z0-9\-]*)*$`)
	sshServerListenTokenSchemaRe   = regexp.MustCompile(`^\[?[A-Za-z0-9.:_\-]+\]?(:[0-9]+)?$`)
	sshServerMaxStartupsSchemaRe   = regexp.MustCompile(`^[0-9]+(:[0-9]+(:[0-9]+)?)?$`)
	sshServerSubsystemNameSchemaRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
	sshServerHostKeyPathSchemaRe   = regexp.MustCompile(`^[A-Za-z]:\\[^\s*?"<>|]+[^\\\s*?"<>|]$`)
	sshServerPrintableSchemaRe     = regexp.MustCompile(`^[ -~]+$`)
	// sshServerNoLeadTrailWhitespaceRe rejects leading/trailing
	// whitespace: the PowerShell apply trims subsystem commands, Match
	// criteria and Match directive values, so a padded config value
	// would perpetual-diff against the trimmed state read-back. The
	// winclient pre-flight enforces the same rule.
	sshServerNoLeadTrailWhitespaceRe = regexp.MustCompile(`^[^\s](?:.*[^\s])?$`)
)

// sshServerTimeoutsOpts declares which per-operation timeouts the resource exposes.
var sshServerTimeoutsOpts = timeouts.Opts{
	Create: true,
	Read:   true,
	Update: true,
	Delete: true,
}

// sshServerNullTimeouts returns a null timeouts value carrying the schema's
// attribute types. The zero timeouts.Value wraps an object with NO attribute
// types, which the framework rejects on State.Set — the failure mode on
// import, where there is no prior state to copy the value from.
func sshServerNullTimeouts() timeouts.Value {
	attrTypes := map[string]attr.Type{}
	if sshServerTimeoutsOpts.Create {
		attrTypes["create"] = types.StringType
	}
	if sshServerTimeoutsOpts.Read {
		attrTypes["read"] = types.StringType
	}
	if sshServerTimeoutsOpts.Update {
		attrTypes["update"] = types.StringType
	}
	if sshServerTimeoutsOpts.Delete {
		attrTypes["delete"] = types.StringType
	}
	return timeouts.Value{Object: types.ObjectNull(attrTypes)}
}

// Metadata sets the resource type name ("windows_ssh_server").
func (r *windowsSSHServerResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_ssh_server"
}

// Schema returns the complete TPF schema.
func (r *windowsSSHServerResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages the OpenSSH Server (sshd) of a remote Windows machine over SSH/PowerShell.\n\n" +
			"Writes the `sshd_config` global directives (`Port`, `PasswordAuthentication`, `PubkeyAuthentication`, " +
			"`PermitEmptyPasswords`, `StrictModes`), generates missing host keys as `SYSTEM`, manages per-user " +
			"`authorized_keys` with strict ACLs, and owns the `sshd` service state/startup plus the inbound firewall rule.\n\n" +
			"The configuration is a **singleton**: the host always has exactly one `sshd_config`, so creating this resource " +
			"never provisions anything new — it applies in place, validates every write with `sshd -t` before (re)starting sshd, " +
			"and restarts sshd only when the effective config changed. Restarts and stops are detached (~5 s delay, launched via CIM `Win32_Process.Create` so they survive session teardown) so the result " +
			"is delivered before sshd drops the transport; the apply then verifies the detached restart/stop actually landed (bounded post-restart check; a restart that never returns fails loudly and persists no state) and the detached outcome is logged to " +
			"`%SystemRoot%\\Temp\\terraform-windows_ssh_server-sshd-restart.log` on the target host. Globals are always written before the first `Match` block; " +
			"`Match` blocks and unknown directives are preserved verbatim.\n\n" +
			"**Destroy never uninstalls OpenSSH:** it removes managed `authorized_keys` entries and the managed firewall rule, " +
			"restores `Port 22` + pubkey defaults, and leaves sshd running. Destroy also strips **every** managed-keyword " +
			"directive line from `sshd_config` — all advanced (gap-4) directives, **all** `Subsystem` lines and **all** " +
			"`HostKey` lines — including lines this resource never configured (for example a pre-existing default " +
			"`Subsystem sftp` line or out-of-band `HostKey` lines), plus the managed `extra_config_lines` and managed " +
			"`Match` marker blocks; unmanaged `Match` blocks, unknown directives and comments are preserved verbatim. " +
			"Key files themselves are never deleted: host key files (private and `.pub`) and unmanaged `authorized_keys` " +
			"material remain on disk as residue for the operator. **Changing the port or the in-use auth method drops " +
			"the provider's own SSH session:** the apply completes server-side first, then the client reconnects.\n\n" +
			"**Upgrade notes:** `config_hash` is now computed with the v2 canonical form (covering the advanced directives, " +
			"`HostKey` lines, subsystems, extra lines and managed `Match` blocks), so its value changes exactly once on " +
			"upgrade even when `sshd_config` is untouched (computed-only: no replacement, no forced restart; the next plan " +
			"shows an empty follow-up). Duplicate-directive parsing now follows sshd semantics — **first occurrence wins** " +
			"for singleton directives (all occurrences are still collected for `Port`/`ListenAddress`/`HostKey`/`Subsystem`) " +
			"— superseding the former last-wins reading for files that repeat a directive.\n\n" +
			"**Provisioning is delegated (never installs/uninstalls):** this resource never installs or uninstalls OpenSSH Server. " +
			"Use `windows_capability` (`name = \"OpenSSH.Server~~~~0.0.1.0\"`) or `windows_feature` to own the capability lifecycle. " +
			"Bootstrap caveat: the capability must be present *before* this provider can manage the host at all (installed out-of-band " +
			"or in a bootstrap phase with another transport), because this provider's only transport is OpenSSH Server over SSH — do not " +
			"present a same-config `windows_capability` block as an install-then-configure recipe over this provider's own SSH.\n\n" +
			"Advanced surface: `kex_algorithms`/`ciphers`/`macs`/`host_key_algorithms`, `authentication_methods`, " +
			"`listen_addresses`, `address_family`, `protocol`, `log_level`, `syslog_facility`, `max_auth_tries`, `max_sessions`, " +
			"`max_startups`, `login_grace_time`, `client_alive_interval`, `client_alive_count_max`, `subsystems`, managed " +
			"`match_blocks`, `extra_config_lines`, managed `host_keys` with `host_key_regenerate_on_change` rotation, and " +
			"computed `authorized_keys_paths`.\n\n" +
			"Import format: the fixed singleton id `sshd` (e.g. `terraform import windows_ssh_server.this sshd`).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				Description:         "Terraform resource ID. Fixed singleton marker \"sshd\": the host has exactly one OpenSSH Server configuration. Kept for backward compatibility (ADR-0017): migrating to the preferred MachineGuid identity would break existing state and import blocks, so this is a documented grandfathered exception.",
				MarkdownDescription: "Terraform resource ID. Fixed singleton marker `\"sshd\"`: the host has exactly one OpenSSH Server configuration. Kept for backward compatibility (ADR-0017): migrating to the preferred `MachineGuid` identity would break existing state and import blocks, so this is a documented grandfathered exception.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"port": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
				},
				Description:         "TCP port sshd listens on (sshd_config Port directive, mirrored in the firewall rule).",
				MarkdownDescription: "TCP port sshd listens on (`sshd_config` `Port` directive, mirrored in the firewall rule).",
				Validators: []validator.Int64{
					int64validator.Between(1, 65535),
				},
			},
			"password_authentication": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
				Description:         "Whether password authentication is allowed.",
				MarkdownDescription: "Whether password authentication is allowed.",
			},
			"pubkey_authentication": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
				Description:         "Whether public key authentication is allowed.",
				MarkdownDescription: "Whether public key authentication is allowed.",
			},
			"permit_empty_passwords": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
				Description:         "Whether empty passwords are permitted (strongly discouraged).",
				MarkdownDescription: "Whether empty passwords are permitted (strongly discouraged).",
			},
			"strict_modes": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
				Description:         "StrictModes directive for user key files (does not cover host keys, which are always strict).",
				MarkdownDescription: "`StrictModes` directive for user key files (does not cover host keys, which are always strict).",
			},
			"service_startup": schema.StringAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Description:         "sshd service startup type. One of Automatic, Manual, Disabled.",
				MarkdownDescription: "sshd service startup type. One of `Automatic`, `Manual`, `Disabled`.",
				Validators: []validator.String{
					stringvalidator.OneOf(
						winclient.SSHServerStartupAutomatic,
						winclient.SSHServerStartupManual,
						winclient.SSHServerStartupDisabled,
					),
				},
			},
			"service_state": schema.StringAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Description:         "Desired sshd service state. One of running, stopped. Converged on Create/Update only: destroy (Delete) always leaves sshd running and starts it if stopped (singleton teardown restores defaults). stopped is verified before the apply returns: the detached stop is launched just before the result envelope and the client waits (bounded, context-aware) until sshd no longer answers, then reports stopped; a stop that does not land fails the apply loudly and persists no state.",
				MarkdownDescription: "Desired sshd service state. One of `running`, `stopped`. Converged on Create/Update only: destroy (`Delete`) always leaves sshd running and starts it if stopped (singleton teardown restores defaults). `stopped` is verified before the apply returns: the detached stop is launched just before the result envelope and the client waits (bounded, context-aware) until sshd no longer answers, then reports `stopped`; a stop that does not land fails the apply loudly and persists no state.",
				Validators: []validator.String{
					stringvalidator.OneOf(
						winclient.SSHServerStateRunning,
						winclient.SSHServerStateStopped,
					),
				},
			},
			"firewall_enabled": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
				Description:         "Whether the inbound firewall rule for the sshd port is managed. false also means the managed rule exists but is interface-alias or security scoped: presence requires the strict unscoped shape (Any interface alias; NotRequired authentication/encryption with Any local/remote user and remote-machine principals), so a rule scoped to a specific interface or to specific users/computers reads false. The resulting diff and repair materialise when firewall_enabled=true is declared; when undeclared (Optional+Computed), the planned value comes from the refreshed state.",
				MarkdownDescription: "Whether the inbound firewall rule for the sshd port is managed. `false` also means the managed rule exists but is interface-alias or security scoped: presence requires the strict unscoped shape (`Any` interface alias; `NotRequired` authentication/encryption with `Any` local/remote user and remote-machine principals), so a rule scoped to a specific interface or to specific users/computers reads `false`. The resulting diff and repair materialise when `firewall_enabled=true` is declared; when undeclared (Optional+Computed), the planned value comes from the refreshed state.",
			},
			"migrate_legacy_firewall_rule": schema.BoolAttribute{
				Optional:            true,
				Description:         "One-time tightened migration of pre-#581 legacy SSH firewall rules (issues #654, #688). Null (default) migrates: the first apply whose firewall block runs sweeps rules matching the exact pre-#581 creation fingerprint (braced-GUID name, Any profile, Any/Any addresses, single TCP local port equal to the effective sshd port, Any interface alias, and an unscoped security filter: authentication/encryption NotRequired and Any local/remote user and remote-machine principals) and warns once per removed rule; the sweep then never runs again for this resource instance. false opts out entirely: the sweep never runs (including on destroy) and the opt-out decision is recorded, so removing false later does not re-arm the sweep for this resource instance (recreate the resource to run the migration later). The fingerprint is bound to the effective port at sweep time: a legacy rule left on a previous sshd port never matches and is never swept (remove it manually). Foreign same-display-name rules deviating from the fingerprint in any functional field — including a non-Any interface alias or a user/computer-scoped security filter — are never touched. Note: a foreign rule byte-identical to the legacy fingerprint is indistinguishable from a legacy one — set false before upgrading if that matters.",
				MarkdownDescription: "One-time tightened migration of pre-#581 legacy SSH firewall rules (issues #654, #688). Null (default) migrates: the first apply whose firewall block runs sweeps rules matching the exact pre-#581 creation fingerprint (braced-GUID name, `Any` profile, `Any`/`Any` addresses, single TCP local port equal to the effective sshd port, `Any` interface alias, and an unscoped security filter: authentication/encryption `NotRequired` and `Any` local/remote user and remote-machine principals) and warns once per removed rule; the sweep then never runs again for this resource instance. `false` opts out entirely: the sweep never runs (including on destroy) and the opt-out decision is recorded, so removing `false` later does not re-arm the sweep for this resource instance (recreate the resource to run the migration later). The fingerprint is bound to the effective port at sweep time: a legacy rule left on a previous sshd port never matches and is never swept (remove it manually). Foreign same-display-name rules deviating from the fingerprint in any functional field — including a non-`Any` interface alias or a user/computer-scoped security filter — are never touched. Note: a foreign rule byte-identical to the legacy fingerprint is indistinguishable from a legacy one — set `false` before upgrading if that matters.",
			},
			"authorized_keys": schema.MapAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.Map{
					mapplanmodifier.UseStateForUnknown(),
				},
				ElementType:         types.StringType,
				Description:         "Map of Windows username to newline-separated authorized public keys. Authoritative when set: every username present in the prior state but absent from the plan is removed (Update sends an explicit empty entry); an empty non-null map ({}) is authoritative removal of all managed keys and projects to an empty map in state; a null (unconfigured) map leaves all key files untouched. Key content must be printable ASCII (tab and newline allowed) and must not contain lines shaped like the provider's BEGIN/END terraform windows_ssh_server managed markers. Keys the host holds outside Terraform-managed BEGIN/END marker blocks are never imported into state and never deleted.",
				MarkdownDescription: "Map of Windows username to newline-separated authorized public keys. **Authoritative when set:** every username present in the prior state but absent from the plan is removed (Update sends an explicit empty entry); an empty non-null map (`{}`) is authoritative removal of all managed keys and projects to an empty map in state; a null (unconfigured) map leaves all key files untouched. Key content must be printable ASCII (tab and newline allowed) and must not contain lines shaped like the provider's `BEGIN`/`END terraform windows_ssh_server` managed markers. Keys the host holds outside Terraform-managed `BEGIN`/`END` marker blocks are never imported into state and never deleted.",
			},
			"host_key_fingerprints": schema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				Description:         "SHA256 fingerprint tokens of the host public keys (e.g. \"SHA256:...\"), parsed from ssh-keygen -l output. Changes iff the key material changes; .pub comment-only changes do not affect it.",
				MarkdownDescription: "SHA256 fingerprint tokens of the host public keys (e.g. `\"SHA256:...\"`), parsed from `ssh-keygen -l` output. Changes iff the key material changes; `.pub` comment-only changes do not affect it.",
			},
			"config_hash": schema.StringAttribute{
				Computed:            true,
				Description:         "SHA256 of the effective global sshd_config directives, for drift detection and restart gating.",
				MarkdownDescription: "SHA256 of the effective global `sshd_config` directives, for drift detection and restart gating.",
				// No UseStateForUnknown here (F12): config_hash changes
				// whenever a hash input (port, password/pubkey auth,
				// permit_empty_passwords, strict_modes) changes, so
				// reusing the prior-state hash as the planned value
				// makes Terraform core reject the fresh hash returned
				// by apply as inconsistent. Leaving the planned value
				// unknown on update (like the other computed-only
				// siblings) lets apply return the fresh hash.
			},
			// --- Enhanced surface (issue #520 gaps 2-5) ---
			// Scalars are Optional+Computed with sshd defaults as
			// effective values when absent (removal = set the default).
			// Lists are Optional+Computed with absent=null semantics:
			// null plan preserves the file, [] strips the directive.
			"kex_algorithms": schema.ListAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.List{
					listplanmodifier.UseStateForUnknown(),
				},
				ElementType:         types.StringType,
				Description:         "KexAlgorithms directive, rendered comma-joined on one line. Null plan preserves file presence; [] strips the directive (sshd built-in default resumes). LOCKOUT HAZARD: narrowing below the Go SSH client's supported kex set severs the provider transport — only apply client-compatible lists.",
				MarkdownDescription: "`KexAlgorithms` directive, rendered comma-joined on one line. Null plan preserves file presence; `[]` strips the directive (sshd built-in default resumes). **LOCKOUT HAZARD:** narrowing below the Go SSH client's supported kex set severs the provider transport — only apply client-compatible lists.",
				Validators: []validator.List{
					listvalidator.ValueStringsAre(
						stringvalidator.RegexMatches(sshServerAlgoTokenSchemaRe, "must be an algorithm token (letters/digits/._-+@, max 64 chars)"),
						stringvalidator.LengthAtMost(64),
					),
					listvalidator.UniqueValues(),
				},
			},
			"ciphers": schema.ListAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.List{
					listplanmodifier.UseStateForUnknown(),
				},
				ElementType:         types.StringType,
				Description:         "Ciphers directive, comma-joined. Same null/[] semantics and client-compatibility lockout hazard as kex_algorithms.",
				MarkdownDescription: "`Ciphers` directive, comma-joined. Same null/`[]` semantics and client-compatibility lockout hazard as `kex_algorithms`.",
				Validators: []validator.List{
					listvalidator.ValueStringsAre(
						stringvalidator.RegexMatches(sshServerAlgoTokenSchemaRe, "must be an algorithm token (letters/digits/._-+@, max 64 chars)"),
						stringvalidator.LengthAtMost(64),
					),
					listvalidator.UniqueValues(),
				},
			},
			"macs": schema.ListAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.List{
					listplanmodifier.UseStateForUnknown(),
				},
				ElementType:         types.StringType,
				Description:         "MACs directive, comma-joined. Same null/[] semantics and client-compatibility lockout hazard as kex_algorithms.",
				MarkdownDescription: "`MACs` directive, comma-joined. Same null/`[]` semantics and client-compatibility lockout hazard as `kex_algorithms`.",
				Validators: []validator.List{
					listvalidator.ValueStringsAre(
						stringvalidator.RegexMatches(sshServerAlgoTokenSchemaRe, "must be an algorithm token (letters/digits/._-+@, max 64 chars)"),
						stringvalidator.LengthAtMost(64),
					),
					listvalidator.UniqueValues(),
				},
			},
			"host_key_algorithms": schema.ListAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.List{
					listplanmodifier.UseStateForUnknown(),
				},
				ElementType:         types.StringType,
				Description:         "HostKeyAlgorithms directive, comma-joined. Same null/[] semantics. Pre-flight cross-check: when set non-empty AND host_keys authoritative non-empty, every declared key type must map into this list (rsa -> ssh-rsa|rsa-sha2-256|rsa-sha2-512; ecdsa -> ecdsa-sha2-nistp256|384|521; ed25519 -> ssh-ed25519) else invalid_config before any write.",
				MarkdownDescription: "`HostKeyAlgorithms` directive, comma-joined. Same null/`[]` semantics. Pre-flight cross-check: when set non-empty AND `host_keys` authoritative non-empty, every declared key type must map into this list (`rsa` -> `ssh-rsa`|`rsa-sha2-256`|`rsa-sha2-512`; `ecdsa` -> `ecdsa-sha2-nistp256`|`384`|`521`; `ed25519` -> `ssh-ed25519`) else `invalid_config` before any write.",
				Validators: []validator.List{
					listvalidator.ValueStringsAre(
						stringvalidator.RegexMatches(sshServerAlgoTokenSchemaRe, "must be an algorithm token (letters/digits/._-+@, max 64 chars)"),
						stringvalidator.LengthAtMost(64),
					),
					listvalidator.UniqueValues(),
				},
			},
			"authentication_methods": schema.ListAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.List{
					listplanmodifier.UseStateForUnknown(),
				},
				ElementType:         types.StringType,
				Description:         "AuthenticationMethods directive; each element is one space-separated alternative (comma-joined method combo inside an element, e.g. \"publickey,password\"), elements rendered space-joined. Null preserves; [] strips (sshd default semantics resume). LOCKOUT HAZARD: excluding the method the provider connection uses (password vs publickey) permanently severs management until out-of-band repair.",
				MarkdownDescription: "`AuthenticationMethods` directive; each element is one space-separated alternative (comma-joined method combo inside an element, e.g. `\"publickey,password\"`), elements rendered space-joined. Null preserves; `[]` strips (sshd default semantics resume). **LOCKOUT HAZARD:** excluding the method the provider connection uses (password vs publickey) permanently severs management until out-of-band repair.",
				Validators: []validator.List{
					listvalidator.ValueStringsAre(
						stringvalidator.RegexMatches(sshServerAuthMethodSchemaRe, "must be a lowercase method combo (e.g. publickey, publickey,password)"),
					),
					listvalidator.UniqueValues(),
				},
			},
			"listen_addresses": schema.ListAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.List{
					listplanmodifier.UseStateForUnknown(),
				},
				ElementType:         types.StringType,
				Description:         "ListenAddress directives, one line per element in order (multi-value, first-wins rule does NOT apply). Null preserves; [] strips all (wildcard default resumes). LOCKOUT HAZARD: pinning to loopback or a different interface severs the provider transport; the firewall rule still follows `port` only.",
				MarkdownDescription: "`ListenAddress` directives, one line per element in order (multi-value, first-wins rule does NOT apply). Null preserves; `[]` strips all (wildcard default resumes). **LOCKOUT HAZARD:** pinning to loopback or a different interface severs the provider transport; the firewall rule still follows `port` only.",
				Validators: []validator.List{
					listvalidator.ValueStringsAre(
						stringvalidator.RegexMatches(sshServerListenTokenSchemaRe, "must be a host/IP token with optional [] brackets and :port suffix"),
					),
					listvalidator.UniqueValues(),
				},
			},
			"address_family": schema.StringAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Description:         "AddressFamily directive. Effective default \"any\" when absent; removal = set \"any\" (hash-equal, no rewrite). Read normalized to lowercase.",
				MarkdownDescription: "`AddressFamily` directive. Effective default `\"any\"` when absent; removal = set `\"any\"` (hash-equal, no rewrite). Read normalized to lowercase.",
				Validators: []validator.String{
					stringvalidator.OneOf(
						winclient.SSHServerAddressFamilyAny,
						winclient.SSHServerAddressFamilyInet,
						winclient.SSHServerAddressFamilyInet6,
					),
				},
			},
			"protocol": schema.StringAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Description:         "Protocol directive. Only \"2\" is supported by Win32-OpenSSH. Effective default \"2\" when absent; removal = set \"2\". If the target sshd build rejects the (deprecated) keyword, sshd -t fails the apply cleanly (invalid_config, live file untouched).",
				MarkdownDescription: "`Protocol` directive. Only `\"2\"` is supported by Win32-OpenSSH. Effective default `\"2\"` when absent; removal = set `\"2\"`. If the target sshd build rejects the (deprecated) keyword, `sshd -t` fails the apply cleanly (`invalid_config`, live file untouched).",
				Validators: []validator.String{
					stringvalidator.OneOf(winclient.SSHServerProtocol2),
				},
			},
			"log_level": schema.StringAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Description:         "LogLevel directive. Effective default INFO when absent; removal = set INFO. Read normalized uppercase.",
				MarkdownDescription: "`LogLevel` directive. Effective default `INFO` when absent; removal = set `INFO`. Read normalized uppercase.",
				Validators: []validator.String{
					stringvalidator.OneOf(
						winclient.SSHServerLogLevelQuiet,
						winclient.SSHServerLogLevelFatal,
						winclient.SSHServerLogLevelError,
						winclient.SSHServerLogLevelInfo,
						winclient.SSHServerLogLevelVerbose,
						winclient.SSHServerLogLevelDebug,
						winclient.SSHServerLogLevelDebug1,
						winclient.SSHServerLogLevelDebug2,
						winclient.SSHServerLogLevelDebug3,
					),
				},
			},
			"syslog_facility": schema.StringAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Description:         "SyslogFacility directive. Effective default AUTH when absent; removal = set AUTH. Read normalized uppercase. (Windows sshd primarily logs to the Event Log; the directive is still rendered/validated for parity.)",
				MarkdownDescription: "`SyslogFacility` directive. Effective default `AUTH` when absent; removal = set `AUTH`. Read normalized uppercase. (Windows sshd primarily logs to the Event Log; the directive is still rendered/validated for parity.)",
				Validators: []validator.String{
					stringvalidator.OneOf(
						winclient.SSHServerSyslogFacilityAuth,
						winclient.SSHServerSyslogFacilityDaemon,
						winclient.SSHServerSyslogFacilityUser,
						winclient.SSHServerSyslogFacilityLocal0,
						winclient.SSHServerSyslogFacilityLocal1,
						winclient.SSHServerSyslogFacilityLocal2,
						winclient.SSHServerSyslogFacilityLocal3,
						winclient.SSHServerSyslogFacilityLocal4,
						winclient.SSHServerSyslogFacilityLocal5,
						winclient.SSHServerSyslogFacilityLocal6,
						winclient.SSHServerSyslogFacilityLocal7,
					),
				},
			},
			"max_auth_tries": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
				},
				Description:         "MaxAuthTries directive. Effective default 6 when absent; removal = set 6.",
				MarkdownDescription: "`MaxAuthTries` directive. Effective default `6` when absent; removal = set `6`.",
				Validators: []validator.Int64{
					int64validator.Between(1, 1000),
				},
			},
			"max_sessions": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
				},
				Description:         "sshd MaxSessions directive (concurrent sessions per connection). Effective default 10 when absent; removal = set 10. NOT the provider-level `max_sessions` client-pool setting. Very low values (1-2) interact with the provider's pooled concurrent sessions: apply still works serially but parallelism stalls.",
				MarkdownDescription: "sshd `MaxSessions` directive (concurrent sessions per connection). Effective default `10` when absent; removal = set `10`. **NOT** the provider-level `max_sessions` client-pool setting. Very low values (`1`-`2`) interact with the provider's pooled concurrent sessions: apply still works serially but parallelism stalls.",
				Validators: []validator.Int64{
					int64validator.Between(1, 1000),
				},
			},
			"max_startups": schema.StringAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Description:         "MaxStartups directive verbatim (\"<start>:<rate>:<full>\" or a single number). Effective default \"10:30:100\" when absent; removal = set \"10:30:100\". HAZARD: tiny start/full values make sshd randomly drop new connections before auth, which can lock out the provider under load.",
				MarkdownDescription: "`MaxStartups` directive verbatim (`\"<start>:<rate>:<full>\"` or a single number). Effective default `\"10:30:100\"` when absent; removal = set `\"10:30:100\"`. **HAZARD:** tiny start/full values make sshd randomly drop new connections before auth, which can lock out the provider under load.",
				Validators: []validator.String{
					stringvalidator.RegexMatches(sshServerMaxStartupsSchemaRe, "must be \"<start>:<rate>:<full>\" or a single number"),
				},
			},
			"login_grace_time": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
				},
				Description:         "LoginGraceTime in SECONDS (rendered as a bare integer). Effective default 120 when absent; removal = set 120. Read converts sshd time formats (bare seconds, s/m/h/d/w suffixes, composites like 2m, 1h30m) to seconds.",
				MarkdownDescription: "`LoginGraceTime` in SECONDS (rendered as a bare integer). Effective default `120` when absent; removal = set `120`. Read converts sshd time formats (bare seconds, `s`/`m`/`h`/`d`/`w` suffixes, composites like `2m`, `1h30m`) to seconds.",
				Validators: []validator.Int64{
					int64validator.Between(0, 86400),
				},
			},
			"client_alive_interval": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
				},
				Description:         "ClientAliveInterval seconds (0 disables client-alive messages, sshd default). Removal = set 0.",
				MarkdownDescription: "`ClientAliveInterval` seconds (`0` disables client-alive messages, sshd default). Removal = set `0`.",
				Validators: []validator.Int64{
					int64validator.Between(0, 86400),
				},
			},
			"client_alive_count_max": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
				},
				Description:         "ClientAliveCountMax. Effective default 3 when absent; removal = set 3.",
				MarkdownDescription: "`ClientAliveCountMax`. Effective default `3` when absent; removal = set `3`.",
				Validators: []validator.Int64{
					int64validator.Between(0, 1000),
				},
			},
			"subsystems": schema.ListNestedAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.List{
					listplanmodifier.UseStateForUnknown(),
				},
				Description:         "Subsystem directives as a ListNestedAttribute in file/plan order: {name, command}. Null plan preserves all existing Subsystem lines; [] strips ALL Subsystem lines (including a pre-existing default sftp line — documented; re-add explicitly if sftp is needed); non-empty replaces the whole set. Extra_config_lines may not contain Subsystem lines (managed keyword). Read-back preserves file order; duplicate names rejected.",
				MarkdownDescription: "`Subsystem` directives as a ListNestedAttribute in file/plan order: `{name, command}`. Null plan preserves all existing `Subsystem` lines; `[]` strips **ALL** `Subsystem` lines (including a pre-existing default `sftp` line — documented; re-add explicitly if `sftp` is needed); non-empty replaces the whole set. `extra_config_lines` may not contain `Subsystem` lines (managed keyword). Read-back preserves file order; duplicate names rejected.",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"name": schema.StringAttribute{
							Required:            true,
							Description:         "Subsystem name (e.g. sftp).",
							MarkdownDescription: "Subsystem name (e.g. `sftp`).",
							Validators: []validator.String{
								stringvalidator.RegexMatches(sshServerSubsystemNameSchemaRe, "must match ^[A-Za-z0-9_][A-Za-z0-9_.-]*$"),
							},
						},
						"command": schema.StringAttribute{
							Required:            true,
							Description:         "Subsystem command path/tokens rendered verbatim after the name (single line). Must not have leading or trailing whitespace.",
							MarkdownDescription: "Subsystem command path/tokens rendered verbatim after the name (single line). Must not have leading or trailing whitespace.",
							Validators: []validator.String{
								stringvalidator.LengthAtLeast(1),
								stringvalidator.RegexMatches(sshServerNoLeadTrailWhitespaceRe, "must not have leading or trailing whitespace"),
							},
						},
					},
				},
			},
			"extra_config_lines": schema.ListAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.List{
					listplanmodifier.UseStateForUnknown(),
				},
				ElementType:         types.StringType,
				Description:         "Escape hatch: raw sshd_config global lines managed inside a marker block (# BEGIN/END terraform windows_ssh_server extra_config) placed after managed globals, before the first Match. Null plan leaves any existing marker block untouched; [] strips the marker block (state projects [] under empty hint); non-empty authoritative. Read-back surfaces marker-block lines only (never unmarked lines). Lines must not be Match lines, marker-shaped, blank, or start with a managed keyword (use the typed attributes); sshd -t is the final arbiter.",
				MarkdownDescription: "Escape hatch: raw `sshd_config` global lines managed inside a marker block (`# BEGIN`/`END terraform windows_ssh_server extra_config`) placed after managed globals, before the first `Match`. Null plan leaves any existing marker block untouched; `[]` strips the marker block (state projects `[]` under empty hint); non-empty authoritative. Read-back surfaces marker-block lines only (never unmarked lines). Lines must not be `Match` lines, marker-shaped, blank, or start with a managed keyword (use the typed attributes); `sshd -t` is the final arbiter.",
				Validators: []validator.List{
					listvalidator.ValueStringsAre(
						stringvalidator.LengthAtLeast(1),
					),
				},
			},
			"match_blocks": schema.ListNestedAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.List{
					listplanmodifier.UseStateForUnknown(),
				},
				Description:         "Managed Match blocks as ListNestedAttribute in plan order: {criteria, directives}. Null plan leaves managed+unmanaged tail untouched; [] strips marker-wrapped managed blocks only (unmanaged preserved verbatim); non-empty replaces the whole managed segment (rendered before the unmanaged tail). Resource read-back surfaces MANAGED (marker) blocks only. Identity = criteria after trim + whitespace-collapse, compared case-insensitively.",
				MarkdownDescription: "Managed `Match` blocks as ListNestedAttribute in plan order: `{criteria, directives}`. Null plan leaves managed+unmanaged tail untouched; `[]` strips marker-wrapped managed blocks only (unmanaged preserved verbatim); non-empty replaces the whole managed segment (rendered before the unmanaged tail). Resource read-back surfaces **MANAGED** (marker) blocks only. Identity = criteria after trim + whitespace-collapse, compared case-insensitively.",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"criteria": schema.StringAttribute{
							Required:            true,
							Description:         "Text after the Match keyword (e.g. \"User alice\", \"Group administrators\", \"Address 10.0.0.0/8\", \"User *,!backup\"). Must not itself start with \"Match\" (keyword is rendered by the provider) and must not have leading or trailing whitespace; normalized duplicate criteria rejected.",
							MarkdownDescription: "Text after the `Match` keyword (e.g. `\"User alice\"`, `\"Group administrators\"`, `\"Address 10.0.0.0/8\"`, `\"User *,!backup\"`). Must not itself start with `\"Match\"` (keyword is rendered by the provider) and must not have leading or trailing whitespace; normalized duplicate criteria rejected.",
							Validators: []validator.String{
								stringvalidator.LengthAtLeast(1),
								stringvalidator.RegexMatches(sshServerNoLeadTrailWhitespaceRe, "must not have leading or trailing whitespace"),
							},
						},
						"directives": schema.MapAttribute{
							Required:            true,
							ElementType:         types.StringType,
							Description:         "Map snake_case-directive-key -> value string, through the Match directive allowlist (include is deliberately excluded); rendered as \"<PascalCase> <value>\" lines sorted by PascalCase name. Map must be non-empty; unknown keys rejected pre-flight; values must not have leading or trailing whitespace; sshd -t is the final arbiter.",
							MarkdownDescription: "Map snake_case-directive-key -> value string, through the Match directive allowlist (`include` is deliberately excluded); rendered as `\"<PascalCase> <value>\"` lines sorted by PascalCase name. Map must be non-empty; unknown keys rejected pre-flight; values must not have leading or trailing whitespace; `sshd -t` is the final arbiter.",
							Validators: []validator.Map{
								mapvalidator.ValueStringsAre(
									stringvalidator.RegexMatches(sshServerNoLeadTrailWhitespaceRe, "must not have leading or trailing whitespace"),
								),
							},
						},
					},
				},
			},
			"host_keys": schema.ListNestedAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.List{
					listplanmodifier.UseStateForUnknown(),
				},
				Description:         "Host keys as ListNestedAttribute, authoritative when set. Null = legacy behavior (no HostKey lines written, ssh-keygen -A if no keys, ACL repair, fingerprints). [] = strip all HostKey directive lines (files untouched; missing-default-key safeguard on the same apply guarantees sshd -t still passes; state projects [] under empty hint). Non-empty = exactly these HostKey directives in list order, each key ensured at its path. Read-back projects only keys backed by HostKey directives in sshd_config: when no HostKey lines exist, discovered default ssh_host_{rsa,ecdsa,ed25519}_key files are NOT adopted into resource state (they remain visible on the data source), so a null host_keys stays null instead of turning authoritative on the next update. Changing `path` generates/preserves the key at the new path and leaves the old file untouched. Duplicate resolved paths (including an explicit path equal to another entry's implicit default path) are rejected.",
				MarkdownDescription: "Host keys as ListNestedAttribute, authoritative when set. Null = legacy behavior (no `HostKey` lines written, `ssh-keygen -A` if no keys, ACL repair, fingerprints). `[]` = strip all `HostKey` directive lines (files untouched; missing-default-key safeguard on the same apply guarantees `sshd -t` still passes; state projects `[]` under empty hint). Non-empty = exactly these `HostKey` directives in list order, each key ensured at its path. Read-back projects only keys backed by `HostKey` directives in `sshd_config`: when no `HostKey` lines exist, discovered default `ssh_host_{rsa,ecdsa,ed25519}_key` files are **NOT** adopted into resource state (they remain visible on the data source), so a null `host_keys` stays null instead of turning authoritative on the next update. Changing `path` generates/preserves the key at the new path and leaves the old file untouched. Duplicate resolved paths (including an explicit path equal to another entry's implicit default path) are rejected.",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"type": schema.StringAttribute{
							Required:            true,
							Description:         "ssh-keygen key type (rsa|ecdsa|ed25519). Duplicate type or duplicate path rejected.",
							MarkdownDescription: "`ssh-keygen` key type (`rsa`|`ecdsa`|`ed25519`). Duplicate type or duplicate path rejected.",
							Validators: []validator.String{
								stringvalidator.OneOf(
									winclient.SSHServerHostKeyTypeRSA,
									winclient.SSHServerHostKeyTypeECDSA,
									winclient.SSHServerHostKeyTypeED25519,
								),
							},
						},
						"bits": schema.Int64Attribute{
							Optional: true,
							Computed: true,
							PlanModifiers: []planmodifier.Int64{
								int64planmodifier.UseStateForUnknown(),
							},
							Description:         "Key size. Null/unknown preserves an existing key's size (computed-filled from ssh-keygen -l) or generates with the provider default (rsa 3072, ecdsa 256). An explicit value differing from the on-disk key regenerates that key. MUST be unset for ed25519 (rejected at config validation and winclient pre-flight); resource state always projects ed25519 bits as null even though ssh-keygen -l reports 256 (the data source reports the observed value). Schema keeps the generic 1..16384 range; the per-type matrix (rsa 2048..16384, ecdsa 256|384|521, ed25519 null) is enforced winclient-side.",
							MarkdownDescription: "Key size. Null/unknown preserves an existing key's size (computed-filled from `ssh-keygen -l`) or generates with the provider default (`rsa` 3072, `ecdsa` 256). An explicit value differing from the on-disk key regenerates that key. **MUST be unset for `ed25519`** (rejected at config validation and winclient pre-flight); resource state always projects ed25519 bits as null even though `ssh-keygen -l` reports `256` (the data source reports the observed value). Schema keeps the generic `1`..`16384` range; the per-type matrix (`rsa` `2048`..`16384`, `ecdsa` `256`|`384`|`521`, `ed25519` null) is enforced winclient-side.",
							Validators: []validator.Int64{
								int64validator.Between(1, 16384),
							},
						},
						"path": schema.StringAttribute{
							Optional: true,
							Computed: true,
							PlanModifiers: []planmodifier.String{
								stringplanmodifier.UseStateForUnknown(),
							},
							Description:         "Absolute Windows private-key path (public key is path + \".pub\"). Default when unset: %ProgramData%\\ssh\\ssh_host_<type>_key. Parent directory is created if missing (strict ACLs when created). Must not end in .pub; no \"..\" segment; no wildcards.",
							MarkdownDescription: "Absolute Windows private-key path (public key is `path + \".pub\"`). Default when unset: `%ProgramData%\\ssh\\ssh_host_<type>_key`. Parent directory is created if missing (strict ACLs when created). Must not end in `.pub`; no `\"..\"` segment; no wildcards.",
							Validators: []validator.String{
								stringvalidator.RegexMatches(sshServerHostKeyPathSchemaRe, "must be an absolute Windows path (e.g. C:\\ProgramData\\ssh\\ssh_host_rsa_key)"),
							},
						},
						"fingerprint": schema.StringAttribute{
							Computed:            true,
							Description:         "SHA256 fingerprint token (e.g. \"SHA256:...\") parsed from `ssh-keygen -l` on the .pub file. Changes iff the key material changes (rotation/bits regeneration).",
							MarkdownDescription: "SHA256 fingerprint token (e.g. `\"SHA256:...\"`) parsed from `ssh-keygen -l` on the `.pub` file. Changes iff the key material changes (rotation/bits regeneration).",
						},
						"public_key": schema.StringAttribute{
							Computed:            true,
							Description:         "Full contents of the .pub file (single line, key type + base64 + comment as generated/found). Public material — not sensitive.",
							MarkdownDescription: "Full contents of the `.pub` file (single line, key type + base64 + comment as generated/found). Public material — not sensitive.",
						},
					},
				},
			},
			"host_key_regenerate_on_change": schema.StringAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Description:         "Rotation token (NOT written to sshd_config, NOT host-observed; projected from plan/prior state, null on import). Changing the value vs prior state rotates every managed key (declared host_keys, or the default rsa/ecdsa/ed25519 set when host_keys is null); unchanged value = no rotation, no restart, fingerprint stable. On Create, any non-null token rotates pre-existing keys once. Removing the token from config never rotates. Printable ASCII, length 1..128 when set.",
				MarkdownDescription: "Rotation token (**NOT** written to `sshd_config`, **NOT** host-observed; projected from plan/prior state, null on import). Changing the value vs prior state rotates every managed key (declared `host_keys`, or the default `rsa`/`ecdsa`/`ed25519` set when `host_keys` is null); unchanged value = no rotation, no restart, fingerprint stable. On Create, any non-null token rotates pre-existing keys once. Removing the token from config never rotates. Printable ASCII, length `1`..`128` when set.",
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 128),
					stringvalidator.RegexMatches(sshServerPrintableSchemaRe, "must be printable ASCII without control characters"),
				},
			},
			"authorized_keys_paths": schema.MapAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				Description:         "Computed map username -> authorized_keys file path for every user with a Terraform-MANAGED marker block (admin users -> <sshdir>\\administrators_authorized_keys shared path; non-admins -> <profile>\\.ssh\\authorized_keys). Drift signal only; unmanaged users/files are not listed and never touched. Empty map (not null) when no managed blocks exist.",
				MarkdownDescription: "Computed map username -> `authorized_keys` file path for every user with a Terraform-**MANAGED** marker block (admin users -> `<sshdir>\\administrators_authorized_keys` shared path; non-admins -> `<profile>\\.ssh\\authorized_keys`). Drift signal only; unmanaged users/files are not listed and never touched. Empty map (not null) when no managed blocks exist.",
			},

			// Per-operation timeouts (terraform-plugin-framework-timeouts).
			// Create/Update/Delete/Read each default to
			// sshServerDefaultTimeout so a stalled or severed remote
			// command surfaces a timeout diagnostic instead of blocking
			// Terraform indefinitely.
			"timeouts": timeoutsAttribute(ctx, sshServerTimeoutsOpts),
		},
	}
}

// sshServerConfigValidator rejects an explicit ed25519 bits value in
// configuration at plan time. ssh-keygen -l always reports 256 bits
// for ed25519 keys, so the resource projection stores ed25519 bits
// as null and sshServerInputFromPlan drops any state-carried value;
// only a value actually present in config is an error (the winclient
// pre-flight enforces the same rule for direct inputs). Unknown
// config values defer to apply time.
type sshServerConfigValidator struct{}

// Description returns the validator description.
func (v sshServerConfigValidator) Description(_ context.Context) string {
	return "Validates that host_keys bits is unset for ed25519 keys on windows_ssh_server."
}

// MarkdownDescription returns the validator markdown description.
func (v sshServerConfigValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// ValidateResource checks the config host_keys elements for an
// explicit ed25519 bits value.
func (v sshServerConfigValidator) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg windowsSSHServerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if cfg.HostKeys.IsNull() || cfg.HostKeys.IsUnknown() {
		return
	}
	elems := []windowsSSHServerHostKeyModel{}
	resp.Diagnostics.Append(cfg.HostKeys.ElementsAs(ctx, &elems, true)...)
	if resp.Diagnostics.HasError() {
		return
	}
	for i, e := range elems {
		if e.Type.IsNull() || e.Type.IsUnknown() || e.Bits.IsNull() || e.Bits.IsUnknown() {
			continue
		}
		if strings.EqualFold(e.Type.ValueString(), winclient.SSHServerHostKeyTypeED25519) {
			resp.Diagnostics.AddAttributeError(
				path.Root("host_keys"),
				"host_keys bits must be unset for ed25519",
				fmt.Sprintf("host_keys[%d].bits is set for an ed25519 key: ed25519 key size is fixed, so remove `bits` from that element (the winclient also rejects it pre-flight).", i),
			)
		}
	}
}

// ConfigValidators returns the resource-level config validators.
func (r *windowsSSHServerResource) ConfigValidators(_ context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{sshServerConfigValidator{}}
}

// sshServerHostKeyElems decodes a known host_keys list into element
// models. Null/unknown lists report known=false (their elements cannot
// be compared index-wise). Unknown element fields (for example the
// computed-only fingerprint/public_key marked unknown by the
// framework on update) decode as unknown values via allowUnknown.
func sshServerHostKeyElems(ctx context.Context, v types.List, diags *diag.Diagnostics) ([]windowsSSHServerHostKeyModel, bool) {
	if v.IsNull() || v.IsUnknown() {
		return nil, false
	}
	elems := []windowsSSHServerHostKeyModel{}
	diags.Append(v.ElementsAs(ctx, &elems, true)...)
	if diags.HasError() {
		return nil, false
	}
	return elems, true
}

// sshServerHostKeysUnchanged reports whether the planned host_keys
// list is unchanged from prior state for the ModifyPlan trio rescue
// (F29): elements are compared at every index on (type, bits, path)
// only. The computed-only fingerprint/public_key fields are excluded
// on purpose — the framework marks them unknown on update whenever
// another list omission trips MarkComputedNilsAsUnknown, so an
// equality check including them would never hold for a declared
// host_keys element and the rescue would never fire. Unknown planned
// bits/path (or type) count as changed via Equal, so a genuinely
// undecided value still blocks the rescue. A null list only matches a
// null list, and an unknown list never matches.
func sshServerHostKeysUnchanged(planElems, stateElems []windowsSSHServerHostKeyModel, plan, state types.List) bool {
	if plan.IsUnknown() || state.IsUnknown() {
		return false
	}
	if plan.IsNull() || state.IsNull() {
		return plan.IsNull() && state.IsNull()
	}
	if len(planElems) != len(stateElems) {
		return false
	}
	for i := range planElems {
		if !planElems[i].Type.Equal(stateElems[i].Type) ||
			!planElems[i].Bits.Equal(stateElems[i].Bits) ||
			!planElems[i].Path.Equal(stateElems[i].Path) {
			return false
		}
	}
	return true
}

// ModifyPlan rescues the computed-only trio (host_key_fingerprints,
// config_hash, authorized_keys_paths) from prior state when — and only
// when — every other planned attribute already equals prior state
// (F29 residual).
//
// Mechanism: omitting a previously set nested list (subsystems,
// match_blocks, host_keys) makes Terraform core propose null for it
// (its elements carry Required fields), which trips the framework's
// MarkComputedNilsAsUnknown and marks every computed attribute without
// a config value unknown. UseStateForUnknown then rescues every
// Optional+Computed attribute to its prior value, but the trio —
// deliberately modifier-free per F12 — stays unknown, leaving a
// perpetual trio-only update plan. Resource-level ModifyPlan runs
// after all schema attribute modifiers, so it sees the post-rescue
// plan: if no non-trio, non-timeouts/id field differs from state
// (unknown planned values count as changed), the next apply is a
// no-op whose fresh trio must equal the state trio, so planning the
// state trio is sound and the plan goes empty. On any real change
// the trio stays unknown (F12-safe: apply may return a fresh
// config_hash without an inconsistent-plan rejection).
//
// Host_keys handling (F29 Attempts 2-3): the rescue gate compares
// host_keys elements on (type, bits, path) only (see
// sshServerHostKeysUnchanged) and, when the gate passes, restores each
// element's fingerprint/public_key from prior state alongside the
// trio — deliberately here in ModifyPlan, never via plan modifiers on
// those computed-only fields, so a retyped key cannot inherit a stale
// fingerprint. The nested bits/path UseStateForUnknown modifiers copy
// prior values index-wise regardless of the sibling type; when the
// element type at an index changed versus state and the config
// bits/path for that index is null or unknown (omitted), ModifyPlan
// resets the copied planned bits/path back to unknown so
// sshServerInputFromPlan drops them and the per-type defaults apply.
// Same-type omission keeps the copied prior values (including the
// known-null ed25519 bits), and create keeps unknown values.
func (r *windowsSSHServerResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || req.State.Raw.IsNull() {
		return // create / destroy
	}
	var plan, state windowsSSHServerModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	planKeys, planKeysKnown := sshServerHostKeyElems(ctx, plan.HostKeys, &resp.Diagnostics)
	stateKeys, stateKeysKnown := sshServerHostKeyElems(ctx, state.HostKeys, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	// Retype/reorder correction: the nested bits/path
	// UseStateForUnknown modifiers copy prior values by index even
	// when the sibling type at that index changed (for example an
	// rsa element retyped to ecdsa would inherit the rsa bits 3072,
	// which the winclient rejects for ecdsa — a phantom invalid
	// apply for a previously valid config). When the planned type at
	// an index differs from the state type there and the config
	// bits/path is not a known configured value (null = omitted, or
	// unknown = undecided), reset the planned bits/path to unknown
	// so sshServerInputFromPlan drops them and the per-type defaults
	// (rsa 3072, ecdsa 256, default path) apply instead. Same-type
	// indexes keep the copied prior values untouched. This runs
	// before the rescue gate, so a reset index also reads as changed
	// there and can never trigger the trio/fingerprint rescue.
	if planKeysKnown && stateKeysKnown && !req.Config.Raw.IsNull() {
		var cfg windowsSSHServerModel
		resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
		if resp.Diagnostics.HasError() {
			return
		}
		if !cfg.HostKeys.IsNull() && !cfg.HostKeys.IsUnknown() {
			cfgKeys, cfgKeysKnown := sshServerHostKeyElems(ctx, cfg.HostKeys, &resp.Diagnostics)
			if resp.Diagnostics.HasError() {
				return
			}
			if cfgKeysKnown {
				for i := 0; i < len(planKeys) && i < len(stateKeys) && i < len(cfgKeys); i++ {
					if planKeys[i].Type.IsNull() || planKeys[i].Type.IsUnknown() ||
						stateKeys[i].Type.IsNull() || stateKeys[i].Type.IsUnknown() {
						continue
					}
					if planKeys[i].Type.Equal(stateKeys[i].Type) {
						continue // same-type omission: keep the copied prior bits/path
					}
					if cfgKeys[i].Bits.IsNull() || cfgKeys[i].Bits.IsUnknown() {
						planKeys[i].Bits = types.Int64Unknown()
						resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("host_keys").AtListIndex(i).AtName("bits"), types.Int64Unknown())...)
					}
					if cfgKeys[i].Path.IsNull() || cfgKeys[i].Path.IsUnknown() {
						planKeys[i].Path = types.StringUnknown()
						resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("host_keys").AtListIndex(i).AtName("path"), types.StringUnknown())...)
					}
				}
				if resp.Diagnostics.HasError() {
					return
				}
			}
		}
	}
	if !plan.Port.Equal(state.Port) ||
		!plan.PasswordAuth.Equal(state.PasswordAuth) ||
		!plan.PubkeyAuth.Equal(state.PubkeyAuth) ||
		!plan.PermitEmptyPasswords.Equal(state.PermitEmptyPasswords) ||
		!plan.StrictModes.Equal(state.StrictModes) ||
		!plan.ServiceStartup.Equal(state.ServiceStartup) ||
		!plan.ServiceState.Equal(state.ServiceState) ||
		!plan.FirewallEnabled.Equal(state.FirewallEnabled) ||
		!plan.AuthorizedKeys.Equal(state.AuthorizedKeys) ||
		!plan.KexAlgorithms.Equal(state.KexAlgorithms) ||
		!plan.Ciphers.Equal(state.Ciphers) ||
		!plan.MACs.Equal(state.MACs) ||
		!plan.HostKeyAlgorithms.Equal(state.HostKeyAlgorithms) ||
		!plan.AuthenticationMethods.Equal(state.AuthenticationMethods) ||
		!plan.ListenAddresses.Equal(state.ListenAddresses) ||
		!plan.AddressFamily.Equal(state.AddressFamily) ||
		!plan.Protocol.Equal(state.Protocol) ||
		!plan.LogLevel.Equal(state.LogLevel) ||
		!plan.SyslogFacility.Equal(state.SyslogFacility) ||
		!plan.MaxAuthTries.Equal(state.MaxAuthTries) ||
		!plan.MaxSessions.Equal(state.MaxSessions) ||
		!plan.MaxStartups.Equal(state.MaxStartups) ||
		!plan.LoginGraceTime.Equal(state.LoginGraceTime) ||
		!plan.ClientAliveInterval.Equal(state.ClientAliveInterval) ||
		!plan.ClientAliveCountMax.Equal(state.ClientAliveCountMax) ||
		!plan.Subsystems.Equal(state.Subsystems) ||
		!plan.ExtraConfigLines.Equal(state.ExtraConfigLines) ||
		!plan.MatchBlocks.Equal(state.MatchBlocks) ||
		!sshServerHostKeysUnchanged(planKeys, stateKeys, plan.HostKeys, state.HostKeys) ||
		!plan.HostKeyRegenerateOnChange.Equal(state.HostKeyRegenerateOnChange) {
		return // a real change (or an unknown planned value): trio stays unknown (F12)
	}
	// Restore the nested computed-only fingerprint/public_key from
	// prior state (the gate above proved type/bits/path unchanged at
	// every index, so the key material cannot have changed and the
	// next apply — a no-op — must re-read these exact values).
	// Without this, a declared host_keys element keeps unknown
	// fingerprint/public_key in the plan and the update stays
	// perpetual even though the trio was rescued.
	if planKeysKnown && stateKeysKnown {
		for i := range stateKeys {
			resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("host_keys").AtListIndex(i).AtName("fingerprint"), stateKeys[i].Fingerprint)...)
			resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("host_keys").AtListIndex(i).AtName("public_key"), stateKeys[i].PublicKey)...)
		}
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("host_key_fingerprints"), state.HostKeyFingerprints)...)
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("config_hash"), state.ConfigHash)...)
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("authorized_keys_paths"), state.AuthorizedKeysPaths)...)
}

// Configure stores the provider-level SSH client and creates an
// SSHServerClient for this resource instance.
func (r *windowsSSHServerResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.ssh = winclient.NewSSHServerClient(c)
}

// sshServerDefaultTimeout bounds every CRUD operation so a stalled sshd
// apply surfaces a timeout diagnostic instead of blocking Terraform
// indefinitely.
const sshServerDefaultTimeout = 10 * time.Minute

// addSSHServerDiag appends a diagnostic from an SSHServerClient error,
// branching on the typed kind via errors.As.
func addSSHServerDiag(diags *diag.Diagnostics, op string, err error) {
	var rerr *winclient.SSHServerError
	if errors.As(err, &rerr) {
		switch rerr.Kind {
		case string(winclient.SSHServerErrorPermission):
			diags.AddError(
				fmt.Sprintf("Permission denied during %s", op),
				fmt.Sprintf("%s. Ensure the SSH credentials belong to a member of the local "+
					"Administrators group on the target host.", rerr.Message),
			)
		case string(winclient.SSHServerErrorInvalidConfig):
			diags.AddError(
				fmt.Sprintf("Invalid sshd configuration during %s", op),
				rerr.Message+" The live sshd_config was left untouched and sshd was not restarted.",
			)
		case string(winclient.SSHServerErrorNotFound):
			diags.AddError(
				fmt.Sprintf("OpenSSH Server not found during %s", op),
				rerr.Message+" Ensure OpenSSH Server (sshd) is installed on the target host. "+
					"windows_ssh_server never provisions or uninstalls OpenSSH: install it first, e.g. via "+
					"windows_capability (name = \"OpenSSH.Server~~~~0.0.1.0\") or windows_feature — the capability "+
					"must be present before this provider can connect over SSH at all.",
			)
		default:
			diags.AddError(
				fmt.Sprintf("Error during windows_ssh_server %s", op),
				rerr.Message,
			)
		}
		return
	}
	diags.AddError(
		fmt.Sprintf("Error during windows_ssh_server %s", op),
		err.Error(),
	)
}

// sshServerKnownString returns the value of a known non-null string, or
// "" for null/unknown (untouched/default semantics decided by callers).
func sshServerKnownString(v types.String) string {
	if v.IsNull() || v.IsUnknown() {
		return ""
	}
	return v.ValueString()
}

// sshServerStringPtrInput maps a plan string onto a *string (nil when
// null/unknown = untouched).
func sshServerStringPtrInput(v types.String) *string {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	s := v.ValueString()
	return &s
}

// sshServerInt64PtrInput maps a plan int64 onto a *int64 (nil when
// null/unknown = untouched).
func sshServerInt64PtrInput(v types.Int64) *int64 {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	n := v.ValueInt64()
	return &n
}

// sshServerStringListInput maps a plan string list onto a []string:
// null/unknown -> nil (untouched); known (even empty) -> non-nil slice
// (authoritative; empty strips the directive/segment).
func sshServerStringListInput(ctx context.Context, v types.List, diags *diag.Diagnostics) []string {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	out := []string{}
	diags.Append(v.ElementsAs(ctx, &out, false)...)
	if out == nil {
		out = []string{}
	}
	return out
}

// sshServerShouldRotateHostKeys derives the explicit rotate flag from
// the rotation token (provider-side only; the token is never sent to
// the host as config). Create with any non-null token rotates;
// Update rotates iff the planned token is non-null and differs from
// the prior-state token (prior null counts as a change). Token removal
// (planned null/unknown) never rotates.
func sshServerShouldRotateHostKeys(planToken, priorToken types.String, isCreate bool) bool {
	if planToken.IsNull() || planToken.IsUnknown() {
		return false
	}
	if isCreate {
		return true
	}
	if priorToken.IsNull() || priorToken.IsUnknown() {
		return true
	}
	return planToken.ValueString() != priorToken.ValueString()
}

// ---------------------------------------------------------------------------
// Issue #654 — one-time tightened legacy firewall migration gate
// ---------------------------------------------------------------------------

// sshServerLegacyFirewallPrivateKey is the private-state key holding the
// one-time migration marker ("true" JSON). It is set ONLY after a
// successful apply when the sweep decision is due (see
// sshServerLegacyFirewallMarkerDue): either the firewall block ran
// without the opt-out (the sweep just ran) or the user opted out
// (issue #688 sticky opt-out: retiring the opt-out later must not
// re-arm the destructive sweep for this instance). The tightened sweep
// therefore runs at most once per resource instance (fresh
// create/import start unmarked and sweep on their first firewall
// apply). On client error no marker is set and the next apply retries
// the sweep.
const sshServerLegacyFirewallPrivateKey = "legacy_firewall_migration_done"

// sshServerLegacyFirewallOptedOut reports the migrate_legacy_firewall_rule
// opt-out: only an explicit false opts out (null/unknown = migrate).
func sshServerLegacyFirewallOptedOut(v types.Bool) bool {
	return !v.IsNull() && !v.IsUnknown() && !v.ValueBool()
}

// sshServerLegacyFirewallMarkerPresent reads the one-time migration
// marker. A nil/unreadable private state (no marker) reads as absent —
// GetKey is nil-safe in the framework. getKey is a closure over the
// request Private data (eventlog snapshot pattern).
func sshServerLegacyFirewallMarkerPresent(ctx context.Context, getKey func(context.Context, string) ([]byte, diag.Diagnostics)) bool {
	if getKey == nil {
		return false
	}
	raw, diags := getKey(ctx, sshServerLegacyFirewallPrivateKey)
	return !diags.HasError() && len(raw) > 0
}

// sshServerLegacyFirewallSweepGate is the computed sweep gate: sweep iff
// the marker is absent AND the opt-out is not false.
func sshServerLegacyFirewallSweepGate(markerPresent bool, optOut types.Bool) bool {
	return !markerPresent && !sshServerLegacyFirewallOptedOut(optOut)
}

// sshServerLegacyFirewallMarkerDue reports whether a successful apply
// records the one-time decision marker: the sweep ran (the firewall
// block executed and the opt-out is not false) or the user opted out.
// The opt-out arm makes the opt-out sticky (issue #688): once an apply
// has run with migrate_legacy_firewall_rule=false, removing false in a
// later configuration does not re-arm the sweep for this instance.
func sshServerLegacyFirewallMarkerDue(firewallBlockRan bool, optOut types.Bool) bool {
	if sshServerLegacyFirewallOptedOut(optOut) {
		return true
	}
	return firewallBlockRan
}

// sshServerSetLegacyFirewallMarker persists the one-time migration
// marker ("true" — private values must be valid JSON). setKey is a
// closure over the response Private data; handlers guard the nil
// response Private (uninitialized in bare unit tests) before calling.
func sshServerSetLegacyFirewallMarker(ctx context.Context, setKey func(context.Context, string, []byte) diag.Diagnostics) diag.Diagnostics {
	if setKey == nil {
		return nil
	}
	return setKey(ctx, sshServerLegacyFirewallPrivateKey, []byte("true"))
}

// sshServerPreserveLegacyFirewallMarker copies an already-present
// marker from request private state into the response, so applies whose
// firewall block did not run never lose one-time state.
func sshServerPreserveLegacyFirewallMarker(ctx context.Context, getKey func(context.Context, string) ([]byte, diag.Diagnostics), setKey func(context.Context, string, []byte) diag.Diagnostics) {
	if setKey != nil && sshServerLegacyFirewallMarkerPresent(ctx, getKey) {
		sshServerSetLegacyFirewallMarker(ctx, setKey)
	}
}

// sshServerAddLegacyFirewallWarnings emits one apply-time warning per
// removed legacy rule (issue #654 Q6): Name + Profile + Local/Remote
// address scope strings captured before removal.
func sshServerAddLegacyFirewallWarnings(diags *diag.Diagnostics, removed []winclient.SSHServerLegacyFirewallRuleRemoved) {
	for _, r := range removed {
		diags.AddWarning(
			"Legacy SSH firewall rule removed by one-time migration",
			fmt.Sprintf("Removed legacy pre-#581 firewall rule %q (Profile=%s, LocalAddress=%s, RemoteAddress=%s) during the one-time tightened windows_ssh_server firewall migration (issue #654). The migration sweep runs only once per resource instance; set migrate_legacy_firewall_rule=false to opt out before it runs.",
				r.Name, r.Profile, r.LocalAddress, r.RemoteAddress))
	}
}

// sshServerInputFromPlan converts the Terraform plan/state model into a
// winclient input. Null values become nil (leave the host value untouched).
func sshServerInputFromPlan(ctx context.Context, plan windowsSSHServerModel, diags *diag.Diagnostics) winclient.SSHServerInput {
	var input winclient.SSHServerInput
	if !plan.Port.IsNull() && !plan.Port.IsUnknown() {
		p := plan.Port.ValueInt64()
		input.Port = &p
	}
	if !plan.PasswordAuth.IsNull() && !plan.PasswordAuth.IsUnknown() {
		b := plan.PasswordAuth.ValueBool()
		input.PasswordAuthentication = &b
	}
	if !plan.PubkeyAuth.IsNull() && !plan.PubkeyAuth.IsUnknown() {
		b := plan.PubkeyAuth.ValueBool()
		input.PubkeyAuthentication = &b
	}
	if !plan.PermitEmptyPasswords.IsNull() && !plan.PermitEmptyPasswords.IsUnknown() {
		b := plan.PermitEmptyPasswords.ValueBool()
		input.PermitEmptyPasswords = &b
	}
	if !plan.StrictModes.IsNull() && !plan.StrictModes.IsUnknown() {
		b := plan.StrictModes.ValueBool()
		input.StrictModes = &b
	}
	if !plan.ServiceStartup.IsNull() && !plan.ServiceStartup.IsUnknown() {
		input.ServiceStartup = plan.ServiceStartup.ValueString()
	}
	if !plan.ServiceState.IsNull() && !plan.ServiceState.IsUnknown() {
		input.ServiceState = plan.ServiceState.ValueString()
	}
	if !plan.FirewallEnabled.IsNull() && !plan.FirewallEnabled.IsUnknown() {
		b := plan.FirewallEnabled.ValueBool()
		input.FirewallEnabled = &b
	}
	if !plan.AuthorizedKeys.IsNull() && !plan.AuthorizedKeys.IsUnknown() {
		m := map[string]string{}
		diags.Append(plan.AuthorizedKeys.ElementsAs(ctx, &m, false)...)
		if !diags.HasError() {
			input.AuthorizedKeys = m
		}
	}

	// Enhanced surface: same null/unknown -> nil (untouched),
	// known (even empty) -> authoritative rule. The rotation flag
	// itself is derived by Create/Update (needs prior state).
	input.KexAlgorithms = sshServerStringListInput(ctx, plan.KexAlgorithms, diags)
	input.Ciphers = sshServerStringListInput(ctx, plan.Ciphers, diags)
	input.MACs = sshServerStringListInput(ctx, plan.MACs, diags)
	input.HostKeyAlgorithms = sshServerStringListInput(ctx, plan.HostKeyAlgorithms, diags)
	input.AuthenticationMethods = sshServerStringListInput(ctx, plan.AuthenticationMethods, diags)
	input.ListenAddresses = sshServerStringListInput(ctx, plan.ListenAddresses, diags)
	input.AddressFamily = sshServerStringPtrInput(plan.AddressFamily)
	input.Protocol = sshServerStringPtrInput(plan.Protocol)
	input.LogLevel = sshServerStringPtrInput(plan.LogLevel)
	input.SyslogFacility = sshServerStringPtrInput(plan.SyslogFacility)
	input.MaxAuthTries = sshServerInt64PtrInput(plan.MaxAuthTries)
	input.MaxSessions = sshServerInt64PtrInput(plan.MaxSessions)
	input.MaxStartups = sshServerStringPtrInput(plan.MaxStartups)
	input.LoginGraceTime = sshServerInt64PtrInput(plan.LoginGraceTime)
	input.ClientAliveInterval = sshServerInt64PtrInput(plan.ClientAliveInterval)
	input.ClientAliveCountMax = sshServerInt64PtrInput(plan.ClientAliveCountMax)
	input.ExtraConfigLines = sshServerStringListInput(ctx, plan.ExtraConfigLines, diags)
	input.HostKeyRegenerateOnChange = sshServerKnownString(plan.HostKeyRegenerateOnChange)

	if !plan.Subsystems.IsNull() && !plan.Subsystems.IsUnknown() {
		elems := []windowsSSHServerSubsystemModel{}
		diags.Append(plan.Subsystems.ElementsAs(ctx, &elems, true)...)
		if !diags.HasError() {
			input.Subsystems = make([]winclient.SSHServerSubsystem, 0, len(elems))
			for _, e := range elems {
				input.Subsystems = append(input.Subsystems, winclient.SSHServerSubsystem{
					Name:    sshServerKnownString(e.Name),
					Command: sshServerKnownString(e.Command),
				})
			}
		}
	}
	if !plan.MatchBlocks.IsNull() && !plan.MatchBlocks.IsUnknown() {
		elems := []windowsSSHServerMatchBlockModel{}
		diags.Append(plan.MatchBlocks.ElementsAs(ctx, &elems, true)...)
		if !diags.HasError() {
			input.MatchBlocks = make([]winclient.SSHServerMatchBlock, 0, len(elems))
			for _, e := range elems {
				dir := map[string]string{}
				if !e.Directives.IsNull() && !e.Directives.IsUnknown() {
					diags.Append(e.Directives.ElementsAs(ctx, &dir, false)...)
					if dir == nil {
						dir = map[string]string{}
					}
				}
				input.MatchBlocks = append(input.MatchBlocks, winclient.SSHServerMatchBlock{
					Criteria:   sshServerKnownString(e.Criteria),
					Directives: dir,
				})
			}
		}
	}
	if !plan.HostKeys.IsNull() && !plan.HostKeys.IsUnknown() {
		elems := []windowsSSHServerHostKeyModel{}
		diags.Append(plan.HostKeys.ElementsAs(ctx, &elems, true)...)
		if !diags.HasError() {
			input.HostKeys = make([]winclient.SSHServerHostKeyInput, 0, len(elems))
			for _, e := range elems {
				hk := winclient.SSHServerHostKeyInput{
					Type: sshServerKnownString(e.Type),
					Path: sshServerKnownString(e.Path),
				}
				// ed25519 key size is fixed: a bits value reaching the
				// plan from prior state must never be forwarded as an
				// explicit size, or the winclient pre-flight would
				// reject every update of a host carrying an ed25519
				// key. The resource projection stores ed25519 bits as
				// null; dropping here also covers legacy states that
				// already hold the ssh-keygen -l value (256). An
				// explicit config value is still rejected by the
				// winclient validator (validateSSHServerInput) when
				// set on the input directly.
				if !e.Bits.IsNull() && !e.Bits.IsUnknown() &&
					!strings.EqualFold(hk.Type, winclient.SSHServerHostKeyTypeED25519) {
					b := e.Bits.ValueInt64()
					hk.Bits = &b
				}
				input.HostKeys = append(input.HostKeys, hk)
			}
		}
	}
	return input
}

// sshServerHintKnownEmpty reports whether a hint collection is a known
// empty (non-null, non-unknown, zero elements). Null/unknown/zero-value
// hints count as "no intent" (project null on empty observed).
func sshServerHintKnownEmptyList(v types.List) bool {
	if v.IsNull() || v.IsUnknown() {
		return false
	}
	return len(v.Elements()) == 0
}

// sshServerStringListValue projects an observed string list with the
// generalized authorized_keys hint rule: empty observed + known-empty
// hint -> []; empty observed + null/unknown hint -> null; non-empty
// observed always wins.
func sshServerStringListValue(ctx context.Context, observed []string, hint types.List, diags *diag.Diagnostics) types.List {
	if len(observed) == 0 {
		if sshServerHintKnownEmptyList(hint) {
			v, d := types.ListValueFrom(ctx, types.StringType, []string{})
			diags.Append(d...)
			return v
		}
		return types.ListNull(types.StringType)
	}
	v, d := types.ListValueFrom(ctx, types.StringType, observed)
	diags.Append(d...)
	return v
}

// sshServerModelFromState maps a winclient observed state onto the Terraform
// model. Computed scalars are always set from the remote. The host cannot
// distinguish an explicitly emptied managed map (config {}) from never-managed
// (both are "no managed blocks"), so intent is re-supplied via keysHint (plan
// on Create/Update, prior state on Read, null on Import): an empty observed
// result projects to MapValEmpty only when the hint is a non-null, known,
// empty map, and to null otherwise. Non-empty observed keys always win.
// The caller preserves timeouts separately (plan on write paths, state on
// read paths).
//
// Retained as the thin wrapper over sshServerModelFromStateHints for the
// delivered test surface (direct keysHint calls) and Import (null hint).
func sshServerModelFromState(ctx context.Context, st *winclient.SSHServerState, keysHint types.Map, diags *diag.Diagnostics) windowsSSHServerModel {
	return sshServerModelFromStateHints(ctx, st, windowsSSHServerModel{AuthorizedKeys: keysHint}, diags)
}

// sshServerModelFromStateHints is sshServerModelFromState generalized to
// the full enhanced hint model ("hint" = plan on Create/Update, prior
// state on Read, zero model on Import): every Optional+Computed
// collection follows the empty-observed + empty-hint -> [], +
// null/unknown-hint -> null rule (host_keys []-hint additionally
// overrides discovered keys, and discovered default-file keys with
// no HostKey lines are never adopted into resource state), scalars
// are default-filled effective
// values from the observed state, host_key_regenerate_on_change is
// projected from the hint (never the host), and authorized_keys_paths
// is always a known map (empty when none).
func sshServerModelFromStateHints(ctx context.Context, st *winclient.SSHServerState, hint windowsSSHServerModel, diags *diag.Diagnostics) windowsSSHServerModel {
	keysHint := hint.AuthorizedKeys
	var keys types.Map
	if len(st.AuthorizedKeys) == 0 {
		if !keysHint.IsNull() && !keysHint.IsUnknown() && len(keysHint.Elements()) == 0 {
			v, d := types.MapValueFrom(ctx, types.StringType, map[string]string{})
			diags.Append(d...)
			keys = v
		} else {
			keys = types.MapNull(types.StringType)
		}
	} else {
		v, d := types.MapValueFrom(ctx, types.StringType, st.AuthorizedKeys)
		diags.Append(d...)
		keys = v
	}
	fps := st.HostKeyFingerprints
	if fps == nil {
		fps = []string{}
	}
	lv, d := types.ListValueFrom(ctx, types.StringType, fps)
	diags.Append(d...)

	paths := st.AuthorizedKeysPaths
	if paths == nil {
		paths = map[string]string{}
	}
	pathsVal, d := types.MapValueFrom(ctx, types.StringType, paths)
	diags.Append(d...)

	// Rotation token: projected from plan/prior state only, never host.
	token := types.StringNull()
	if !hint.HostKeyRegenerateOnChange.IsNull() && !hint.HostKeyRegenerateOnChange.IsUnknown() {
		token = types.StringValue(hint.HostKeyRegenerateOnChange.ValueString())
	}

	// Legacy-firewall opt-out (issue #654): projected from plan/prior
	// state only, never host-observed (rotation-token pattern above).
	migrateLegacy := types.BoolNull()
	if !hint.MigrateLegacyFirewallRule.IsNull() && !hint.MigrateLegacyFirewallRule.IsUnknown() {
		migrateLegacy = types.BoolValue(hint.MigrateLegacyFirewallRule.ValueBool())
	}

	// host_keys resource projection gate: discovered default-file
	// keys (no HostKey lines in sshd_config) are NOT adopted into
	// resource state. host_keys=null keeps its documented legacy
	// semantics (no HostKey lines written); projecting the
	// discovered defaults would make the next planned-from-state
	// update forward them as authoritative declarations — a
	// one-time HostKey rewrite/restart that also trips the
	// host_key_algorithms cross-check. Directive-backed keys
	// (HostKeyPaths non-empty) project as before, and a known-empty
	// hint still projects [] (handled in sshServerHostKeysValue).
	hostKeysObserved := st.HostKeys
	if len(st.HostKeyPaths) == 0 && !sshServerHintKnownEmptyList(hint.HostKeys) {
		hostKeysObserved = nil
	}

	return windowsSSHServerModel{
		ID:                        types.StringValue(winclient.SSHServerSingletonID),
		Port:                      types.Int64Value(st.Port),
		PasswordAuth:              types.BoolValue(st.PasswordAuthentication),
		PubkeyAuth:                types.BoolValue(st.PubkeyAuthentication),
		PermitEmptyPasswords:      types.BoolValue(st.PermitEmptyPasswords),
		StrictModes:               types.BoolValue(st.StrictModes),
		ServiceStartup:            types.StringValue(st.ServiceStartup),
		ServiceState:              types.StringValue(st.ServiceState),
		FirewallEnabled:           types.BoolValue(st.FirewallEnabled),
		MigrateLegacyFirewallRule: migrateLegacy,
		AuthorizedKeys:            keys,
		HostKeyFingerprints:       lv,
		ConfigHash:                types.StringValue(st.ConfigHash),
		KexAlgorithms:             sshServerStringListValue(ctx, st.KexAlgorithms, hint.KexAlgorithms, diags),
		Ciphers:                   sshServerStringListValue(ctx, st.Ciphers, hint.Ciphers, diags),
		MACs:                      sshServerStringListValue(ctx, st.MACs, hint.MACs, diags),
		HostKeyAlgorithms:         sshServerStringListValue(ctx, st.HostKeyAlgorithms, hint.HostKeyAlgorithms, diags),
		AuthenticationMethods:     sshServerStringListValue(ctx, st.AuthenticationMethods, hint.AuthenticationMethods, diags),
		ListenAddresses:           sshServerStringListValue(ctx, st.ListenAddresses, hint.ListenAddresses, diags),
		AddressFamily:             types.StringValue(st.AddressFamily),
		Protocol:                  types.StringValue(st.Protocol),
		LogLevel:                  types.StringValue(st.LogLevel),
		SyslogFacility:            types.StringValue(st.SyslogFacility),
		MaxAuthTries:              types.Int64Value(st.MaxAuthTries),
		MaxSessions:               types.Int64Value(st.MaxSessions),
		MaxStartups:               types.StringValue(st.MaxStartups),
		LoginGraceTime:            types.Int64Value(st.LoginGraceTime),
		ClientAliveInterval:       types.Int64Value(st.ClientAliveInterval),
		ClientAliveCountMax:       types.Int64Value(st.ClientAliveCountMax),
		Subsystems:                sshServerSubsystemsValue(st.Subsystems, hint.Subsystems, diags),
		ExtraConfigLines:          sshServerStringListValue(ctx, st.ExtraConfigLines, hint.ExtraConfigLines, diags),
		MatchBlocks:               sshServerMatchBlocksValue(ctx, st.MatchBlocks, hint.MatchBlocks, diags),
		HostKeys:                  sshServerHostKeysValue(hostKeysObserved, hint.HostKeys, diags),
		HostKeyRegenerateOnChange: token,
		AuthorizedKeysPaths:       pathsVal,
	}
}

// sshServerSubsystemsValue projects observed subsystems with the
// generalized hint rule.
func sshServerSubsystemsValue(observed []winclient.SSHServerSubsystem, hint types.List, diags *diag.Diagnostics) types.List {
	elemType := types.ObjectType{AttrTypes: sshServerSubsystemAttrTypes()}
	if len(observed) == 0 {
		if sshServerHintKnownEmptyList(hint) {
			v, d := types.ListValue(elemType, []attr.Value{})
			diags.Append(d...)
			return v
		}
		return types.ListNull(elemType)
	}
	vals := make([]attr.Value, 0, len(observed))
	for _, s := range observed {
		obj, d := types.ObjectValue(sshServerSubsystemAttrTypes(), map[string]attr.Value{
			"name":    types.StringValue(s.Name),
			"command": types.StringValue(s.Command),
		})
		diags.Append(d...)
		vals = append(vals, obj)
	}
	v, d := types.ListValue(elemType, vals)
	diags.Append(d...)
	return v
}

// sshServerMatchBlocksValue projects observed MANAGED match blocks with
// the generalized hint rule (resource view only).
func sshServerMatchBlocksValue(ctx context.Context, observed []winclient.SSHServerMatchBlock, hint types.List, diags *diag.Diagnostics) types.List {
	elemType := types.ObjectType{AttrTypes: sshServerMatchBlockAttrTypes()}
	if len(observed) == 0 {
		if sshServerHintKnownEmptyList(hint) {
			v, d := types.ListValue(elemType, []attr.Value{})
			diags.Append(d...)
			return v
		}
		return types.ListNull(elemType)
	}
	vals := make([]attr.Value, 0, len(observed))
	for _, b := range observed {
		dir := b.Directives
		if dir == nil {
			dir = map[string]string{}
		}
		dirVal, d := types.MapValueFrom(ctx, types.StringType, dir)
		diags.Append(d...)
		obj, d := types.ObjectValue(sshServerMatchBlockAttrTypes(), map[string]attr.Value{
			"criteria":   types.StringValue(b.Criteria),
			"directives": dirVal,
		})
		diags.Append(d...)
		vals = append(vals, obj)
	}
	v, d := types.ListValue(elemType, vals)
	diags.Append(d...)
	return v
}

// sshServerHostKeysValue projects observed host keys for the
// RESOURCE. Unlike the other collections, a known-empty hint
// overrides discovered keys ([]) so an authoritative [] stays []
// even though default key files still exist on disk; otherwise empty
// observed + null hint -> null, non-empty wins. Resource projection
// also suppresses ed25519 bits (see sshServerHostKeysValueBits).
func sshServerHostKeysValue(observed []winclient.SSHServerHostKey, hint types.List, diags *diag.Diagnostics) types.List {
	return sshServerHostKeysValueBits(observed, hint, diags, true)
}

// sshServerDSHostKeysValue projects observed host keys for the DATA
// SOURCE, which reports bits exactly as ssh-keygen -l reported them
// (including 256 for ed25519).
func sshServerDSHostKeysValue(observed []winclient.SSHServerHostKey, hint types.List, diags *diag.Diagnostics) types.List {
	return sshServerHostKeysValueBits(observed, hint, diags, false)
}

// sshServerHostKeysValueBits is the shared host-key projection. When
// suppressED25519Bits is set (resource), an ed25519 key's bits
// project as null: ssh-keygen -l reports 256, and forwarding that
// observed size back as an explicit desired size on the next update
// would trip the winclient "bits must be unset for ed25519"
// pre-flight, making any host with an ed25519 key unupdatable.
func sshServerHostKeysValueBits(observed []winclient.SSHServerHostKey, hint types.List, diags *diag.Diagnostics, suppressED25519Bits bool) types.List {
	elemType := types.ObjectType{AttrTypes: sshServerHostKeyAttrTypes()}
	if sshServerHintKnownEmptyList(hint) {
		v, d := types.ListValue(elemType, []attr.Value{})
		diags.Append(d...)
		return v
	}
	if len(observed) == 0 {
		return types.ListNull(elemType)
	}
	vals := make([]attr.Value, 0, len(observed))
	for _, k := range observed {
		var bits types.Int64
		suppressBits := suppressED25519Bits && strings.EqualFold(k.Type, winclient.SSHServerHostKeyTypeED25519)
		if k.Bits > 0 && !suppressBits {
			bits = types.Int64Value(k.Bits)
		} else {
			bits = types.Int64Null()
		}
		var pth types.String
		if k.Path != "" {
			pth = types.StringValue(k.Path)
		} else {
			pth = types.StringNull()
		}
		obj, d := types.ObjectValue(sshServerHostKeyAttrTypes(), map[string]attr.Value{
			"type":        types.StringValue(k.Type),
			"bits":        bits,
			"path":        pth,
			"fingerprint": types.StringValue(k.Fingerprint),
			"public_key":  types.StringValue(k.PublicKey),
		})
		diags.Append(d...)
		vals = append(vals, obj)
	}
	v, d := types.ListValue(elemType, vals)
	diags.Append(d...)
	return v
}

// Create applies the sshd configuration in place (singleton: nothing is
// provisioned, the single sshd_config is rewritten atomically).
func (r *windowsSSHServerResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan windowsSSHServerModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	createTimeout, diags := plan.Timeouts.Create(ctx, sshServerDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()

	input := sshServerInputFromPlan(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	// Create with any non-null rotation token rotates pre-existing keys once.
	input.RotateHostKeys = sshServerShouldRotateHostKeys(plan.HostKeyRegenerateOnChange, types.StringNull(), true)

	// Issue #654: compute the one-time legacy-sweep gate — only when
	// the firewall block will run. CreateRequest carries no prior
	// private state, so the marker is definitionally absent here and
	// the gate reduces to the opt-out check.
	if input.FirewallEnabled != nil {
		sweep := sshServerLegacyFirewallSweepGate(false, plan.MigrateLegacyFirewallRule)
		input.LegacyFirewallSweep = &sweep
	}

	tflog.Debug(ctx, "windows_ssh_server Create", map[string]interface{}{"id": winclient.SSHServerSingletonID})

	if r.ssh == nil {
		resp.Diagnostics.AddError("Provider not configured", "The windows_ssh_server resource has no SSH client. Configure the provider first.")
		return
	}
	st, err := r.ssh.Create(ctx, input)
	if err != nil {
		addSSHServerDiag(&resp.Diagnostics, "Create", err)
		return
	}

	// Issue #654: warn per removed legacy rule (apply-time only), then
	// record the one-time decision marker — only on this successful
	// path when the sweep ran (firewall block executed, not opted out)
	// or the user opted out (issue #688 sticky opt-out). A client error
	// above returns before this point, so the sweep retries next apply.
	sshServerAddLegacyFirewallWarnings(&resp.Diagnostics, st.LegacyFirewallRemoved)
	if sshServerLegacyFirewallMarkerDue(input.FirewallEnabled != nil, plan.MigrateLegacyFirewallRule) && resp.Private != nil {
		resp.Diagnostics.Append(sshServerSetLegacyFirewallMarker(ctx, resp.Private.SetKey)...)
	}

	model := sshServerModelFromStateHints(ctx, st, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	// Preserve the user-configured per-operation timeouts: the projection
	// covers only host-observed fields, and Set overwrites the full state.
	model.Timeouts = plan.Timeouts
	resp.Diagnostics.Append(resp.State.Set(ctx, &model)...)
}

// Read refreshes Terraform state from the live sshd configuration. When sshd
// is absent the resource is removed from state (drift signal). Read only
// surfaces Terraform-managed keys (the client ignores key material outside
// its BEGIN/END marker blocks), so unmanaged out-of-band keys never enter
// state and a later destroy cannot delete them.
func (r *windowsSSHServerResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state windowsSSHServerModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := state.Timeouts.Read(ctx, sshServerDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	if r.ssh == nil {
		resp.Diagnostics.AddError("Provider not configured", "The windows_ssh_server resource has no SSH client. Configure the provider first.")
		return
	}
	st, err := r.ssh.Read(ctx)
	if err != nil {
		addSSHServerDiag(&resp.Diagnostics, "Read", err)
		return
	}
	if st == nil {
		resp.State.RemoveResource(ctx)
		return
	}

	model := sshServerModelFromStateHints(ctx, st, state, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	model.Timeouts = state.Timeouts
	// Issue #654: Read never sweeps and never sets the marker, but an
	// already-present marker must survive the refresh (defensive; the
	// framework normally carries private state itself).
	if resp.Private != nil {
		sshServerPreserveLegacyFirewallMarker(ctx, req.Private.GetKey, resp.Private.SetKey)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &model)...)
}

// Update applies sshd configuration changes in place (no replacement: the
// singleton config is rewritten, validated with `sshd -t`, and sshd is
// restarted only when the effective config changed).
//
// authorized_keys is authoritative when set: usernames present in the prior
// state but absent from the plan are sent as explicit empty-string entries
// so the client strips their managed blocks (and only those blocks —
// unmanaged out-of-band key material is never touched). A null (unconfigured)
// plan map leaves all key files untouched.
func (r *windowsSSHServerResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan windowsSSHServerModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var prior windowsSSHServerModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}

	updateTimeout, diags := plan.Timeouts.Update(ctx, sshServerDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	input := sshServerInputFromPlan(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	// Authoritative key removal: the apply script only touches the users in
	// AuthorizedKeys, so users dropped from the map must be sent explicitly
	// as empty strings. Null (unconfigured) stays nil: untouched.
	if input.AuthorizedKeys != nil &&
		!prior.AuthorizedKeys.IsNull() && !prior.AuthorizedKeys.IsUnknown() {
		priorKeys := map[string]string{}
		resp.Diagnostics.Append(prior.AuthorizedKeys.ElementsAs(ctx, &priorKeys, false)...)
		if resp.Diagnostics.HasError() {
			return
		}
		for u := range priorKeys {
			if _, ok := input.AuthorizedKeys[u]; !ok {
				input.AuthorizedKeys[u] = ""
			}
		}
	}

	// Rotation only on token change vs prior state; token removal never rotates.
	input.RotateHostKeys = sshServerShouldRotateHostKeys(plan.HostKeyRegenerateOnChange, prior.HostKeyRegenerateOnChange, false)

	// Issue #654: compute the one-time legacy-sweep gate (marker absent
	// AND opt-out not false) — only when the firewall block will run.
	// The pre-clear Update inside Delete passes FirewallEnabled=nil, so
	// its gate stays off there regardless.
	if input.FirewallEnabled != nil {
		sweep := sshServerLegacyFirewallSweepGate(
			sshServerLegacyFirewallMarkerPresent(ctx, req.Private.GetKey),
			plan.MigrateLegacyFirewallRule)
		input.LegacyFirewallSweep = &sweep
	}

	tflog.Debug(ctx, "windows_ssh_server Update", map[string]interface{}{"id": plan.ID.ValueString()})

	if r.ssh == nil {
		resp.Diagnostics.AddError("Provider not configured", "The windows_ssh_server resource has no SSH client. Configure the provider first.")
		return
	}
	st, err := r.ssh.Update(ctx, input)
	if err != nil {
		addSSHServerDiag(&resp.Diagnostics, "Update", err)
		return
	}

	// Issue #654: warn per removed legacy rule (apply-time only), then
	// record the one-time decision marker after a successful apply
	// when the sweep ran (firewall block executed, opt-out not false)
	// or the user opted out (issue #688 sticky opt-out); on client
	// error the sweep retries next apply. Other successful updates
	// preserve any already-present marker instead.
	sshServerAddLegacyFirewallWarnings(&resp.Diagnostics, st.LegacyFirewallRemoved)
	if resp.Private != nil {
		if sshServerLegacyFirewallMarkerDue(input.FirewallEnabled != nil, plan.MigrateLegacyFirewallRule) {
			resp.Diagnostics.Append(sshServerSetLegacyFirewallMarker(ctx, resp.Private.SetKey)...)
		} else {
			sshServerPreserveLegacyFirewallMarker(ctx, req.Private.GetKey, resp.Private.SetKey)
		}
	}

	model := sshServerModelFromStateHints(ctx, st, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	model.Timeouts = plan.Timeouts
	resp.Diagnostics.Append(resp.State.Set(ctx, &model)...)
}

// Delete tears down the managed state without uninstalling OpenSSH: managed
// per-user authorized_keys entries are cleared first (via Update with empty
// content for each managed user; terraform-managed blocks are stripped from
// the shared administrators file by the client Delete), then the client
// removes the managed firewall rule, restores Port 22 + pubkey defaults,
// starts sshd if stopped, and leaves sshd running.
//
// State holds only Terraform-managed users (Read ignores key material
// outside the client's BEGIN/END marker blocks), so clearing state users
// cannot touch unmanaged out-of-band keys. When state holds no managed
// keys the pre-clear is skipped, and the client Delete is marker-gated as
// well: an administrators_authorized_keys file without any managed marker
// is left byte-identical (never rewritten, never deleted).
func (r *windowsSSHServerResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state windowsSSHServerModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	deleteTimeout, diags := state.Timeouts.Delete(ctx, sshServerDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	if r.ssh == nil {
		resp.Diagnostics.AddError("Provider not configured", "The windows_ssh_server resource has no SSH client. Configure the provider first.")
		return
	}

	// Issue #654 (Q9): the destroy-time sweep gate is read BEFORE any
	// pre-clear Update call below — marker absent AND opt-out not false.
	sweepLegacy := sshServerLegacyFirewallSweepGate(
		sshServerLegacyFirewallMarkerPresent(ctx, req.Private.GetKey),
		state.MigrateLegacyFirewallRule)

	if !state.AuthorizedKeys.IsNull() && !state.AuthorizedKeys.IsUnknown() {
		m := map[string]string{}
		resp.Diagnostics.Append(state.AuthorizedKeys.ElementsAs(ctx, &m, false)...)
		if resp.Diagnostics.HasError() {
			return
		}
		if len(m) > 0 {
			cleared := make(map[string]string, len(m))
			for u := range m {
				cleared[u] = ""
			}
			tflog.Debug(ctx, "windows_ssh_server Delete: clearing managed authorized_keys", map[string]interface{}{"users": len(cleared)})
			if _, err := r.ssh.Update(ctx, winclient.SSHServerInput{AuthorizedKeys: cleared}); err != nil {
				addSSHServerDiag(&resp.Diagnostics, "Delete (clear authorized_keys)", err)
				return
			}
		}
	}

	tflog.Debug(ctx, "windows_ssh_server Delete", map[string]interface{}{"id": state.ID.ValueString()})

	removed, err := r.ssh.Delete(ctx, sweepLegacy)
	if err != nil {
		// Idempotency: sshd already gone means there is nothing to restore.
		var rerr *winclient.SSHServerError
		if errors.As(err, &rerr) && rerr.Kind == string(winclient.SSHServerErrorNotFound) {
			return
		}
		addSSHServerDiag(&resp.Diagnostics, "Delete", err)
		return
	}
	// Issue #654: warn per legacy rule removed by the destroy sweep.
	sshServerAddLegacyFirewallWarnings(&resp.Diagnostics, removed)
}

// ImportState adopts the live singleton sshd configuration. The only valid
// import ID is the fixed singleton id "sshd".
func (r *windowsSSHServerResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if req.ID != winclient.SSHServerSingletonID {
		resp.Diagnostics.AddError(
			"Invalid import ID",
			fmt.Sprintf("windows_ssh_server is a singleton: the import ID must be %q, got %q "+
				"(e.g. terraform import windows_ssh_server.this sshd).", winclient.SSHServerSingletonID, req.ID),
		)
		return
	}

	ctx, cancel := context.WithTimeout(ctx, sshServerDefaultTimeout)
	defer cancel()

	if r.ssh == nil {
		resp.Diagnostics.AddError("Provider not configured", "The windows_ssh_server resource has no SSH client. Configure the provider first.")
		return
	}
	st, err := r.ssh.Read(ctx)
	if err != nil {
		addSSHServerDiag(&resp.Diagnostics, "ImportState", err)
		return
	}
	if st == nil {
		resp.Diagnostics.AddError(
			"Import failed: OpenSSH Server not found",
			"sshd (service or sshd_config) does not exist on the target host. Install OpenSSH Server first, e.g. via "+
				"windows_capability (name = \"OpenSSH.Server~~~~0.0.1.0\") or windows_feature; windows_ssh_server never "+
				"provisions OpenSSH and requires sshd present before this provider can connect.",
		)
		return
	}

	model := sshServerModelFromState(ctx, st, types.MapNull(types.StringType), &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	// Import starts from no prior state, so there are no user-configured
	// timeouts to preserve. The zero timeouts.Value carries no attribute
	// types and is rejected by State.Set — use a typed null instead (the
	// subsequent Read fills in the configured values).
	model.Timeouts = sshServerNullTimeouts()
	resp.Diagnostics.Append(resp.State.Set(ctx, &model)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), winclient.SSHServerSingletonID)...)
}
