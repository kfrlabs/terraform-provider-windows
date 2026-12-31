// Package provider implements the root Terraform provider for Windows.
package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Ensure the implementation satisfies the expected interfaces.
var _ provider.Provider = (*windowsProvider)(nil)

// windowsProvider is the concrete provider implementation.
type windowsProvider struct {
	version string
}

// New returns a constructor suitable for providerserver.Serve.
func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &windowsProvider{version: version}
	}
}

// providerModel mirrors the provider configuration block.
type providerModel struct {
	Host     types.String `tfsdk:"host"`
	Port     types.Int64  `tfsdk:"port"`
	Username types.String `tfsdk:"username"`
	Password types.String `tfsdk:"password"`
	Timeout  types.String `tfsdk:"timeout"`

	PrivateKey           types.String `tfsdk:"private_key"`
	PrivateKeyPath       types.String `tfsdk:"private_key_path"`
	PrivateKeyPassphrase types.String `tfsdk:"private_key_passphrase"`
	UseAgent             types.Bool   `tfsdk:"use_agent"`

	KnownHostsPath        types.String `tfsdk:"known_hosts_path"`
	HostKey               types.String `tfsdk:"host_key"`
	InsecureIgnoreHostKey types.Bool   `tfsdk:"insecure_ignore_host_key"`
	MaxSessions           types.Int64  `tfsdk:"max_sessions"`

	// ActiveDirectory is the optional single nested block with the
	// AD second-hop settings (issue #531, ADR-0015). Null when the
	// block is absent; environment fallbacks then apply.
	ActiveDirectory types.Object `tfsdk:"active_directory"`
}

// activeDirectoryModel mirrors the active_directory nested block.
type activeDirectoryModel struct {
	Server   types.String `tfsdk:"server"`
	Username types.String `tfsdk:"username"`
	Password types.String `tfsdk:"password"`
}

// Metadata sets the provider type name and version.
func (p *windowsProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "windows"
	resp.Version = p.version
}

// Schema defines the provider configuration schema.
func (p *windowsProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "The windows provider manages Windows resources over SSH " +
			"(the target host's OpenSSH Server, invoking PowerShell). It supports " +
			"public-key, ssh-agent and password authentication, and verifies the " +
			"server's host key by default. An optional active_directory block " +
			"carries the second-hop settings for the windows_ad_* resources.",
		Blocks: map[string]schema.Block{
			"active_directory": schema.SingleNestedBlock{
				Description: "Active Directory second-hop settings for the windows_ad_* " +
					"resources (issue #531, ADR-0015): the domain controller pinned " +
					"with -Server and the service credential passed with -Credential " +
					"onto every AD cmdlet. Without this block, AD cmdlets run under " +
					"the SSH session identity against default DC discovery, which " +
					"only works when the SSH target is itself a domain controller. " +
					"May also be set via WINDOWS_AD_SERVER, WINDOWS_AD_USERNAME and " +
					"WINDOWS_AD_PASSWORD; explicit block values win. Setting an " +
					"attribute to an empty string (\"\" — #611) is the opt-out: it " +
					"blocks that attribute's environment fallback, so an aliased " +
					"provider can drop the inherited DC pin and/or credential " +
					"without inheriting partial mixes from the environment.",
				Attributes: map[string]schema.Attribute{
					"server": schema.StringAttribute{
						Description: "Domain controller host name pinned with -Server on every " +
							"AD cmdlet, so all operations of one resource reach the same " +
							"DC. May also be set via WINDOWS_AD_SERVER. An explicit " +
							"empty string (\"\") blocks the environment fallback and " +
							"leaves the DC unpinned (no -Server splat).",
						Optional: true,
					},
					"username": schema.StringAttribute{
						Description: "Service account user name for the -Credential PSCredential " +
							"(e.g. 'EXAMPLE\\\\svc-terraform'). Must be set together with password. " +
							"May also be set via WINDOWS_AD_USERNAME. An explicit empty " +
							"string (\"\") blocks the environment fallback; pair it with " +
							"password = \"\" to run without a second-hop credential.",
						Optional: true,
					},
					"password": schema.StringAttribute{
						Description: "Service account password. Sent to the host on stdin only — " +
							"never in a script, command line, log or state. Must be set together " +
							"with username. Prefer a sensitive variable or WINDOWS_AD_PASSWORD. " +
							"An explicit empty string (\"\") blocks the environment fallback; " +
							"pair it with username = \"\" to run without a second-hop credential. " +
							"Must not contain carriage return or line feed characters (rejected " +
							"at plan time): the value is read host-side with ReadLine(), so " +
							"anything from the first line break on would be silently truncated; " +
							"wrap file()-sourced values in trimspace().",
						Optional:  true,
						Sensitive: true,
						Validators: []validator.String{
							secretNoLineBreakValidator{},
						},
					},
				},
			},
		},
		Attributes: map[string]schema.Attribute{
			"host": schema.StringAttribute{
				Description: "Hostname or IP address of the target Windows host. May also be set via WINDOWS_HOST.",
				Optional:    true,
				Validators: []validator.String{
					// Null (unset, env fallback via WINDOWS_HOST) skips validation;
					// an explicitly configured empty string fails fast at plan time.
					stringvalidator.LengthAtLeast(1),
				},
			},
			"port": schema.Int64Attribute{
				Description: "SSH port. Defaults to 22. May also be set via WINDOWS_PORT. " +
					"Precedence: explicit HCL > set WINDOWS_PORT > default 22. A set-but-malformed " +
					"or out-of-range WINDOWS_PORT is an error.",
				Optional: true,
				Validators: []validator.Int64{
					// Null (unset, env fallback via WINDOWS_PORT) skips validation.
					int64validator.Between(1, 65535),
				},
			},
			"username": schema.StringAttribute{
				Description: "SSH username. May also be set via WINDOWS_USERNAME.",
				Optional:    true,
			},
			"password": schema.StringAttribute{
				Description: "SSH password. May also be set via WINDOWS_PASSWORD. Prefer key-based " +
					"authentication where possible.",
				Optional:  true,
				Sensitive: true,
			},
			"timeout": schema.StringAttribute{
				Description: "Timeout for establishing the SSH connection (TCP dial plus handshake), as a " +
					"Go duration string (e.g. 30s, 2m). Default: 30s. This does NOT bound how long a " +
					"PowerShell operation may run: use the per-resource timeouts block for that. May " +
					"also be set via WINDOWS_TIMEOUT. Precedence: explicit HCL > set WINDOWS_TIMEOUT > " +
					"default 30s. A set-but-malformed WINDOWS_TIMEOUT is an error.",
				Optional: true,
				Validators: []validator.String{
					// Null (unset, env fallback via WINDOWS_TIMEOUT) skips validation;
					// an explicitly configured value must be a positive duration.
					timeoutDurationValidator{},
				},
			},
			"private_key": schema.StringAttribute{
				Description: "PEM-encoded SSH private key used for public-key authentication. " +
					"Mutually exclusive with private_key_path. May also be set via WINDOWS_PRIVATE_KEY.",
				Optional:  true,
				Sensitive: true,
			},
			"private_key_path": schema.StringAttribute{
				Description: "Path to a PEM-encoded SSH private key. A leading '~' is expanded to the " +
					"current user's home directory. Mutually exclusive with private_key. May also be " +
					"set via WINDOWS_PRIVATE_KEY_PATH.",
				Optional: true,
			},
			"private_key_passphrase": schema.StringAttribute{
				Description: "Passphrase decrypting the private key, when it is protected. May also be " +
					"set via WINDOWS_PRIVATE_KEY_PASSPHRASE.",
				Optional:  true,
				Sensitive: true,
			},
			"use_agent": schema.BoolAttribute{
				Description: "Whether to authenticate through the ssh-agent advertised by SSH_AUTH_SOCK. " +
					"When unset, the agent is used if SSH_AUTH_SOCK is present. Unavailable when " +
					"Terraform itself runs on Windows, where the agent is a named pipe rather than a " +
					"Unix socket: use private_key_path there. May also be set via WINDOWS_USE_AGENT. " +
					"Precedence: explicit HCL > set WINDOWS_USE_AGENT > SSH_AUTH_SOCK default. A " +
					"set-but-malformed WINDOWS_USE_AGENT is an error.",
				Optional: true,
			},
			"known_hosts_path": schema.StringAttribute{
				Description: "OpenSSH known_hosts file used to verify the server's host key. Defaults to " +
					"~/.ssh/known_hosts. Mutually exclusive with host_key. May also be set via " +
					"WINDOWS_KNOWN_HOSTS.",
				Optional: true,
			},
			"host_key": schema.StringAttribute{
				Description: "The server's expected public key in authorized_keys form " +
					"(e.g. 'ssh-ed25519 AAAAC3Nz...'), pinned directly instead of consulting a " +
					"known_hosts file. Useful in CI or Terraform Cloud, where no known_hosts exists. " +
					"Mutually exclusive with known_hosts_path. May also be set via WINDOWS_HOST_KEY.",
				Optional: true,
			},
			"insecure_ignore_host_key": schema.BoolAttribute{
				Description: "Disable host key verification entirely. This exposes every connection to " +
					"man-in-the-middle interception and should only be used against disposable hosts on " +
					"a trusted network. Defaults to false. May also be set via " +
					"WINDOWS_INSECURE_IGNORE_HOST_KEY. Precedence: explicit HCL > set " +
					"WINDOWS_INSECURE_IGNORE_HOST_KEY > default false, so an explicit false keeps " +
					"verification on even when the variable is true. A set-but-malformed variable is an error.",
				Optional: true,
			},
			"max_sessions": schema.Int64Attribute{
				Description: "Maximum number of concurrent SSH/PowerShell sessions against the target host. " +
					"Terraform's parallelism is otherwise serialised to 1 by the single-session transport: " +
					"a slow operation blocks every other resource. Defaults to 4, which stays under the " +
					"OpenSSH default MaxSessions 10. May also be set via WINDOWS_MAX_SESSIONS. Precedence: " +
					"explicit HCL > set WINDOWS_MAX_SESSIONS > default 4. A set-but-malformed " +
					"WINDOWS_MAX_SESSIONS is an error.",
				Optional: true,
				Validators: []validator.Int64{
					// Null (unset, env fallback via WINDOWS_MAX_SESSIONS) skips validation.
					int64validator.Between(1, winclient.MaxMaxSessions),
				},
			},
		},
	}
}

// Configure validates the provider configuration, applies environment
// fallbacks, and constructs a shared SSH client made available to all
// resources and data sources via resp.ResourceData / resp.DataSourceData.
func (p *windowsProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var data providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if data.Host.IsUnknown() {
		resp.Diagnostics.AddAttributeError(
			pathAttr("host"),
			"Unknown Windows host",
			"The provider cannot create the SSH client because the host is unknown at plan time.",
		)
	}
	if data.Username.IsUnknown() {
		resp.Diagnostics.AddAttributeError(
			pathAttr("username"),
			"Unknown Windows username",
			"The provider cannot create the SSH client because the username is unknown at plan time.",
		)
	}
	// Every remaining connection attribute must be known too. An unknown value
	// would otherwise collapse to the zero value — silently dialing port 22, or
	// silently turning host key verification back on or off — which is worse
	// than refusing to configure.
	for name, value := range map[string]attr.Value{
		"password":                 data.Password,
		"private_key":              data.PrivateKey,
		"private_key_path":         data.PrivateKeyPath,
		"private_key_passphrase":   data.PrivateKeyPassphrase,
		"host_key":                 data.HostKey,
		"known_hosts_path":         data.KnownHostsPath,
		"port":                     data.Port,
		"timeout":                  data.Timeout,
		"max_sessions":             data.MaxSessions,
		"use_agent":                data.UseAgent,
		"insecure_ignore_host_key": data.InsecureIgnoreHostKey,
	} {
		if value.IsUnknown() {
			resp.Diagnostics.AddAttributeError(
				pathAttr(name),
				"Unknown provider configuration",
				fmt.Sprintf("The provider cannot create the SSH client because %q is unknown at plan time.", name),
			)
		}
	}
	// The active_directory block (issue #531) must be known too: an
	// unknown block or attribute would collapse to the zero value
	// (no pinned DC, no second-hop credential) and silently run AD
	// cmdlets under the wrong identity.
	var adModel *activeDirectoryModel
	if !data.ActiveDirectory.IsNull() {
		if data.ActiveDirectory.IsUnknown() {
			resp.Diagnostics.AddAttributeError(
				path.Root("active_directory"),
				"Unknown provider configuration",
				"The provider cannot create the SSH client because \"active_directory\" is unknown at plan time.",
			)
		} else {
			var decoded activeDirectoryModel
			resp.Diagnostics.Append(data.ActiveDirectory.As(ctx, &decoded, basetypes.ObjectAsOptions{})...)
			if !resp.Diagnostics.HasError() {
				adModel = &decoded
				for name, value := range map[string]types.String{
					"server":   decoded.Server,
					"username": decoded.Username,
					"password": decoded.Password,
				} {
					if value.IsUnknown() {
						resp.Diagnostics.AddAttributeError(
							path.Root("active_directory").AtName(name),
							"Unknown provider configuration",
							fmt.Sprintf("The provider cannot create the SSH client because \"active_directory.%s\" is unknown at plan time.", name),
						)
					}
				}
			}
		}
	}
	if resp.Diagnostics.HasError() {
		return
	}

	// A null bool means "not configured", which the winclient layer
	// distinguishes from an explicit false via a nil pointer.
	var useAgent *bool
	if !data.UseAgent.IsNull() {
		v := data.UseAgent.ValueBool()
		useAgent = &v
	}
	var insecureIgnoreHostKey *bool
	if !data.InsecureIgnoreHostKey.IsNull() {
		v := data.InsecureIgnoreHostKey.ValueBool()
		insecureIgnoreHostKey = &v
	}

	cfg := winclient.Config{
		Host:                  data.Host.ValueString(),
		Port:                  int(data.Port.ValueInt64()),
		Username:              data.Username.ValueString(),
		Password:              data.Password.ValueString(),
		PrivateKey:            data.PrivateKey.ValueString(),
		PrivateKeyPath:        data.PrivateKeyPath.ValueString(),
		PrivateKeyPassphrase:  data.PrivateKeyPassphrase.ValueString(),
		UseAgent:              useAgent,
		KnownHostsPath:        data.KnownHostsPath.ValueString(),
		HostKey:               data.HostKey.ValueString(),
		InsecureIgnoreHostKey: insecureIgnoreHostKey,
	}
	if adModel != nil {
		cfg.ActiveDirectory = winclient.ActiveDirectoryConfig{
			Server:   adModel.Server.ValueString(),
			Username: adModel.Username.ValueString(),
			Password: adModel.Password.ValueString(),
		}
	}

	// Seed explicit HCL values before ResolveFromEnv so the environment is
	// not even validated when the attribute is set (explicit HCL > set env).
	// This mirrors the max_sessions seeding below: cfg.Timeout stays 0 only
	// when the attribute is null, letting WINDOWS_TIMEOUT apply.
	if !data.Timeout.IsNull() {
		timeoutStr := data.Timeout.ValueString()
		if strings.TrimSpace(timeoutStr) == "" {
			resp.Diagnostics.AddAttributeError(pathAttr("timeout"), "Invalid timeout",
				fmt.Sprintf("Timeout must be a positive duration, got %q.", timeoutStr))
			return
		}
		d, err := time.ParseDuration(timeoutStr)
		if err != nil {
			resp.Diagnostics.AddAttributeError(pathAttr("timeout"), "Invalid timeout",
				fmt.Sprintf("Could not parse duration %q: %s", timeoutStr, err))
			return
		}
		if d <= 0 {
			resp.Diagnostics.AddAttributeError(pathAttr("timeout"), "Invalid timeout",
				fmt.Sprintf("Timeout must be a positive duration, got %q.", timeoutStr))
			return
		}
		cfg.Timeout = d
	}

	// An unset max_sessions stays 0 so ResolveFromEnv can apply
	// WINDOWS_MAX_SESSIONS; New defaults to DefaultMaxSessions when
	// neither is set.
	if !data.MaxSessions.IsNull() {
		cfg.MaxSessions = int(data.MaxSessions.ValueInt64())
	}

	// An attribute set in HCL — including to an empty string or other zero
	// value — must not inherit its environment fallback (issue #552): an
	// aliased provider that deliberately sets password = "" or host_key = ""
	// would otherwise silently gain the credential (or host pin) Configure
	// copied from the environment, and could offer one host's credential to
	// another. ValueString()/ValueInt64() collapse null and empty to the same
	// zero value, so record setness from IsNull() before ResolveFromEnv. The
	// bool attributes need no entry: their nil-pointer seeding above already
	// distinguishes unset from an explicit false. Keys match winclient's
	// EnvError.Attr names.
	explicit := make(map[string]bool)
	for name, value := range map[string]attr.Value{
		"host":                   data.Host,
		"port":                   data.Port,
		"username":               data.Username,
		"password":               data.Password,
		"timeout":                data.Timeout,
		"private_key":            data.PrivateKey,
		"private_key_path":       data.PrivateKeyPath,
		"private_key_passphrase": data.PrivateKeyPassphrase,
		"known_hosts_path":       data.KnownHostsPath,
		"host_key":               data.HostKey,
		"max_sessions":           data.MaxSessions,
	} {
		if !value.IsNull() {
			explicit[name] = true
		}
	}
	// The active_directory sub-attributes follow the same rule under
	// their dotted keys (issue #531): a block attribute set in HCL —
	// even to an empty string — blocks its WINDOWS_AD_* fallback, so
	// an aliased provider cannot silently gain another block's DC
	// pin or service credential.
	if adModel != nil {
		for name, value := range map[string]types.String{
			"active_directory.server":   adModel.Server,
			"active_directory.username": adModel.Username,
			"active_directory.password": adModel.Password,
		} {
			if !value.IsNull() {
				explicit[name] = true
			}
		}
	}

	// Explicit HCL wins over the environment: ResolveFromEnv only validates
	// and applies a variable when its attribute is unset (null) and not
	// otherwise explicitly set. A set-but-malformed variable is an error
	// rather than a silent fallback, mapped back to its attribute path.
	if err := winclient.ResolveFromEnv(&cfg, explicit); err != nil {
		var envErr *winclient.EnvError
		if errors.As(err, &envErr) {
			attrPath := pathAttr(envErr.Attr)
			if strings.HasPrefix(envErr.Attr, "active_directory.") {
				attrPath = path.Root("active_directory").AtName(strings.TrimPrefix(envErr.Attr, "active_directory."))
			}
			resp.Diagnostics.AddAttributeError(attrPath, "Invalid environment configuration",
				fmt.Sprintf("Environment variable %s=%q is invalid: %s.", envErr.Var, envErr.Value, envErr.Msg))
			return
		}
		resp.Diagnostics.AddError("Unable to read environment configuration", err.Error())
		return
	}

	if cfg.Host == "" {
		resp.Diagnostics.AddAttributeError(pathAttr("host"), "Missing Windows host",
			"Set provider attribute 'host' or environment variable WINDOWS_HOST.")
	}
	if cfg.Username == "" {
		resp.Diagnostics.AddAttributeError(pathAttr("username"), "Missing Windows username",
			"Set provider attribute 'username' or environment variable WINDOWS_USERNAME.")
	}
	// The AD credential is a pair (issue #531): a username without a
	// password (or the reverse), from any mix of block and
	// environment, must fail here rather than run AD cmdlets under
	// an unintended identity. winclient.New re-validates as a
	// safeguard for direct callers.
	if err := cfg.ActiveDirectory.Validate(); err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("active_directory"), "Invalid active_directory configuration",
			fmt.Sprintf("%s. Set both 'username' and 'password' in the active_directory block, or both WINDOWS_AD_USERNAME and WINDOWS_AD_PASSWORD, or neither.", err.Error()))
	}
	if resp.Diagnostics.HasError() {
		return
	}

	// Losing host identity verification is silent and total: the connection
	// still succeeds, it just no longer proves who answered. Surface it on
	// every plan and apply rather than only in the docs.
	if cfg.InsecureIgnoreHostKey != nil && *cfg.InsecureIgnoreHostKey {
		resp.Diagnostics.AddAttributeWarning(
			pathAttr("insecure_ignore_host_key"),
			"SSH host key verification is disabled",
			"The provider will accept any host key presented by "+cfg.Host+", so this connection "+
				"cannot detect a man-in-the-middle. Credentials and PowerShell payloads may be "+
				"exposed to an impostor host. Remove 'insecure_ignore_host_key' and set 'host_key' "+
				"or 'known_hosts_path' instead.",
		)
	}

	// cfg.Timeout already holds the explicit HCL value seeded before
	// ResolveFromEnv, or the WINDOWS_TIMEOUT fallback (or 0 for New to
	// default to 30s). A set-but-malformed WINDOWS_TIMEOUT already failed
	// above via ResolveFromEnv, and a malformed HCL timeout failed before
	// ResolveFromEnv so the environment cannot mask it.

	// An explicitly configured max_sessions must stay within the pool bounds.
	// When unset, cfg.MaxSessions holds the WINDOWS_MAX_SESSIONS fallback (or
	// 0 for New to default), which is validated the same way so an
	// out-of-range environment value fails with an attribute path instead of
	// the generic New error. A set-but-malformed WINDOWS_MAX_SESSIONS already
	// failed above via ResolveFromEnv.
	if !data.MaxSessions.IsNull() {
		if v := data.MaxSessions.ValueInt64(); v < 1 || v > winclient.MaxMaxSessions {
			resp.Diagnostics.AddAttributeError(pathAttr("max_sessions"), "Invalid max_sessions",
				fmt.Sprintf("max_sessions must be between 1 and %d, got %d.", winclient.MaxMaxSessions, v))
			return
		}
	}
	if cfg.MaxSessions != 0 && (cfg.MaxSessions < 1 || cfg.MaxSessions > winclient.MaxMaxSessions) {
		resp.Diagnostics.AddAttributeError(pathAttr("max_sessions"), "Invalid max_sessions",
			fmt.Sprintf("max_sessions must be between 1 and %d, got %d.", winclient.MaxMaxSessions, cfg.MaxSessions))
		return
	}

	// An explicitly configured port must stay within the dialable range.
	// When null, cfg.Port holds the WINDOWS_PORT fallback (or 0 for New to
	// default to 22). The null case is indistinguishable from an explicit
	// port=0 at the cfg level, so check the HCL attribute directly.
	if !data.Port.IsNull() {
		if v := data.Port.ValueInt64(); v < 1 || v > 65535 {
			resp.Diagnostics.AddAttributeError(pathAttr("port"), "Invalid port",
				fmt.Sprintf("port must be between 1 and 65535, got %d.", v))
			return
		}
	}

	// Port comes from the HCL attribute or WINDOWS_PORT (both validated to
	// 1..65535); 0 means neither is set and New defaults to 22. Anything
	// else is a fail-safe attribute error rather than the generic New error.
	if cfg.Port != 0 && (cfg.Port < 1 || cfg.Port > 65535) {
		resp.Diagnostics.AddAttributeError(pathAttr("port"), "Invalid port",
			fmt.Sprintf("port must be between 1 and 65535, got %d.", cfg.Port))
		return
	}

	// The client is intentionally never closed: the framework has no
	// shutdown hook, and closing it would break the shared pooled client
	// every resource and data source uses. Process exit reclaims TCP.
	// See ADR-0014.
	client, err := winclient.New(cfg)
	if err != nil {
		resp.Diagnostics.AddError("Unable to create SSH client", err.Error())
		return
	}

	resp.ResourceData = client
	resp.DataSourceData = client
}

// Resources returns the set of resources implemented by this provider.
// The list is empty at bootstrap and filled in by follow-up KDust tasks.
func (p *windowsProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewWindowsADGroupResource,
		NewWindowsADGroupMembershipResource,
		NewWindowsADOrganizationalUnitResource,
		NewWindowsADUserResource,
		NewWindowsCapabilityResource,
		NewWindowsCertificateResource,
		NewWindowsDirectoryResource,
		NewWindowsDiskResource,
		NewWindowsDNSClientResource,
		NewWindowsDomainMembershipResource,
		NewWindowsDSCResource,
		NewWindowsEnvironmentVariableResource,
		NewWindowsEventLogResource,
		NewWindowsFeatureResource,
		NewWindowsFileResource,
		NewWindowsFileACLResource,
		NewWindowsFirewallRuleResource,
		NewWindowsFirewallProfileResource,
		NewWindowsHostnameResource,
		NewWindowsIISAppPoolResource,
		NewWindowsIISBindingResource,
		NewWindowsIISSiteResource,
		NewWindowsLanguagePackResource,
		NewWindowsLegacyPackageResource,
		NewWindowsLocalGroupResource,
		NewWindowsLocalGroupMemberResource,
		NewWindowsLocalUserResource,
		NewWindowsNetIPAddressResource,
		NewWindowsNetRouteResource,
		NewWindowsNTPResource,
		NewWindowsPagefileResource,
		NewWindowsPartitionResource,
		NewWindowsPowerPlanResource,
		NewWindowsPowershellModuleResource,
		NewWindowsPowershellProfileResource,
		NewWindowsRegistryValueResource,
		NewWindowsRegistryKeyResource,
		NewWindowsScheduledTaskResource,
		NewWindowsServiceResource,
		NewWindowsSmbShareResource,
		NewWindowsSSHServerResource,
		NewWindowsTimezoneResource,
		NewWindowsUpdateSettingsResource,
		NewWindowsVolumeResource,
		NewWindowsWingetPackageResource,
	}
}

// DataSources returns the set of data sources implemented by this provider.
func (p *windowsProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		NewWindowsADGroupDataSource,
		NewWindowsADGroupMembershipDataSource,
		NewWindowsADOrganizationalUnitDataSource,
		NewWindowsADUserDataSource,
		NewWindowsCapabilityDataSource,
		NewWindowsCertificateDataSource,
		NewWindowsDirectoryDataSource,
		NewWindowsDiskDataSource,
		NewWindowsDNSClientDataSource,
		NewWindowsDomainMembershipDataSource,
		NewWindowsDSCResourceDataSource,
		NewWindowsEnvironmentVariableDataSource,
		NewWindowsEventLogDataSource,
		NewWindowsFeatureDataSource,
		NewWindowsFileDataSource,
		NewWindowsFileACLDataSource,
		NewWindowsFirewallRuleDataSource,
		NewWindowsFirewallProfileDataSource,
		NewWindowsHostnameDataSource,
		NewWindowsIISAppPoolDataSource,
		NewWindowsIISBindingDataSource,
		NewWindowsIISSiteDataSource,
		NewWindowsInstalledSoftwareDataSource,
		NewWindowsLanguagePackDataSource,
		NewWindowsLegacyPackageDataSource,
		NewWindowsLocalGroupDataSource,
		NewWindowsLocalGroupMemberDataSource,
		NewWindowsLocalGroupsDataSource,
		NewWindowsLocalUserDataSource,
		NewWindowsLocalUsersDataSource,
		NewWindowsNetIPAddressDataSource,
		NewWindowsNetRouteDataSource,
		NewWindowsNTPDataSource,
		NewWindowsNetworkAdaptersDataSource,
		NewWindowsOSInfoDataSource,
		NewWindowsPagefileDataSource,
		NewWindowsPartitionDataSource,
		NewWindowsPowerPlanDataSource,
		NewWindowsPowershellModuleDataSource,
		NewWindowsPowershellProfileDataSource,
		NewWindowsRegistryValueDataSource,
		NewWindowsRegistryKeyDataSource,
		NewWindowsScheduledTaskDataSource,
		NewWindowsServiceDataSource,
		NewWindowsSmbShareDataSource,
		NewWindowsSSHServerDataSource,
		NewWindowsTimezoneDataSource,
		NewWindowsUpdateSettingsDataSource,
		NewWindowsVolumeDataSource,
		NewWindowsWingetPackageDataSource,
	}
}
