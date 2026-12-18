// Package provider: windows_ssh_server data source implementation.
//
// Twin data source of the windows_ssh_server resource (singleton): a
// read-only view of the OpenSSH Server (sshd) state on a remote Windows
// host — sshd_config global directives, service state/startup, the inbound
// firewall rule, and host key fingerprints.
//
// The configuration is a singleton: the host has exactly one sshd_config
// ($env:ProgramData\ssh\sshd_config), so there are no lookup keys. The
// data source reuses the twin resource's winclient.SSHServerClient Read
// path as-is — no new winclient file.
//
// Spec alignment: windows_ssh_server datasource spec.
package provider

import (
	"context"
	"time"

	dstimeouts "github.com/hashicorp/terraform-plugin-framework-timeouts/datasource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	datasourceschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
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
// windows_ssh_server data source.
type windowsSSHServerDataSourceModel struct {
	ID                   types.String     `tfsdk:"id"`
	Port                 types.Int64      `tfsdk:"port"`
	PasswordAuth         types.Bool       `tfsdk:"password_authentication"`
	PubkeyAuth           types.Bool       `tfsdk:"pubkey_authentication"`
	PermitEmptyPasswords types.Bool       `tfsdk:"permit_empty_passwords"`
	StrictModes          types.Bool       `tfsdk:"strict_modes"`
	ServiceStartup       types.String     `tfsdk:"service_startup"`
	ServiceState         types.String     `tfsdk:"service_state"`
	FirewallEnabled      types.Bool       `tfsdk:"firewall_enabled"`
	HostKeyFingerprints  types.List       `tfsdk:"host_key_fingerprints"`
	ConfigHash           types.String     `tfsdk:"config_hash"`
	Timeouts             dstimeouts.Value `tfsdk:"timeouts"`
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
			"Exposes the effective `sshd_config` global directives (`port`, `password_authentication`, `pubkey_authentication`, " +
			"`permit_empty_passwords`, `strict_modes`) parsed above the first `Match` block, the `sshd` service `service_startup` " +
			"(`Automatic`|`Manual`|`Disabled`) and `service_state` (`running`|`stopped`), whether the inbound firewall rule for " +
			"the sshd port exists (`firewall_enabled`), the SHA256 `host_key_fingerprints` of the host public keys, and the " +
			"`config_hash` (SHA256 of the effective global directives) for drift detection.\n\n" +
			"The Terraform data source ID is the fixed singleton identifier `\"sshd\"`. " +
			"Returns a Terraform error when OpenSSH Server is not installed on the target host.",
		Attributes: map[string]datasourceschema.Attribute{
			"id": datasourceschema.StringAttribute{
				Computed:            true,
				Description:         "Singleton identifier, always \"sshd\".",
				MarkdownDescription: "Singleton identifier, always `\"sshd\"`.",
			},
			"port": datasourceschema.Int64Attribute{
				Computed:            true,
				Description:         "TCP port sshd listens on.",
				MarkdownDescription: "TCP port sshd listens on.",
			},
			"password_authentication": datasourceschema.BoolAttribute{
				Computed:            true,
				Description:         "Whether password authentication is allowed.",
				MarkdownDescription: "Whether password authentication is allowed.",
			},
			"pubkey_authentication": datasourceschema.BoolAttribute{
				Computed:            true,
				Description:         "Whether public key authentication is allowed.",
				MarkdownDescription: "Whether public key authentication is allowed.",
			},
			"permit_empty_passwords": datasourceschema.BoolAttribute{
				Computed:            true,
				Description:         "Whether empty passwords are permitted.",
				MarkdownDescription: "Whether empty passwords are permitted.",
			},
			"strict_modes": datasourceschema.BoolAttribute{
				Computed:            true,
				Description:         "StrictModes directive for user key files.",
				MarkdownDescription: "`StrictModes` directive for user key files.",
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
				Description:         "Whether the inbound firewall rule for the sshd port exists.",
				MarkdownDescription: "Whether the inbound firewall rule for the sshd port exists.",
			},
			"host_key_fingerprints": datasourceschema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				Description:         "SHA256 fingerprints of the host public keys.",
				MarkdownDescription: "SHA256 fingerprints of the host public keys.",
			},
			"config_hash": datasourceschema.StringAttribute{
				Computed:            true,
				Description:         "SHA256 of the effective global sshd_config directives.",
				MarkdownDescription: "SHA256 of the effective global `sshd_config` directives.",
			},
			// Read timeout (terraform-plugin-framework-timeouts): bounds the
			// remote lookup so a stalled session surfaces a timeout
			// diagnostic instead of blocking plan forever (issue #197).
			// Absent configuration falls back to sshServerDSDefaultTimeout.
			"timeouts": dstimeouts.Attributes(ctx),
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

// Read fetches the live sshd state from the remote Windows host.
//
// A missing sshd installation surfaces a Terraform error (not an empty
// state), because a data source that silently succeeds for a missing sshd
// would create phantom data.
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
			"sshd (service or sshd_config) does not exist on the target host. Install OpenSSH Server first.",
		)
		return
	}

	fps := st.HostKeyFingerprints
	if fps == nil {
		fps = []string{}
	}
	fpList, dgs := types.ListValueFrom(ctx, types.StringType, fps)
	resp.Diagnostics.Append(dgs...)
	if resp.Diagnostics.HasError() {
		return
	}

	state := windowsSSHServerDataSourceModel{
		ID:                   types.StringValue(winclient.SSHServerSingletonID),
		Port:                 types.Int64Value(st.Port),
		PasswordAuth:         types.BoolValue(st.PasswordAuthentication),
		PubkeyAuth:           types.BoolValue(st.PubkeyAuthentication),
		PermitEmptyPasswords: types.BoolValue(st.PermitEmptyPasswords),
		StrictModes:          types.BoolValue(st.StrictModes),
		ServiceStartup:       types.StringValue(st.ServiceStartup),
		ServiceState:         types.StringValue(st.ServiceState),
		FirewallEnabled:      types.BoolValue(st.FirewallEnabled),
		HostKeyFingerprints:  fpList,
		ConfigHash:           types.StringValue(st.ConfigHash),
		Timeouts:             config.Timeouts,
	}

	tflog.Debug(ctx, "windows_ssh_server data source Read end", map[string]interface{}{
		"id":   state.ID.ValueString(),
		"port": state.Port.ValueInt64(),
	})

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}
