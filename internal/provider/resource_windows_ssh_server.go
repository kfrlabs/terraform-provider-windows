// Package provider: windows_ssh_server resource implementation (skeleton).
//
// This file contains the TPF schema, model and CRUD + ImportState handler
// stubs for the windows_ssh_server resource. All SSH interaction will be
// delegated to winclient.SSHServerClient (internal/winclient).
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
// Spec alignment: windows_ssh_server spec (issue #494).
// Framework:       terraform-plugin-framework v1.13.0.
package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ resource.Resource                = (*windowsSSHServerResource)(nil)
	_ resource.ResourceWithConfigure   = (*windowsSSHServerResource)(nil)
	_ resource.ResourceWithImportState = (*windowsSSHServerResource)(nil)
)

// NewWindowsSSHServerResource is the constructor registered in provider.go.
func NewWindowsSSHServerResource() resource.Resource { return &windowsSSHServerResource{} }

// windowsSSHServerResource is the TPF resource type for windows_ssh_server.
type windowsSSHServerResource struct {
	ssh winclient.SSHServerClient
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
	AuthorizedKeys       types.Map    `tfsdk:"authorized_keys"`
	HostKeyFingerprints  types.List   `tfsdk:"host_key_fingerprints"`
	ConfigHash           types.String `tfsdk:"config_hash"`
}

// Metadata sets the resource type name ("windows_ssh_server").
func (r *windowsSSHServerResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_ssh_server"
}

// Schema returns the complete TPF schema.
func (r *windowsSSHServerResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages the OpenSSH Server (sshd) of a remote Windows machine over SSH/PowerShell.\n\n" +
			"Writes the `sshd_config` global directives (`Port`, `PasswordAuthentication`, `PubkeyAuthentication`, " +
			"`PermitEmptyPasswords`, `StrictModes`), generates missing host keys as `SYSTEM`, manages per-user " +
			"`authorized_keys` with strict ACLs, and owns the `sshd` service state/startup plus the inbound firewall rule.\n\n" +
			"The configuration is a **singleton**: the host always has exactly one `sshd_config`, so creating this resource " +
			"never provisions anything new — it applies in place, validates every write with `sshd -t` before (re)starting sshd, " +
			"and restarts sshd only when the effective config changed. Globals are always written before the first `Match` block; " +
			"`Match` blocks and unknown directives are preserved verbatim.\n\n" +
			"**Destroy never uninstalls OpenSSH:** it removes managed `authorized_keys` entries and the managed firewall rule, " +
			"restores `Port 22` + pubkey defaults, and leaves sshd running. **Changing the port or the in-use auth method drops " +
			"the provider's own SSH session:** the apply completes server-side first, then the client reconnects.\n\n" +
			"Import format: the fixed singleton id `sshd` (e.g. `terraform import windows_ssh_server.this sshd`).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				Description:         "Singleton identifier, always \"sshd\".",
				MarkdownDescription: "Singleton identifier, always `\"sshd\"`.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"port": schema.Int64Attribute{
				Optional:            true,
				Computed:            true,
				Description:         "TCP port sshd listens on (sshd_config Port directive, mirrored in the firewall rule).",
				MarkdownDescription: "TCP port sshd listens on (`sshd_config` `Port` directive, mirrored in the firewall rule).",
				Validators: []validator.Int64{
					int64validator.Between(1, 65535),
				},
			},
			"password_authentication": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Description:         "Whether password authentication is allowed.",
				MarkdownDescription: "Whether password authentication is allowed.",
			},
			"pubkey_authentication": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Description:         "Whether public key authentication is allowed.",
				MarkdownDescription: "Whether public key authentication is allowed.",
			},
			"permit_empty_passwords": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Description:         "Whether empty passwords are permitted (strongly discouraged).",
				MarkdownDescription: "Whether empty passwords are permitted (strongly discouraged).",
			},
			"strict_modes": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Description:         "StrictModes directive for user key files (does not cover host keys, which are always strict).",
				MarkdownDescription: "`StrictModes` directive for user key files (does not cover host keys, which are always strict).",
			},
			"service_startup": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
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
				Optional:            true,
				Computed:            true,
				Description:         "Desired sshd service state. One of running, stopped.",
				MarkdownDescription: "Desired sshd service state. One of `running`, `stopped`.",
				Validators: []validator.String{
					stringvalidator.OneOf(
						winclient.SSHServerStateRunning,
						winclient.SSHServerStateStopped,
					),
				},
			},
			"firewall_enabled": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Description:         "Whether the inbound firewall rule for the sshd port is managed.",
				MarkdownDescription: "Whether the inbound firewall rule for the sshd port is managed.",
			},
			"authorized_keys": schema.MapAttribute{
				Optional:            true,
				Computed:            true,
				ElementType:         types.StringType,
				Description:         "Map of Windows username to newline-separated authorized public keys.",
				MarkdownDescription: "Map of Windows username to newline-separated authorized public keys.",
			},
			"host_key_fingerprints": schema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				Description:         "SHA256 fingerprints of the host public keys, as reported by ssh-keygen.",
				MarkdownDescription: "SHA256 fingerprints of the host public keys, as reported by `ssh-keygen`.",
			},
			"config_hash": schema.StringAttribute{
				Computed:            true,
				Description:         "SHA256 of the effective global sshd_config directives, for drift detection and restart gating.",
				MarkdownDescription: "SHA256 of the effective global `sshd_config` directives, for drift detection and restart gating.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
		},
	}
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

// Create applies the sshd configuration in place (skeleton).
func (r *windowsSSHServerResource) Create(_ context.Context, _ resource.CreateRequest, resp *resource.CreateResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_ssh_server Create is not implemented yet (skeleton).")
}

// Read refreshes Terraform state from the live sshd configuration (skeleton).
func (r *windowsSSHServerResource) Read(_ context.Context, _ resource.ReadRequest, resp *resource.ReadResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_ssh_server Read is not implemented yet (skeleton).")
}

// Update applies sshd configuration changes in place (skeleton).
func (r *windowsSSHServerResource) Update(_ context.Context, _ resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_ssh_server Update is not implemented yet (skeleton).")
}

// Delete removes managed state without uninstalling OpenSSH (skeleton).
func (r *windowsSSHServerResource) Delete(_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_ssh_server Delete is not implemented yet (skeleton).")
}

// ImportState adopts the live singleton sshd configuration (skeleton).
func (r *windowsSSHServerResource) ImportState(_ context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_ssh_server ImportState is not implemented yet (skeleton).")
}
