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
//
// Singleton teardown: Delete never uninstalls OpenSSH — it removes managed
// authorized_keys entries and the managed firewall rule, restores Port 22 +
// pubkey defaults, starts sshd if stopped, and leaves sshd running.
package provider

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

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
	ID                   types.String   `tfsdk:"id"`
	Port                 types.Int64    `tfsdk:"port"`
	PasswordAuth         types.Bool     `tfsdk:"password_authentication"`
	PubkeyAuth           types.Bool     `tfsdk:"pubkey_authentication"`
	PermitEmptyPasswords types.Bool     `tfsdk:"permit_empty_passwords"`
	StrictModes          types.Bool     `tfsdk:"strict_modes"`
	ServiceStartup       types.String   `tfsdk:"service_startup"`
	ServiceState         types.String   `tfsdk:"service_state"`
	FirewallEnabled      types.Bool     `tfsdk:"firewall_enabled"`
	AuthorizedKeys       types.Map      `tfsdk:"authorized_keys"`
	HostKeyFingerprints  types.List     `tfsdk:"host_key_fingerprints"`
	ConfigHash           types.String   `tfsdk:"config_hash"`
	Timeouts             timeouts.Value `tfsdk:"timeouts"`
}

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
			"is delivered before sshd drops the transport; a restart is reported optimistically and the detached outcome is logged to " +
			"`%SystemRoot%\\Temp\\terraform-windows_ssh_server-sshd-restart.log` on the target host. Globals are always written before the first `Match` block; " +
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
				Description:         "Desired sshd service state. One of running, stopped. Converged on Create/Update only: destroy (Delete) always leaves sshd running and starts it if stopped (singleton teardown restores defaults). stopped is eventually consistent (~5 s): the apply returns before the detached stop lands, so state briefly still reports running and converges on the next refresh.",
				MarkdownDescription: "Desired sshd service state. One of `running`, `stopped`. Converged on Create/Update only: destroy (`Delete`) always leaves sshd running and starts it if stopped (singleton teardown restores defaults). `stopped` is eventually consistent (~5 s): the apply returns before the detached stop lands, so state briefly still reports `running` and converges on the next refresh.",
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
				Description:         "Map of Windows username to newline-separated authorized public keys. Authoritative when set: every username present in the prior state but absent from the plan is removed (Update sends an explicit empty entry); an empty non-null map ({}) is authoritative removal of all managed keys and projects to an empty map in state; a null (unconfigured) map leaves all key files untouched. Key content must be printable ASCII (tab and newline allowed) and must not contain lines shaped like the provider's BEGIN/END terraform windows_ssh_server managed markers. Keys the host holds outside Terraform-managed BEGIN/END marker blocks are never imported into state and never deleted.",
				MarkdownDescription: "Map of Windows username to newline-separated authorized public keys. **Authoritative when set:** every username present in the prior state but absent from the plan is removed (Update sends an explicit empty entry); an empty non-null map (`{}`) is authoritative removal of all managed keys and projects to an empty map in state; a null (unconfigured) map leaves all key files untouched. Key content must be printable ASCII (tab and newline allowed) and must not contain lines shaped like the provider's `BEGIN`/`END terraform windows_ssh_server` managed markers. Keys the host holds outside Terraform-managed `BEGIN`/`END` marker blocks are never imported into state and never deleted.",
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
				// No UseStateForUnknown here (F12): config_hash changes
				// whenever a hash input (port, password/pubkey auth,
				// permit_empty_passwords, strict_modes) changes, so
				// reusing the prior-state hash as the planned value
				// makes Terraform core reject the fresh hash returned
				// by apply as inconsistent. Leaving the planned value
				// unknown on update (like the other computed-only
				// siblings) lets apply return the fresh hash.
			},
			// Per-operation timeouts (terraform-plugin-framework-timeouts).
			// Create/Update/Delete/Read each default to
			// sshServerDefaultTimeout so a stalled or severed remote
			// command surfaces a timeout diagnostic instead of blocking
			// Terraform indefinitely.
			"timeouts": timeouts.Attributes(ctx, sshServerTimeoutsOpts),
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
				rerr.Message+" Ensure OpenSSH Server (sshd) is installed on the target host.",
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
	return input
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
func sshServerModelFromState(ctx context.Context, st *winclient.SSHServerState, keysHint types.Map, diags *diag.Diagnostics) windowsSSHServerModel {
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
	return windowsSSHServerModel{
		ID:                   types.StringValue(winclient.SSHServerSingletonID),
		Port:                 types.Int64Value(st.Port),
		PasswordAuth:         types.BoolValue(st.PasswordAuthentication),
		PubkeyAuth:           types.BoolValue(st.PubkeyAuthentication),
		PermitEmptyPasswords: types.BoolValue(st.PermitEmptyPasswords),
		StrictModes:          types.BoolValue(st.StrictModes),
		ServiceStartup:       types.StringValue(st.ServiceStartup),
		ServiceState:         types.StringValue(st.ServiceState),
		FirewallEnabled:      types.BoolValue(st.FirewallEnabled),
		AuthorizedKeys:       keys,
		HostKeyFingerprints:  lv,
		ConfigHash:           types.StringValue(st.ConfigHash),
	}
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

	model := sshServerModelFromState(ctx, st, plan.AuthorizedKeys, &resp.Diagnostics)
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

	model := sshServerModelFromState(ctx, st, state.AuthorizedKeys, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	model.Timeouts = state.Timeouts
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

	model := sshServerModelFromState(ctx, st, plan.AuthorizedKeys, &resp.Diagnostics)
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

	if err := r.ssh.Delete(ctx); err != nil {
		// Idempotency: sshd already gone means there is nothing to restore.
		var rerr *winclient.SSHServerError
		if errors.As(err, &rerr) && rerr.Kind == string(winclient.SSHServerErrorNotFound) {
			return
		}
		addSSHServerDiag(&resp.Diagnostics, "Delete", err)
	}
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
			"sshd (service or sshd_config) does not exist on the target host. Install OpenSSH Server first.",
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
