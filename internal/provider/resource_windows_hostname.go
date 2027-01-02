// Package provider: windows_hostname resource implementation.
//
// This file contains the TPF schema, model, custom validator and full
// CRUD + ImportState handlers for the windows_hostname resource. All SSH
// interaction is delegated to winclient.HostnameClient (internal/winclient).
//
// Spec alignment: windows_hostname spec v1 (2026-04-25).
// Framework:       terraform-plugin-framework v1.13.0.
package provider

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ resource.Resource                = (*windowsHostnameResource)(nil)
	_ resource.ResourceWithConfigure   = (*windowsHostnameResource)(nil)
	_ resource.ResourceWithImportState = (*windowsHostnameResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*windowsHostnameResource)(nil)
)

// NewWindowsHostnameResource is the constructor registered in provider.go.
func NewWindowsHostnameResource() resource.Resource { return &windowsHostnameResource{} }

// windowsHostnameResource is the TPF resource type for windows_hostname.
type windowsHostnameResource struct {
	hn winclient.WindowsHostnameClient
}

// hostnameDefaultTimeout is the fallback per-operation timeout when the user
// does not provide a `timeouts {}` block. Rename and read-back operations
// issue blocking Win32/CIM calls that can stall on an unhealthy host; every
// CRUD handler bounds its work with this default so a stall surfaces a
// timeout diagnostic instead of blocking Terraform indefinitely (issue #153).
const hostnameDefaultTimeout = 10 * time.Minute

// windowsHostnameModel is the Terraform state/plan model for the
// windows_hostname resource. Field tags match the snake_case attribute names
// declared in the schema below.
//
// MachineID is anchored as the Terraform resource ID (EC-8, EC-10): it
// survives renames and detects machine replacement out-of-band.
type windowsHostnameModel struct {
	ID            types.String      `tfsdk:"id"`
	Name          hostnameNameValue `tfsdk:"name"`
	CurrentName   types.String      `tfsdk:"current_name"`
	PendingName   types.String      `tfsdk:"pending_name"`
	RebootPending types.Bool        `tfsdk:"reboot_pending"`
	MachineID     types.String      `tfsdk:"machine_id"`
	Force         types.Bool        `tfsdk:"force"`
	Timeouts      timeouts.Value    `tfsdk:"timeouts"`
}

// netbiosNameRegex enforces the structural part of the NetBIOS rule.
var netbiosNameRegex = regexp.MustCompile(
	"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,13}[A-Za-z0-9])?$",
)

// pureNumericRegex matches a string composed only of digits.
var pureNumericRegex = regexp.MustCompile("^[0-9]+$")

// machineGUIDRegex validates the windows_hostname import ID shape: the
// canonical 8-4-4-4-12 hex MachineGuid (case-insensitive, no braces), as
// stored in HKLM:\SOFTWARE\Microsoft\Cryptography\MachineGuid.
var machineGUIDRegex = regexp.MustCompile(
	"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
)

// netbiosNameValidator is the cross-rule validator for the `name` attribute.
// It complements the regex/length validators by rejecting purely numeric
// names (EC-1).
type netbiosNameValidator struct{}

// Description returns a human-readable description for plan output.
func (netbiosNameValidator) Description(_ context.Context) string {
	return "must be a valid NetBIOS computer name (1..15 chars, alphanumeric + hyphen, not starting/ending with a hyphen, not purely numeric)"
}

// MarkdownDescription returns the Markdown variant of Description.
func (v netbiosNameValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// ValidateString rejects purely numeric NetBIOS names.
func (netbiosNameValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	val := req.ConfigValue.ValueString()
	if pureNumericRegex.MatchString(val) {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid NetBIOS name",
			fmt.Sprintf("name %q is purely numeric, which is not a valid NetBIOS computer name", val),
		)
	}
}

// Metadata sets the resource type name ("windows_hostname").
func (r *windowsHostnameResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_hostname"
}

// Schema returns the complete TPF schema.
func (r *windowsHostnameResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = windowsHostnameSchemaDefinition(ctx)
}

// windowsHostnameSchemaDefinition returns the resource schema. Extracted into
// a function so it can be unit-tested independently of the resource type.
func windowsHostnameSchemaDefinition(ctx context.Context) schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Manages the NetBIOS computer name (hostname) of a remote Windows machine over SSH/PowerShell.\n\n" +
			"Renames are **asynchronous**: `Rename-Computer` only persists the new name to the registry; the change becomes active after the next reboot. " +
			"This resource never reboots the host \u2014 it surfaces `pending_name` and `reboot_pending` so an operator (or a downstream `null_resource` / `windows_reboot`) can orchestrate the reboot.\n\n" +
			"**Scope (v1):** workgroup machines only. Domain-joined machines are rejected at runtime (EC-5). The Terraform resource ID is anchored on `machine_id` (HKLM MachineGuid), not on the hostname, so the ID survives renames and detects machine replacement out-of-band.\n\n" +
			"**Destroy is a no-op:** a Windows machine cannot exist without a hostname; `terraform destroy` only removes the resource from state.\n\n" +
			"**Casing contract (EC-2, #628):** `name` comparison is **case-insensitive** and the exact casing of the host name is **not managed**. Windows canonicalizes NetBIOS names (read-back is typically uppercase), so this resource cannot distinguish its own Terraform-driven rename from an out-of-band case-only rename, and never plans a corrective rename for a case-only difference. A case-only out-of-band rename is therefore accepted drift: state `name` keeps the prior spelling, `pending_name` carries the live spelling (`current_name` keeps the active spelling until a reboot), and the plan stays empty. When the live pending spelling differs from the state spelling only by case — and is not Windows' canonical uppercase form — refresh emits a warning so the divergence is at least observable.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				Description:         "Terraform resource ID. Equal to machine_id (HKLM MachineGuid), the preferred singleton identity (ADR-0017). Stable across renames; a change between reads means the underlying machine was replaced (EC-10).",
				MarkdownDescription: "Terraform resource ID. Equal to `machine_id` (HKLM `MachineGuid`), the preferred singleton identity (ADR-0017). Stable across renames; if it changes between two reads, the underlying machine has been replaced (EC-10).",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"name": schema.StringAttribute{
				Required:    true,
				CustomType:  hostnameNameType{},
				Description: "Target NetBIOS computer name. 1..15 chars, alphanumeric + hyphen, cannot start/end with a hyphen, cannot be purely numeric. Case-insensitive comparison to current_name/pending_name; exact casing is not managed (a case-only out-of-band rename is accepted drift, #628).",
				MarkdownDescription: "Target NetBIOS computer name.\n\n" +
					"Constraints (enforced by schema validators and re-checked server-side, EC-1):\n" +
					"  * length 1..15 characters\n" +
					"  * alphanumeric + hyphen only\n" +
					"  * cannot start or end with a hyphen\n" +
					"  * cannot be purely numeric\n\n" +
					"Comparison against `current_name` / `pending_name` is **case-insensitive** (idempotency, EC-2). Exact casing is **not managed**: Windows canonicalizes NetBIOS names (read-back is typically uppercase), so a case-only out-of-band rename is accepted drift — no corrective rename is planned for a case-only difference, state `name` keeps the prior spelling, `pending_name` carries the live spelling (`current_name` keeps the active spelling until a reboot) (#628).",
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 15),
					stringvalidator.RegexMatches(netbiosNameRegex,
						"must match ^[A-Za-z0-9](?:[A-Za-z0-9-]{0,13}[A-Za-z0-9])?$ (NetBIOS structural rule)"),
					netbiosNameValidator{},
				},
			},
			"current_name": schema.StringAttribute{
				Computed:            true,
				Description:         "Active computer name (Win32_ComputerSystem.Name == HKLM ActiveComputerName). May differ from name while a rename is pending a reboot.",
				MarkdownDescription: "Active computer name as exposed by `Win32_ComputerSystem.Name`. May differ from `name` while a rename is pending a reboot (EC-3).",
			},
			"pending_name": schema.StringAttribute{
				Computed:            true,
				Description:         "Hostname queued to take effect on next reboot (HKLM ComputerName/ComputerName). Equal to current_name when no rename is pending.",
				MarkdownDescription: "Hostname queued to take effect on next reboot. Equal to `current_name` when no rename is pending. Drift comparison for `name` is performed against `pending_name` (NOT `current_name`) to avoid an apply loop while a reboot is pending (EC-3).",
			},
			"reboot_pending": schema.BoolAttribute{
				Computed:            true,
				Description:         "True when pending_name (case-insensitive) differs from current_name.",
				MarkdownDescription: "True when `pending_name` differs from `current_name` (case-insensitive). Drives downstream reboot triggers.",
			},
			"machine_id": schema.StringAttribute{
				Computed:            true,
				Description:         "Stable per-machine identifier (HKLM Cryptography MachineGuid).",
				MarkdownDescription: "Stable per-machine identifier read from `HKLM:\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid`. Anchors the Terraform resource ID across renames (EC-10).",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"force": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Description:         "When true, passes -Force to Rename-Computer. Default: false.",
				MarkdownDescription: "When `true`, passes `-Force` to `Rename-Computer` to suppress the interactive confirmation prompt. Default: `false`.",
				Default:             booldefault.StaticBool(false),
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
			},

			// Per-operation timeouts (terraform-plugin-framework-timeouts).
			// Create/Read/Update/Delete each default to hostnameDefaultTimeout
			// so a stalled rename or read-back surfaces a timeout diagnostic
			// instead of blocking Terraform indefinitely (issue #153).
			"timeouts": timeoutsAttribute(ctx, hnTimeoutsOpts),
		},
	}
}

// Configure extracts the shared *winclient.Client from provider data.
func (r *windowsHostnameResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.hn = winclient.NewHostnameClient(c)
}

// ---------------------------------------------------------------------------
// Case-insensitive hostname value (EC-2, F01/F02)
// ---------------------------------------------------------------------------

// hostnameNameValue is the framework value type for the `name` attribute. It
// implements value-semantic equality so that spellings differing only in case
// compare equal, suppressing the perpetual case-only diff (F01) and letting
// the post-import plan converge (F02). The stored string is never rewritten
// by the equality check; comparison only is relaxed (firewall_protocol /
// certificate precedent).
//
// Equal itself is case-insensitive, not just StringSemanticEquals: the
// framework's plan validation compares the ModifyPlan output with the
// configuration via Equal, so an exact-but-textual Equal would reject the
// folded plan with "Provider produced invalid plan".
type hostnameNameValue struct {
	basetypes.StringValue
}

// hostnameNameValueOf builds a hostnameNameValue from a raw string.
func hostnameNameValueOf(s string) hostnameNameValue {
	return hostnameNameValue{StringValue: types.StringValue(s)}
}

// hostnameNameNull returns a null hostnameNameValue.
func hostnameNameNull() hostnameNameValue {
	return hostnameNameValue{StringValue: types.StringNull()}
}

// Equal reports case-insensitive equality (EC-2). Null/unknown handling
// defers to the embedded StringValue semantics: a null/unknown value only
// equals an identical null/unknown, otherwise EqualFold on the raw strings.
func (v hostnameNameValue) Equal(o attr.Value) bool {
	other, ok := o.(hostnameNameValue)
	if !ok {
		return false
	}
	if v.StringValue.Equal(other.StringValue) {
		return true
	}
	if v.IsNull() || v.IsUnknown() || other.IsNull() || other.IsUnknown() {
		return false
	}
	return strings.EqualFold(v.ValueString(), other.ValueString())
}

// Type returns the attr.Type counterpart of hostnameNameValue.
func (v hostnameNameValue) Type(_ context.Context) attr.Type {
	return hostnameNameType{}
}

// StringSemanticEquals is consulted on the Create/Update/Read path: a live
// uppercase PendingName and a lowercase configuration compare equal, so the
// provider never reports an "inconsistent result after apply" for a
// case-only spelling difference.
func (v hostnameNameValue) StringSemanticEquals(_ context.Context, newValuable basetypes.StringValuable) (bool, diag.Diagnostics) {
	var diags diag.Diagnostics
	other, ok := newValuable.(hostnameNameValue)
	if !ok {
		diags.AddError("Semantic Equality Check Error",
			fmt.Sprintf("expected hostnameNameValue, got %T", newValuable))
		return false, diags
	}
	if v.IsNull() || v.IsUnknown() || other.IsNull() || other.IsUnknown() {
		return false, diags
	}
	return strings.EqualFold(v.ValueString(), other.ValueString()), diags
}

// hostnameNameType is the attr.Type counterpart of hostnameNameValue.
type hostnameNameType struct {
	basetypes.StringType
}

// Equal reports type equality.
func (t hostnameNameType) Equal(o attr.Type) bool {
	other, ok := o.(hostnameNameType)
	if !ok {
		return false
	}
	return t.StringType.Equal(other.StringType)
}

// String returns the type name.
func (t hostnameNameType) String() string {
	return "hostnameNameType"
}

// ValueFromString builds a hostnameNameValue from a StringValue.
func (t hostnameNameType) ValueFromString(_ context.Context, in basetypes.StringValue) (basetypes.StringValuable, diag.Diagnostics) {
	return hostnameNameValue{StringValue: in}, nil
}

// ValueFromTerraform converts a tftypes.Value into a hostnameNameValue.
func (t hostnameNameType) ValueFromTerraform(ctx context.Context, in tftypes.Value) (attr.Value, error) {
	attrValue, err := t.StringType.ValueFromTerraform(ctx, in)
	if err != nil {
		return nil, err
	}
	stringValue, ok := attrValue.(basetypes.StringValue)
	if !ok {
		return nil, fmt.Errorf("unexpected value type %T for hostnameNameType", attrValue)
	}
	valuable, diags := t.ValueFromString(ctx, stringValue)
	if diags.HasError() {
		return nil, fmt.Errorf("error converting StringValue to hostnameNameValue: %v", diags)
	}
	return valuable, nil
}

// ValueType returns a zero hostnameNameValue.
func (t hostnameNameType) ValueType(_ context.Context) attr.Value {
	return hostnameNameValue{}
}

// ---------------------------------------------------------------------------
// ModifyPlan — fold case-only name differences toward prior state (F01/F02)
// ---------------------------------------------------------------------------

// ModifyPlan folds a case-only name difference toward prior state (F01/F02).
// The framework only runs StringSemanticEquals on the Create/Update/Read
// responses — never inside PlanResourceChange (firewall F08 precedent,
// TPF v1.19.0) — so after an import (which stores the live uppercase
// spelling) the next plan would otherwise compare the verbatim lowercase
// configuration against the uppercase prior with no semantic pass and report
// a perpetual diff. Copying the prior values into the plan is accepted by
// core here because hostnameNameValue.Equal is case-insensitive: the folded
// plan still Equals the configuration. Genuine renames, case-only plans
// with another pending change (`force`), and case-only plans where the
// refreshed live pending name no longer denotes the desired name (external
// rename to OTHER) flow through untouched so the Update persists the
// canonical config spelling (F02) or the corrective rename.
func (r *windowsHostnameResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || req.State.Raw.IsNull() {
		return // create / destroy
	}
	var plan, state windowsHostnameModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if plan.Name.IsNull() || plan.Name.IsUnknown() ||
		state.Name.IsNull() || state.Name.IsUnknown() {
		return
	}
	if !strings.EqualFold(plan.Name.ValueString(), state.Name.ValueString()) {
		return // genuine rename: flows through untouched
	}
	// Case-only difference (F01/F02). Fold the plan back to the prior state
	// ONLY when no other configured attribute changes: a pending real change
	// (today: `force`) must keep the config-spelled name in the plan so the
	// Update persists the canonical config spelling into state (F02). Folding
	// here would persist the stale state spelling instead and the config/state
	// spellings would diverge textually forever.
	if plan.Force.IsNull() || plan.Force.IsUnknown() ||
		state.Force.IsNull() || state.Force.IsUnknown() ||
		!plan.Force.Equal(state.Force) {
		return
	}
	// Live guard (review Medium): only fold when the refreshed pending name
	// still denotes the desired name modulo case. After an out-of-band rename
	// to a genuinely different name, refresh keeps state.name at the old
	// spelling (modelFromHostnameState preserves prior on EqualFold) so
	// EqualFold(plan,state) stays true while live pending (OTHER) != desired.
	// Folding there would empty the plan and the corrective Update would never
	// run. Leave the plan intact (non-empty) so the corrective Update executes.
	if state.PendingName.IsNull() || state.PendingName.IsUnknown() ||
		!strings.EqualFold(state.PendingName.ValueString(), plan.Name.ValueString()) {
		return
	}
	// Full fold: restore the name AND the refresh-accurate computed values
	// from state. Without the computed restore, core sees a case-only name
	// "change" (config vs state differ textually), blanks
	// current_name/pending_name/reboot_pending to (known after apply), and
	// the plan exits 2 perpetually even though the name hunk is gone
	// (attempt-2 residual). With the restore, the folded plan equals the
	// prior state and the plan is empty (exit 0).
	plan.Name = state.Name
	plan.CurrentName = state.CurrentName
	plan.PendingName = state.PendingName
	plan.RebootPending = state.RebootPending
	plan.MachineID = state.MachineID
	plan.ID = state.ID
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

// ImportState lets `terraform import windows_hostname.this <machine_guid>` work.
// The ID must be the machine GUID (HKLM MachineGuid); it is validated for
// shape and then verified against the live host under a timeout, so a typo
// or an ID belonging to another machine fails the import instead of being
// trusted blindly. The observed live state (not the raw ID) seeds the state.
func (r *windowsHostnameResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := strings.TrimSpace(req.ID)
	if id == "" {
		resp.Diagnostics.AddError(
			"Invalid import ID",
			"Import ID must be the machine GUID (HKLM:\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid), e.g. terraform import windows_hostname.this 11111111-2222-3333-4444-555555555555.",
		)
		return
	}
	if !machineGUIDRegex.MatchString(id) {
		resp.Diagnostics.AddError(
			"Invalid import ID",
			fmt.Sprintf("Import ID %q is not a valid machine GUID (expected 8-4-4-4-12 hex digits).", req.ID),
		)
		return
	}

	tflog.Debug(ctx, "Importing windows_hostname", map[string]any{
		"machine_id": id,
	})

	// No prior state exists at import time, so a configured timeouts.read
	// cannot be honoured; bound the remote call with the resource default.
	ctx, cancel := context.WithTimeout(ctx, hostnameDefaultTimeout)
	defer cancel()

	live, err := r.hn.Read(ctx, id)
	if err != nil {
		addHostnameDiag(&resp.Diagnostics, "Cannot import windows_hostname", err)
		return
	}
	if live == nil {
		resp.Diagnostics.AddError(
			"Host not found",
			fmt.Sprintf("The target host returned no state for machine GUID %q.", id),
		)
		return
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), types.StringValue(live.MachineID))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("machine_id"), types.StringValue(live.MachineID))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), hostnameNameValueOf(live.PendingName))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("current_name"), types.StringValue(live.CurrentName))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("pending_name"), types.StringValue(live.PendingName))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("reboot_pending"), types.BoolValue(live.RebootPending))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("force"), types.BoolValue(false))...)
}

// -----------------------------------------------------------------------------
// CRUD
// -----------------------------------------------------------------------------

// Create renames the host (idempotent if already at the desired name) and
// persists the observed state.
func (r *windowsHostnameResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan windowsHostnameModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	createTimeout, diags := plan.Timeouts.Create(ctx, hostnameDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()

	in := winclient.HostnameInput{
		Name:  plan.Name.ValueString(),
		Force: plan.Force.ValueBool(),
	}
	state, err := r.hn.Create(ctx, in)
	if err != nil {
		addHostnameDiag(&resp.Diagnostics, "Create windows_hostname failed", err)
		return
	}
	final := modelFromHostnameState(state, plan)
	maybeWarnRebootPending(&resp.Diagnostics, final, plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

// Read refreshes Terraform state from the live host. Surfaces EC-5
// (domain-joined) and EC-10 (machine replaced) explicitly. On EC-10 the
// resource is removed from state so Terraform recreates it.
func (r *windowsHostnameResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state windowsHostnameModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := state.Timeouts.Read(ctx, hostnameDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	id := state.MachineID.ValueString()
	if id == "" {
		id = state.ID.ValueString()
	}
	live, err := r.hn.Read(ctx, id)
	if err != nil {
		if winclient.IsHostnameError(err, winclient.HostnameErrorMachineMismatch) {
			tflog.Warn(ctx, "windows_hostname machine_id mismatch \u2014 removing from state for re-creation",
				map[string]interface{}{"expected_id": id})
			resp.State.RemoveResource(ctx)
			return
		}
		if winclient.IsHostnameError(err, winclient.HostnameErrorDomainJoined) {
			addHostnameDiag(&resp.Diagnostics, "windows_hostname is domain-joined (EC-5)", err)
			return
		}
		addHostnameDiag(&resp.Diagnostics, "Read windows_hostname failed", err)
		return
	}
	final := modelFromHostnameState(live, state)
	// #628 option (b): casing is unmanaged (EC-2), but a case-only
	// out-of-band rename must not be completely invisible. Warn when the
	// live pending spelling differs from the prior state spelling only by
	// case and is not Windows' canonical uppercase read-back — the normal
	// F01 path (lowercase config, host reports uppercase) stays silent.
	if hostnameCaseOnlyDrift(state.Name.ValueString(), live.PendingName) {
		resp.Diagnostics.AddWarning(
			"Hostname casing differs only by case (accepted drift)",
			fmt.Sprintf("The live pending computer name %q differs from the state name %q only by case. "+
				"windows_hostname compares names case-insensitively and does not manage exact casing, so this case-only divergence is accepted drift: no corrective rename will be planned, and state keeps the prior spelling. "+
				"pending_name carries the live spelling (current_name keeps the active spelling until a reboot) if downstream consumers need it. "+
				"This warning repeats on every refresh while the divergence persists; to silence it, rename the host back or align the configured casing with the live spelling and apply a force toggle.",
				live.PendingName, state.Name.ValueString()),
		)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

// Update applies in-place rename. `name` is the only mutable user-facing
// attribute; toggling `force` alone never triggers a rename because the
// client short-circuits when current_name == pending_name == desired (EC-2/EC-8).
func (r *windowsHostnameResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, prior windowsHostnameModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}

	updateTimeout, diags := plan.Timeouts.Update(ctx, hostnameDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	id := prior.MachineID.ValueString()
	if id == "" {
		id = prior.ID.ValueString()
	}
	in := winclient.HostnameInput{
		Name:  plan.Name.ValueString(),
		Force: plan.Force.ValueBool(),
	}
	state, err := r.hn.Update(ctx, id, in)
	if err != nil {
		if winclient.IsHostnameError(err, winclient.HostnameErrorMachineMismatch) {
			addHostnameDiag(&resp.Diagnostics, "windows_hostname machine has been replaced (EC-10)", err)
			return
		}
		addHostnameDiag(&resp.Diagnostics, "Update windows_hostname failed", err)
		return
	}
	final := modelFromHostnameState(state, plan)
	maybeWarnRebootPending(&resp.Diagnostics, final, plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

// Delete is a pure no-op (EC-7): it performs no remote I/O and never calls
// the client. Unlike windows_timezone/windows_ntp there is no
// restore_on_destroy flag on this resource — a computer name cannot be
// "un-renamed" — so destroy only emits a tflog.Warn and drops the resource
// from state.
func (r *windowsHostnameResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state windowsHostnameModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// No remote I/O happens on this path, but still resolve the timeout so
	// a misconfigured `timeouts {}` block surfaces a diagnostic rather
	// than passing silently.
	deleteTimeout, diags := state.Timeouts.Delete(ctx, hostnameDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	current := state.CurrentName.ValueString()
	tflog.Warn(ctx,
		fmt.Sprintf("windows_hostname destroy is a no-op; the computer keeps its current name (%s)", current),
		map[string]interface{}{
			"machine_id":   state.MachineID.ValueString(),
			"current_name": current,
		})
	// Pure no-op: no client call. The computer keeps its name; there is
	// nothing to restore (no restore_on_destroy on this resource).
}

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

// hnTimeoutsOpts declares which per-operation timeouts the resource exposes.
// The schema derives from it; keep the values together with the handlers,
// since a null timeouts value whose attribute types disagree with the schema
// is rejected by the framework as a provider type error.
var hnTimeoutsOpts = timeouts.Opts{
	Create: true,
	Read:   true,
	Update: true,
	Delete: true,
}

// modelFromHostnameState projects a winclient.HostnameState onto a
// windowsHostnameModel, preserving desired-input fields (name, force) from
// the prior plan/state when present.
//
// Canonical spelling contract (F02): the state `name` always keeps the
// prior plan/config spelling when it denotes the same NetBIOS name modulo
// case (EqualFold) — coherent with Create and StringSemanticEquals — and is
// never overwritten with the live uppercase spelling. ImportState is the only
// seeder of a live spelling (no config exists at import time); the next real
// Update re-canonicalizes it because ModifyPlan deliberately leaves the
// config-spelled name in the plan whenever another change is pending.
func modelFromHostnameState(state *winclient.HostnameState, prior windowsHostnameModel) windowsHostnameModel {
	name := prior.Name
	if name.IsNull() || name.IsUnknown() || name.ValueString() == "" {
		// No prior plan/state — fall back to pending_name (drift target).
		name = hostnameNameValueOf(state.PendingName)
	}
	force := prior.Force
	if force.IsNull() || force.IsUnknown() {
		force = types.BoolValue(false)
	}
	return windowsHostnameModel{
		ID:            types.StringValue(state.MachineID),
		Name:          name,
		CurrentName:   types.StringValue(state.CurrentName),
		PendingName:   types.StringValue(state.PendingName),
		RebootPending: types.BoolValue(state.RebootPending),
		MachineID:     types.StringValue(state.MachineID),
		Force:         force,
		// Preserve the user-configured per-operation timeouts across the
		// projection (Set overwrites the full state object).
		Timeouts: prior.Timeouts,
	}
}

// hostnameCaseOnlyDrift reports whether the live pending spelling differs
// from the prior state spelling only by case in a way that is not Windows'
// canonical uppercase NetBIOS read-back (#628 option (b)). The canonical
// form is excluded so the normal F01 path — lowercase configuration, host
// merely reporting its uppercase name after a Terraform-driven rename —
// does not warn on every refresh, while a genuine case-only external
// rename to a non-canonical spelling (e.g. WEB01 -> web01) is observable.
// A genuinely different name is not case-only drift (ModifyPlan's live
// guard plans the corrective rename for those), and empty/null spellings
// prove nothing.
func hostnameCaseOnlyDrift(priorName, livePending string) bool {
	if priorName == "" || livePending == "" || priorName == livePending {
		return false
	}
	if !strings.EqualFold(priorName, livePending) {
		return false
	}
	return livePending != strings.ToUpper(livePending)
}

// maybeWarnRebootPending emits a TPF warning when the host needs a reboot to
// activate the rename. The resource never reboots on its own (EC-9).
func maybeWarnRebootPending(diags *diag.Diagnostics, m, _ windowsHostnameModel) {
	if !m.RebootPending.ValueBool() {
		return
	}
	diags.AddWarning(
		"Reboot pending to activate hostname change",
		fmt.Sprintf(
			"The active computer name is %q but the pending name (effective on next reboot) is %q. "+
				"Reboot the target host to complete the rename. The windows_hostname resource never reboots automatically (EC-9).",
			m.CurrentName.ValueString(), m.PendingName.ValueString()),
	)
}

// addHostnameDiag converts a *winclient.HostnameError into a TPF diagnostic.
func addHostnameDiag(diags *diag.Diagnostics, summary string, err error) {
	var he *winclient.HostnameError
	if errors.As(err, &he) {
		detail := he.Message
		if len(he.Context) > 0 {
			detail += "\n\nContext:"
			for k, v := range he.Context {
				detail += fmt.Sprintf("\n  %s = %s", k, v)
			}
		}
		if he.Cause != nil {
			detail += "\n\nCause: " + he.Cause.Error()
		}
		if he.Kind != "" {
			detail += fmt.Sprintf("\n\nKind: %s", he.Kind)
		}
		diags.AddError(summary, detail)
		return
	}
	diags.AddError(summary, err.Error())
}
