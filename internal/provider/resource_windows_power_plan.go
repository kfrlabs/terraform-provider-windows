// Package provider: windows_power_plan resource implementation.
//
// This file contains the TPF schema, model, custom validators and full
// CRUD + ImportState handlers for the windows_power_plan resource. All SSH
// interaction is delegated to winclient.PowerPlanClient
// (internal/winclient).
//
// The active power plan is a singleton: the host always has exactly one,
// so Create and Update share one idempotent Apply operation (resolve the
// plan to a GUID, write the configured AC/DC values with powercfg
// /setacvalueindex|/setdcvalueindex, activate with powercfg /setactive,
// verify by re-reading), Read refreshes from the live host and never
// removes the resource from state, and Delete makes no remote change
// unless restore_on_destroy re-applies the pre-existing values captured
// into private state at Create (or import) time.
//
// Spec alignment: windows_power_plan spec (issue #288).
// Framework:       terraform-plugin-framework v1.13.0.
package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ resource.Resource                     = (*windowsPowerPlanResource)(nil)
	_ resource.ResourceWithConfigure        = (*windowsPowerPlanResource)(nil)
	_ resource.ResourceWithImportState      = (*windowsPowerPlanResource)(nil)
	_ resource.ResourceWithModifyPlan       = (*windowsPowerPlanResource)(nil)
	_ resource.ResourceWithConfigValidators = (*windowsPowerPlanResource)(nil)
)

// NewWindowsPowerPlanResource is the constructor registered in provider.go.
func NewWindowsPowerPlanResource() resource.Resource { return &windowsPowerPlanResource{} }

// windowsPowerPlanResource is the TPF resource type for windows_power_plan.
type windowsPowerPlanResource struct {
	pp winclient.WindowsPowerPlanClient
}

// powerPlanDefaultTimeout is the fallback per-operation timeout when the
// user does not provide a `timeouts {}` block. Power plan reads and writes
// are normally fast, but a stalled PowerShell/SSH session must never block
// Terraform forever: every CRUD handler bounds its work with this default.
const powerPlanDefaultTimeout = 5 * time.Minute

// powerPlanPrivateKey is the private-state key holding the JSON-encoded
// pre-existing power plan state captured at Create (or import) time, plus
// the GUID of a plan duplicated via create_if_missing. Delete with
// restore_on_destroy re-applies the pre-existing values; the owned
// duplicated plan is deleted whenever it is inactive.
const powerPlanPrivateKey = "original_state"

// windowsPowerPlanSettingModel is one element of the settings list. Field
// tags match the nested attribute names declared in the schema below.
type windowsPowerPlanSettingModel struct {
	Subgroup types.String `tfsdk:"subgroup"`
	Setting  types.String `tfsdk:"setting"`
	ACValue  types.Int64  `tfsdk:"ac_value"`
	DCValue  types.Int64  `tfsdk:"dc_value"`
}

// windowsPowerPlanModel is the Terraform state/plan model for the
// windows_power_plan resource. Field tags match the snake_case attribute
// names declared in the schema below.
//
// ID is anchored on MachineID (HKLM MachineGuid): it survives plan
// changes and is refreshed from the live host on every Read.
type windowsPowerPlanModel struct {
	ID                      types.String   `tfsdk:"id"`
	Plan                    types.String   `tfsdk:"plan"`
	Settings                types.List     `tfsdk:"settings"`
	CreateIfMissing         types.Bool     `tfsdk:"create_if_missing"`
	RestoreOnDestroy        types.Bool     `tfsdk:"restore_on_destroy"`
	RestoreSnapshotCaptured types.Bool     `tfsdk:"restore_snapshot_captured"`
	PlanGUID                types.String   `tfsdk:"plan_guid"`
	PlanName                types.String   `tfsdk:"plan_name"`
	Timeouts                timeouts.Value `tfsdk:"timeouts"`
}

// powerPlanSettingElementAttrTypes returns the attribute types of one
// settings list element.
func powerPlanSettingElementAttrTypes() map[string]attr.Type {
	return map[string]attr.Type{
		"subgroup": types.StringType,
		"setting":  types.StringType,
		"ac_value": types.Int64Type,
		"dc_value": types.Int64Type,
	}
}

// powerPlanSettingElementObjectType returns the object type of one
// settings list element.
func powerPlanSettingElementObjectType() attr.Type {
	return types.ObjectType{AttrTypes: powerPlanSettingElementAttrTypes()}
}

// powerPlanReferenceValidator accepts a plan GUID (any case) or one of the
// known aliases (balanced, high_performance, power_saver,
// ultimate_performance, case-insensitive). Plan names are never accepted:
// ElementName is localised.
type powerPlanReferenceValidator struct{}

// Description returns a human-readable description for plan output.
func (powerPlanReferenceValidator) Description(_ context.Context) string {
	return "must be a power plan GUID or alias (balanced, high_performance, power_saver, ultimate_performance)"
}

// MarkdownDescription returns the Markdown variant of Description.
func (v powerPlanReferenceValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// ValidateString rejects values that are neither a GUID nor a known alias.
// Null and unknown values are skipped.
func (powerPlanReferenceValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if _, err := winclient.ResolvePowerPlanReference(req.ConfigValue.ValueString()); err != nil {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid power plan",
			fmt.Sprintf("plan %q is not a GUID or known alias: must be a GUID or one of balanced, high_performance, power_saver, ultimate_performance (plan names are localised and never accepted).",
				req.ConfigValue.ValueString()),
		)
	}
}

// Metadata sets the resource type name ("windows_power_plan").
func (r *windowsPowerPlanResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_power_plan"
}

// Schema returns the complete TPF schema.
func (r *windowsPowerPlanResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = windowsPowerPlanSchemaDefinition(ctx)
}

// windowsPowerPlanSchemaDefinition returns the resource schema. Extracted
// into a function so it can be unit-tested independently of the resource
// type.
func windowsPowerPlanSchemaDefinition(ctx context.Context) schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Manages the active power plan of a remote Windows machine over SSH/PowerShell.\n\n" +
			"The active plan is a **singleton**: the host always has exactly one, so creating this resource never " +
			"provisions anything new — it only writes the configured AC/DC setting values in place " +
			"(`powercfg /setacvalueindex` / `/setdcvalueindex`) and activates the plan (`powercfg /setactive`), and deleting it makes no remote change unless " +
			"`restore_on_destroy` is set.\n\n" +
			"`plan` takes a GUID or an alias (`balanced`, `high_performance`, `power_saver`, `ultimate_performance`), resolved to the " +
			"canonical GUID at apply time; the configured spelling is preserved in state. Plan names are never accepted: `ElementName` is localised. When the desired plan is absent from the host " +
			"(e.g. `ultimate_performance`), `create_if_missing` duplicates the well-known template (`powercfg /duplicatescheme`); custom plan GUIDs have no template " +
			"source and still fail with `plan_not_found`. Otherwise a missing plan is an error. " +
			"Only the listed `settings` are managed. Identity is GUID-only everywhere: `powercfg /query` text is never parsed.\n\n" +
			"**Destroy is a no-op by default:** a Windows machine cannot exist without an active plan; `terraform destroy` only removes " +
			"the resource from state unless `restore_on_destroy` re-applies the pre-existing plan and values. A plan duplicated by " +
			"`create_if_missing` is deleted on destroy whenever it is inactive (`powercfg /delete`).\n\n" +
			"**Twin naming (#760):** `plan_name` and `plan_guid` carry the same names on the twin `windows_power_plan` data source, so no alias attribute is needed here. The data source's nested `plans` elements (`guid`, `name`, `is_active`) are element-scoped inventory keys with no resource counterpart.\n\n" +
			"Import format: any non-empty ID (its value is ignored; the live active plan is adopted, e.g. `current`).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				Description:         "Terraform resource ID. Equal to the host MachineGuid (HKLM Cryptography MachineGuid), the preferred singleton identity (ADR-0017). Stable across power plan changes; a different MachineGuid means a different host.",
				MarkdownDescription: "Terraform resource ID. Equal to the host `MachineGuid` (`HKLM:\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid`), the preferred singleton identity (ADR-0017). Stable across power plan changes; a different `MachineGuid` means a different host.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"plan": schema.StringAttribute{
				Required:            true,
				Description:         "Desired active power plan: a GUID or an alias (balanced, high_performance, power_saver, ultimate_performance). Resolved to the canonical GUID at apply time; the configured spelling is preserved in state. Plan names are localised and never accepted.",
				MarkdownDescription: "Desired active power plan: a GUID or an alias (`balanced`, `high_performance`, `power_saver`, `ultimate_performance`). Resolved to the canonical GUID at apply time; the configured spelling is preserved in state. Plan names are localised and never accepted.",
				Validators: []validator.String{
					powerPlanReferenceValidator{},
				},
			},
			"settings": schema.ListNestedAttribute{
				Optional:            true,
				Computed:            true,
				Description:         "Power setting overrides applied to the selected plan, in order. Only listed settings are managed; every other setting is left untouched.",
				MarkdownDescription: "Power setting overrides applied to the selected plan, in order. Only listed settings are managed; every other setting is left untouched.",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"subgroup": schema.StringAttribute{
							Required:            true,
							Description:         "Setting subgroup: a GUID or powercfg alias (SUB_SLEEP, SUB_DISK, SUB_PROCESSOR, SUB_VIDEO, SUB_BUTTONS, ...). Resolved on the host via powercfg /aliases.",
							MarkdownDescription: "Setting subgroup: a GUID or `powercfg` alias (`SUB_SLEEP`, `SUB_DISK`, `SUB_PROCESSOR`, `SUB_VIDEO`, `SUB_BUTTONS`, ...). Resolved on the host via `powercfg /aliases`.",
						},
						"setting": schema.StringAttribute{
							Required:            true,
							Description:         "Setting: a GUID or powercfg alias (STANDBYIDLE, HIBERNATEIDLE, DISKIDLE, VIDEOIDLE, PROCTHROTTLEMIN, ...). Resolved on the host via powercfg /aliases.",
							MarkdownDescription: "Setting: a GUID or `powercfg` alias (`STANDBYIDLE`, `HIBERNATEIDLE`, `DISKIDLE`, `VIDEOIDLE`, `PROCTHROTTLEMIN`, ...). Resolved on the host via `powercfg /aliases`.",
						},
						"ac_value": schema.Int64Attribute{
							Optional:            true,
							Computed:            true,
							Description:         "Setting value when on AC power (setting index, >= 0). At least one of ac_value or dc_value is required per setting. DC values are stored even on hosts without a battery.",
							MarkdownDescription: "Setting value when on AC power (setting index, `>= 0`). At least one of `ac_value` or `dc_value` is required per setting. DC values are stored even on hosts without a battery.",
							Validators: []validator.Int64{
								int64validator.AtLeast(0),
							},
						},
						"dc_value": schema.Int64Attribute{
							Optional:            true,
							Computed:            true,
							Description:         "Setting value when on DC (battery) power (setting index, >= 0). At least one of ac_value or dc_value is required per setting. Stored even on hosts without a battery.",
							MarkdownDescription: "Setting value when on DC (battery) power (setting index, `>= 0`). At least one of `ac_value` or `dc_value` is required per setting. Stored even on hosts without a battery.",
							Validators: []validator.Int64{
								int64validator.AtLeast(0),
							},
						},
					},
				},
			},
			"create_if_missing": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
				Description:         "When true, duplicate the plan template on the host (powercfg /duplicatescheme) when the desired plan is absent. Only well-known template GUIDs (balanced, high_performance, power_saver, ultimate_performance aliases) can be duplicated; arbitrary custom plan GUIDs have no template source and still fail with plan_not_found. Defaults to false: a missing plan is an error. The duplicated plan is deleted on destroy whenever it is inactive. If applying settings or activating the plan fails after duplication (a failure reported by the apply script), the duplicated plan is deleted again (restoring the previously active plan first when it was already activated), and the provider makes a further best-effort attempt to delete it when inactive. If that cleanup also fails, the error reports duplicated_plan_guid: on an update the GUID is recorded in private state so destroy can delete it when inactive, unless a previously recorded duplicated plan still exists and could not be confirmed gone — then that earlier GUID stays recorded instead and the new GUID is only in the error. On a first create there is no state for it to persist in, so remove it manually with powercfg /delete <guid> once it is inactive; on an update where a prior duplicated plan survives, remove the new GUID manually the same way. A transport timeout or cancellation mid-script cannot be cleaned up by the script; check powercfg /list afterwards and delete any orphaned duplicate manually.",
				MarkdownDescription: "When `true`, duplicate the plan template on the host (`powercfg /duplicatescheme`) when the desired plan is absent. Only well-known template GUIDs (`balanced`, `high_performance`, `power_saver`, `ultimate_performance` aliases) can be duplicated; arbitrary custom plan GUIDs have no template source and still fail with `plan_not_found`. Defaults to `false`: a missing plan is an error. The duplicated plan is deleted on destroy whenever it is inactive. If applying settings or activating the plan fails after duplication (a failure reported by the apply script), the duplicated plan is deleted again (restoring the previously active plan first when it was already activated), and the provider makes a further best-effort attempt to delete it when inactive. If that cleanup also fails, the error reports `duplicated_plan_guid`: on an update the GUID is recorded in private state so destroy can delete it when inactive, unless a previously recorded duplicated plan still exists and could not be confirmed gone — then that earlier GUID stays recorded instead and the new GUID is only in the error. On a first create there is no state for it to persist in, so remove it manually with `powercfg /delete <guid>` once it is inactive; on an update where a prior duplicated plan survives, remove the new GUID manually the same way. A transport timeout or cancellation mid-script cannot be cleaned up by the script; check `powercfg /list` afterwards and delete any orphaned duplicate manually.",
			},
			"restore_snapshot_captured": schema.BoolAttribute{
				Computed:            true,
				Description:         "Whether a usable restore snapshot is currently captured. True only when `restore_on_destroy` is true and a usable snapshot is present, so destroy will restore the captured values; false otherwise. If `restore_on_destroy` is true but no usable snapshot exists, the next apply re-baselines the snapshot from the current values.",
				MarkdownDescription: "Whether a usable restore snapshot is currently captured. `true` only when `restore_on_destroy` is `true` and a usable snapshot is present, so destroy will restore the captured values; `false` otherwise. If `restore_on_destroy` is `true` but no usable snapshot exists, the next apply re-baselines the snapshot from the current values.",
			},

			"restore_on_destroy": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
				Description:         "When true, destroy re-activates the plan that was active at creation (or import) time and restores the captured setting values. Defaults to false: destroy makes no remote change. Enabling it after creation snapshots the current live power plan at that update (not the original pre-Terraform state). The restore snapshot is dropped whenever an update runs with restore_on_destroy=false (including an import-time snapshot on the first such update); a later enablement captures the then-live power plan. If the provider is upgraded while restore_on_destroy is already true and no snapshot exists, the next apply captures the current values as a re-baseline (pre-Terraform values cannot be recovered); on older provider versions toggling restore_on_destroy false to true forces the same capture.",
				MarkdownDescription: "When `true`, destroy re-activates the plan that was active at creation (or import) time and restores the captured setting values. Defaults to `false`: destroy makes no remote change. Enabling it after creation snapshots the current live power plan at that update (not the original pre-Terraform state). The restore snapshot is dropped whenever an update runs with `restore_on_destroy=false` (including an import-time snapshot on the first such update); a later enablement captures the then-live power plan. If the provider is upgraded while restore_on_destroy is already true and no snapshot exists, the next apply captures the current values as a re-baseline (pre-Terraform values cannot be recovered); on older provider versions toggling restore_on_destroy false to true forces the same capture.",
			},
			"plan_guid": schema.StringAttribute{
				Computed:            true,
				Description:         "Resolved GUID of the active power plan as observed on the host.",
				MarkdownDescription: "Resolved GUID of the active power plan as observed on the host.",
			},
			"plan_name": schema.StringAttribute{
				Computed:            true,
				Description:         "Localised display name (ElementName) of the active power plan as observed on the host. Informational only: never used for identity or drift.",
				MarkdownDescription: "Localised display name (`ElementName`) of the active power plan as observed on the host. Informational only: never used for identity or drift.",
			},

			// Per-operation timeouts (terraform-plugin-framework-timeouts).
			// Create/Read/Update/Delete each default to
			// powerPlanDefaultTimeout so a stalled PowerShell/SSH session
			// surfaces a timeout diagnostic instead of blocking Terraform
			// indefinitely.
			"timeouts": timeoutsAttribute(ctx, powerPlanTimeoutsOpts),
		},
	}
}

// ---------------------------------------------------------------------------
// ConfigValidators
// ---------------------------------------------------------------------------

// ConfigValidators returns the resource-level cross-field validator:
// every settings element needs at least one of ac_value / dc_value.
func (r *windowsPowerPlanResource) ConfigValidators(_ context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{
		windowsPowerPlanConfigValidator{},
	}
}

// windowsPowerPlanConfigValidator enforces the per-setting ac/dc matrix at
// plan time (at least one value required, both optional individually so a
// single-source override is possible).
type windowsPowerPlanConfigValidator struct{}

func (v windowsPowerPlanConfigValidator) Description(_ context.Context) string {
	return "Requires at least one of ac_value or dc_value per power setting."
}

func (v windowsPowerPlanConfigValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v windowsPowerPlanConfigValidator) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var settings types.List
	diags := req.Config.GetAttribute(ctx, path.Root("settings"), &settings)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	if settings.IsNull() || settings.IsUnknown() {
		return
	}
	var elems []windowsPowerPlanSettingModel
	diags = settings.ElementsAs(ctx, &elems, false)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	for i, e := range elems {
		if e.ACValue.IsUnknown() || e.DCValue.IsUnknown() {
			continue
		}
		if e.ACValue.IsNull() && e.DCValue.IsNull() {
			resp.Diagnostics.AddAttributeError(
				path.Root("settings").AtListIndex(i),
				"Missing power setting value",
				"Each power setting requires at least one of ac_value or dc_value.",
			)
		}
	}
}

// ModifyPlan (#658) plans restore_snapshot_captured deterministically: a known
// true flag with a usable private snapshot plans true, a true flag without one
// warns and plans unknown (forcing the one-time re-baselining Update), and a
// false flag plans false. Null plan/state (create/destroy) is a no-op. An
// owned-only stub snapshot (no PlanGUID) is not usable.
func (r *windowsPowerPlanResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || req.State.Raw.IsNull() {
		return // create / destroy
	}
	flag, decided := plannedRestoreOnDestroyFlag(ctx, req.Config, req.Plan)
	if !decided {
		return
	}
	usable := false
	if req.Private != nil {
		snap, ok := getPowerPlanSnapshot(ctx, req.Private.GetKey)
		usable = ok && snap != nil && snap.PlanGUID != ""
	}
	applyRestoreSnapshotPlanValue(ctx, resp, flag, usable)
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

// Configure stores the provider-level SSH client and creates a
// PowerPlanClient for this resource instance.
func (r *windowsPowerPlanResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.pp = winclient.NewPowerPlanClient(c)
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

// Create activates the desired power plan in place (idempotent when
// already active with the same values) and saves the full state. When
// restore_on_destroy is set, the pre-existing values are captured into
// private state first so Delete can re-apply them. A plan duplicated via
// create_if_missing is recorded in private state so Delete can remove it
// when inactive. On an Apply error no partial state is set; a duplicated
// plan the script cleanup could not remove is deleted best-effort from Go
// (see cleanupPowerPlanDuplicatedGUIDFromError).
func (r *windowsPowerPlanResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan windowsPowerPlanModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	createTimeout, diags := plan.Timeouts.Create(ctx, powerPlanDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()

	usableAfter := false
	if plan.RestoreOnDestroy.ValueBool() {
		pre, err := r.pp.Read(ctx, powerPlanKeysFromModel(ctx, &resp.Diagnostics, plan))
		if err != nil {
			addPowerPlanDiag(&resp.Diagnostics, "Error reading pre-existing Windows power plan state", err)
			return
		}
		if resp.Diagnostics.HasError() {
			return
		}
		snap := &winclient.PowerPlanSnapshot{
			PlanGUID: pre.PlanGUID,
			Settings: pre.Settings,
		}
		// The managed (target) plan may differ from the active plan
		// (e.g. origin HP, target Balanced): Read above only observes
		// the active plan, so merge the target plan pre-values as well
		// — otherwise Restore never touches the managed plan and the
		// applied values stay orphaned after destroy (F03).
		capturePowerPlanTargetSnapshot(ctx, r.pp, &resp.Diagnostics, plan, pre, snap)
		if resp.Diagnostics.HasError() {
			return
		}
		if err := setPowerPlanSnapshot(ctx, resp.Private.SetKey, snap); err != nil {
			addPowerPlanDiag(&resp.Diagnostics, "Error capturing pre-existing Windows power plan state", err)
			return
		}
		if err := setRestoreSnapshotMeta(ctx, resp.Private.SetKey, restoreOriginCreate); err != nil {
			addPowerPlanDiag(&resp.Diagnostics, "Error capturing pre-existing Windows power plan state", err)
			return
		}
		usableAfter = true
	}

	in, diags := powerPlanModelToInput(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	tflog.Debug(ctx, "Creating Windows power plan (activating in place)", map[string]any{
		"plan": in.Plan,
	})

	state, err := r.pp.Apply(ctx, in)
	if err != nil {
		// Best-effort Go-side deletion of a just-duplicated plan the
		// script-side cleanup could not remove. Private state cannot
		// backstop a first Create: with no prior state there is no
		// state for Terraform Core to persist private data alongside
		// (the Create response state is null on error), so the error
		// diagnostic carrying duplicated_plan_guid is the residual
		// manual-cleanup record. Never set partial state on error.
		cleanupPowerPlanDuplicatedGUIDFromError(ctx, r.pp, err)
		addPowerPlanDiag(&resp.Diagnostics, "Error creating Windows power plan", err)
		return
	}

	// Remember a duplicated plan so Delete can remove it when inactive,
	// even when restore_on_destroy is false.
	if state.DuplicatedPlanGUID != "" {
		if err := updatePowerPlanOwnedPlan(ctx, r.pp, resp.Private.GetKey, resp.Private.SetKey, state.DuplicatedPlanGUID); err != nil {
			addPowerPlanDiag(&resp.Diagnostics, "Error recording duplicated Windows power plan", err)
			return
		}
	}

	// F04: a just-duplicated plan is active under its fresh GUID while
	// the configured spelling resolves to the template GUID; pass the
	// duplicated GUID so the projection preserves the spelling instead
	// of writing the fresh GUID into the Required-only plan attribute.
	m, diags := powerPlanStateToModelWithOwnedPlan(state, plan, state.DuplicatedPlanGUID)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	m.RestoreSnapshotCaptured = restoreSnapshotCapturedValue(plan.RestoreOnDestroy, usableAfter)
	resp.Diagnostics.Append(resp.State.Set(ctx, m)...)
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

// Read refreshes Terraform state from the live active power plan. The plan
// always exists, so a read failure surfaces an error diagnostic instead
// of silently removing the resource from state. Drift (another plan
// active, or out-of-band value changes) surfaces through the observed
// plan / plan_guid / settings values.
func (r *windowsPowerPlanResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state windowsPowerPlanModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := state.Timeouts.Read(ctx, powerPlanDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	tflog.Debug(ctx, "Reading Windows power plan", map[string]any{
		"plan": state.Plan.ValueString(),
	})

	live, err := r.pp.Read(ctx, powerPlanKeysFromModel(ctx, &resp.Diagnostics, state))
	if err != nil {
		addPowerPlanDiag(&resp.Diagnostics, "Error reading Windows power plan", err)
		return
	}
	if resp.Diagnostics.HasError() {
		return
	}

	// F04 Read companion: when the active plan is the recorded owned
	// duplicate, its GUID differs from the template GUID the state plan
	// spelling resolves to; pass the recorded GUID so the projection
	// keeps the spelling (idempotent refresh, no perpetual diff).
	ownedPlanGUID := ""
	var snap *winclient.PowerPlanSnapshot
	snapOK := false
	if req.Private != nil {
		snap, snapOK = getPowerPlanSnapshot(ctx, req.Private.GetKey)
		if snapOK && snap != nil {
			ownedPlanGUID = snap.OwnedPlanGUID
		}
	}
	m, diags := powerPlanStateToModelWithOwnedPlan(live, state, ownedPlanGUID)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	usable := false
	if state.RestoreOnDestroy.ValueBool() && req.Private != nil {
		usable = snapOK && snap != nil && snap.PlanGUID != ""
	}
	m.RestoreSnapshotCaptured = restoreSnapshotCapturedValue(state.RestoreOnDestroy, usable)
	if restoreSnapshotMissing(state.RestoreOnDestroy, usable) {
		addRestoreSnapshotMissingWarning(&resp.Diagnostics)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, m)...)
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

// Update applies in-place power plan changes. Like Create it funnels into
// Apply. An existing restore snapshot is preserved and extended with
// pre-Update values for newly added keys (restore always returns to the
// pre-existing values, not to the previous plan); but when the plan
// enables restore_on_destroy and no usable snapshot exists yet (the flag
// was flipped false -> true after Create), the live pre-update plan and
// target-plan values are captured before Apply so a later destroy can
// still restore. With restore_on_destroy false the restore snapshot is
// dropped; only a recorded owned (duplicated) plan GUID is carried
// forward so destroy-time duplicate cleanup keeps working.
func (r *windowsPowerPlanResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan windowsPowerPlanModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var prior windowsPowerPlanModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}

	updateTimeout, diags := plan.Timeouts.Update(ctx, powerPlanDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	// Restore snapshot maintenance, before any host change:
	//   - flag true with an existing snapshot plan: extend it with
	//     pre-Update values for setting keys it does not yet cover
	//     (e.g. settings added after Create). Best-effort merge: a
	//     failed pre-read warns and the Update proceeds.
	//   - flag true without a usable snapshot (nil, or an owned-only
	//     record with no PlanGUID): capture the live pre-update plan
	//     plus target-plan values Create-style. A capture failure
	//     aborts before Apply. A previously recorded owned-plan GUID
	//     is preserved in the captured snapshot.
	//   - flag false: the restore snapshot (PlanGUID/Settings) is
	//     dropped, not carried into the response. The owned-plan GUID
	//     shares the same private-state record, so it alone is carried
	//     forward for the owned-plan bookkeeping below (which reads
	//     the response store) and destroy-time duplicate cleanup.
	priorSnap, priorOK := getPowerPlanSnapshot(ctx, req.Private.GetKey)
	usableBefore := priorOK && priorSnap != nil && priorSnap.PlanGUID != ""
	usableAfter := false
	if plan.RestoreOnDestroy.ValueBool() {
		if usableBefore {
			extendPowerPlanSnapshot(ctx, r.pp, req.Private.GetKey, resp.Private.SetKey, &resp.Diagnostics, plan)
			// Provenance stays with the original capture: carry any
			// existing meta forward verbatim, never re-stamp it on
			// an extend-only update. Legacy snapshots without meta
			// stay unknown.
			if err := carryRestoreSnapshotMeta(ctx, req.Private.GetKey, resp.Private.SetKey); err != nil {
				addPowerPlanDiag(&resp.Diagnostics, "Error carrying forward pre-existing Windows power plan state", err)
				return
			}
			usableAfter = true
		} else {
			pre, err := r.pp.Read(ctx, powerPlanKeysFromModel(ctx, &resp.Diagnostics, plan))
			if err != nil {
				addPowerPlanDiag(&resp.Diagnostics, "Error reading pre-existing Windows power plan state", err)
				return
			}
			if resp.Diagnostics.HasError() {
				return
			}
			snap := &winclient.PowerPlanSnapshot{
				PlanGUID: pre.PlanGUID,
				Settings: pre.Settings,
			}
			if priorOK && priorSnap != nil {
				snap.OwnedPlanGUID = priorSnap.OwnedPlanGUID
			}
			capturePowerPlanTargetSnapshot(ctx, r.pp, &resp.Diagnostics, plan, pre, snap)
			if resp.Diagnostics.HasError() {
				return
			}
			if err := setPowerPlanSnapshot(ctx, resp.Private.SetKey, snap); err != nil {
				addPowerPlanDiag(&resp.Diagnostics, "Error capturing pre-existing Windows power plan state", err)
				return
			}
			origin := restoreSnapshotCaptureOrigin(prior.RestoreOnDestroy, usableBefore)
			if err := setRestoreSnapshotMeta(ctx, resp.Private.SetKey, origin); err != nil {
				addPowerPlanDiag(&resp.Diagnostics, "Error capturing pre-existing Windows power plan state", err)
				return
			}
			if origin == restoreOriginRebaseline {
				addRestoreSnapshotRebaselineWarning(&resp.Diagnostics)
			}
			usableAfter = true
		}
	} else if priorOK && priorSnap != nil && priorSnap.OwnedPlanGUID != "" {
		if err := setPowerPlanSnapshot(ctx, resp.Private.SetKey, &winclient.PowerPlanSnapshot{OwnedPlanGUID: priorSnap.OwnedPlanGUID}); err != nil {
			addPowerPlanDiag(&resp.Diagnostics, "Error carrying forward duplicated Windows power plan", err)
			return
		}
	}

	in, diags := powerPlanModelToInput(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	tflog.Debug(ctx, "Updating Windows power plan", map[string]any{
		"plan": in.Plan,
	})

	live, err := r.pp.Apply(ctx, in)
	if err != nil {
		// Unlike Create, an Update has prior state, so private data
		// written to the response persists alongside it: the helper
		// first makes a best-effort Go-side deletion attempt and then
		// records a surviving duplicated GUID (subject to the prior
		// owned-plan survival rule) for destroy-time cleanup.
		recordPowerPlanDuplicatedGUIDFromError(ctx, r.pp, resp.Private.GetKey, resp.Private.SetKey, err)
		addPowerPlanDiag(&resp.Diagnostics, "Error updating Windows power plan", err)
		return
	}

	if live.DuplicatedPlanGUID != "" {
		if err := updatePowerPlanOwnedPlan(ctx, r.pp, resp.Private.GetKey, resp.Private.SetKey, live.DuplicatedPlanGUID); err != nil {
			addPowerPlanDiag(&resp.Diagnostics, "Error recording duplicated Windows power plan", err)
			return
		}
	}

	// F04: prefer a plan duplicated by this Apply; otherwise fall back
	// to the previously recorded owned duplicate.
	ownedPlanGUID := live.DuplicatedPlanGUID
	if ownedPlanGUID == "" && priorOK && priorSnap != nil {
		ownedPlanGUID = priorSnap.OwnedPlanGUID
	}
	m, diags := powerPlanStateToModelWithOwnedPlan(live, plan, ownedPlanGUID)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	m.RestoreSnapshotCaptured = restoreSnapshotCapturedValue(plan.RestoreOnDestroy, usableAfter)
	resp.Diagnostics.Append(resp.State.Set(ctx, m)...)
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

// Delete removes the resource from state. By default it makes no remote
// change (the host always has an active plan). With restore_on_destroy it
// re-activates the snapshot plan and values captured at Create (or
// import) time. A plan duplicated via create_if_missing is deleted
// whenever it is inactive; an active owned plan is left in place with a
// warning.
func (r *windowsPowerPlanResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state windowsPowerPlanModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	deleteTimeout, diags := state.Timeouts.Delete(ctx, powerPlanDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	tflog.Debug(ctx, "Deleting Windows power plan", map[string]any{
		"plan":               state.Plan.ValueString(),
		"restore_on_destroy": state.RestoreOnDestroy.ValueBool(),
	})

	snap, ok := getPowerPlanSnapshot(ctx, req.Private.GetKey)
	if state.RestoreOnDestroy.ValueBool() {
		if !ok || snap == nil || snap.PlanGUID == "" {
			resp.Diagnostics.AddWarning(
				"Power plan restore skipped: no snapshot",
				"restore_on_destroy is set, but the pre-existing snapshot of the power plan could not be read "+
					"(it may be corrupt, from an incompatible version, or was never captured). Leaving the host untouched.",
			)
		} else {
			if req.Private != nil {
				addRestoreSnapshotOriginWarning(&resp.Diagnostics, getRestoreSnapshotMeta(ctx, req.Private.GetKey))
			}
			if st, err := r.pp.Restore(ctx, *snap); err != nil {
				addPowerPlanDiag(&resp.Diagnostics, "Error restoring Windows power plan", err)
				// Continue to owned-plan cleanup below so a failed restore
				// does not leak a duplicated plan; both diagnostics are
				// collected.
			} else {
				// Values whose snapshot baseline was absent are removed
				// best-effort (powercfg offers no unset); every value that
				// survived removal is reported explicitly instead of failing.
				for _, w := range st.RestoreWarnings {
					resp.Diagnostics.AddWarning(
						"Power plan restore left a host value in place",
						w+" Leaving the host value in place and removing the resource from state.",
					)
				}
			}
		}
	}

	// Clean up a duplicated plan owned by this resource. It is only
	// ever deleted when inactive: deleting the active plan would fail
	// and would leave the host without an active plan. A missing owned
	// plan is success (idempotent).
	owned := ""
	if ok && snap != nil {
		owned = snap.OwnedPlanGUID
	}
	if owned == "" {
		return
	}
	live, err := r.pp.Read(ctx, nil)
	if err != nil {
		resp.Diagnostics.AddWarning(
			"Duplicated power plan cleanup skipped: read failed",
			fmt.Sprintf("Could not verify whether the duplicated plan (%s) is inactive before deleting it: %v. Leaving it in place and removing the resource from state.", owned, err),
		)
		return
	}
	if strings.EqualFold(live.PlanGUID, owned) {
		resp.Diagnostics.AddWarning(
			"Duplicated power plan left in place",
			fmt.Sprintf("The plan duplicated by create_if_missing (%s) is the active plan: it cannot be deleted while active. Leaving it in place.", owned),
		)
		return
	}
	if err := r.pp.DeletePlan(ctx, owned); err != nil {
		if winclient.IsPowerPlanError(err, winclient.PowerPlanErrorPlanNotFound) {
			return
		}
		addPowerPlanDiag(&resp.Diagnostics, "Error deleting duplicated Windows power plan", err)
	}
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

// ImportState adopts the live active power plan: any non-empty import ID
// is accepted and ignored (the plan is a singleton), the observed plan
// becomes the snapshot for a later restore_on_destroy. No settings are
// captured (there is no configuration to select keys from), so a restore
// after an import-only lifecycle re-activates the snapshot plan but does
// not restore setting values; declare settings and apply once to capture
// a full snapshot.
func (r *windowsPowerPlanResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if strings.TrimSpace(req.ID) == "" {
		resp.Diagnostics.AddError(
			"Invalid import ID",
			"Import requires a non-empty ID (its value is ignored; the live active power plan is adopted). For example: terraform import windows_power_plan.this current",
		)
		return
	}

	if r.pp == nil {
		resp.Diagnostics.AddError("Provider not configured",
			"ImportState needs a configured provider client. Configure the windows provider (or WINDOWS_* environment) and retry the import.")
		return
	}

	tflog.Debug(ctx, "Importing Windows power plan (singleton: live active plan is adopted)")

	// No prior state exists at import time, so a configured timeouts.read
	// cannot be honoured; bound the remote call with the resource default.
	ctx, cancel := context.WithTimeout(ctx, powerPlanDefaultTimeout)
	defer cancel()

	live, err := r.pp.Read(ctx, nil)
	if err != nil {
		addPowerPlanDiag(&resp.Diagnostics, "Error importing Windows power plan", err)
		return
	}

	if err := setPowerPlanSnapshot(ctx, resp.Private.SetKey, &winclient.PowerPlanSnapshot{
		PlanGUID: live.PlanGUID,
		Settings: live.Settings,
	}); err != nil {
		addPowerPlanDiag(&resp.Diagnostics, "Error capturing pre-existing Windows power plan state", err)
		return
	}
	if err := setRestoreSnapshotMeta(ctx, resp.Private.SetKey, restoreOriginImport); err != nil {
		addPowerPlanDiag(&resp.Diagnostics, "Error capturing pre-existing Windows power plan state", err)
		return
	}

	m, diags := powerPlanStateToModel(live, windowsPowerPlanModel{})
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Import starts from no prior state, so there are no user-configured
	// timeouts to preserve. The zero timeouts.Value carries no attribute
	// types and is rejected by the framework on State.Set — use a typed
	// null instead (the subsequent Read fills in the configured values).
	m.Timeouts = powerPlanNullTimeouts()
	m.CreateIfMissing = types.BoolValue(false)
	m.RestoreOnDestroy = types.BoolValue(false)
	m.RestoreSnapshotCaptured = types.BoolValue(false)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// ---------------------------------------------------------------------------
// Helper: modelToInput
// ---------------------------------------------------------------------------

// powerPlanKeysFromModel extracts the managed setting references from a
// model so Read can refresh exactly those values. Unknown settings lists
// (first plan with Optional+Computed) yield no keys; the post-apply Read
// fills the state.
func powerPlanKeysFromModel(ctx context.Context, diags *diag.Diagnostics, m windowsPowerPlanModel) []winclient.PowerPlanSettingKey {
	if m.Settings.IsNull() || m.Settings.IsUnknown() {
		return nil
	}
	var elems []windowsPowerPlanSettingModel
	ds := diag.Diagnostics{}
	ds.Append(m.Settings.ElementsAs(ctx, &elems, false)...)
	diags.Append(ds...)
	if ds.HasError() {
		return nil
	}
	keys := make([]winclient.PowerPlanSettingKey, 0, len(elems))
	for _, e := range elems {
		if e.Subgroup.IsNull() || e.Subgroup.IsUnknown() || e.Setting.IsNull() || e.Setting.IsUnknown() {
			continue
		}
		keys = append(keys, winclient.PowerPlanSettingKey{
			Subgroup: e.Subgroup.ValueString(),
			Setting:  e.Setting.ValueString(),
		})
	}
	return keys
}

// powerPlanModelToInput converts a Terraform plan to a PowerPlanInput
// delta: null or unknown attributes stay unmanaged and are never written.
// Unknowns arise on first plan for Optional+Computed attributes; the
// post-apply Read fills the state.
func powerPlanModelToInput(ctx context.Context, m windowsPowerPlanModel) (winclient.PowerPlanInput, diag.Diagnostics) {
	var diags diag.Diagnostics
	in := winclient.PowerPlanInput{
		Plan:            m.Plan.ValueString(),
		CreateIfMissing: m.CreateIfMissing.ValueBool(),
	}
	if m.Settings.IsNull() || m.Settings.IsUnknown() {
		return in, diags
	}
	var elems []windowsPowerPlanSettingModel
	diags.Append(m.Settings.ElementsAs(ctx, &elems, false)...)
	if diags.HasError() {
		return in, diags
	}
	for _, e := range elems {
		s := winclient.PowerPlanSettingInput{
			Subgroup: e.Subgroup.ValueString(),
			Setting:  e.Setting.ValueString(),
		}
		if !e.ACValue.IsNull() && !e.ACValue.IsUnknown() {
			v := e.ACValue.ValueInt64()
			s.ACValue = &v
		}
		if !e.DCValue.IsNull() && !e.DCValue.IsUnknown() {
			v := e.DCValue.ValueInt64()
			s.DCValue = &v
		}
		in.Settings = append(in.Settings, s)
	}
	return in, diags
}

// ---------------------------------------------------------------------------
// Helper: stateToModel
// ---------------------------------------------------------------------------

// powerPlanTimeoutsOpts declares which per-operation timeouts the resource
// exposes.
var powerPlanTimeoutsOpts = timeouts.Opts{
	Create: true,
	Read:   true,
	Update: true,
	Delete: true,
}

// powerPlanNullTimeouts returns a null timeouts value carrying the schema's
// attribute types. The zero timeouts.Value wraps an object with NO attribute
// types, which the framework rejects on State.Set — the failure mode on
// import, where there is no prior state to copy the value from.
func powerPlanNullTimeouts() timeouts.Value {
	attrTypes := map[string]attr.Type{}
	if powerPlanTimeoutsOpts.Create {
		attrTypes["create"] = types.StringType
	}
	if powerPlanTimeoutsOpts.Read {
		attrTypes["read"] = types.StringType
	}
	if powerPlanTimeoutsOpts.Update {
		attrTypes["update"] = types.StringType
	}
	if powerPlanTimeoutsOpts.Delete {
		attrTypes["delete"] = types.StringType
	}
	return timeouts.Value{Object: types.ObjectNull(attrTypes)}
}

// powerPlanSettingsToListValue projects observed settings onto a Terraform
// list value (empty list, never null, when no settings are managed), in
// the order returned by the client (input order on apply).
func powerPlanSettingsToListValue(settings []winclient.PowerPlanSettingState) (types.List, diag.Diagnostics) {
	var diags diag.Diagnostics
	elemType := powerPlanSettingElementObjectType()
	if len(settings) == 0 {
		lv, d := types.ListValue(elemType, []attr.Value{})
		diags.Append(d...)
		return lv, diags
	}
	vals := make([]attr.Value, 0, len(settings))
	for _, s := range settings {
		var ac, dc attr.Value = types.Int64Null(), types.Int64Null()
		if s.ACValue != nil {
			ac = types.Int64Value(*s.ACValue)
		}
		if s.DCValue != nil {
			dc = types.Int64Value(*s.DCValue)
		}
		obj, d := types.ObjectValue(powerPlanSettingElementAttrTypes(), map[string]attr.Value{
			"subgroup": types.StringValue(s.SubgroupGUID),
			"setting":  types.StringValue(s.SettingGUID),
			"ac_value": ac,
			"dc_value": dc,
		})
		diags.Append(d...)
		vals = append(vals, obj)
	}
	lv, d := types.ListValue(elemType, vals)
	diags.Append(d...)
	return lv, diags
}

// powerPlanStateToModel projects an observed PowerPlanState into a
// Terraform model without owned-duplicate knowledge (import path).
// powerPlanStateToModelWithOwnedPlan is the full projection used by
// Create/Update/Read. The plan_guid attribute always mirrors the
// observed active plan (canonical GUID) so an out-of-band switch
// surfaces as drift; plan keeps the configured spelling whenever it
// resolves to the observed GUID (case-insensitive) — or, on the owned
// duplicate path below, whenever the observed GUID is the recorded
// duplicated plan — and falls back to the observed GUID on genuine
// drift, mirroring the settings ref-preservation below.
// plan_name is informational. The input-only intent
// (create_if_missing, restore_on_destroy), the user-configured timeouts
// and the resource ID anchor are preserved from the prior plan/state
// across the projection (Set overwrites the full state object).
//
// Settings refs are preserved from the prior model when the counts match:
// the host always reports canonical GUIDs while configuration may use
// powercfg aliases (SUB_DISK, DISKIDLE, ...), so projecting observed GUIDs
// would plan a perpetual diff against configured aliases. Only the AC/DC
// values are taken from the observed state; when the counts differ (added
// or removed settings, or no prior refs such as import) the observed GUIDs
// are used.
func powerPlanStateToModel(state *winclient.PowerPlanState, prior windowsPowerPlanModel) (windowsPowerPlanModel, diag.Diagnostics) {
	return powerPlanStateToModelWithOwnedPlan(state, prior, "")
}

// powerPlanStateToModelWithOwnedPlan is powerPlanStateToModel with the
// GUID of the plan duplicated via create_if_missing (regress-F04):
// after a successful /duplicatescheme the observed GUID is fresh, so
// it never equals the template GUID the configured spelling resolves
// to. ownedPlanGUID is that fresh duplicate on the Create/Update
// success paths and the private-state recorded duplicate on Read;
// when it matches the observed GUID the configured spelling (alias or
// template GUID) is preserved in the Required-only plan attribute
// while plan_guid carries the observed duplicate GUID. The owned GUID
// is recorded without its template origin, so an owned match assumes
// the recorded duplicate belongs to the prior plan spelling — true
// for the flows that record it (the duplication ran for that
// spelling); a stale owned GUID surviving a later plan change is the
// residual ambiguity. Any other observed GUID keeps the existing
// drift behaviour (the observed GUID surfaces in plan).
func powerPlanStateToModelWithOwnedPlan(state *winclient.PowerPlanState, prior windowsPowerPlanModel, ownedPlanGUID string) (windowsPowerPlanModel, diag.Diagnostics) {
	var diags diag.Diagnostics
	settings := state.Settings
	if len(settings) > 0 {
		if elems, ok := powerPlanPriorSettingRefs(prior); ok && len(elems) == len(settings) {
			merged := make([]winclient.PowerPlanSettingState, 0, len(settings))
			for i, s := range settings {
				merged = append(merged, winclient.PowerPlanSettingState{
					SubgroupGUID: elems[i].Subgroup,
					SettingGUID:  elems[i].Setting,
					ACValue:      s.ACValue,
					DCValue:      s.DCValue,
				})
			}
			settings = merged
		}
	}
	settingsList, d := powerPlanSettingsToListValue(settings)
	diags.Append(d...)
	if diags.HasError() {
		return windowsPowerPlanModel{}, diags
	}
	id := types.StringValue(state.MachineID)
	if state.MachineID == "" {
		// The host must always report a MachineGuid. If it ever goes
		// missing mid-life, keep the anchored ID rather than writing an
		// empty one Terraform forbids. With no prior ID (Create with an
		// unreadable MachineGuid) fail closed: never synthesize a
		// placeholder ID.
		if !prior.ID.IsNull() && !prior.ID.IsUnknown() && prior.ID.ValueString() != "" {
			id = prior.ID
		} else {
			diags.AddError(
				"Host MachineGuid is missing",
				"The host did not report a MachineGuid (HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid), so the stable singleton ID cannot be determined. Verify the host is reachable and the MachineGuid value is readable, then retry.",
			)
			return windowsPowerPlanModel{}, diags
		}
	}
	create := prior.CreateIfMissing
	if create.IsNull() || create.IsUnknown() {
		create = types.BoolValue(false)
	}
	restore := prior.RestoreOnDestroy
	if restore.IsNull() || restore.IsUnknown() {
		restore = types.BoolValue(false)
	}
	captured := prior.RestoreSnapshotCaptured
	if captured.IsNull() || captured.IsUnknown() {
		captured = types.BoolValue(false)
	}
	// Preserve the configured plan spelling (alias or GUID casing) when
	// it resolves to the observed active plan, or when the observed
	// plan is the recorded owned duplicate (fresh GUID from
	// /duplicatescheme, which never equals the resolved template);
	// genuine drift (another plan active, or no usable prior ref such
	// as import) surfaces the observed GUID.
	planRef := state.PlanGUID
	if !prior.Plan.IsNull() && !prior.Plan.IsUnknown() {
		if guid, err := winclient.ResolvePowerPlanReference(prior.Plan.ValueString()); err == nil {
			owned := strings.TrimSpace(ownedPlanGUID)
			if strings.EqualFold(guid, state.PlanGUID) || (owned != "" && strings.EqualFold(owned, state.PlanGUID)) {
				planRef = prior.Plan.ValueString()
			}
		}
	}
	return windowsPowerPlanModel{
		ID:                      id,
		Plan:                    types.StringValue(planRef),
		Settings:                settingsList,
		CreateIfMissing:         create,
		RestoreOnDestroy:        restore,
		RestoreSnapshotCaptured: captured,
		PlanGUID:                types.StringValue(state.PlanGUID),
		PlanName:                types.StringValue(state.PlanName),
		Timeouts:                prior.Timeouts,
	}, diags
}

// powerPlanPriorSettingRefs extracts the configured subgroup/setting refs
// from a prior model. It reports false when there is nothing to preserve
// (null, unknown, or undecodable settings), in which case the caller falls
// back to the observed canonical GUIDs.
func powerPlanPriorSettingRefs(prior windowsPowerPlanModel) ([]powerPlanSettingRef, bool) {
	if prior.Settings.IsNull() || prior.Settings.IsUnknown() {
		return nil, false
	}
	ctx := context.Background()
	var elems []windowsPowerPlanSettingModel
	if diags := prior.Settings.ElementsAs(ctx, &elems, false); diags.HasError() {
		return nil, false
	}
	refs := make([]powerPlanSettingRef, 0, len(elems))
	for _, e := range elems {
		if e.Subgroup.IsNull() || e.Subgroup.IsUnknown() || e.Setting.IsNull() || e.Setting.IsUnknown() {
			return nil, false
		}
		refs = append(refs, powerPlanSettingRef{Subgroup: e.Subgroup.ValueString(), Setting: e.Setting.ValueString()})
	}
	return refs, true
}

// powerPlanSettingRef is a configured subgroup/setting reference pair,
// preserved verbatim (alias or GUID) to avoid perpetual diffs against the
// host-reported canonical GUIDs.
type powerPlanSettingRef struct {
	Subgroup string
	Setting  string
}

// ---------------------------------------------------------------------------
// Helper: private-state snapshot
// ---------------------------------------------------------------------------

// setPowerPlanSnapshot stores the pre-existing power plan state as JSON in
// private state so Delete with restore_on_destroy can re-apply it and so
// Delete can clean up a duplicated plan. setKey is a closure over the
// response Private data (kept injectable so unit tests can capture the
// snapshot without framework internals).
func setPowerPlanSnapshot(ctx context.Context, setKey func(context.Context, string, []byte) diag.Diagnostics, st *winclient.PowerPlanSnapshot) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	diags := setKey(ctx, powerPlanPrivateKey, raw)
	if diags.HasError() {
		return errors.New(diagsToString(diags))
	}
	return nil
}

// getPowerPlanSnapshot reads the snapshot back. A nil snapshot with a true
// return means "no snapshot captured". getKey is a closure over the request
// Private data.
func getPowerPlanSnapshot(ctx context.Context, getKey func(context.Context, string) ([]byte, diag.Diagnostics)) (*winclient.PowerPlanSnapshot, bool) {
	raw, diags := getKey(ctx, powerPlanPrivateKey)
	if diags.HasError() {
		return nil, false
	}
	if len(raw) == 0 {
		return nil, true
	}
	var st winclient.PowerPlanSnapshot
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, false
	}
	return &st, true
}

// updatePowerPlanOwnedPlan records the GUID of a plan duplicated via
// create_if_missing in the existing private-state snapshot (preserving the
// captured pre-existing values) so Delete can remove it when inactive.
// When a previous owned GUID differs from the new one, the stale plan is
// deleted first whenever it is inactive, so a re-duplication never leaks
// the previous duplicate. A missing stale plan is success; a stale plan
// that is still active, or whose state cannot be verified, is left in
// place and overwritten.
func updatePowerPlanOwnedPlan(ctx context.Context, client winclient.WindowsPowerPlanClient, getKey func(context.Context, string) ([]byte, diag.Diagnostics), setKey func(context.Context, string, []byte) diag.Diagnostics, owned string) error {
	snap, ok := getPowerPlanSnapshot(ctx, getKey)
	if !ok {
		return errors.New("cannot record duplicated power plan: existing snapshot is unreadable")
	}
	if snap == nil {
		snap = &winclient.PowerPlanSnapshot{}
	}
	if old := strings.TrimSpace(snap.OwnedPlanGUID); old != "" && !strings.EqualFold(old, owned) && client != nil {
		if live, err := client.Read(ctx, nil); err == nil && !strings.EqualFold(strings.TrimSpace(live.PlanGUID), old) {
			if err := client.DeletePlan(ctx, old); err != nil && !winclient.IsPowerPlanError(err, winclient.PowerPlanErrorPlanNotFound) {
				return fmt.Errorf("cannot clean up previous duplicated power plan %q: %w", old, err)
			}
		}
	}
	snap.OwnedPlanGUID = owned
	return setPowerPlanSnapshot(ctx, setKey, snap)
}

// duplicatedPlanGUIDFromError extracts the duplicated_plan_guid the
// apply script reports in its Emit-Err context (surfaced on the typed
// PowerPlanError by the winclient envelope plumbing), lower-cased. It
// returns "" for any error that is not a *PowerPlanError carrying a
// valid bare GUID.
func duplicatedPlanGUIDFromError(err error) string {
	var pe *winclient.PowerPlanError
	if !errors.As(err, &pe) || pe == nil {
		return ""
	}
	guid := strings.TrimSpace(pe.Context["duplicated_plan_guid"])
	if !winclient.IsPowerPlanGUID(guid) {
		return ""
	}
	return strings.ToLower(guid)
}

// tryDeleteInactivePowerPlan makes a best-effort attempt to remove the
// plan with the given GUID: it Lists the host plans first and only
// Deletes when the plan exists and is NOT active (deleting the active
// plan would fail and leave the host plan-less). It reports true only
// when the plan is confirmed gone afterwards: absent from the list, or
// successfully deleted (a typed plan_not_found from DeletePlan also
// counts as gone). Any failure — nil client, List error, active plan,
// Delete error — reports false (the plan may survive) and is swallowed
// by callers so the original Apply diagnostic is never masked.
func tryDeleteInactivePowerPlan(ctx context.Context, client winclient.WindowsPowerPlanClient, guid string) bool {
	if client == nil || guid == "" {
		return false
	}
	list, err := client.List(ctx)
	if err != nil {
		return false
	}
	found := false
	active := list != nil && strings.EqualFold(strings.TrimSpace(list.ActivePlanGUID), guid)
	if list != nil {
		for _, p := range list.Plans {
			if strings.EqualFold(strings.TrimSpace(p.GUID), guid) {
				found = true
				if p.IsActive {
					active = true
				}
			}
		}
	}
	if active {
		return false
	}
	if !found {
		return true
	}
	if err := client.DeletePlan(ctx, guid); err != nil {
		return winclient.IsPowerPlanError(err, winclient.PowerPlanErrorPlanNotFound)
	}
	return true
}

// cleanupPowerPlanDuplicatedGUIDFromError is the #620 Go-side backstop
// for a failed Apply: the apply script deletes a just-duplicated plan
// itself and reports its GUID in the Emit-Err context. When that
// script-side cleanup failed, this best-effort attempt deletes the plan
// when it exists and is inactive (see tryDeleteInactivePowerPlan); all
// failures are swallowed so the original Apply diagnostic — which
// already carries duplicated_plan_guid for manual
// `powercfg /delete <guid>` once inactive — is never masked. This is
// the only backstop available on Create: private state recorded on a
// failed first Create is discarded by Terraform Core (the response
// state is null), so no destroy can ever consume it.
func cleanupPowerPlanDuplicatedGUIDFromError(ctx context.Context, client winclient.WindowsPowerPlanClient, err error) {
	guid := duplicatedPlanGUIDFromError(err)
	if guid == "" {
		return
	}
	_ = tryDeleteInactivePowerPlan(ctx, client, guid)
}

// recordPowerPlanDuplicatedGUIDFromError is the #620 backstop for a
// failed Update Apply (an Update has prior state, so private data
// written to the response persists alongside it — unlike Create, see
// cleanupPowerPlanDuplicatedGUIDFromError). It first makes the same
// best-effort Go-side deletion attempt, then records the GUID in the
// response private-state snapshot (preserving any snapshot already
// written there) so a later Delete can remove a surviving duplicate
// when inactive; a recorded GUID naming an already-deleted plan stays
// an idempotent no-op at destroy time.
//
// Overwrite rule: a prior OwnedPlanGUID is only overwritten after the
// stale owned plan is confirmed gone (absent from List) or successfully
// deleted via tryDeleteInactivePowerPlan. When the prior owned plan
// survives — still active, or its deletion could not be confirmed — it
// is kept and the new GUID is not recorded (it remains in the Apply
// error diagnostic for manual cleanup), so a surviving plan is never
// forgotten. The recording is best-effort: failures never mask the
// original Apply error.
func recordPowerPlanDuplicatedGUIDFromError(ctx context.Context, client winclient.WindowsPowerPlanClient, getKey func(context.Context, string) ([]byte, diag.Diagnostics), setKey func(context.Context, string, []byte) diag.Diagnostics, err error) {
	guid := duplicatedPlanGUIDFromError(err)
	if guid == "" {
		return
	}
	_ = tryDeleteInactivePowerPlan(ctx, client, guid)
	snap, ok := getPowerPlanSnapshot(ctx, getKey)
	if !ok {
		return
	}
	if snap == nil {
		snap = &winclient.PowerPlanSnapshot{}
	}
	if prior := strings.TrimSpace(snap.OwnedPlanGUID); prior != "" && !strings.EqualFold(prior, guid) {
		if !tryDeleteInactivePowerPlan(ctx, client, prior) {
			// The prior owned plan survives: keep it recorded and
			// write the snapshot back unchanged (the new GUID stays
			// only in the diagnostic).
			_ = setPowerPlanSnapshot(ctx, setKey, snap)
			return
		}
	}
	snap.OwnedPlanGUID = guid
	_ = setPowerPlanSnapshot(ctx, setKey, snap)
}

// powerPlanSnapshotEntryKey identifies one snapshot entry by its
// (plan, setting) pair (both lower-cased; a blank entry plan falls back
// to fallbackPlan). Entries for the same setting on different plans are
// distinct: keying on SettingGUID alone would silently drop the
// target-plan baseline (F03).
func powerPlanSnapshotEntryKey(planGUID, settingGUID, fallbackPlan string) string {
	plan := strings.ToLower(strings.TrimSpace(planGUID))
	if plan == "" {
		plan = strings.ToLower(strings.TrimSpace(fallbackPlan))
	}
	return plan + "\x00" + strings.ToLower(strings.TrimSpace(settingGUID))
}

// mergePowerPlanSnapshotSettings appends entries from extra that the
// snapshot does not already cover (by (plan, setting) pair). Entries
// with a blank plan are attributed to the snapshot plan so Restore
// replays them there.
func mergePowerPlanSnapshotSettings(snap *winclient.PowerPlanSnapshot, extra []winclient.PowerPlanSettingState) {
	known := make(map[string]struct{}, len(snap.Settings))
	for _, s := range snap.Settings {
		known[powerPlanSnapshotEntryKey(s.PlanGUID, s.SettingGUID, snap.PlanGUID)] = struct{}{}
	}
	for _, s := range extra {
		if strings.TrimSpace(s.PlanGUID) == "" {
			s.PlanGUID = strings.ToLower(strings.TrimSpace(snap.PlanGUID))
		}
		if _, covered := known[powerPlanSnapshotEntryKey(s.PlanGUID, s.SettingGUID, snap.PlanGUID)]; !covered {
			snap.Settings = append(snap.Settings, s)
			known[powerPlanSnapshotEntryKey(s.PlanGUID, s.SettingGUID, snap.PlanGUID)] = struct{}{}
		}
	}
}

// nilPowerPlanBaseline synthesises snapshot-absent (nil) entries for the
// managed keys on a target plan that does not exist yet
// (create_if_missing): Restore unsets them best-effort (powercfg offers
// no unset) and warns for values that survive removal (F01 path). Refs
// are kept verbatim (alias or GUID): Restore resolves them on the host.
func nilPowerPlanBaseline(target string, keys []winclient.PowerPlanSettingKey) []winclient.PowerPlanSettingState {
	out := make([]winclient.PowerPlanSettingState, 0, len(keys))
	for _, k := range keys {
		out = append(out, winclient.PowerPlanSettingState{
			SubgroupGUID: k.Subgroup,
			SettingGUID:  k.Setting,
			PlanGUID:     target,
		})
	}
	return out
}

// capturePowerPlanTargetSnapshot merges the pre-existing values of the
// managed keys observed on the target plan into snap. It is a no-op when
// the target plan is the active plan (already covered) or cannot be
// resolved (Apply fails closed on the reference). A target plan absent
// from the host yields nil baselines when create_if_missing is set, so a
// later Restore unsets the applied values instead of orphaning them;
// otherwise the missing target is left for Apply to reject. Other read
// failures warn and keep the active-plan snapshot (best-effort).
func capturePowerPlanTargetSnapshot(ctx context.Context, client winclient.WindowsPowerPlanClient, diags *diag.Diagnostics, plan windowsPowerPlanModel, pre *winclient.PowerPlanState, snap *winclient.PowerPlanSnapshot) {
	target, err := winclient.ResolvePowerPlanReference(plan.Plan.ValueString())
	if err != nil {
		return
	}
	if strings.EqualFold(target, strings.TrimSpace(pre.PlanGUID)) {
		return
	}
	keys := powerPlanKeysFromModel(ctx, diags, plan)
	if diags.HasError() || len(keys) == 0 {
		return
	}
	targeted, err := client.ReadPlan(ctx, target, keys)
	if err != nil {
		if winclient.IsPowerPlanError(err, winclient.PowerPlanErrorPlanNotFound) {
			if plan.CreateIfMissing.ValueBool() {
				mergePowerPlanSnapshotSettings(snap, nilPowerPlanBaseline(target, keys))
			}
			return
		}
		diags.AddWarning(
			"Power plan snapshot incomplete",
			fmt.Sprintf("Could not read pre-existing values on the target power plan (%s): %v. The restore snapshot keeps its active-plan values; destroy may leave managed values in place.", target, err),
		)
		return
	}
	if targeted == nil {
		return
	}
	mergePowerPlanSnapshotSettings(snap, targeted.Settings)
}

// extendPowerPlanSnapshot merges pre-Update setting values for keys absent
// from the restore snapshot. Create captures the configured keys; Update
// may introduce new ones, and without this merge a later
// restore_on_destroy would leave those settings at their updated values.
// Pre-values are read on the managed (target) plan — the values Apply
// overwrites — not on the active plan (subject to drift). Each merged
// entry keeps the plan it was captured on (a blank plan falls back to
// the snapshot plan at Restore time) and dedupes on (plan, setting), so
// per-plan baselines never collide. Entries whose baseline is absent
// (nil values) are merged as-is: Restore removes them best-effort
// (powercfg offers no unset) and warns for values that survive removal.
// Best-effort: failures warn and the Update proceeds with the existing
// snapshot. The merged (or copied) snapshot is always written to setKey so
// a later owned-plan update preserves it.
func extendPowerPlanSnapshot(ctx context.Context, client winclient.WindowsPowerPlanClient, getKey func(context.Context, string) ([]byte, diag.Diagnostics), setKey func(context.Context, string, []byte) diag.Diagnostics, diags *diag.Diagnostics, plan windowsPowerPlanModel) {
	snap, ok := getPowerPlanSnapshot(ctx, getKey)
	if !ok || snap == nil || snap.PlanGUID == "" {
		return
	}
	keys := powerPlanKeysFromModel(ctx, diags, plan)
	if diags.HasError() || len(keys) == 0 {
		// Still copy the prior snapshot forward so a later owned-plan
		// update does not lose it.
		if err := setPowerPlanSnapshot(ctx, setKey, snap); err != nil {
			diags.AddWarning("Power plan snapshot not extended", fmt.Sprintf("Could not carry the restore snapshot forward: %v.", err))
		}
		return
	}
	known := make(map[string]struct{}, len(snap.Settings))
	for _, s := range snap.Settings {
		known[powerPlanSnapshotEntryKey(s.PlanGUID, s.SettingGUID, snap.PlanGUID)] = struct{}{}
	}
	// Fast path: if every snapshot setting is already covered there is
	// still a copy-forward to do (owned-plan bookkeeping reads the
	// response store), so fall through to the write below when no merge
	// is needed.
	// Pre-values are read on the managed (target) plan — the values
	// Apply overwrites — not on the active plan (subject to drift).
	target, resolveErr := winclient.ResolvePowerPlanReference(plan.Plan.ValueString())
	var pre *winclient.PowerPlanState
	var err error
	if resolveErr == nil && target != "" {
		pre, err = client.ReadPlan(ctx, target, keys)
		if err != nil && winclient.IsPowerPlanError(err, winclient.PowerPlanErrorPlanNotFound) && plan.CreateIfMissing.ValueBool() {
			mergePowerPlanSnapshotSettings(snap, nilPowerPlanBaseline(target, keys))
			if serr := setPowerPlanSnapshot(ctx, setKey, snap); serr != nil {
				diags.AddWarning("Power plan snapshot not extended", fmt.Sprintf("Could not merge pre-update setting values: %v.", serr))
			}
			return
		}
	} else {
		pre, err = client.Read(ctx, keys)
	}
	if err != nil {
		diags.AddWarning(
			"Power plan snapshot not extended",
			fmt.Sprintf("Could not read pre-update values for new settings: %v. The restore snapshot keeps its existing keys.", err),
		)
		if serr := setPowerPlanSnapshot(ctx, setKey, snap); serr != nil {
			diags.AddWarning("Power plan snapshot not extended", fmt.Sprintf("Could not carry the restore snapshot forward: %v.", serr))
		}
		return
	}
	if pre == nil {
		if serr := setPowerPlanSnapshot(ctx, setKey, snap); serr != nil {
			diags.AddWarning("Power plan snapshot not extended", fmt.Sprintf("Could not carry the restore snapshot forward: %v.", serr))
		}
		return
	}
	merged := snap
	for _, s := range pre.Settings {
		if strings.TrimSpace(s.PlanGUID) == "" {
			if resolveErr == nil && target != "" {
				s.PlanGUID = strings.ToLower(strings.TrimSpace(target))
			} else {
				s.PlanGUID = strings.ToLower(strings.TrimSpace(pre.PlanGUID))
			}
		}
		if _, covered := known[powerPlanSnapshotEntryKey(s.PlanGUID, s.SettingGUID, snap.PlanGUID)]; !covered {
			merged.Settings = append(merged.Settings, s)
			known[powerPlanSnapshotEntryKey(s.PlanGUID, s.SettingGUID, snap.PlanGUID)] = struct{}{}
		}
	}
	if err := setPowerPlanSnapshot(ctx, setKey, merged); err != nil {
		diags.AddWarning("Power plan snapshot not extended", fmt.Sprintf("Could not merge pre-update setting values: %v.", err))
	}
}

// ---------------------------------------------------------------------------
// Helper: addPowerPlanDiag
// ---------------------------------------------------------------------------

// addPowerPlanDiag appends a diagnostic from a power plan client error,
// enriching it with context fields when available.
func addPowerPlanDiag(d *diag.Diagnostics, summary string, err error) {
	var pe *winclient.PowerPlanError
	if errors.As(err, &pe) {
		detail := pe.Message
		if len(pe.Context) > 0 {
			var parts []string
			for k, v := range pe.Context {
				parts = append(parts, fmt.Sprintf("%s=%s", k, v))
			}
			detail += "\n\nContext: " + strings.Join(parts, ", ")
		}
		if pe.Cause != nil {
			detail += "\n\nCause: " + pe.Cause.Error()
		}
		d.AddError(summary+" ["+pe.Kind+"]", detail)
		return
	}
	d.AddError(summary, err.Error())
}
