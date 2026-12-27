// Package provider: windows_feature resource implementation.
//
// This file contains the TPF schema, model, and CRUD + ImportState handlers
// for the windows_feature resource. SSH interaction is delegated to
// winclient.FeatureClient (internal/winclient/feature.go).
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
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// featureDefaultTimeout is the fallback per-operation timeout when the user
// does not provide a `timeouts {}` block. Some Server roles (e.g.
// AD-Domain-Services with sub-features and management tools) can take 10+
// minutes to install, so the default is generous.
const featureDefaultTimeout = 30 * time.Minute

// Framework interface assertions.
var (
	_ resource.Resource                = (*windowsFeatureResource)(nil)
	_ resource.ResourceWithConfigure   = (*windowsFeatureResource)(nil)
	_ resource.ResourceWithImportState = (*windowsFeatureResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*windowsFeatureResource)(nil)
)

// NewWindowsFeatureResource is the constructor registered in provider.go.
func NewWindowsFeatureResource() resource.Resource { return &windowsFeatureResource{} }

// windowsFeatureResource is the TPF resource type for windows_feature.
type windowsFeatureResource struct {
	feat winclient.WindowsFeatureClient
}

// windowsFeatureModel is the Terraform state/plan model for windows_feature.
type windowsFeatureModel struct {
	ID                     types.String   `tfsdk:"id"`
	Name                   types.String   `tfsdk:"name"`
	DisplayName            types.String   `tfsdk:"display_name"`
	Description            types.String   `tfsdk:"description"`
	Installed              types.Bool     `tfsdk:"installed"`
	IncludeSubFeatures     types.Bool     `tfsdk:"include_sub_features"`
	IncludeManagementTools types.Bool     `tfsdk:"include_management_tools"`
	Source                 types.String   `tfsdk:"source"`
	Restart                types.Bool     `tfsdk:"restart"`
	RestartPending         types.Bool     `tfsdk:"restart_pending"`
	InstallState           types.String   `tfsdk:"install_state"`
	Timeouts               timeouts.Value `tfsdk:"timeouts"`
}

// Metadata sets the resource type name ("windows_feature").
func (r *windowsFeatureResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_feature"
}

// Schema returns the complete TPF schema.
func (r *windowsFeatureResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = windowsFeatureSchemaDefinition(ctx)
}

// windowsFeatureSchemaDefinition returns the windows_feature schema.
//
// ForceNew (RequiresReplace) on name, include_sub_features and
// include_management_tools because Install-WindowsFeature cannot retroactively
// shrink the feature tree once those switches have been applied.
func windowsFeatureSchemaDefinition(ctx context.Context) schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Manages installation/uninstallation of a Windows Server role or feature " +
			"on a remote host via SSH and PowerShell. Backed by Get/Install/Uninstall-WindowsFeature " +
			"(ServerManager module). Client SKUs are not supported — use Enable/Disable-WindowsOptionalFeature instead.\n\n" +
			"Payload size is tool-managed and is not hard-capped by the provider " +
			"(unlike `windows_file` / `windows_legacy_package`, whose target-side " +
			"downloads are hard-capped). Before starting the install tool, the provider " +
			"pre-flights at least 1 GiB of free space on the target's system drive and " +
			"fails with `insufficient_disk_space` without starting the tool when that " +
			"headroom is unavailable; a payload larger than the free headroom can " +
			"still fill the volume mid-operation, bounded only by the operation timeout.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Resource identifier; equals the feature short name.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"name": schema.StringAttribute{
				Required: true,
				Description: "Technical name of the Windows feature (e.g. Web-Server, DNS, RSAT-AD-PowerShell). " +
					"Immutable after creation (ForceNew). Case-insensitive matching host-side; `id` carries the " +
					"canonical host casing, while `name` preserves the configured/state spelling when it matches " +
					"the host name case-insensitively, so a case-only spelling never forces replacement.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.RegexMatches(
						regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`),
						"must start with an alphanumeric character and contain only [A-Za-z0-9._-]",
					),
					stringvalidator.LengthBetween(1, 256),
				},
			},
			"display_name": schema.StringAttribute{
				Computed:    true,
				Description: "Human-readable display name reported by Get-WindowsFeature.",
			},
			"description": schema.StringAttribute{
				Computed:    true,
				Description: "Description string returned by Get-WindowsFeature.",
			},
			"installed": schema.BoolAttribute{
				Computed:    true,
				Description: "True when InstallState=Installed.",
			},
			"include_sub_features": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Install all sub-features (-IncludeAllSubFeature). Default false. ForceNew.",
				Default:     booldefault.StaticBool(false),
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.RequiresReplace(),
				},
			},
			"include_management_tools": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Install management tools (-IncludeManagementTools). Default false. ForceNew.",
				Default:     booldefault.StaticBool(false),
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.RequiresReplace(),
				},
			},
			"source": schema.StringAttribute{
				Optional:    true,
				Description: "Optional SxS / WIM source path used when feature payload has been removed (-Source). Required when current install_state=Removed.",
			},
			"restart": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Description: "When true and the install/uninstall operation reports RestartNeeded, schedule a detached host reboot ~60s after the operation completes (shutdown.exe /r /t 60), so the reboot lands after this resource records state. No reboot is scheduled when the operation does not require one. The reboot is scheduled per-resource: enable restart=true on at most one resource per apply (or apply reboot-requiring features last/separately), since a later in-flight SSH session on the same host can still be dropped by the reboot. When false and a reboot is required, restart_pending is set and the host must be rebooted out-of-band. Default false.",
				Default:     booldefault.StaticBool(false),
			},
			"restart_pending": schema.BoolAttribute{
				Computed:    true,
				Description: "True if the last operation reported RestartNeeded=Yes or the OS exposes a pending reboot flag.",
			},
			"install_state": schema.StringAttribute{
				// Pure-Computed: no schema Validators. The value comes from
				// the host (Get-WindowsFeature); an unexpected host spelling
				// is a Read-time error from modelFromFeature, not a
				// plan-time schema rejection.
				Computed:    true,
				Description: "Current install state: Installed, Available, or Removed.",
			},

			// Per-operation timeouts (terraform-plugin-framework-timeouts).
			"timeouts": timeoutsAttribute(ctx, timeouts.Opts{
				Create: true,
				Read:   true,
				Update: true,
				Delete: true,
			}),
		},
	}
}

// Configure extracts the shared *winclient.Client from provider data.
func (r *windowsFeatureResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.feat = winclient.NewFeatureClient(c)
}

// ModifyPlan folds a planned name that differs from the state name only by
// case back to the state spelling: name is RequiresReplace, so a case-only
// config spelling ("web-server" vs state "Web-Server") would otherwise force
// a perpetual replacement even though host matching is case-insensitive
// (mirrors windows_powershell_module). The fold is a *full* fold
// (windows_hostname attempt-2 residual): core blanks the pure-Computed
// attributes to (known after apply) when the RequiresReplace name "change"
// triggers, so restoring the state name alone still leaves a non-empty
// update plan. Restoring the computed values from state as well makes the
// folded plan equal the prior state and the plan empty — but ONLY when no
// other configured attribute changes; otherwise the plan flows through
// untouched so Update persists the config spelling.
func (r *windowsFeatureResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || req.State.Raw.IsNull() {
		return // create / destroy
	}
	var plan, state windowsFeatureModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	dirty := false
	// Case-only fold (#549/#577). Fold ONLY when the planned name differs
	// from the state name solely by case and no other configured attribute
	// changes (unknown counts as changing): a pending real change must keep
	// the config-spelled name in the plan so Update persists it into state.
	// Identical or genuinely different names skip the fold.
	if !plan.Name.IsNull() && !plan.Name.IsUnknown() &&
		!state.Name.IsNull() && !state.Name.IsUnknown() &&
		plan.Name.ValueString() != state.Name.ValueString() &&
		strings.EqualFold(plan.Name.ValueString(), state.Name.ValueString()) &&
		!plan.IncludeSubFeatures.IsUnknown() && !state.IncludeSubFeatures.IsUnknown() &&
		plan.IncludeSubFeatures.Equal(state.IncludeSubFeatures) &&
		!plan.IncludeManagementTools.IsUnknown() && !state.IncludeManagementTools.IsUnknown() &&
		plan.IncludeManagementTools.Equal(state.IncludeManagementTools) &&
		!plan.Source.IsUnknown() && !state.Source.IsUnknown() &&
		plan.Source.Equal(state.Source) &&
		!plan.Restart.IsUnknown() && !state.Restart.IsUnknown() &&
		plan.Restart.Equal(state.Restart) {
		// Full fold: restore the name AND the pure-Computed values from
		// state (core blanked them on the RequiresReplace trigger); the
		// folded plan then equals the prior state and is empty.
		plan.Name = state.Name
		plan.DisplayName = state.DisplayName
		plan.Description = state.Description
		plan.Installed = state.Installed
		plan.InstallState = state.InstallState
		plan.RestartPending = state.RestartPending
		plan.ID = state.ID
		dirty = true
	}
	// #556 drift: state knows the feature is not installed (Available or
	// Removed persisted, e.g. an out-of-band uninstall after a previously
	// green apply). Without this the next plan is empty and the feature is
	// never reinstalled. Marking the pure-Computed attributes the re-apply
	// will repopulate unknown forces a non-empty Update -> idempotent
	// Install (mirrors windows_winget_package / windows_powershell_module).
	// Steady Installed=true is untouched (the case-fold above must stay
	// plan-empty), and an unknown/null state installed is untouched too.
	if !state.Installed.IsNull() && !state.Installed.IsUnknown() && !state.Installed.ValueBool() {
		plan.DisplayName = types.StringUnknown()
		plan.Description = types.StringUnknown()
		plan.Installed = types.BoolUnknown()
		plan.InstallState = types.StringUnknown()
		plan.RestartPending = types.BoolUnknown()
		dirty = true
	}
	if dirty {
		resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
	}
}

// ImportState lets `terraform import windows_feature.foo Web-Server` work.
func (r *windowsFeatureResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), req.ID)...)
}

// -----------------------------------------------------------------------------
// CRUD
// -----------------------------------------------------------------------------

// Create installs the Windows feature and persists the observed state.
func (r *windowsFeatureResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan windowsFeatureModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	createTimeout, diags := plan.Timeouts.Create(ctx, featureDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()
	in := winclient.FeatureInput{
		Name:                   plan.Name.ValueString(),
		IncludeSubFeatures:     plan.IncludeSubFeatures.ValueBool(),
		IncludeManagementTools: plan.IncludeManagementTools.ValueBool(),
		Source:                 plan.Source.ValueString(),
		Restart:                plan.Restart.ValueBool(),
	}

	tflog.Debug(ctx, "windows_feature Create", map[string]interface{}{
		"name":                     in.Name,
		"include_sub_features":     in.IncludeSubFeatures,
		"include_management_tools": in.IncludeManagementTools,
		"restart":                  in.Restart,
	})

	info, result, err := r.feat.Install(ctx, in)
	if err != nil {
		addFeatureDiag(&resp.Diagnostics, "Create windows_feature failed", err)
		return
	}
	final, md := modelFromFeature(info, plan)
	resp.Diagnostics.Append(md...)
	if resp.Diagnostics.HasError() {
		return
	}
	applyInstallResult(&resp.Diagnostics, &final, plan, result)
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

// Read refreshes Terraform state from the live host. Returns RemoveResource
// when the feature is no longer enumerable (drift recovery).
func (r *windowsFeatureResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state windowsFeatureModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	readTimeout, diags := state.Timeouts.Read(ctx, featureDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	name := state.Name.ValueString()
	if name == "" {
		name = state.ID.ValueString()
	}
	tflog.Debug(ctx, "windows_feature Read", map[string]interface{}{"name": name})
	info, err := r.feat.Read(ctx, name)
	if err != nil {
		addFeatureDiag(&resp.Diagnostics, "Read windows_feature failed", err)
		return
	}
	if info == nil {
		resp.State.RemoveResource(ctx)
		return
	}
	final, md := modelFromFeature(info, state)
	resp.Diagnostics.Append(md...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

// Update applies in-place changes. Only `source` and `restart` are mutable in
// place. Re-running Install-WindowsFeature is idempotent and refreshes state.
func (r *windowsFeatureResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, prior windowsFeatureModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	updateTimeout, diags := plan.Timeouts.Update(ctx, featureDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()
	name := plan.Name.ValueString()
	if name == "" {
		name = prior.Name.ValueString()
	}
	in := winclient.FeatureInput{
		Name:                   name,
		IncludeSubFeatures:     plan.IncludeSubFeatures.ValueBool(),
		IncludeManagementTools: plan.IncludeManagementTools.ValueBool(),
		Source:                 plan.Source.ValueString(),
		Restart:                plan.Restart.ValueBool(),
	}
	tflog.Debug(ctx, "windows_feature Update", map[string]interface{}{
		"name":                     name,
		"include_sub_features":     in.IncludeSubFeatures,
		"include_management_tools": in.IncludeManagementTools,
		"restart":                  in.Restart,
	})
	info, result, err := r.feat.Install(ctx, in)
	if err != nil {
		addFeatureDiag(&resp.Diagnostics, "Update windows_feature failed", err)
		return
	}
	final, md := modelFromFeature(info, plan)
	resp.Diagnostics.Append(md...)
	if resp.Diagnostics.HasError() {
		return
	}
	applyInstallResult(&resp.Diagnostics, &final, plan, result)
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

// Delete uninstalls the feature. Idempotent: a vanished feature is success.
func (r *windowsFeatureResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state windowsFeatureModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	deleteTimeout, diags := state.Timeouts.Delete(ctx, featureDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()
	name := state.Name.ValueString()
	if name == "" {
		name = state.ID.ValueString()
	}
	in := winclient.FeatureInput{
		Name:                   name,
		IncludeManagementTools: state.IncludeManagementTools.ValueBool(),
		Restart:                state.Restart.ValueBool(),
	}
	tflog.Debug(ctx, "windows_feature Delete", map[string]interface{}{
		"name":    name,
		"restart": in.Restart,
	})
	_, result, err := r.feat.Uninstall(ctx, in)
	if err != nil {
		if winclient.IsFeatureError(err, winclient.FeatureErrorNotFound) {
			return // already gone
		}
		addFeatureDiag(&resp.Diagnostics, "Delete windows_feature failed", err)
		return
	}
	if result != nil && result.RestartNeeded {
		switch {
		case !state.Restart.ValueBool():
			resp.Diagnostics.AddWarning(
				"Reboot required after uninstall",
				fmt.Sprintf("Uninstall-WindowsFeature reported RestartNeeded for feature %q. Reboot the target host to complete removal, or set restart=true.", name),
			)
		case result.RebootScheduled:
			resp.Diagnostics.AddWarning(
				"Deferred reboot scheduled",
				fmt.Sprintf("Uninstall-WindowsFeature reported RestartNeeded for feature %q. A detached host reboot was scheduled in ~60s (shutdown.exe /r /t 60).", name),
			)
		default:
			resp.Diagnostics.AddWarning(
				"Deferred reboot not scheduled",
				fmt.Sprintf("Uninstall-WindowsFeature reported RestartNeeded for feature %q but the deferred reboot could not be scheduled (shutdown.exe reported failure). Reboot the target host out-of-band.", name),
			)
		}
	}
}

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

// modelFromFeature projects a winclient.FeatureInfo onto a windowsFeatureModel,
// preserving desired-input fields (include_*, source, restart) from prior plan.
// The canonical host Name wins for id only: when the prior (config/state)
// spelling matches the host name case-insensitively (strings.EqualFold), name
// preserves that prior spelling — name is RequiresReplace, so overwriting it
// with canonical host casing would force a perpetual replacement on the next
// plan for any config whose casing differs from the host's (hostname
// pattern, mirrors windows_powershell_module). A prior name that is
// null/unknown/empty (or denotes a different feature) falls back to the
// canonical host spelling.
// The host-reported InstallState is validated here, not by a schema
// validator: install_state is pure-Computed, so an unexpected host spelling
// must surface as a Read-time error diagnostic, never as schema rejection.
func modelFromFeature(info *winclient.FeatureInfo, prior windowsFeatureModel) (windowsFeatureModel, diag.Diagnostics) {
	var diags diag.Diagnostics
	switch info.InstallState {
	case "Installed", "Available", "Removed":
	default:
		diags.AddError(
			"Unexpected Windows feature install state",
			fmt.Sprintf("The host reported install state %q for feature %q; expected one of Installed, Available, Removed. Transitional states (e.g. InstallPending) appear while a previous install or uninstall is still settling — typically a pending reboot. Wait for the host to settle (reboot if one is pending) and retry.", info.InstallState, info.Name),
		)
	}
	name := info.Name
	if priorName := prior.Name.ValueString(); !prior.Name.IsNull() && !prior.Name.IsUnknown() &&
		priorName != "" && strings.EqualFold(priorName, info.Name) {
		name = priorName
	}
	out := windowsFeatureModel{
		ID:                     types.StringValue(info.Name),
		Name:                   types.StringValue(name),
		DisplayName:            types.StringValue(info.DisplayName),
		Description:            types.StringValue(info.Description),
		Installed:              types.BoolValue(info.Installed),
		InstallState:           types.StringValue(info.InstallState),
		RestartPending:         types.BoolValue(info.RestartPending),
		IncludeSubFeatures:     prior.IncludeSubFeatures,
		IncludeManagementTools: prior.IncludeManagementTools,
		Source:                 prior.Source,
		Restart:                prior.Restart,
		// Preserve the user-configured per-operation timeouts across the
		// projection (Set overwrites the full state object).
		Timeouts: prior.Timeouts,
	}
	if out.IncludeSubFeatures.IsNull() || out.IncludeSubFeatures.IsUnknown() {
		out.IncludeSubFeatures = types.BoolValue(false)
	}
	if out.IncludeManagementTools.IsNull() || out.IncludeManagementTools.IsUnknown() {
		out.IncludeManagementTools = types.BoolValue(false)
	}
	if out.Restart.IsNull() || out.Restart.IsUnknown() {
		out.Restart = types.BoolValue(false)
	}
	return out, diags
}

// applyInstallResult overwrites RestartPending from the install result and
// emits a warning when a reboot is required: manual reboot (restart=false),
// deferred reboot scheduled (restart=true), or schedule failure.
func applyInstallResult(diags *diag.Diagnostics, m *windowsFeatureModel, plan windowsFeatureModel, result *winclient.InstallResult) {
	if result == nil {
		return
	}
	if result.RestartNeeded {
		m.RestartPending = types.BoolValue(true)
		if !plan.Restart.ValueBool() {
			diags.AddWarning(
				"Reboot required",
				fmt.Sprintf("Install/Uninstall-WindowsFeature reported RestartNeeded for feature %q (ExitCode=%s). "+
					"Set restart=true to schedule a deferred reboot after the operation, or reboot the target host out-of-band.",
					m.Name.ValueString(), result.ExitCode),
			)
		} else if result.RebootScheduled {
			diags.AddWarning(
				"Deferred reboot scheduled",
				fmt.Sprintf("Install/Uninstall-WindowsFeature reported RestartNeeded for feature %q (ExitCode=%s). "+
					"A detached host reboot was scheduled in ~60s (shutdown.exe /r /t 60). The reboot is per-resource: "+
					"a later in-flight SSH session on the same host can still be dropped when several reboot-requiring "+
					"resources apply together.",
					m.Name.ValueString(), result.ExitCode),
			)
		} else {
			diags.AddWarning(
				"Deferred reboot not scheduled",
				fmt.Sprintf("Install/Uninstall-WindowsFeature reported RestartNeeded for feature %q (ExitCode=%s) "+
					"but the deferred reboot could not be scheduled (shutdown.exe reported failure). "+
					"Reboot the target host out-of-band; restart_pending records the requirement.",
					m.Name.ValueString(), result.ExitCode),
			)
		}
	}
}

// addFeatureDiag converts a winclient.FeatureError into a TPF diagnostic.
func addFeatureDiag(diags *diag.Diagnostics, summary string, err error) {
	var fe *winclient.FeatureError
	if errors.As(err, &fe) {
		detail := fe.Message
		if len(fe.Context) > 0 {
			detail += "\n\nContext:"
			for k, v := range fe.Context {
				detail += fmt.Sprintf("\n  %s = %s", k, v)
			}
		}
		if fe.Cause != nil {
			detail += "\n\nCause: " + fe.Cause.Error()
		}
		if fe.Kind != "" {
			detail += fmt.Sprintf("\n\nKind: %s", fe.Kind)
		}
		diags.AddError(summary, detail)
		return
	}
	diags.AddError(summary, err.Error())
}
