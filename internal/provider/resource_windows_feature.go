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
	"sort"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"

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
	ID                     types.String `tfsdk:"id"`
	Name                   types.String `tfsdk:"name"`
	DisplayName            types.String `tfsdk:"display_name"`
	Description            types.String `tfsdk:"description"`
	Installed              types.Bool   `tfsdk:"installed"`
	IncludeSubFeatures     types.Bool   `tfsdk:"include_sub_features"`
	IncludeManagementTools types.Bool   `tfsdk:"include_management_tools"`
	Source                 types.String `tfsdk:"source"`
	Restart                types.Bool   `tfsdk:"restart"`
	RestartPending         types.Bool   `tfsdk:"restart_pending"`
	InstallState           types.String `tfsdk:"install_state"`
	// ObservedSubfeatures is the computed-only observed recursive
	// sub-feature list (#687, entries `<name>=<install_state>` sorted by
	// name); ManagementTools is the computed-only persisted verified
	// management-tools identity set (#687). Both additive (#687).
	ObservedSubfeatures types.List     `tfsdk:"observed_subfeatures"`
	ManagementTools     types.List     `tfsdk:"management_tools"`
	Timeouts            timeouts.Value `tfsdk:"timeouts"`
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
			"**Convergence post-check (`install_failed`):** after install, the requested " +
			"sub-features/management tools are re-resolved host-side and any that are not " +
			"`Installed` (or `InstallPending` with a pending restart) fail the apply with " +
			"`install_failed` (phase `postcheck`) naming the missing features, instead of " +
			"recording the parent alone as applied. Management tools are verified by the " +
			"Windows-resolved identity set captured pre-install " +
			"(`Install-WindowsFeature -IncludeManagementTools -WhatIf`, intersected with the " +
			"reachable `SubFeatures` tree), falling back for the host-side post-check only " +
			"to the direct (depth-1) `*Mgmt*`/`*Management*` children when that probe is " +
			"empty or unreliable — the fallback set is not persisted as `management_tools` " +
			"(a fallback install preserves the prior persisted identity set on Update and " +
			"leaves it empty on Create, so only a Windows-resolved identity set is ever " +
			"claimed here); a recursive pattern check is deliberately not used (depth-2 " +
			"names such as `Web-Mgmt-Compat` can legitimately remain `Available`).\n\n" +
			"**Limitation — management tools outside the feature tree:** management tools " +
			"that live outside the parent's `SubFeatures` tree (separate RSAT-style " +
			"features/capabilities, even when `-IncludeManagementTools` installs them " +
			"for the parent itself) are not covered by the identity verification or by drift detection; " +
			"`include_management_tools` known true at plan time therefore warns at plan " +
			"time (a value unknown at plan time that resolves true at apply does not warn " +
			"that plan; the flag is ForceNew, so replacement re-plans and can warn then). " +
			"Install them as their own `windows_feature` resources if you need them verified.\n\n" +
			"**Drift observation:** `Read` walks the recursive `SubFeatures` tree and " +
			"persists `observed_subfeatures` plus the persisted verified `management_tools` " +
			"set, so out-of-band sub-feature removal produces a non-empty plan that " +
			"repairs via Update when `include_sub_features` or " +
			"`include_management_tools` requests them. **Legacy state caveat:** state " +
			"created before #687 (or imported before the first install-ing apply) with " +
			"`include_management_tools = true`, `include_sub_features = false` and empty " +
			"`management_tools` has no persisted identity set to compare against " +
			"`observed_subfeatures`, so it does not drift on the management-tools axis " +
			"until an install-ing apply (or replacement) repopulates the identity set; " +
			"the `include_sub_features` drift path is unaffected.\n\n" +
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
				Optional: true,
				Computed: true,
				Description: "Install management tools (-IncludeManagementTools). Default false. ForceNew. " +
					"Management tools are verified by the Windows-resolved identity set captured pre-install " +
					"(see top-level description); tools outside the parent's SubFeatures tree (separate " +
					"RSAT-style features/capabilities) are not covered — a plan-time warning is emitted " +
					"when this is known true at plan time (unknown at plan time resolving true at " +
					"apply does not warn that plan; ForceNew replacement re-plans). Fails with " +
					"`install_failed` (post-check) naming any verified tool that did not converge.",
				Default: booldefault.StaticBool(false),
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
			"observed_subfeatures": schema.ListAttribute{
				ElementType: types.StringType,
				Computed:    true,
				Description: "Observed recursive sub-feature states as `<name>=<install_state>` entries sorted by " +
					"name (case-insensitive; e.g. `Web-Ftp-Server=Installed`), refreshed on every Read/Create/Update " +
					"by walking the SubFeatures tree (#687). Empty when the feature has no sub-features. Used for " +
					"drift detection: with `include_sub_features = true`, any entry not `Installed` (or " +
					"`InstallPending` while `restart_pending`) forces a repairing update.",
			},
			"management_tools": schema.ListAttribute{
				ElementType: types.StringType,
				Computed:    true,
				Description: "Persisted verified management-tools identity set: names resolved by Windows for " +
					"`-IncludeManagementTools` (captured pre-install, intersected with the reachable SubFeatures " +
					"tree; the depth-1 pattern fallback that only gates the host-side post-check when that " +
					"probe is empty/unreliable is NOT persisted here), sorted by name (#687). Populated " +
					"only when the identity probe resolves a verified set on Create/Update; preserved " +
					"across Read/import and across fallback installs on Update (prior state set kept); " +
					"empty on Create when fallback was used, when `include_management_tools` is false, " +
					"or the feature has no verified tools. Used for drift detection against " +
					"`observed_subfeatures`. Tools outside the SubFeatures tree (separate RSAT-style " +
					"features/capabilities) are not included and not covered.",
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
	if req.Plan.Raw.IsNull() {
		return // destroy: no warning/drift work on a null plan (non-breaking)
	}
	if req.State.Raw.IsNull() {
		// Create: previously a silent no-op. #687 C1 decision: still warn
		// (non-breaking warning diagnostic only) when the planned config
		// requests management tools, because create is the first plan the
		// operator sees before those tools are installed — the RSAT-separate
		// limitation below applies from the very first apply. No drift or
		// case-fold work is possible without prior state.
		var plan windowsFeatureModel
		resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
		if resp.Diagnostics.HasError() {
			return
		}
		addFeatureManagementToolsWarning(&resp.Diagnostics, plan)
		return
	}
	var plan, state windowsFeatureModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// #687 C1 plan-time warning: whenever the planned config requests
	// management tools, warn that RSAT-separate tools outside the
	// SubFeatures tree are not covered by the identity verification
	// (the persisted verified set is restricted to tree-reachable
	// nodes). Warning only — never blocks create/update/replace.
	addFeatureManagementToolsWarning(&resp.Diagnostics, plan)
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
		// #687: the additive computed lists are pure-Computed too and are
		// blanked the same way; restoring them keeps the folded plan empty.
		plan.ObservedSubfeatures = state.ObservedSubfeatures
		plan.ManagementTools = state.ManagementTools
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
	// #687 drift: the same marking fires when the refreshed observed
	// sub-features (or a persisted verified management tool observed in
	// that same refreshed tree) have drifted while the parent stays
	// Installed — see featureObservedDrift. Steady converged observed
	// state marks nothing, so no perpetual diff is introduced.
	parentDrift := !state.Installed.IsNull() && !state.Installed.IsUnknown() && !state.Installed.ValueBool()
	if parentDrift || featureObservedDrift(plan, state) {
		plan.DisplayName = types.StringUnknown()
		plan.Description = types.StringUnknown()
		plan.Installed = types.BoolUnknown()
		plan.InstallState = types.StringUnknown()
		plan.RestartPending = types.BoolUnknown()
		plan.ObservedSubfeatures = types.ListUnknown(types.StringType)
		plan.ManagementTools = types.ListUnknown(types.StringType)
		dirty = true
	}
	if dirty {
		resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
	}
}

// addFeatureManagementToolsWarning emits the #687 C1 plan-time warning
// whenever the planned config requests management tools. Justification:
// the verified identity set is restricted to nodes reachable in the
// parent's SubFeatures tree, so RSAT-separate tools (capabilities or
// features outside that tree, even when -IncludeManagementTools
// installs them on the parent) cannot be covered by identity
// verification or drift detection. The warning fires on create plans too (state null, handled
// at the top of ModifyPlan) and on every update/replace plan with a
// known-true planned flag; it never fires on destroy (null plan) and
// never blocks the plan. Unknown planned flags do not warn (the config
// value is not yet known to request tools).
func addFeatureManagementToolsWarning(diags *diag.Diagnostics, plan windowsFeatureModel) {
	if !featureKnownTrue(plan.IncludeManagementTools) {
		return
	}
	diags.AddWarning(
		"Management tools outside the feature tree are not verified",
		"include_management_tools = true installs Windows-resolved management tools, and the tools reachable in this feature's SubFeatures tree are verified by identity and monitored for drift. Management tools outside that tree (separate RSAT-style features or capabilities, even when -IncludeManagementTools installs them for this parent) are not covered by the identity verification or drift detection (#687). Manage such tools as their own windows_feature resources if they must be verified.")
}

// featureKnownTrue reports whether b is known true (not null/unknown).
func featureKnownTrue(b types.Bool) bool {
	return !b.IsNull() && !b.IsUnknown() && b.ValueBool()
}

// featureObservedDrift reports whether refreshed state observation shows
// drift the plan must repair (#687 C2), following the #556 marking
// pattern in ModifyPlan. Rules:
//   - include_sub_features (planned, known true): any observed
//     sub-feature not converged is drift.
//   - include_management_tools (planned, known true): any persisted
//     verified management tool whose observed entry is missing or not
//     converged is drift. An empty verified set (legacy state, import
//     before first install, feature with no verified tools) never
//     drifts on this axis — no perpetual diff from an absent identity.
//   - Converged means InstallState=Installed, or InstallPending only
//     when refreshed state restart_pending is known true (at plan time
//     there is no install-result restart context, so InstallPending
//     without a pending reboot is drift).
//   - Null/unknown observed_subfeatures in state (pre-refresh legacy
//     shapes, tests) never drifts: there is nothing to judge.
func featureObservedDrift(plan, state windowsFeatureModel) bool {
	includeSub := featureKnownTrue(plan.IncludeSubFeatures)
	includeMgmt := featureKnownTrue(plan.IncludeManagementTools)
	if !includeSub && !includeMgmt {
		return false
	}
	if state.ObservedSubfeatures.IsNull() || state.ObservedSubfeatures.IsUnknown() {
		return false
	}
	observed := parseObservedSubfeatureEntries(featureListStrings(state.ObservedSubfeatures))
	restartPending := featureKnownTrue(state.RestartPending)
	converged := func(installState string) bool {
		return strings.EqualFold(installState, "Installed") ||
			(strings.EqualFold(installState, "InstallPending") && restartPending)
	}
	if includeSub {
		for _, installState := range observed {
			if !converged(installState) {
				return true
			}
		}
	}
	if includeMgmt {
		for _, name := range featureListStrings(state.ManagementTools) {
			installState, ok := observed[strings.ToLower(name)]
			if !ok || !converged(installState) {
				return true
			}
		}
	}
	return false
}

// parseObservedSubfeatureEntries parses `<name>=<install_state>` entries
// into a lower-cased-name -> install_state map. Malformed entries (no
// `=`, empty name) are skipped; feature names cannot contain `=` (the
// name validator allows only [A-Za-z0-9._-]), and the last `=` wins.
func parseObservedSubfeatureEntries(entries []string) map[string]string {
	observed := map[string]string{}
	for _, entry := range entries {
		idx := strings.LastIndex(entry, "=")
		if idx <= 0 {
			continue
		}
		name := strings.TrimSpace(entry[:idx])
		if name == "" {
			continue
		}
		observed[strings.ToLower(name)] = strings.TrimSpace(entry[idx+1:])
	}
	return observed
}

// featureListStrings extracts the string elements of a known list;
// null/unknown lists yield nil. Non-string or null elements are skipped.
func featureListStrings(l types.List) []string {
	if l.IsNull() || l.IsUnknown() {
		return nil
	}
	elems := l.Elements()
	out := make([]string, 0, len(elems))
	for _, e := range elems {
		if s, ok := e.(types.String); ok && !s.IsNull() && !s.IsUnknown() {
			out = append(out, s.ValueString())
		}
	}
	return out
}

// featureStringListValue builds a known string list (empty when names
// is empty — never null/unknown) for the computed list attributes.
func featureStringListValue(names []string) types.List {
	elems := make([]attr.Value, 0, len(names))
	for _, n := range names {
		elems = append(elems, types.StringValue(n))
	}
	return types.ListValueMust(types.StringType, elems)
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
	final, md := modelFromFeatureWithPriorState(info, plan, prior)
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
	return modelFromFeatureWithPreservedManagementTools(info, prior, nil)
}

// modelFromFeatureWithPriorState is modelFromFeature for the Update path:
// desired-input fields come from plan, but a non-authoritative (nil)
// install result preserves the management-tools set from prior STATE —
// the plan alone cannot supply it because management_tools is
// pure-Computed and unknown at plan time when drift-marked. A fallback
// (non-identity) install therefore never overwrites the persisted
// Windows-resolved identity set; a non-nil identity set stays
// authoritative (see modelFromFeatureWithPreservedManagementTools).
func modelFromFeatureWithPriorState(info *winclient.FeatureInfo, plan, priorState windowsFeatureModel) (windowsFeatureModel, diag.Diagnostics) {
	preserved := priorState.ManagementTools
	return modelFromFeatureWithPreservedManagementTools(info, plan, &preserved)
}

// modelFromFeatureWithPreservedManagementTools is the shared projection.
// preservedManagementTools, when non-nil, is the list preserved verbatim
// when info.ManagementTools is nil (non-authoritative); when nil, prior's
// own ManagementTools is the preserve source (Read path: prior is state;
// Create path: prior is the plan, whose computed list is unknown, so a
// nil install result yields a known empty list).
func modelFromFeatureWithPreservedManagementTools(info *winclient.FeatureInfo, prior windowsFeatureModel, preservedManagementTools *types.List) (windowsFeatureModel, diag.Diagnostics) {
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
	// #687 additive computed projection. Observed sub-features always
	// come from info (Read and Install both walk the tree), re-sorted
	// here by name case-insensitively so state is deterministic even
	// when a fake/stub client returns traversal order. The verified
	// management-tools set comes from info only when the install
	// script authoritatively computed it via the identity probe
	// (non-nil, including a legitimately empty identity result from a
	// legacy/stub payload — the current script never emits an
	// identity-path empty because probe-empty is fallback). When info
	// is nil — Read (not computed) or a fallback-scope install
	// (non-authoritative) — the preserved prior-state set is kept
	// (prior is state on Read; on Update the caller threads req.State
	// via preservedManagementTools because the computed plan list is
	// unknown when drift-marked). On Create there is no prior state,
	// so a nil result yields a known empty list.
	observedEntries := make([]string, 0, len(info.SubFeatures))
	sortedSubs := append([]winclient.FeatureSubfeatureState(nil), info.SubFeatures...)
	sort.Slice(sortedSubs, func(i, j int) bool {
		li, lj := strings.ToLower(sortedSubs[i].Name), strings.ToLower(sortedSubs[j].Name)
		if li != lj {
			return li < lj
		}
		return sortedSubs[i].Name < sortedSubs[j].Name
	})
	for _, sf := range sortedSubs {
		if sf.Name == "" {
			continue
		}
		observedEntries = append(observedEntries, sf.Name+"="+sf.InstallState)
	}
	out.ObservedSubfeatures = featureStringListValue(observedEntries)
	if info.ManagementTools != nil {
		verified := append([]string(nil), info.ManagementTools...)
		sort.Slice(verified, func(i, j int) bool {
			li, lj := strings.ToLower(verified[i]), strings.ToLower(verified[j])
			if li != lj {
				return li < lj
			}
			return verified[i] < verified[j]
		})
		out.ManagementTools = featureStringListValue(verified)
	} else {
		preserveSource := prior.ManagementTools
		if preservedManagementTools != nil {
			preserveSource = *preservedManagementTools
		}
		if preserved := featureListStrings(preserveSource); preserved != nil {
			out.ManagementTools = featureStringListValue(preserved)
		} else {
			out.ManagementTools = featureStringListValue(nil)
		}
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
