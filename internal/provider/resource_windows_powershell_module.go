// Terraform resource lifecycle for windows_powershell_module.
//
// Declaratively ensures a PowerShell module is present machine-wide
// (AllUsers scope) on a remote Windows host, optionally at a pinned version,
// via PSResourceGet (Install-PSResource / Get-InstalledPSResource /
// Uninstall-PSResource) over SSH + PowerShell. One module per resource;
// batch via for_each.
//
// Requires pwsh >= 7.4 with Microsoft.PowerShell.PSResourceGet on the host.
// The named repository must already be registered host-side; installs always
// pass -TrustRepository -AcceptLicense -Confirm:$false (naming the
// repository in config is the trust decision).
//
// Spec alignment: windows_powershell_module spec v1 (issue #525).
// Framework:      terraform-plugin-framework.
package provider

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// powershellModuleDefaultTimeout is the fallback per-operation timeout when
// the user does not provide a `timeouts {}` block. Module installs involve
// network downloads, so the default is generous (mirrors windows_feature /
// windows_winget_package).
const powershellModuleDefaultTimeout = 30 * time.Minute

// ---------------------------------------------------------------------------
// Interface assertions
// ---------------------------------------------------------------------------

var (
	_ resource.Resource                = (*windowsPowershellModuleResource)(nil)
	_ resource.ResourceWithConfigure   = (*windowsPowershellModuleResource)(nil)
	_ resource.ResourceWithImportState = (*windowsPowershellModuleResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*windowsPowershellModuleResource)(nil)
)

// NewWindowsPowershellModuleResource is the constructor registered in
// provider.go.
func NewWindowsPowershellModuleResource() resource.Resource {
	return &windowsPowershellModuleResource{}
}

// windowsPowershellModuleResource is the TPF resource type for
// windows_powershell_module.
type windowsPowershellModuleResource struct {
	pm winclient.PowershellModuleClient
}

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

// windowsPowershellModuleModel is the Terraform state/plan model for
// windows_powershell_module. Every tfsdk tag matches an attribute key in the
// schema definition below.
type windowsPowershellModuleModel struct {
	// Canonical module name as reported by the installed PSResourceGet
	// object (host casing wins). Import by this value (bare <name>).
	ID types.String `tfsdk:"id"`

	// User-facing configuration attributes.
	Name            types.String `tfsdk:"name"`
	Version         types.String `tfsdk:"version"`
	Repository      types.String `tfsdk:"repository"`
	AllowPrerelease types.Bool   `tfsdk:"allow_prerelease"`

	// Computed observability attributes populated from Get-InstalledPSResource.
	InstalledVersion types.String `tfsdk:"installed_version"`
	Description      types.String `tfsdk:"description"`

	// Per-operation timeouts (Create / Read / Update / Delete).
	Timeouts timeouts.Value `tfsdk:"timeouts"`
}

// ---------------------------------------------------------------------------
// Metadata / Schema / Configure
// ---------------------------------------------------------------------------

// Metadata sets the resource type name.
func (r *windowsPowershellModuleResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_powershell_module"
}

// Schema returns the complete TPF schema for the windows_powershell_module
// resource.
func (r *windowsPowershellModuleResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Declaratively ensures a PowerShell module is present machine-wide " +
			"(AllUsers scope) on a remote Windows host, optionally at a pinned version, " +
			"via PSResourceGet (`Install-PSResource` / `Get-InstalledPSResource` / " +
			"`Uninstall-PSResource`) over SSH + PowerShell. One module per resource; " +
			"batch via `for_each`.\n\n" +
			"Requires PowerShell 7.4+ (`pwsh`) with `Microsoft.PowerShell.PSResourceGet` " +
			"on the target host; a PowerShell 5.1-only host fails with `module_missing`. " +
			"The provider never bootstraps host tooling. The named repository must " +
			"already be registered host-side (strict preflight before any install " +
			"attempt on Create/Update, even when the module is already present), " +
			"and installs always pass " +
			"`-TrustRepository -AcceptLicense -Confirm:$false` (naming the repository " +
			"in config is the trust decision). Scope is always AllUsers (never " +
			"CurrentUser); a module managed here is visible only to the PowerShell " +
			"edition the transport negotiated.\n\n" +
			"Payload size is tool-managed and is not hard-capped by the provider " +
			"(unlike `windows_file` / `windows_legacy_package`, whose target-side " +
			"downloads are hard-capped). Before starting the install tool, the provider " +
			"pre-flights at least 1 GiB of free space on the target's system drive and " +
			"fails with `insufficient_disk_space` without starting the tool when that " +
			"headroom is unavailable; a payload larger than the free headroom can " +
			"still fill the volume mid-operation, bounded only by the operation timeout.\n\n" +
			"**Import format**: `<name>` (bare module name in AllUsers scope).",

		Attributes: map[string]schema.Attribute{

			// ---- Identity ----

			"id": schema.StringAttribute{
				Computed: true,
				Description: "Canonical module name as reported by the installed PSResourceGet " +
					"object (host casing wins). Import by this value (bare `<name>`).",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},

			// ---- Configuration attributes ----

			"name": schema.StringAttribute{
				Required: true,
				Description: "PowerShell module name (e.g. `PSWindowsUpdate`). " +
					"Immutable after creation (ForceNew). Case-insensitive matching " +
					"host-side; `id` carries the canonical host casing, while `name` " +
					"preserves the configured/state spelling when it matches the " +
					"host name case-insensitively, so a case-only spelling never " +
					"forces replacement. One module per resource — use `for_each` " +
					"for batches.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 256),
					stringvalidator.RegexMatches(
						regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`),
						"must start with an alphanumeric character and contain only "+
							"alphanumeric characters, dots (.), underscores (_), and hyphens (-)",
					),
				},
			},

			"version": schema.StringAttribute{
				Optional: true,
				Description: "Exact pinned version (semver-ish, may include a prerelease label " +
					"e.g. `1.0.0-beta1`; gated by `allow_prerelease` at install time). " +
					"Null/absent = unpinned: any already-present AllUsers version is " +
					"adopted as-is with no install; only when none is present is the " +
					"latest installed at Create, and unpinned state is drift-blind " +
					"thereafter. Setting/changing/clearing it updates IN PLACE " +
					"(installs the exact version), never ForceNew. No ranges/min/max " +
					"in v1. Same-numeric-base prerelease/stable transitions (e.g. `6.1.0-rc1` <-> `6.1.0`) replace the previous version in place — PSResourceGet keeps a single slot per numeric version — while different numeric versions install side-by-side. Destroy semantics: when pinned, destroy removes only " +
					"the pinned version (other side-by-side AllUsers versions " +
					"remain); when unpinned, destroy removes all AllUsers versions " +
					"of the module.",
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 128),
					stringvalidator.RegexMatches(
						regexp.MustCompile(`^[0-9][A-Za-z0-9._+\-]*$`),
						"must start with a digit and contain only "+
							"alphanumeric characters, dots (.), underscores (_), "+
							"plus signs (+), and hyphens (-)",
					),
				},
			},

			"repository": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("PSGallery"),
				Description: "Registered PSResourceGet repository name on the host " +
					"(e.g. `PSGallery`). Defaults to `PSGallery`. The repository MUST " +
					"already be registered host-side; the provider never registers " +
					"repositories (typed `repository_not_found` otherwise). This " +
					"preflight is strict: it runs before any install attempt on " +
					"Create/Update, so even an already-present (adoptable) module " +
					"fails with `repository_not_found` when the repository is no " +
					"longer registered. Immutable after creation (ForceNew). " +
					"Installs always pass `-TrustRepository`.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 128),
					stringvalidator.RegexMatches(
						regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._\-]*$`),
						"must start with an alphanumeric character and contain only "+
							"alphanumeric characters, dots (.), underscores (_), and hyphens (-)",
					),
				},
			},

			"allow_prerelease": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
				Description: "Passed as `-Prerelease` at install/update time only (default " +
					"`false`). Not an observable installed state — on Read it is echoed " +
					"from config/state, never reverse-derived (except that a pinned " +
					"prerelease version governs presence). Changing it alone does not " +
					"ForceNew; it takes effect on the next Create/Update.",
			},

			// ---- Computed observability attributes ----

			"installed_version": schema.StringAttribute{
				Computed: true,
				Description: "Version actually present in AllUsers scope — the exact pinned " +
					"version when pinned, otherwise the highest installed version. " +
					"Populated on Create/Read/Update.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},

			"description": schema.StringAttribute{
				Computed: true,
				Description: "Description reported by the installed module metadata " +
					"(`Get-InstalledPSResource` Description, falling back to the module " +
					"manifest via `Get-Module -ListAvailable`). Empty string when the " +
					"module publishes none — never fabricated.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},

			// ---- Per-operation timeouts (terraform-plugin-framework-timeouts) ----

			"timeouts": timeoutsAttribute(ctx, timeouts.Opts{
				Create: true,
				Read:   true,
				Update: true,
				Delete: true,
			}),
		},
	}
}

// Configure stores the shared SSH client and creates the PowerShell module
// sub-client. Called by the framework after provider Configure.
func (r *windowsPowershellModuleResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.pm = winclient.NewWindowsPowershellModuleClient(c)
}

// ModifyPlan surfaces a pinned-version/installed-version divergence as a
// planned update. Without it, a silently unconverged install records the pin
// as satisfied and every later plan says No changes against a lying state.
// Marking installed_version unknown forces Update, whose post-condition
// fails loudly (version_not_converged) if the pin is still unmet. Steady
// unpinned configs (track-latest) intentionally never trigger this:
// drift-blindness on newer upstream versions is by design, and with no
// update pending the UseStateForUnknown planned values stay valid.
//
// The exception is an update that WILL run while unpinned — the
// pin-cleared transition (state pin known, plan pin null), an
// allow_prerelease-only change while unpinned, or a timeouts-only
// change while unpinned (a pending update in its own right, cf.
// windows_pagefile / windows_disk). Update's unpinned branch
// reinstalls the gallery latest (-Reinstall), so installed_version
// (and description) may legitimately differ from the known state
// value; leaving them known makes Terraform core reject the result as
// inconsistent after apply (F02). Those transitions therefore mark both
// computed observability attributes unknown here, while a steady
// unpinned plan (both state and plan unpinned, allow_prerelease and
// timeouts unchanged) is left untouched so no perpetual update is
// forced.
//
// It also folds a planned name that differs from the state name only by
// case back to the state spelling: name is RequiresReplace, so a case-only
// config spelling ("pester" vs state "Pester") would otherwise force a
// perpetual replacement even though host matching is case-insensitive.
func (r *windowsPowershellModuleResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || req.State.Raw.IsNull() {
		return // create / destroy
	}
	var plan, state windowsPowershellModuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	dirty := false
	if !plan.Name.IsNull() && !plan.Name.IsUnknown() &&
		!state.Name.IsNull() && !state.Name.IsUnknown() &&
		plan.Name.ValueString() != state.Name.ValueString() &&
		strings.EqualFold(plan.Name.ValueString(), state.Name.ValueString()) {
		plan.Name = state.Name
		dirty = true
	}
	switch {
	case plan.Version.IsUnknown():
		// A not-yet-known pin cannot be classified here; leave the plan alone.
	case plan.Version.IsNull():
		// Unpinned plan. Steady-state unpinned (state also unpinned and
		// allow_prerelease and timeouts unchanged) stays drift-blind by
		// design. But a pending unpinned update (pin cleared,
		// allow_prerelease changed while unpinned, or a timeouts-only
		// change) reinstalls the gallery latest, so the resulting
		// installed_version/description may differ from the known state
		// values planned via UseStateForUnknown — mark both unknown so
		// Update can record the new latest (F02).
		pinCleared := strings.TrimSpace(powershellModuleStringValue(state.Version)) != ""
		allowPrereleaseChanged := !plan.AllowPrerelease.IsNull() && !plan.AllowPrerelease.IsUnknown() &&
			!state.AllowPrerelease.IsNull() && !state.AllowPrerelease.IsUnknown() &&
			plan.AllowPrerelease.ValueBool() != state.AllowPrerelease.ValueBool()
		timeoutsChanged := !plan.Timeouts.Equal(state.Timeouts)
		if pinCleared || allowPrereleaseChanged || timeoutsChanged {
			plan.InstalledVersion = types.StringUnknown()
			plan.Description = types.StringUnknown()
			dirty = true
		}
	case state.InstalledVersion.IsNull() || state.InstalledVersion.IsUnknown():
		// nothing observed to compare against
	case winclient.PowershellModuleVersionsEqual(plan.Version.ValueString(), state.InstalledVersion.ValueString()):
		// pin satisfied
	default:
		plan.InstalledVersion = types.StringUnknown()
		plan.Description = types.StringUnknown()
		dirty = true
	}
	if dirty {
		resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// powershellModuleImportNameRegex validates a bare-module-name import ID.
// It mirrors the `name` schema validator: an import ID carrying a scope, a
// version pin, wildcards or whitespace can only fail later over SSH.
var powershellModuleImportNameRegex = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// powershellModuleStringValue returns the string value of v, or "" when v
// is null/unknown.
func powershellModuleStringValue(v types.String) string {
	if v.IsNull() || v.IsUnknown() {
		return ""
	}
	return v.ValueString()
}

// powershellModuleBoolValue returns the bool value of v, or false when v is
// null/unknown.
func powershellModuleBoolValue(v types.Bool) bool {
	if v.IsNull() || v.IsUnknown() {
		return false
	}
	return v.ValueBool()
}

// powershellModuleInputFromModel projects the desired-state fields of a
// model onto a winclient.PowershellModuleInput. Null version means
// unpinned ("" → adopt any already-present AllUsers version, otherwise
// install latest, drift-blind thereafter); a null/empty repository is
// defaulted to PSGallery by the winclient.
func powershellModuleInputFromModel(m windowsPowershellModuleModel) winclient.PowershellModuleInput {
	return winclient.PowershellModuleInput{
		Name:            powershellModuleStringValue(m.Name),
		Version:         powershellModuleStringValue(m.Version),
		Repository:      powershellModuleStringValue(m.Repository),
		AllowPrerelease: powershellModuleBoolValue(m.AllowPrerelease),
	}
}

// modelFromPowershellModuleState projects a winclient.PowershellModuleState
// onto a windowsPowershellModuleModel. The canonical host Name wins for
// id only: when the prior (config/state) spelling matches the host name
// case-insensitively (strings.EqualFold), name preserves that prior
// spelling — name is RequiresReplace, so overwriting it with canonical
// host casing would force a perpetual replacement on the next plan for
// any config whose casing differs from the host's (hostname pattern).
// Config-echoed attributes (version, repository, allow_prerelease) and
// timeouts are preserved from prior (plan on Create/Update, state on
// Read) because Get-InstalledPSResource does not observe them as
// configuration: repository falls back to the observed value, then to
// the PSGallery default (the import path, where the seeded state carries
// neither); allow_prerelease falls back to false.
func modelFromPowershellModuleState(st *winclient.PowershellModuleState, prior windowsPowershellModuleModel) (windowsPowershellModuleModel, diag.Diagnostics) {
	var diags diag.Diagnostics
	if st == nil {
		diags.AddError("Unexpected empty windows_powershell_module state", "The host returned no PowerShell module state.")
		return prior, diags
	}
	if strings.TrimSpace(st.Name) == "" {
		diags.AddError(
			"Unexpected empty windows_powershell_module name",
			fmt.Sprintf("The host returned an empty Name for PowerShell module %q: an empty host Name means no AllUsers-managed module was found (absent, CurrentUser-only, or inbox-only). Verify the name with Get-InstalledPSResource -Name %s -Scope AllUsers on the target.", powershellModuleStringValue(prior.Name), powershellModuleStringValue(prior.Name)),
		)
		return prior, diags
	}

	out := prior
	out.ID = types.StringValue(st.Name)
	// Preserve the config/state spelling of name when it denotes the same
	// module modulo case; canonical host casing lives only in id. A prior
	// name that is null/unknown/empty (or denotes a different module)
	// falls back to the canonical host spelling.
	if priorName := powershellModuleStringValue(prior.Name); priorName != "" && strings.EqualFold(priorName, st.Name) {
		out.Name = types.StringValue(priorName)
	} else {
		out.Name = types.StringValue(st.Name)
	}
	out.InstalledVersion = types.StringValue(st.InstalledVersion)
	out.Description = types.StringValue(st.Description)

	// Version is config-echoed (the pin, or null when unpinned): preserve
	// prior exactly, normalizing an unknown to null.
	if out.Version.IsUnknown() {
		out.Version = types.StringNull()
	}

	// Repository is config-echoed: preserve a known prior value, else use
	// the observed effective repository, else the PSGallery default.
	switch {
	case !out.Repository.IsNull() && !out.Repository.IsUnknown() && out.Repository.ValueString() != "":
		// keep prior
	case strings.TrimSpace(st.Repository) != "":
		out.Repository = types.StringValue(st.Repository)
	default:
		out.Repository = types.StringValue("PSGallery")
	}

	// allow_prerelease is install-time only, never observed: preserve prior.
	if out.AllowPrerelease.IsNull() || out.AllowPrerelease.IsUnknown() {
		out.AllowPrerelease = types.BoolValue(false)
	}

	return out, diags
}

// addPowershellModuleDiag translates a PowershellModuleError into a
// Terraform error diagnostic. Context key-value pairs are appended in
// sorted order so diagnostics are deterministic across runs.
func addPowershellModuleDiag(diags *diag.Diagnostics, err error, op string) {
	var pe *winclient.PowershellModuleError
	if errors.As(err, &pe) {
		summary := fmt.Sprintf("windows_powershell_module %s error [%s]", op, pe.Kind)
		detail := pe.Message
		if pe.Cause != nil {
			detail += ": " + pe.Cause.Error()
		}
		if len(pe.Context) > 0 {
			keys := make([]string, 0, len(pe.Context))
			for k := range pe.Context {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var parts []string
			for _, k := range keys {
				parts = append(parts, k+"="+pe.Context[k])
			}
			detail += "\n\nContext: " + strings.Join(parts, ", ")
		}
		diags.AddError(summary, detail)
		return
	}
	diags.AddError(
		fmt.Sprintf("windows_powershell_module %s unexpected error", op),
		err.Error(),
	)
}

// ---------------------------------------------------------------------------
// CRUD handlers
// ---------------------------------------------------------------------------

// Create installs the module via Install-PSResource -Scope AllUsers
// (adopting an already-present pinned/any version host-side). A pinned
// install that does not converge fails in the winclient with
// version_not_converged and no state is written.
func (r *windowsPowershellModuleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan windowsPowershellModuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	createTimeout, diags := plan.Timeouts.Create(ctx, powershellModuleDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()

	if r.pm == nil {
		resp.Diagnostics.AddError("windows_powershell_module client is not configured", "The windows_powershell_module client has not been configured; check the provider configuration.")
		return
	}

	input := powershellModuleInputFromModel(plan)
	tflog.Debug(ctx, "windows_powershell_module Create", map[string]interface{}{
		"name":             input.Name,
		"version":          input.Version,
		"repository":       input.Repository,
		"allow_prerelease": input.AllowPrerelease,
	})

	st, err := r.pm.Create(ctx, input)
	if err != nil {
		addPowershellModuleDiag(&resp.Diagnostics, err, "Create")
		return
	}

	final, md := modelFromPowershellModuleState(st, plan)
	resp.Diagnostics.Append(md...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

// Read refreshes the computed attributes from Get-InstalledPSResource
// -Scope AllUsers. An absent module (including CurrentUser-only and
// inbox-only matches) removes the resource from state so the next plan
// recreates it. The mirrored attributes (version, repository,
// allow_prerelease, timeouts) are preserved from state.
func (r *windowsPowershellModuleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state windowsPowershellModuleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := state.Timeouts.Read(ctx, powershellModuleDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	if r.pm == nil {
		resp.Diagnostics.AddError("windows_powershell_module client is not configured", "The windows_powershell_module client has not been configured; check the provider configuration.")
		return
	}

	name := powershellModuleStringValue(state.Name)
	if name == "" {
		name = powershellModuleStringValue(state.ID)
	}
	version := powershellModuleStringValue(state.Version)

	tflog.Debug(ctx, "windows_powershell_module Read", map[string]interface{}{
		"name":    name,
		"version": version,
	})

	st, err := r.pm.Read(ctx, name, version)
	if err != nil {
		addPowershellModuleDiag(&resp.Diagnostics, err, "Read")
		return
	}

	if st == nil || strings.TrimSpace(st.Name) == "" {
		// Absent in AllUsers scope (or inbox/CurrentUser-only): drift.
		resp.State.RemoveResource(ctx)
		return
	}

	final, md := modelFromPowershellModuleState(st, state)
	resp.Diagnostics.Append(md...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

// Update converges the module to the pinned version in place via
// Install-PSResource. Name and repository are ForceNew, so only version
// and allow_prerelease changes reach Update.
func (r *windowsPowershellModuleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan windowsPowershellModuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	var prior windowsPowershellModuleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}

	updateTimeout, diags := plan.Timeouts.Update(ctx, powershellModuleDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	if r.pm == nil {
		resp.Diagnostics.AddError("windows_powershell_module client is not configured", "The windows_powershell_module client has not been configured; check the provider configuration.")
		return
	}

	input := powershellModuleInputFromModel(plan)
	if input.Name == "" {
		input.Name = powershellModuleStringValue(prior.Name)
	}
	tflog.Debug(ctx, "windows_powershell_module Update", map[string]interface{}{
		"name":             input.Name,
		"version":          input.Version,
		"prior_version":    powershellModuleStringValue(prior.Version),
		"installed_now":    powershellModuleStringValue(prior.InstalledVersion),
		"repository":       input.Repository,
		"allow_prerelease": input.AllowPrerelease,
	})

	st, err := r.pm.Update(ctx, input)
	if err != nil {
		addPowershellModuleDiag(&resp.Diagnostics, err, "Update")
		return
	}

	final, md := modelFromPowershellModuleState(st, plan)
	resp.Diagnostics.Append(md...)
	if resp.Diagnostics.HasError() {
		return
	}
	// The canonical host name wins for id (set by the projection); when
	// the projection fell back to the prior ID that value is already the
	// canonical name from the state that carried this resource.
	if final.ID.IsNull() || final.ID.IsUnknown() || final.ID.ValueString() == "" {
		final.ID = prior.ID
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

// Delete removes the module via Uninstall-PSResource -Scope AllUsers.
// Pinned state removes only the pinned version; unpinned state removes
// every AllUsers version. An already-absent module is success. A target
// still present after the delete call fails in the winclient
// (remove_failed) so the destroy is retried instead of silently orphaning
// the module. Terraform removes the resource from state automatically
// after a successful Delete.
func (r *windowsPowershellModuleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state windowsPowershellModuleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	deleteTimeout, diags := state.Timeouts.Delete(ctx, powershellModuleDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	if r.pm == nil {
		resp.Diagnostics.AddError("windows_powershell_module client is not configured", "The windows_powershell_module client has not been configured; check the provider configuration.")
		return
	}

	input := powershellModuleInputFromModel(state)
	if input.Name == "" {
		input.Name = powershellModuleStringValue(state.ID)
	}
	tflog.Debug(ctx, "windows_powershell_module Delete", map[string]interface{}{
		"name":       input.Name,
		"version":    input.Version,
		"repository": input.Repository,
	})

	if err := r.pm.Delete(ctx, input); err != nil {
		if winclient.IsPowershellModuleError(err, winclient.PowershellModuleErrorNotFound) {
			return // already gone
		}
		addPowershellModuleDiag(&resp.Diagnostics, err, "Delete")
		return
	}
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

// ImportState parses the import ID as a bare module name (`<name>`) in
// AllUsers scope (v1: no repository/pin encoding). Only id and name are
// seeded; the first Read populates id/installed_version/description under
// unpinned semantics. Importing a name that is only installed
// CurrentUser-scope or only inbox ($PSHOME) surfaces as not-found after
// Read (the resource is removed from state).
func (r *windowsPowershellModuleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := strings.TrimSpace(req.ID)
	if id == "" {
		resp.Diagnostics.AddError(
			"Invalid import ID",
			"Expected a bare PowerShell module name in AllUsers scope (e.g. \"PSWindowsUpdate\"), got an empty import ID.",
		)
		return
	}
	if len(id) > 256 || !powershellModuleImportNameRegex.MatchString(id) {
		resp.Diagnostics.AddError(
			"Invalid import ID format",
			fmt.Sprintf(
				"Expected \"<name>\" (a bare PowerShell module name, e.g. \"PSWindowsUpdate\"), got: %q.\n\n"+
					"Import IDs do not encode a repository, version pin, or scope in v1; the module is imported under AllUsers scope with unpinned (track-latest) semantics.",
				req.ID,
			),
		)
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), id)...)
}
