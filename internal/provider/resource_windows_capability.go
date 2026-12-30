// Package provider: windows_capability resource implementation.
//
// Manages a single Windows Capability (Feature on Demand) on a remote host
// via SSH and PowerShell using the DISM cmdlets
// Get/Add/Remove-WindowsCapability, distinct from windows_feature server
// roles. Create installs the capability only if not present; destroy
// removes it only if present.
//
// Spec alignment: windows_capability spec v1 (issue #500). One capability
// per resource: batch installs use for_each = toset([...]) instead of a
// batch attribute, and absence is managed by destroying the resource (no
// desired-state attribute).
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
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// capabilityDefaultTimeout is the fallback per-operation timeout when the
// user does not provide a `timeouts {}` block. Installing a Feature on
// Demand payload can take many minutes (mirrors windows_feature and
// windows_language_pack), so the default is generous.
const capabilityDefaultTimeout = 30 * time.Minute

// Framework interface assertions.
var (
	_ resource.Resource                     = (*windowsCapabilityResource)(nil)
	_ resource.ResourceWithConfigure        = (*windowsCapabilityResource)(nil)
	_ resource.ResourceWithImportState      = (*windowsCapabilityResource)(nil)
	_ resource.ResourceWithConfigValidators = (*windowsCapabilityResource)(nil)
	_ resource.ResourceWithModifyPlan       = (*windowsCapabilityResource)(nil)
)

// NewWindowsCapabilityResource is the constructor registered in provider.go.
func NewWindowsCapabilityResource() resource.Resource {
	return &windowsCapabilityResource{}
}

// windowsCapabilityResource is the TPF resource type for windows_capability.
type windowsCapabilityResource struct {
	client winclient.CapabilityClient
}

// windowsCapabilityModel is the Terraform state/plan model for the
// windows_capability resource. One instance manages a single capability.
type windowsCapabilityModel struct {
	ID             types.String   `tfsdk:"id"`
	Name           types.String   `tfsdk:"name"`
	Source         types.String   `tfsdk:"source"`
	LimitAccess    types.Bool     `tfsdk:"limit_access"`
	DisplayName    types.String   `tfsdk:"display_name"`
	Installed      types.Bool     `tfsdk:"installed"`
	InstallState   types.String   `tfsdk:"install_state"`
	RestartPending types.Bool     `tfsdk:"restart_pending"`
	Timeouts       timeouts.Value `tfsdk:"timeouts"`
}

// capabilityNameRegex is the spec validation for the capability name:
// exact catalog names (usually Name~~~~Version); the version segment is
// not enforced because the host catalog is authoritative.
var capabilityNameRegex = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,511}$`)

// Metadata sets the resource type name ("windows_capability").
func (r *windowsCapabilityResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_capability"
}

// Schema returns the full TPF schema for windows_capability.
func (r *windowsCapabilityResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a single Windows Capability (Feature on Demand) on a " +
			"remote host via SSH and PowerShell using the DISM cmdlets " +
			"`Get/Add/Remove-WindowsCapability`, distinct from `windows_feature` server " +
			"roles. Create installs the capability only if not present; destroy removes " +
			"it only if present. Manage one capability per resource (use `for_each` " +
			"over a set of names for batch installs).\n\n" +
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
				Description: "Resource identifier; equals the host-returned canonical capability name.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"name": schema.StringAttribute{
				Required:    true,
				Description: "Exact capability name as enumerated by Get-WindowsCapability, usually Name~~~~Version (e.g. OpenSSH.Server~~~~0.0.1.0, Rsat.Dns.Tools~~~~0.0.1.0, Language.Basic~~~fr-FR~0.0.1.0). Wildcards, whitespace and empty names are rejected; the version segment is not enforced because the host catalog is authoritative. Case-insensitive matching host-side; `id` carries the canonical host casing, while `name` preserves the configured/state spelling when it matches the host name case-insensitively, so a case-only spelling never forces replacement. **ForceNew:** changing `name` destroys the old capability and creates a new one.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.RegexMatches(capabilityNameRegex,
						"name must be an exact capability name matching ^[A-Za-z0-9][A-Za-z0-9._~-]{0,511}$ (no wildcards or whitespace)."),
				},
			},
			"source": schema.StringAttribute{
				Optional:    true,
				Description: "Optional path on the target host (local folder, mounted ISO root, WIM file or UNC share) holding the FoD payload, passed as -Source to Add-WindowsCapability only. Empty means DISM default locations / Windows Update (unless limit_access). Existence is verified host-side at apply time (Test-Path); no plan-time path regex because relative and UNC sources are valid.",
			},
			"limit_access": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "When true, pass -LimitAccess to Add-WindowsCapability so DISM does not contact Windows Update. Default false. Requires `source` to be set (plan-time cross-field validation error, plus an apply-time guard). Only applies to install; it is never passed to Remove-WindowsCapability or reads.",
			},
			"display_name": schema.StringAttribute{
				Computed:    true,
				Description: "Human-readable DisplayName reported by Get-WindowsCapability for the capability.",
			},
			"installed": schema.BoolAttribute{
				Computed:    true,
				Description: "True exactly when install_state is Installed.",
			},
			"install_state": schema.StringAttribute{
				// Pure-Computed: no schema Validators (mirror
				// windows_feature). The value comes from the host
				// (Get-WindowsCapability); an unexpected host spelling
				// must surface as a Read-time error diagnostic, never as
				// plan-time schema rejection.
				Computed:    true,
				Description: "Observed State from Get-WindowsCapability: Installed, NotPresent, Staged, InstallPending or UninstallPending. When the prior state is a known non-Installed state with `restart_pending=false`, the next plan forces an in-place update that re-attempts the idempotent install (the status attributes are planned unknown), so the plan stays non-empty until the capability reaches Installed or the update fails retryably; no update is forced while `restart_pending=true` (reboot the host out-of-band to clear the flag) or when the prior status is null/unknown. Forcing keys off the prior state, so `terraform plan -refresh=false` does not trigger forcing for host-side changes not yet refreshed; if the persisted prior state already qualifies, forcing still applies.",
			},
			"restart_pending": schema.BoolAttribute{
				Computed:    true,
				Description: "True when the last Add/Remove result reported RestartNeeded or the OS exposes a pending-reboot flag (Component Based Servicing RebootPending, WindowsUpdate RebootRequired, or PendingFileRenameOperations probe). These probes are host-global, not per-capability: an unrelated or persistent host reboot flag keeps this true for every capability on the host. The provider never reboots automatically. While `restart_pending=true` no convergence update is forced (the plan can stay empty until the reboot is cleared); once it clears to false on a non-Installed capability, the next refreshed plan forces the re-attempt described under `install_state` (`terraform plan -refresh=false` does not trigger forcing for host-side changes not yet refreshed; if the persisted prior state already qualifies, forcing still applies). A config change still plans an update, and a taint/`-replace` still forces replacement, regardless of this flag — the apply path does not gate on `restart_pending` — so forcing such a change is the operator escape hatch when the host flag will not clear.",
			},

			// Per-operation timeouts (terraform-plugin-framework-timeouts).
			// Added per provider convention (mirrors windows_feature /
			// windows_language_pack); not a spec attribute.
			"timeouts": timeoutsAttribute(ctx, timeouts.Opts{
				Create: true,
				Read:   true,
				Update: true,
				Delete: true,
			}),
		},
	}
}

// Configure extracts the shared *winclient.Client from provider data and
// constructs the CapabilityClient.
func (r *windowsCapabilityResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.client = winclient.NewCapabilityClient(c)
}

// capabilityConfigValidator enforces the limit_access/source cross-field
// rule at plan time: -LimitAccess without a -Source path would leave DISM
// with no payload location at all. The winclient re-checks the same rule
// at apply time before any Add call.
type capabilityConfigValidator struct{}

func (v capabilityConfigValidator) Description(_ context.Context) string {
	return "Validates that limit_access requires source on windows_capability."
}

func (v capabilityConfigValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v capabilityConfigValidator) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg windowsCapabilityModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Unknown values cannot be validated yet: defer to apply time.
	if cfg.LimitAccess.IsUnknown() || cfg.Source.IsUnknown() {
		return
	}

	if !cfg.LimitAccess.IsNull() && cfg.LimitAccess.ValueBool() {
		if cfg.Source.IsNull() || strings.TrimSpace(cfg.Source.ValueString()) == "" {
			resp.Diagnostics.AddAttributeError(
				path.Root("limit_access"),
				"limit_access requires source",
				"limit_access=true prevents DISM from contacting Windows Update, so `source` must name the Features on Demand payload location on the target host.",
			)
		}
	}
}

// ConfigValidators returns the resource-level cross-field validators.
func (r *windowsCapabilityResource) ConfigValidators(_ context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{capabilityConfigValidator{}}
}

// capabilityNeedsConvergence reports whether the prior (post-refresh)
// state is a non-Installed state that no reboot is pending for (#622).
// Create may legitimately persist Staged paired with restart_pending=true
// (DISM awaiting a reboot to finish the install, plus the reboot warning);
// that state must NOT force an update — re-running Add while the restart
// is still pending can only conflict with CBS, and the empty plan is
// correct until the operator reboots. Once the restart clears, Read
// refreshes the same Staged state with restart_pending=false and the
// first plan must re-attempt the idempotent install instead of reporting
// "No changes" forever. The same applies to any transitional state
// persisted without a pending restart (InstallPending/UninstallPending
// kept by Read while CBS settles): forcing Update makes the winclient
// either finish the install or fail retryably (its apply path already
// refuses pending states and errors on a Staged result with no restart
// pending), never a silent empty plan. NotPresent should not persist
// (Read removes the resource), but forcing convergence for it is the
// correct behaviour under -refresh=false. Null/unknown guards neither
// force nor suppress: an unobserved status (e.g. a freshly imported
// state not yet refreshed) carries no evidence of non-convergence.
func capabilityNeedsConvergence(state windowsCapabilityModel) bool {
	if state.InstallState.IsNull() || state.InstallState.IsUnknown() {
		return false
	}
	if state.RestartPending.IsNull() || state.RestartPending.IsUnknown() ||
		state.RestartPending.ValueBool() {
		return false
	}
	switch winclient.CapabilityInstallState(state.InstallState.ValueString()) {
	case winclient.CapabilityInstallStateStaged,
		winclient.CapabilityInstallStateInstallPending,
		winclient.CapabilityInstallStateUninstallPending,
		winclient.CapabilityInstallStateNotPresent:
		return true
	}
	return false
}

// markCapabilityStatusUnknown blanks the host-observed computed attributes
// that Update recomputes to (known after apply). A computed attribute
// planned unknown against a known prior state makes the plan non-empty,
// so Update re-runs; Update then persists the observed values (mirrors
// windows_winget_package ModifyPlan).
func markCapabilityStatusUnknown(plan *windowsCapabilityModel) {
	plan.DisplayName = types.StringUnknown()
	plan.Installed = types.BoolUnknown()
	plan.InstallState = types.StringUnknown()
	plan.RestartPending = types.BoolUnknown()
}

// ModifyPlan folds a planned name that differs from the state name only by
// case back to the state spelling: name is RequiresReplace, so a case-only
// config spelling ("openssh.server~~~~0.0.1.0" vs state
// "OpenSSH.Server~~~~0.0.1.0") would otherwise force a perpetual replacement
// even though host matching is case-insensitive (mirrors
// windows_powershell_module). The fold is a *full* fold
// (windows_hostname attempt-2 residual): core blanks the pure-Computed
// attributes to (known after apply) when the RequiresReplace name "change"
// triggers, so restoring the state name alone still leaves a non-empty
// update plan. Restoring the computed values from state as well makes the
// folded plan equal the prior state and the plan empty — but ONLY when no
// other configured attribute changes; otherwise the plan flows through
// untouched so Update persists the config spelling.
//
// ModifyPlan also forces convergence for a persisted non-Installed state
// with no restart pending (#622, see capabilityNeedsConvergence): the
// status attributes are pure Computed and nothing else in the plan can
// differ for an unchanged config, so without this the accepted
// Staged+restart_pending state is a fixed point — after the reboot clears
// restart_pending, every plan stays empty with installed=false forever.
// Marking the recomputed status attributes unknown (mirrors
// windows_winget_package) makes the next plan a non-empty update whose
// Update re-runs the idempotent winclient install (a pre-check Staged
// re-runs Add; it neither skips nor spuriously errors). Installed state,
// and non-Installed state still awaiting its reboot
// (restart_pending=true), force nothing and keep the empty plan. The
// check keys off the prior state however it was obtained, so an imported
// capability whose first Read reports Staged/restart_pending=false gets
// the same forced update. The convergence check runs independently of
// the name-fold guards (an unknown planned name must not suppress it)
// and composes with the fold: a case-only name on a converging resource
// still folds to the state spelling, so the forced plan is an update,
// not a replacement.
func (r *windowsCapabilityResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || req.State.Raw.IsNull() {
		return // create / destroy
	}
	var plan, state windowsCapabilityModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	converge := capabilityNeedsConvergence(state)

	// Case-only fold eligibility: both names known, differing only by
	// case, and no other configured attribute changing (unknown counts
	// as changing — a pending real change must keep the config-spelled
	// name in the plan so Update persists it into state).
	foldCaseOnlyName := !plan.Name.IsNull() && !plan.Name.IsUnknown() &&
		!state.Name.IsNull() && !state.Name.IsUnknown() &&
		plan.Name.ValueString() != state.Name.ValueString() &&
		strings.EqualFold(plan.Name.ValueString(), state.Name.ValueString()) &&
		!plan.Source.IsUnknown() && !state.Source.IsUnknown() &&
		plan.Source.Equal(state.Source) &&
		!plan.LimitAccess.IsUnknown() && !state.LimitAccess.IsUnknown() &&
		plan.LimitAccess.Equal(state.LimitAccess)
	if foldCaseOnlyName {
		// Full fold: restore the name AND the pure-Computed values from
		// state (core blanked them on the RequiresReplace trigger); the
		// folded plan then equals the prior state and is empty — unless
		// the prior state itself has not converged, in which case the
		// status attributes are marked unknown so the folded plan is a
		// (non-replacing) update instead.
		plan.Name = state.Name
		plan.DisplayName = state.DisplayName
		plan.Installed = state.Installed
		plan.InstallState = state.InstallState
		plan.RestartPending = state.RestartPending
		plan.ID = state.ID
		if converge {
			markCapabilityStatusUnknown(&plan)
		}
		resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
		return
	}
	if converge {
		markCapabilityStatusUnknown(&plan)
		resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
	}
	// Otherwise (identical name, genuine rename, pending config change,
	// unobserved status, Installed, or restart still pending) the plan
	// flows through untouched.
}

// ImportState lets `terraform import windows_capability.foo OpenSSH.Server~~~~0.0.1.0`
// work. It sets id and name only (mirror windows_feature) and installs
// nothing; the first Read populates the computed attributes.
func (r *windowsCapabilityResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), req.ID)...)
}

// capabilityInputFromModel projects the desired-state fields of a plan
// model onto a winclient.CapabilityInput. Null/unknown source and
// limit_access degrade to the zero values (empty / false), matching the
// schema defaults.
func capabilityInputFromModel(m windowsCapabilityModel) winclient.CapabilityInput {
	in := winclient.CapabilityInput{Name: m.Name.ValueString()}
	if !m.Source.IsNull() && !m.Source.IsUnknown() {
		in.Source = m.Source.ValueString()
	}
	if !m.LimitAccess.IsNull() && !m.LimitAccess.IsUnknown() {
		in.LimitAccess = m.LimitAccess.ValueBool()
	}
	return in
}

// Create installs the capability idempotently and persists the observed
// state. A restart requirement surfaces as restart_pending plus a warning
// diagnostic; the provider never reboots the host automatically.
func (r *windowsCapabilityResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan windowsCapabilityModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	createTimeout, diags := plan.Timeouts.Create(ctx, capabilityDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()
	if r.client == nil {
		resp.Diagnostics.AddError("windows_capability client is not configured", "The windows_capability client has not been configured; check the provider configuration.")
		return
	}
	in := capabilityInputFromModel(plan)
	tflog.Debug(ctx, "windows_capability Create", map[string]interface{}{
		"name":         in.Name,
		"source":       in.Source,
		"limit_access": in.LimitAccess,
	})
	st, err := r.client.Create(ctx, in)
	if err != nil {
		addCapabilityDiag(&resp.Diagnostics, "Create windows_capability failed", err)
		return
	}
	final, md := modelFromCapability(st, plan)
	resp.Diagnostics.Append(md...)
	if resp.Diagnostics.HasError() {
		return
	}
	addCapabilityRestartWarning(&resp.Diagnostics, st, "install")
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

// Read refreshes Terraform state from the host. Removes the resource when
// the host no longer enumerates the capability (nil state, or a state
// whose host Name is empty — the catalog-absent signal) or reports
// NotPresent under its real host Name (drift: a catalog-known capability
// removed out-of-band, next plan reinstalls). The two removal cases are
// deliberately distinguished below: empty host Name means the name is in
// no catalog at all, so refresh drops the resource (the following apply
// then surfaces the typed not_found pre-check from Create) instead of
// persisting a fabricated NotPresent state under the configured name,
// while a real-Name NotPresent is ordinary drift. Transitional states
// (Staged/InstallPending/UninstallPending) keep the resource with
// installed=false so a settling CBS operation stays visible; ModifyPlan
// forces a fresh update for such a kept state once restart_pending
// clears (#622), so keeping it here cannot trap an empty plan.
func (r *windowsCapabilityResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state windowsCapabilityModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	readTimeout, diags := state.Timeouts.Read(ctx, capabilityDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	if r.client == nil {
		resp.Diagnostics.AddError("windows_capability client is not configured", "The windows_capability client has not been configured; check the provider configuration.")
		return
	}
	name := state.Name.ValueString()
	if name == "" {
		name = state.ID.ValueString()
	}
	tflog.Debug(ctx, "windows_capability Read", map[string]interface{}{"name": name})
	st, err := r.client.Read(ctx, name)
	if err != nil {
		addCapabilityDiag(&resp.Diagnostics, "Read windows_capability failed", err)
		return
	}
	if st == nil || strings.TrimSpace(st.Name) == "" {
		// Catalog-absent (the winclient normally maps this to
		// (nil, nil); the empty-Name arm is defense in depth for any
		// client implementation): refresh removes the resource so the
		// next plan can recreate/destroy cleanly and Create surfaces
		// the not_found pre-check. Never fall through to the projection
		// below, which would persist the configured name as if the
		// host had enumerated this capability.
		resp.State.RemoveResource(ctx)
		return
	}
	if st.InstallState == winclient.CapabilityInstallStateNotPresent {
		// Catalog-known drift: the host returned the capability's real
		// Name with State=NotPresent (removed out-of-band).
		resp.State.RemoveResource(ctx)
		return
	}
	final, md := modelFromCapability(st, state)
	resp.Diagnostics.Append(md...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

// Update applies in-place convergence. Name is ForceNew, so
// source/limit_access changes reach Update — as does a ModifyPlan-forced
// convergence update (#622) for a persisted non-Installed state with no
// restart pending, even though the config is unchanged. The winclient
// re-runs the idempotent install either way (a no-op when the capability
// is already installed, a fresh Add when it is merely Staged).
func (r *windowsCapabilityResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, prior windowsCapabilityModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	updateTimeout, diags := plan.Timeouts.Update(ctx, capabilityDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()
	if r.client == nil {
		resp.Diagnostics.AddError("windows_capability client is not configured", "The windows_capability client has not been configured; check the provider configuration.")
		return
	}
	in := capabilityInputFromModel(plan)
	if in.Name == "" {
		in.Name = prior.Name.ValueString()
	}
	tflog.Debug(ctx, "windows_capability Update", map[string]interface{}{
		"name":         in.Name,
		"source":       in.Source,
		"limit_access": in.LimitAccess,
	})
	st, err := r.client.Update(ctx, in)
	if err != nil {
		addCapabilityDiag(&resp.Diagnostics, "Update windows_capability failed", err)
		return
	}
	final, md := modelFromCapability(st, plan)
	resp.Diagnostics.Append(md...)
	if resp.Diagnostics.HasError() {
		return
	}
	addCapabilityRestartWarning(&resp.Diagnostics, st, "update")
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

// Delete removes the capability idempotently and verifies the removal. A
// vanished capability is a success; a capability that is still Installed
// after the delete call is an error so the destroy fails (and the resource
// stays in state) instead of silently orphaning it — the winclient already
// errors in that case, this guard is defense in depth for any client that
// returns the still-installed state without an error. An UninstallPending
// returned state is by contrast a successful removal (the winclient
// accepts it only after a successful Remove initiated the uninstall, with
// RestartPending forced on the state), so it passes this guard and the
// resource leaves state. A restart requirement after removal surfaces as
// a warning diagnostic only (the resource leaves state, so
// restart_pending cannot persist) and never schedules a reboot.
func (r *windowsCapabilityResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state windowsCapabilityModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	deleteTimeout, diags := state.Timeouts.Delete(ctx, capabilityDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()
	if r.client == nil {
		resp.Diagnostics.AddError("windows_capability client is not configured", "The windows_capability client has not been configured; check the provider configuration.")
		return
	}
	name := state.Name.ValueString()
	if name == "" {
		name = state.ID.ValueString()
	}
	tflog.Debug(ctx, "windows_capability Delete", map[string]interface{}{"name": name})
	st, err := r.client.Delete(ctx, name)
	if err != nil {
		if winclient.IsCapabilityError(err, winclient.CapabilityErrorNotFound) {
			return // already gone
		}
		addCapabilityDiag(&resp.Diagnostics, "Delete windows_capability failed", err)
		return
	}
	if st != nil && (st.Installed || st.InstallState == winclient.CapabilityInstallStateInstalled) {
		resp.Diagnostics.AddError(
			"Delete windows_capability failed",
			fmt.Sprintf("Capability %q is still installed after removal (install_state=%s): the destroy did not remove it. Retry the destroy; see C:\\Windows\\Logs\\DISM\\dism.log and C:\\Windows\\Logs\\CBS\\CBS.log on the target host.", name, string(st.InstallState)),
		)
		return
	}
	addCapabilityRestartWarning(&resp.Diagnostics, st, "removal")
}

// modelFromCapability projects a winclient.CapabilityState onto a
// windowsCapabilityModel, preserving the configured source/limit_access
// (and timeouts) from the prior plan/state: Get-WindowsCapability reports
// neither, mirroring windows_feature. The host-reported InstallState is
// validated here, not by a schema validator: install_state is
// pure-Computed, so an unexpected host spelling must surface as a
// Read-time error diagnostic, never as plan-time schema rejection. The
// host-returned canonical Name wins for id only: when the prior
// (config/state) spelling matches the host name case-insensitively
// (strings.EqualFold), name preserves that prior spelling — name is
// RequiresReplace, so overwriting it with canonical host casing would
// force a perpetual replacement on the next plan for any config whose
// casing differs from the host's (hostname pattern, mirrors
// windows_powershell_module). An empty host Name is the catalog-absent
// signal (the name is in no host catalog, unlike a catalog-known
// NotPresent capability which returns its real Name), so it errors here
// instead of falling back to the
// configured/prior name and persisting a fabricated state. Callers
// (Create/Read/Update) abort on this diagnostic without setting state.
func modelFromCapability(st *winclient.CapabilityState, prior windowsCapabilityModel) (windowsCapabilityModel, diag.Diagnostics) {
	var diags diag.Diagnostics
	if st == nil {
		diags.AddError("Unexpected empty windows_capability state", "The host returned no capability state.")
		return prior, diags
	}
	if strings.TrimSpace(st.Name) == "" {
		diags.AddError(
			"Unexpected empty windows_capability name",
			fmt.Sprintf("The host returned an empty Name for capability %q: an empty/null host Name means the capability was not found in the host capability catalog (it is not a catalog-known capability in state %q). Verify the name with Get-WindowsCapability -Online on the target.", prior.Name.ValueString(), string(st.InstallState)),
		)
		return prior, diags
	}
	switch st.InstallState {
	case winclient.CapabilityInstallStateInstalled,
		winclient.CapabilityInstallStateNotPresent,
		winclient.CapabilityInstallStateStaged,
		winclient.CapabilityInstallStateInstallPending,
		winclient.CapabilityInstallStateUninstallPending:
	default:
		diags.AddError(
			"Unexpected Windows capability install state",
			fmt.Sprintf("The host reported install state %q for capability %q; expected one of Installed, NotPresent, Staged, InstallPending, UninstallPending.", string(st.InstallState), st.Name),
		)
	}
	name := st.Name
	// Preserve the config/state spelling of name when it denotes the same
	// capability modulo case; canonical host casing lives only in id. A
	// prior name that is null/unknown/empty (or denotes a different
	// capability) falls back to the canonical host spelling.
	if priorName := prior.Name.ValueString(); !prior.Name.IsNull() && !prior.Name.IsUnknown() &&
		priorName != "" && strings.EqualFold(priorName, name) {
		name = priorName
	}
	installed := st.Installed
	if st.InstallState != "" {
		installed = st.InstallState == winclient.CapabilityInstallStateInstalled
	}
	out := windowsCapabilityModel{
		ID:             types.StringValue(st.Name),
		Name:           types.StringValue(name),
		DisplayName:    types.StringValue(st.DisplayName),
		Installed:      types.BoolValue(installed),
		InstallState:   types.StringValue(string(st.InstallState)),
		RestartPending: types.BoolValue(st.RestartPending),
		// Preserve the user-configured source/limit_access and timeouts
		// across the projection (Set overwrites the full state object).
		Source:   prior.Source,
		Timeouts: prior.Timeouts,
	}
	if out.Source.IsUnknown() {
		out.Source = types.StringNull()
	}
	switch {
	case !prior.LimitAccess.IsNull() && !prior.LimitAccess.IsUnknown():
		out.LimitAccess = prior.LimitAccess
	default:
		out.LimitAccess = types.BoolValue(st.LimitAccess)
	}
	return out, diags
}

// addCapabilityRestartWarning emits the reboot-required warning when the
// observed state reports a pending restart. The provider never schedules
// a reboot (Add-/Remove-WindowsCapability have no -Restart parameter);
// the operator reboots the host out-of-band.
func addCapabilityRestartWarning(diags *diag.Diagnostics, st *winclient.CapabilityState, op string) {
	if st == nil || !st.RestartPending {
		return
	}
	diags.AddWarning(
		"Reboot required",
		fmt.Sprintf("windows_capability %s of capability %q requires a host reboot (RestartNeeded reported or a pending-reboot OS flag is set). Reboot the target host out-of-band to complete the operation; the provider never reboots automatically.", op, st.Name),
	)
}

// addCapabilityDiag converts a winclient.CapabilityError into a TPF
// diagnostic.
func addCapabilityDiag(diags *diag.Diagnostics, summary string, err error) {
	var ce *winclient.CapabilityError
	if errors.As(err, &ce) {
		detail := ce.Message
		if len(ce.Context) > 0 {
			keys := make([]string, 0, len(ce.Context))
			for k := range ce.Context {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			detail += "\n\nContext:"
			for _, k := range keys {
				detail += fmt.Sprintf("\n  %s = %s", k, ce.Context[k])
			}
		}
		if ce.Cause != nil {
			detail += "\n\nCause: " + ce.Cause.Error()
		}
		if ce.Kind != "" {
			detail += fmt.Sprintf("\n\nKind: %s", ce.Kind)
		}
		diags.AddError(summary, detail)
		return
	}
	diags.AddError(summary, err.Error())
}
