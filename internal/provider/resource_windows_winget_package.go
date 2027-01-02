// Terraform resource lifecycle for windows_winget_package.
//
// Manages the install / update / uninstall lifecycle of a Windows software
// package via the Microsoft Windows Package Manager (winget) by executing
// winget.exe directly over SSH (no PowerShell module required).
//
// Spec alignment: windows_winget_package spec v1 (2026-05-01).
// Framework:      terraform-plugin-framework v1.13.0.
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
	"github.com/hashicorp/terraform-plugin-framework-validators/resourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// wpDefaultTimeout is the fallback per-operation timeout when the user does
// not provide a `timeouts {}` block. winget package operations frequently
// involve large downloads + MSI/MSIX execution, so the default is generous.
const wpDefaultTimeout = 30 * time.Minute

// ---------------------------------------------------------------------------
// Interface assertions
// ---------------------------------------------------------------------------

var (
	_ resource.Resource                     = (*windowsWingetPackageResource)(nil)
	_ resource.ResourceWithConfigure        = (*windowsWingetPackageResource)(nil)
	_ resource.ResourceWithImportState      = (*windowsWingetPackageResource)(nil)
	_ resource.ResourceWithConfigValidators = (*windowsWingetPackageResource)(nil)
	_ resource.ResourceWithModifyPlan       = (*windowsWingetPackageResource)(nil)
)

// NewWindowsWingetPackageResource is the constructor registered in provider.go.
func NewWindowsWingetPackageResource() resource.Resource {
	return &windowsWingetPackageResource{}
}

// windowsWingetPackageResource is the TPF resource type for windows_winget_package.
type windowsWingetPackageResource struct {
	wp winclient.WingetPackageClient
}

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

// windowsWingetPackageModel is the Terraform state/plan model for
// windows_winget_package. Every tfsdk tag matches an attribute key in the
// schema definition below.
type windowsWingetPackageModel struct {
	// Composite identifier: "<source>:<package_id>" (ADR-WP-1).
	ID types.String `tfsdk:"id"`

	// User-facing configuration attributes.
	PackageID   types.String `tfsdk:"package_id"`
	Version     types.String `tfsdk:"version"`
	Source      types.String `tfsdk:"source"`
	Override    types.String `tfsdk:"override"`
	TrackLatest types.Bool   `tfsdk:"track_latest"`

	// Computed observability attributes populated from "winget list".
	InstalledVersion  types.String `tfsdk:"installed_version"`
	AvailableVersion  types.String `tfsdk:"available_version"`
	IsUpdateAvailable types.Bool   `tfsdk:"is_update_available"`
	Name              types.String `tfsdk:"name"`

	// Per-operation timeouts (Create / Read / Update / Delete). See wpDefaultTimeout.
	Timeouts timeouts.Value `tfsdk:"timeouts"`
}

// ---------------------------------------------------------------------------
// Metadata / Schema / Configure / ConfigValidators
// ---------------------------------------------------------------------------

// Metadata sets the resource type name.
func (r *windowsWingetPackageResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_winget_package"
}

// Schema returns the complete TPF schema for the windows_winget_package resource.
func (r *windowsWingetPackageResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages the install / update / uninstall lifecycle of a Windows " +
			"software package via the Microsoft Windows Package Manager (`winget`) by " +
			"executing `winget.exe` directly. " +
			"Access is performed over SSH + PowerShell. " +
			"`winget.exe` (Microsoft App Installer) **must** already be present on the target host; " +
			"the provider does **not** install it.\n\n" +
			"Install scope is always machine-level (`--scope machine`), " +
			"silent mode is always enforced, and package/source agreements are " +
			"always auto-accepted.\n\n" +
			"Payload size is tool-managed and is not hard-capped by the provider " +
			"(unlike `windows_file` / `windows_legacy_package`, whose target-side " +
			"downloads are hard-capped). Before starting the install tool, the provider " +
			"pre-flights at least 1 GiB of free space on the target's system drive and " +
			"fails with `insufficient_disk_space` without starting the tool when that " +
			"headroom is unavailable; a payload larger than the free headroom can " +
			"still fill the volume mid-operation, bounded only by the operation timeout.\n\n" +
			"**Uninstall convergence (`uninstall_not_converged`, #652):** uninstall re-reads " +
			"the host after `winget uninstall` and fails with the typed error kind " +
			"`uninstall_not_converged` when the package is still detected as installed, " +
			"instead of recording state removal as applied; the resource is left in state " +
			"so a retry can converge it. Fix the cause on the host and re-apply.\n\n" +
			"**Import format**: `<source>:<package_id>` " +
			"(e.g. `winget:Microsoft.VisualStudioCode`).",

		Attributes: map[string]schema.Attribute{

			// ---- Identity (ADR-WP-1) ----

			"id": schema.StringAttribute{
				Computed: true,
				Description: "Composite Terraform identifier formatted as " +
					"`<source>:<package_id>` (e.g. `winget:Microsoft.VisualStudioCode`). " +
					"Set on creation and stable for the resource lifetime.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},

			// ---- Configuration attributes ----

			"package_id": schema.StringAttribute{
				Required: true,
				Description: "winget catalog identifier (e.g. `Microsoft.VisualStudioCode`). " +
					"Matched exactly via `--exact`. " +
					"Immutable after creation (ForceNew). Length 1–255.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 255),
					stringvalidator.RegexMatches(
						regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+\-]*$`),
						"must start with an alphanumeric character and contain only "+
							"alphanumeric characters, dots (.), underscores (_), "+
							"plus signs (+), and hyphens (-)",
					),
				},
			},

			"version": schema.StringAttribute{
				Optional: true,
				Description: "Pinned package version (e.g. `1.85.2`). " +
					"When set, a config or pin/installed divergence triggers an in-place " +
					"`winget upgrade` to exactly this version (not ForceNew). " +
					"When null, semantics depend on `track_latest`: null alone means latest " +
					"at Create / whenever Update happens to run for a non-track-freeze reason " +
					"(ADR-WP-5, preserved exactly — clearing a pin back to null upgrades to " +
					"latest, as today); with `track_latest = true` it converges to catalog " +
					"latest on every apply where a newer version is known. " +
					"The sole exception is the true->false transition, which freezes. " +
					"The literal value `\"latest\"` (any case) is invalid; use " +
					"`track_latest = true` instead. Length 1–128 when set.",
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 128),
					stringvalidator.RegexMatches(
						regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+\-]*$`),
						"must start with an alphanumeric character and contain only "+
							"alphanumeric characters, dots (.), underscores (_), "+
							"plus signs (+), and hyphens (-)",
					),
					wingetVersionNotLatestValidator{},
				},
			},

			"source": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("winget"),
				Description: "winget source (catalog) name. Defaults to `winget`. " +
					"Allowed: `winget`, `msstore`. " +
					"Immutable after creation (ForceNew).",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.OneOf("winget", "msstore"),
				},
			},

			"override": schema.StringAttribute{
				Optional: true,
				Description: "Raw extra arguments forwarded to the underlying installer " +
					"via `--override` on `winget install` " +
					"(e.g. MSI properties). " +
					"Immutable after creation (ForceNew). Max 4096 chars. " +
					"Must not contain control characters (U+0000–U+001F, U+007F). " +
					"Pinned and tracked upgrades never re-apply `override`; it applies again " +
					"only when a ForceNew change recreates the resource (fresh install). " +
					"**Do not embed secrets here**: this value is logged by winget " +
					"and stored in Terraform state in plaintext.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.LengthAtMost(4096),
					wingetOverrideValidator{},
				},
			},

			"track_latest": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
				Description: "Opt-in continuous tracking. When true (`version` must be null), " +
					"Read learns the latest catalog version and ModifyPlan surfaces a pending " +
					"in-place upgrade whenever a strictly newer version is known; apply runs " +
					"`winget upgrade` without `--version`. Never downgrades. " +
					"When false (default), `version = null` keeps today's ADR-WP-5 semantics " +
					"exactly: latest at Create, drift-blind in ModifyPlan, and upgrade-to-latest " +
					"whenever an Update runs for another reason (e.g. pin-clear) — EXCEPT the " +
					"true->false transition below. Toggling true->false (`version = null`) " +
					"freezes at the currently installed version: that apply performs no upgrade. " +
					"Tracked upgrades do not re-apply `override`.",
			},

			// ---- Computed observability attributes ----

			"installed_version": schema.StringAttribute{
				Computed: true,
				Description: "Version actually installed on the host " +
					"(reported by `winget list`). " +
					"Populated on Create, Read, and Update. UseStateForUnknown; " +
					"ModifyPlan marks it unknown to force a planned update " +
					"(pinned mismatch and track_latest newer-available paths). " +
					"Unparseable `winget list` output, or an empty or " +
					"ellipsis-truncated version remaining after the `winget export` " +
					"fallback, fails the operation with an error instead of " +
					"recording an empty version; fix the winget parse/export " +
					"failure, uninstall the package, or remove from state to escape.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},

			"available_version": schema.StringAttribute{
				Computed: true,
				Description: "Latest version known from the source catalog at the last " +
					"Create/Read/Update. Empty string means unknown (ARP-only entry, " +
					"no catalog row, or availability probe degraded), NOT 'already latest' " +
					"as a guarantee. Populated on Create, Read, and Update. " +
					"UseStateForUnknown.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},

			"is_update_available": schema.BoolAttribute{
				Computed: true,
				Description: "True exactly when `available_version` is strictly newer than " +
					"`installed_version` per WingetVersionIsNewer (both non-empty). " +
					"False when equal (numeric-normalised), older, empty/unknown, or " +
					"not clearly newer (differing non-numeric remainders). " +
					"Computed provider-side from the two strings on Create/Read/Update; " +
					"never taken from the client. UseStateForUnknown.",
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
			},

			"name": schema.StringAttribute{
				Computed: true,
				Description: "Human-readable package display name " +
					"(reported by `winget list`). " +
					"Populated on Create, Read, and Update.",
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

// Configure stores the shared SSH client and creates the winget package
// sub-client. Called by the framework after provider Configure.
func (r *windowsWingetPackageResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.wp = winclient.NewWingetPackageClient(c)
}

// ModifyPlan surfaces a pending upgrade as a planned update by marking
// plan.InstalledVersion, plan.AvailableVersion, plan.IsUpdateAvailable and
// plan.Name unknown. The availability pair must be marked alongside
// installed_version: all are Computed with UseStateForUnknown, and Update
// recomputes them (and Name) from the post-upgrade state (reaching the
// catalog latest flips the pair to ""/false), so leaving them known would
// contradict the applied result ("Provider produced inconsistent result
// after apply", F01/F02).
//
// Branch 1 (pinned, plan.Version set) is the pre-enhancement behaviour:
// without it, a silently unconverged upgrade (winget reporting a benign
// no-op code while the pin is unmet) records the pin as satisfied and every
// later plan says No changes against a lying state (aggressive CLI campaign,
// 2026-11-17). Marking installed_version unknown forces Update, whose
// post-condition fails loudly if the upgrade still does not converge.
//
// Branch 2 (track_latest=true, version null) marks unknown iff prior state
// proves a strictly newer catalog version is available (recomputed from
// the state strings via WingetVersionIsNewer, never trusted from
// state.IsUpdateAvailable). Any missing/empty/unknown guard value defeats
// Branch 2 alone — no blind update on every plan.
//
// Branch 3 (config-diff-triggered Update, F02): any non-freeze config diff
// that has already triggered an Update reaching client.Update (Update cases
// 1/2/4) also marks unknown, because that Update recomputes the same set.
// The diff is pin-clear (state version known non-empty -> plan version
// null), a version diff (both known, differing), a track_latest diff (both
// known non-null, differing), or a timeouts diff. The decision is computed
// BEFORE the Branch 1/Branch 2 early returns so a satisfied pin or a
// Branch-2 guard failure cannot bypass it (e.g. satisfied pin + timeouts
// diff, or track false->true with no newer available version). ForceNew
// diffs (package_id/source/override) are excluded: replacement plans
// already get unknown computed attributes via the create path. An unknown
// plan version proves no diff: neither pin-clear nor version-diff fires.
//
// Exclusions: the true->false freeze (Update case 3, mirror its exact
// condition: plan version null, plan track not known-true, prior state
// track known-true) marks nothing — its Read-only recomputation is the
// same refreshed values the plan already carries. The legacy/import settle
// (state track/version null or unknown -> plan default false/null) marks
// nothing: track-diff requires both sides known non-null and pin-clear
// requires a known non-empty state version. Drift-blind false+null with
// NO config diff therefore marks nothing and stays plan exit 0 (ADR-WP-5).
func (r *windowsWingetPackageResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || req.State.Raw.IsNull() {
		return // create / destroy
	}
	var plan, state windowsWingetPackageModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Compute every decision BEFORE any Branch 1/Branch 2 early return
	// (F02): a satisfied-pin return or a Branch-2 guard return must not
	// bypass the config-diff trigger below.

	// Freeze — mirror Update case 3 exactly: plan track null/unknown
	// counts as false, prior state track null/unknown counts as false.
	planTrackLatest := !plan.TrackLatest.IsNull() && !plan.TrackLatest.IsUnknown() && plan.TrackLatest.ValueBool()
	priorTrackLatest := !state.TrackLatest.IsNull() && !state.TrackLatest.IsUnknown() && state.TrackLatest.ValueBool()
	freeze := plan.Version.IsNull() && !planTrackLatest && priorTrackLatest

	// Branch 1 — PINNED mismatch (plan.Version non-null and known, state
	// installed known, not numerically equal).
	branch1Mismatch := !plan.Version.IsNull() && !plan.Version.IsUnknown() &&
		!state.InstalledVersion.IsNull() && !state.InstalledVersion.IsUnknown() &&
		!winclient.WingetVersionsEqual(plan.Version.ValueString(), state.InstalledVersion.ValueString())

	// Branch 2 — TRACK newer (plan.Version null AND plan.TrackLatest
	// known-true, state available/installed known non-empty and available
	// strictly newer).
	branch2TrackNewer := plan.Version.IsNull() && planTrackLatest &&
		!state.AvailableVersion.IsNull() && !state.AvailableVersion.IsUnknown() && state.AvailableVersion.ValueString() != "" &&
		!state.InstalledVersion.IsNull() && !state.InstalledVersion.IsUnknown() && state.InstalledVersion.ValueString() != "" &&
		winclient.WingetVersionIsNewer(state.AvailableVersion.ValueString(), state.InstalledVersion.ValueString())

	// Branch 3 config-diff trigger (non-freeze only).
	pinClear := !state.Version.IsNull() && !state.Version.IsUnknown() && state.Version.ValueString() != "" && plan.Version.IsNull()
	versionDiff := !plan.Version.IsUnknown() && !state.Version.IsUnknown() && !plan.Version.Equal(state.Version)
	trackDiff := !plan.TrackLatest.IsNull() && !plan.TrackLatest.IsUnknown() &&
		!state.TrackLatest.IsNull() && !state.TrackLatest.IsUnknown() &&
		!plan.TrackLatest.Equal(state.TrackLatest)
	timeoutsDiff := !plan.Timeouts.Equal(state.Timeouts)
	configDiffTrigger := !freeze && (pinClear || versionDiff || trackDiff || timeoutsDiff)

	if freeze {
		return // Update case 3 is Read-only: keep the planned computed values
	}
	if branch1Mismatch || branch2TrackNewer || configDiffTrigger {
		plan.InstalledVersion = types.StringUnknown()
		plan.AvailableVersion = types.StringUnknown()
		plan.IsUpdateAvailable = types.BoolUnknown()
		plan.Name = types.StringUnknown()
		resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
	}
	// Fallthrough (incl. drift-blind false+null with no config diff and
	// the legacy/import settle): mark nothing.
}

// ConfigValidators returns resource-level cross-field validators.
// track_latest and version are mutually exclusive: a config setting both
// (track_latest=true explicitly together with a pinned version, or even
// track_latest=false together with version — Conflicting fires whenever
// both attributes are set in config, regardless of the bool value) is a
// plan-time error. To pin, omit track_latest; to track, omit version.
func (r *windowsWingetPackageResource) ConfigValidators(_ context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{
		resourcevalidator.Conflicting(
			path.MatchRoot("track_latest"),
			path.MatchRoot("version"),
		),
	}
}

// ---------------------------------------------------------------------------
// CRUD handlers
// ---------------------------------------------------------------------------

// Create installs a new package via "winget install" (EC-1, EC-2
// pre-flights are inside the client). Populates computed attributes on success.
func (r *windowsWingetPackageResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan windowsWingetPackageModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Apply per-operation timeout (defaults to wpDefaultTimeout when unset).
	createTimeout, diags := plan.Timeouts.Create(ctx, wpDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()

	// TrackLatest is informational on Install (the client ignores it for
	// convergence — being behind the latest available is not an install
	// failure; the client's install post-condition #556 only rejects a
	// package that is undetected after install or off-pin). Null/unknown
	// reads false.
	trackLatest := false
	if !plan.TrackLatest.IsNull() && !plan.TrackLatest.IsUnknown() {
		trackLatest = plan.TrackLatest.ValueBool()
	}

	input := winclient.WingetPackageInput{
		PackageID:   plan.PackageID.ValueString(),
		Source:      plan.Source.ValueString(),
		Version:     plan.Version.ValueString(),  // empty string when null → "latest"
		Override:    plan.Override.ValueString(), // empty string when null → no override
		TrackLatest: trackLatest,
	}

	tflog.Debug(ctx, "windows_winget_package Create", map[string]interface{}{
		"package_id": input.PackageID,
		"source":     input.Source,
		"version":    input.Version,
	})

	state, err := r.wp.Install(ctx, input)
	if err != nil {
		addWPDiag(&resp.Diagnostics, err, "Create")
		return
	}

	// EC-6: emit a warning when winget signals a reboot is required.
	if state != nil && state.RebootRequired {
		resp.Diagnostics.AddWarning(
			"Windows reboot required",
			fmt.Sprintf(
				"Package %q from source %q was installed successfully, but the host "+
					"requires a reboot to complete the installation.",
				input.PackageID, input.Source,
			),
		)
	}

	// Build the Terraform state from the plan + remote observations.
	plan.ID = types.StringValue(plan.Source.ValueString() + ":" + plan.PackageID.ValueString())
	if state != nil {
		plan.InstalledVersion = types.StringValue(state.InstalledVersion)
		plan.Name = types.StringValue(state.Name)
		plan.AvailableVersion = types.StringValue(state.AvailableVersion)
		plan.IsUpdateAvailable = types.BoolValue(winclient.WingetVersionIsNewer(state.AvailableVersion, state.InstalledVersion))
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// Read refreshes the computed attributes from "winget list". If the
// package is absent (EC-3 drift), the resource is removed from state so
// Terraform re-creates it on the next apply. The desired `version` attribute
// is preserved unchanged (ADR-WP-5: no permadiff on "latest" semantics).
func (r *windowsWingetPackageResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state windowsWingetPackageModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := state.Timeouts.Read(ctx, wpDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	tflog.Debug(ctx, "windows_winget_package Read", map[string]interface{}{
		"package_id": state.PackageID.ValueString(),
		"source":     state.Source.ValueString(),
	})

	remote, err := r.wp.Read(ctx, state.PackageID.ValueString(), state.Source.ValueString())
	if err != nil {
		addWPDiag(&resp.Diagnostics, err, "Read")
		return
	}

	// EC-3: package removed out of band → signal drift.
	if remote == nil {
		resp.State.RemoveResource(ctx)
		return
	}

	// Update only the computed observability attributes; the desired `version`
	// is intentionally NOT updated to avoid permadiff (ADR-WP-5).
	state.InstalledVersion = types.StringValue(remote.InstalledVersion)
	state.Name = types.StringValue(remote.Name)
	state.AvailableVersion = types.StringValue(remote.AvailableVersion)
	state.IsUpdateAvailable = types.BoolValue(winclient.WingetVersionIsNewer(remote.AvailableVersion, remote.InstalledVersion))

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// Update applies the desired-version change via "winget upgrade", with one
// exception: the track_latest true->false transition with version=null
// freezes (case 3 below — Read only, no mutating winget command). Pinned
// (case 1), tracked (case 2) and legacy false+null (case 4) updates all call
// client.Update; Override is never set here (install-only, preserved).
func (r *windowsWingetPackageResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan windowsWingetPackageModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	var state windowsWingetPackageModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	updateTimeout, diags := plan.Timeouts.Update(ctx, wpDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	// Desired-mode translation (spec update_translation). Plan track_latest
	// null/unknown counts as false; the freeze transition additionally
	// requires prior STATE track_latest to be KNOWN true.
	planTrackLatest := false
	if !plan.TrackLatest.IsNull() && !plan.TrackLatest.IsUnknown() {
		planTrackLatest = plan.TrackLatest.ValueBool()
	}
	priorTrackLatest := false
	if !state.TrackLatest.IsNull() && !state.TrackLatest.IsUnknown() {
		priorTrackLatest = state.TrackLatest.ValueBool()
	}

	// Case 1 (pinned: plan.Version non-null), case 2 (track: version null +
	// track_latest true) and case 4 (legacy false+null: every other
	// false+null Update, incl. pin-clear) share this input shape — Version
	// is the pin or "" ("latest") and TrackLatest is the plan bool (false
	// in every valid pinned config; the Conflicting validator rejects
	// pin+track together). Case 3 below never reaches client.Update.
	input := winclient.WingetPackageInput{
		PackageID:   plan.PackageID.ValueString(),
		Source:      plan.Source.ValueString(),
		Version:     plan.Version.ValueString(), // "" when cleared → "latest"
		TrackLatest: planTrackLatest,
	}

	tflog.Debug(ctx, "windows_winget_package Update", map[string]interface{}{
		"package_id":    input.PackageID,
		"source":        input.Source,
		"plan_version":  input.Version,
		"prior_version": state.Version.ValueString(),
		"installed_now": state.InstalledVersion.ValueString(),
	})

	var remote *winclient.WingetPackageState
	var err error
	if plan.Version.IsNull() && !planTrackLatest && priorTrackLatest {
		// Case 3 — FREEZE, only on the true->false transition: NO
		// client.Update at all (with any Version). A Read refreshes the
		// computed attributes only; desired version/track_latest come
		// from the plan below. (Translating to Version=installed was
		// rejected: the client's stale-state pre-check could turn an
		// external upgrade into a disguised pin/downgrade.)
		remote, err = r.wp.Read(ctx, input.PackageID, input.Source)
		if err != nil {
			addWPDiag(&resp.Diagnostics, err, "Update")
			return
		}
		if remote == nil {
			// Package removed out of band during apply (EC-3-consistent).
			resp.State.RemoveResource(ctx)
			return
		}
	} else {
		remote, err = r.wp.Update(ctx, input)
		if err != nil {
			addWPDiag(&resp.Diagnostics, err, "Update")
			return
		}
	}

	// EC-6: warn on reboot required.
	if remote != nil && remote.RebootRequired {
		resp.Diagnostics.AddWarning(
			"Windows reboot required",
			fmt.Sprintf(
				"Package %q from source %q was updated successfully, but the host "+
					"requires a reboot to complete the update.",
				input.PackageID, input.Source,
			),
		)
	}

	// Preserve the stable ID (does not change on update).
	plan.ID = state.ID
	if remote != nil {
		plan.InstalledVersion = types.StringValue(remote.InstalledVersion)
		plan.Name = types.StringValue(remote.Name)
		plan.AvailableVersion = types.StringValue(remote.AvailableVersion)
		plan.IsUpdateAvailable = types.BoolValue(winclient.WingetVersionIsNewer(remote.AvailableVersion, remote.InstalledVersion))
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// Delete uninstalls the package via "winget uninstall".
// NO_APPLICATIONS_FOUND is treated as success for idempotency (EC-3).
// A reboot exit code emits a warning but does not fail the deletion (EC-6).
func (r *windowsWingetPackageResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state windowsWingetPackageModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	deleteTimeout, diags := state.Timeouts.Delete(ctx, wpDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	tflog.Debug(ctx, "windows_winget_package Delete", map[string]interface{}{
		"package_id": state.PackageID.ValueString(),
		"source":     state.Source.ValueString(),
	})

	result, err := r.wp.Uninstall(ctx, state.PackageID.ValueString(), state.Source.ValueString())
	if err != nil {
		addWPDiag(&resp.Diagnostics, err, "Delete")
		return
	}

	// EC-6: warn on reboot required.
	if result != nil && result.RebootRequired {
		resp.Diagnostics.AddWarning(
			"Windows reboot required",
			fmt.Sprintf(
				"Package %q from source %q was uninstalled successfully, but the host "+
					"requires a reboot to finalise the removal.",
				state.PackageID.ValueString(), state.Source.ValueString(),
			),
		)
	}
	// Terraform removes the resource from state automatically after Delete.
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

// ImportState parses the import ID in "<source>:<package_id>" format (EC-11).
// The split is performed on the first colon only, for future-proofing against
// package IDs that might contain colons. Only the identity attributes (id,
// package_id, source) are seeded here — every other attribute is left null
// with its schema type intact so the subsequent Read call can populate the
// computed attributes. A full-model Set with a zero timeouts.Value would
// produce an untyped empty object and fail with a Value Conversion Error.
func (r *windowsWingetPackageResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	// Trim outer whitespace (copy-paste padding) before parsing, mirroring
	// windows_legacy_package ImportState. Each part is trimmed as well so a
	// padded ID seeds the canonical "<source>:<package_id>" identity instead
	// of an ID with stray spaces that would fail the subsequent Read
	// (aggressive CLI campaign, 2026-11-17).
	id := strings.TrimSpace(req.ID)
	parts := strings.SplitN(id, ":", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		resp.Diagnostics.AddError(
			"Invalid import ID format",
			fmt.Sprintf(
				"Expected \"<source>:<package_id>\" "+
					"(e.g. \"winget:Microsoft.VisualStudioCode\"), got: %q.\n\n"+
					"Split is on the first colon; both source and package_id must be non-empty.",
				req.ID,
			),
		)
		return
	}
	source := strings.TrimSpace(parts[0])
	packageID := strings.TrimSpace(parts[1])
	id = source + ":" + packageID

	// Fail fast on sources the schema forbids: `source` carries a
	// OneOf("winget", "msstore") validator, so any other value could only
	// fail later at Read over SSH (aggressive CLI campaign, 2026-11-17:
	// "foo:7zip.7zip" cost an SSH round-trip before surfacing an `unknown`
	// Read error). The package catalog namespace stays unchecked here on
	// purpose (open-ended, colon-tolerant by design).
	if source != "winget" && source != "msstore" {
		resp.Diagnostics.AddError(
			"Invalid import ID source",
			fmt.Sprintf(
				"Unsupported source %q in import ID %q. "+
					"Allowed sources: \"winget\", \"msstore\" "+
					"(e.g. \"winget:Microsoft.VisualStudioCode\").",
				source, req.ID,
			),
		)
		return
	}

	// Seed the state with just enough for Read to run.
	// version and override are unknown at import time → null (correct semantic).
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("package_id"), packageID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("source"), source)...)
}

// ---------------------------------------------------------------------------
// Validators
// ---------------------------------------------------------------------------

// wingetOverrideValidator rejects override values containing C0 control
// characters (U+0000–U+001F) or DEL (U+007F). These bytes break PowerShell
// argument quoting and cannot be safely forwarded to the installer.
type wingetOverrideValidator struct{}

func (v wingetOverrideValidator) Description(_ context.Context) string {
	return "override must not contain control characters (U+0000–U+001F, U+007F)."
}

func (v wingetOverrideValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// wingetOverrideControlCharRe matches C0 control characters and DEL.
var wingetOverrideControlCharRe = regexp.MustCompile("[\x00-\x1f\x7f]")

// ValidateString implements validator.String.
func (v wingetOverrideValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	val := req.ConfigValue.ValueString()
	loc := wingetOverrideControlCharRe.FindStringIndex(val)
	if loc == nil {
		return
	}
	resp.Diagnostics.AddAttributeError(
		req.Path,
		"Invalid override value",
		fmt.Sprintf(
			"override must not contain control characters (U+0000–U+001F, U+007F); "+
				"found a control character at byte offset %d. "+
				"Escape or remove the offending character before applying.",
			loc[0],
		),
	)
}

// wingetVersionNotLatestValidator rejects the literal version value
// "latest" (case-insensitive, whole-value match only). "latest" is not a
// winget version: previously it passed validation and failed remotely as
// version_not_available. To track the latest catalog version, omit
// version and set track_latest = true instead. Values such as "latest1"
// or "Latest-1.0" are NOT rejected by this validator (spec:
// version_latest_validator); the existing regex still applies to them.
type wingetVersionNotLatestValidator struct{}

func (v wingetVersionNotLatestValidator) Description(_ context.Context) string {
	return "version must not be the literal value \"latest\"; omit version and set track_latest = true to track the latest catalog version."
}

func (v wingetVersionNotLatestValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// ValidateString implements validator.String.
func (v wingetVersionNotLatestValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if !strings.EqualFold(strings.TrimSpace(req.ConfigValue.ValueString()), "latest") {
		return
	}
	resp.Diagnostics.AddAttributeError(
		req.Path,
		"Invalid version value",
		"\"latest\" is not a winget version. Omit version and set "+
			"track_latest = true instead to converge on the latest catalog version.",
	)
}

// ---------------------------------------------------------------------------
// Diagnostic helper
// ---------------------------------------------------------------------------

// addWPDiag translates a WingetPackageError into a Terraform error diagnostic.
// All context key-value pairs from the error are appended to the detail string
// in sorted order to make diagnostics deterministic across runs.
func addWPDiag(diags *diag.Diagnostics, err error, op string) {
	var we *winclient.WingetPackageError
	if errors.As(err, &we) {
		summary := fmt.Sprintf("%s [%s]", operationFailedTitle(op, "windows_winget_package"), we.Kind)
		detail := we.Message
		if we.Cause != nil {
			detail += ": " + we.Cause.Error()
		}
		if len(we.Context) > 0 {
			keys := make([]string, 0, len(we.Context))
			for k := range we.Context {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var parts []string
			for _, k := range keys {
				parts = append(parts, k+"="+we.Context[k])
			}
			detail += "\n\nContext: " + strings.Join(parts, ", ")
		}
		diags.AddError(summary, detail)
		return
	}
	diags.AddError(
		operationFailedTitle(op, "windows_winget_package"),
		err.Error(),
	)
}

// Ensure the path package is used (imported for ImportState SetAttribute paths).
var _ = path.Root
