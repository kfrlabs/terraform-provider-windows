// Package provider: windows_pagefile resource implementation.
//
// This file contains the TPF schema, model, cross-field config validator
// and CRUD + ImportState handler stubs for the windows_pagefile resource.
// All SSH interaction is delegated to winclient.PagefileClient
// (internal/winclient).
//
// The pagefile configuration is a singleton: the host always has exactly
// one pending configuration, so Create and Update share the same Set
// operation, Read refreshes from the live host and never removes the
// resource from state, and Delete makes no remote change unless
// restore_on_destroy re-applies the pre-existing pending configuration
// captured into private state at Create (or import) time. Changes are
// written to the persistent pending configuration and require a reboot
// to take effect; the provider reports reboot_required and never
// reboots the host (windows_timezone / windows_ntp precedent).
//
// Spec alignment: windows_pagefile spec (issue #498).
// Framework:       terraform-plugin-framework v1.13.0.
//
// Drift always compares the pending configuration (volumes +
// automatic_managed); active_volumes and reboot_required are computed
// outputs and never produce a diff, so a pending reboot never causes an
// apply loop. On mutating operations a true reboot_required emits a
// warning diagnostic (never an error) and the host is never rebooted.
package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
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
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ resource.Resource                     = (*windowsPagefileResource)(nil)
	_ resource.ResourceWithConfigure        = (*windowsPagefileResource)(nil)
	_ resource.ResourceWithImportState      = (*windowsPagefileResource)(nil)
	_ resource.ResourceWithConfigValidators = (*windowsPagefileResource)(nil)
	_ resource.ResourceWithModifyPlan       = (*windowsPagefileResource)(nil)
)

// NewWindowsPagefileResource is the constructor registered in provider.go.
func NewWindowsPagefileResource() resource.Resource { return &windowsPagefileResource{} }

// windowsPagefileResource is the TPF resource type for windows_pagefile.
type windowsPagefileResource struct {
	pagefile winclient.PagefileClient
}

// pagefileDefaultTimeout is the fallback per-operation timeout when the
// user does not provide a `timeouts {}` block. Registry writes are fast,
// but CIM queries and the Win32_ComputerSystem flag write can stall on
// an unhealthy host; 10m keeps a stalled session from blocking Terraform
// indefinitely (windows_hostname / windows_dns_client precedent).
const pagefileDefaultTimeout = 10 * time.Minute

// pagefilePrivateKey is the private-state key holding the JSON-encoded
// pre-existing pending pagefile configuration captured at Create (or
// import) time. Delete with restore_on_destroy re-applies it verbatim.
const pagefilePrivateKey = "original_state"

// windowsPagefileVolumeModel is one element of the volumes list. Field
// tags match the nested attribute names declared in the schema below.
type windowsPagefileVolumeModel struct {
	DriveLetter   types.String `tfsdk:"drive_letter"`
	InitialSizeMB types.Int64  `tfsdk:"initial_size_mb"`
	MaximumSizeMB types.Int64  `tfsdk:"maximum_size_mb"`
	NoPagefile    types.Bool   `tfsdk:"no_pagefile"`
}

// windowsPagefileActiveVolumeModel is one element of the active_volumes
// list (computed-only runtime projection). Field tags match the nested
// attribute names declared in the schema below.
type windowsPagefileActiveVolumeModel struct {
	DriveLetter     types.String `tfsdk:"drive_letter"`
	AllocatedSizeMB types.Int64  `tfsdk:"allocated_size_mb"`
	CurrentUsageMB  types.Int64  `tfsdk:"current_usage_mb"`
	PeakUsageMB     types.Int64  `tfsdk:"peak_usage_mb"`
}

// windowsPagefileModel is the Terraform state/plan model for the
// windows_pagefile resource. Field tags match the snake_case attribute
// names declared in the schema below.
//
// ID is anchored on MachineID (HKLM MachineGuid): it survives pagefile
// changes and is refreshed from the live host on every Read.
type windowsPagefileModel struct {
	ID                      types.String   `tfsdk:"id"`
	AutomaticManaged        types.Bool     `tfsdk:"automatic_managed"`
	Volumes                 types.List     `tfsdk:"volumes"`
	TotalInitialSizeMB      types.Int64    `tfsdk:"total_initial_size_mb"`
	TotalMaximumSizeMB      types.Int64    `tfsdk:"total_maximum_size_mb"`
	RebootRequired          types.Bool     `tfsdk:"reboot_required"`
	ActiveVolumes           types.List     `tfsdk:"active_volumes"`
	RestoreOnDestroy        types.Bool     `tfsdk:"restore_on_destroy"`
	RestoreSnapshotCaptured types.Bool     `tfsdk:"restore_snapshot_captured"`
	Timeouts                timeouts.Value `tfsdk:"timeouts"`
}

// pagefileTimeoutsOpts declares which per-operation timeouts the resource
// exposes. The schema derives from it; keep the values together with the
// handlers, since a null timeouts value whose attribute types disagree
// with the schema is rejected by the framework as a provider type error.
var pagefileTimeoutsOpts = timeouts.Opts{
	Create: true,
	Read:   true,
	Update: true,
	Delete: true,
}

// Shared drive letter validator regex so the schema and any future
// validator message stay in sync. Compiled once at package load.
var (
	pagefileDriveLetterRegex     = regexp.MustCompile(`^[A-Za-z]:?$`)
	pagefileDriveLetterRegexDesc = "must be a single drive letter A-Z with an optional colon (e.g. C, c: or C:)"
)

// windowsPagefileVolumesPlanModifier stabilises the planned volumes list
// for this Optional+Computed attribute:
//
//   - Unconfigured (config null) with a known prior state: reuse the
//     prior state value (UseStateForUnknown semantics) — unless the
//     planned automatic_managed mode is true, in which case the planned
//     volumes are the empty list regardless of prior state (F03: a
//     custom -> automatic flip that omits volumes must not resurrect the
//     prior custom entries, which would fail apply with
//     automatic_managed_conflict). Without the reuse the computed list
//     becomes unknown on every update — in automatic mode the projected
//     empty list would never settle.
//   - Known planned list: sort the elements by canonical drive letter
//     and try up to three sorted candidates through the same
//     pagefileVolumesCandidateAllowed guard, canonical first (F02;
//     the partitionGPTTypeCanonicalizeModifier /
//     volumeFileSystemCanonicalizeModifier guard pattern): (1) the
//     sorted list with canonical drive_letter spelling (C:); (2) the
//     sorted list borrowing the prior-state drive_letter spelling at
//     each landing index when the canonical letters match there (the
//     element's own spelling otherwise); (3) the sorted list with each
//     element's configured spelling preserved (a mere reorder). The
//     first admitted candidate is assigned; when none is admitted the
//     planned value — equal to config — is left untouched. Core
//     forbids a planned leaf that disagrees with its non-null config
//     leaf unless it exactly matches prior state at the same path, so
//     on create (null/unknown prior state, or a prior list with no
//     element at that index) or on a genuine change no candidate can
//     rewrite a leaf to a non-matching value, and the guard checks
//     every leaf at every index, so a sort that would land a resized
//     element on a mismatching index is left untouched too, not just
//     spelling rewrites. Why candidate (2) is needed: on create with
//     an unsorted non-canonical config ([d, c]) every candidate is
//     rejected and planned stays equal to config, and the Create
//     projection records that planned order verbatim (F09:
//     pagefileStateToModelPlannedOrder), preserving the configured
//     spellings, so applied state equals planned state and core
//     accepts the apply. The next refresh (Read) then sorts the
//     state to [c, d]. The canonical candidate [C:, D:] then
//     matches neither config (leaf0 "d") nor prior state (leaf0
//     "c") at any index, so candidate (1) alone would leave planned
//     [d, c] != state [c, d] forever — a perpetual reorder diff as
//     Update re-projects the same sorted state. Candidate (2)
//     rebuilds [c, d] by borrowing
//     the prior spelling at each landing index, exactly equals prior
//     state, and is admitted whole-list, so (with ModifyPlan) the
//     second plan goes empty. On update where the canonical
//     candidate already matches prior state — config "c" vs state
//     "C:", or a mere reorder of otherwise unchanged volumes against
//     canonical state — candidate (1) is still assigned first and
//     the plan goes empty exactly as before.
//
// Elements whose drive letter is unknown, null or invalid are left
// untouched: validation/apply surface the real problem, and a partially
// unknown list cannot be sorted reliably.
type windowsPagefileVolumesPlanModifier struct{}

// Description returns the plan modifier description.
func (windowsPagefileVolumesPlanModifier) Description(context.Context) string {
	return "Reuses the prior state volumes when unconfigured and sorts planned volumes by canonical drive letter."
}

// MarkdownDescription returns the plan modifier markdown description.
func (m windowsPagefileVolumesPlanModifier) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

// pagefilePlannedAutomaticManaged resolves the planned
// automatic_managed sibling for the volumes plan modifier from
// req.Config, falling back to req.Plan. The second result reports
// whether a value was decidable at all: a null value means
// "unconfigured" (the schema default false applies), an unknown value
// means the mode cannot be judged yet. When neither config nor plan
// carries a readable value (bare unit-test requests), it reports
// undecidable so the caller leaves the planned value untouched — the
// framework always populates both live. The schema guard mirrors the
// iis_site precedent: bare requests without a schema keep working.
func pagefilePlannedAutomaticManaged(ctx context.Context, req planmodifier.ListRequest) (types.Bool, bool) {
	if req.Config.Schema != nil {
		var automatic types.Bool
		if diags := req.Config.GetAttribute(ctx, path.Root("automatic_managed"), &automatic); !diags.HasError() {
			return automatic, true
		}
	}
	if req.Plan.Schema != nil {
		var automatic types.Bool
		if diags := req.Plan.GetAttribute(ctx, path.Root("automatic_managed"), &automatic); !diags.HasError() {
			return automatic, true
		}
	}
	return types.BoolUnknown(), false
}

// PlanModifyList implements planmodifier.List.
func (windowsPagefileVolumesPlanModifier) PlanModifyList(ctx context.Context, req planmodifier.ListRequest, resp *planmodifier.ListResponse) {
	if req.ConfigValue.IsNull() && !req.StateValue.IsNull() && !req.StateValue.IsUnknown() &&
		(req.PlanValue.IsUnknown() || req.PlanValue.IsNull()) {
		automatic, decided := pagefilePlannedAutomaticManaged(ctx, req)
		switch {
		case !decided || automatic.IsUnknown():
			// Mode undecidable (unknown variable) or no readable
			// config/plan (bare request): leave the planned value
			// untouched instead of guessing a mode.
			return
		case !automatic.IsNull() && automatic.ValueBool():
			// Automatic mode (F03): volumes must plan empty
			// regardless of prior state. Reusing the prior
			// custom entries here planned automatic_managed=true
			// with volumes=[...], which apply then rejected with
			// automatic_managed_conflict; the config validator
			// already accepts null volumes as the documented
			// automatic-mode spelling.
			empty, diags := types.ListValue(pagefileVolumeElementObjectType(), []attr.Value{})
			resp.Diagnostics.Append(diags...)
			if diags.HasError() {
				return
			}
			resp.PlanValue = empty
			return
		default:
			// Custom mode (or null automatic_managed taking the
			// schema default false): reuse prior state volumes.
			resp.PlanValue = req.StateValue
			return
		}
	}
	if req.PlanValue.IsNull() || req.PlanValue.IsUnknown() {
		return
	}
	elems := req.PlanValue.Elements()
	if len(elems) == 0 {
		return
	}
	type entry struct {
		canonical    string
		plannedObj   types.Object
		canonicalObj types.Object
	}
	entries := make([]entry, 0, len(elems))
	plannedObjs := make([]types.Object, 0, len(elems))
	for _, elem := range elems {
		obj, ok := elem.(types.Object)
		if !ok || obj.IsUnknown() || obj.IsNull() {
			return
		}
		plannedObjs = append(plannedObjs, obj)
		attrs := obj.Attributes()
		drive, ok := attrs["drive_letter"].(types.String)
		if !ok || drive.IsUnknown() || drive.IsNull() {
			return
		}
		canonical, err := winclient.NormalizePagefileDriveLetter(drive.ValueString())
		if err != nil {
			return
		}
		newObj, built := pagefileVolumeWithDriveLetter(obj, canonical)
		if !built {
			return
		}
		entries = append(entries, entry{canonical: canonical, plannedObj: obj, canonicalObj: newObj})
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].canonical < entries[j].canonical })

	configElems, configValid, configOK := pagefileVolumeObjectElements(req.ConfigValue)
	if !configOK || len(configElems) != len(entries) {
		// No decodable configured list of matching length (bare
		// request, or a null/unknown config list): the
		// pre-modifier planned elements are the config-derived
		// baseline core compares against.
		configElems = plannedObjs
		configValid = make([]bool, len(plannedObjs))
		for i := range configValid {
			configValid[i] = true
		}
	}
	stateElems, stateValid, stateOK := pagefileVolumeObjectElements(req.StateValue)
	if !stateOK {
		stateElems, stateValid = nil, nil
	}

	// F02 guard: only assign a sorted candidate when every planned
	// leaf at every index either equals its config leaf or exactly
	// matches prior state (see pagefileVolumesCandidateAllowed), so
	// no assigned leaf can trip core's "Provider produced invalid
	// plan" check. Candidates are tried canonical first (preserving
	// the established update convergence config "c" vs state "C:"),
	// then the prior-spelling candidate, then the
	// spelling-preserved reorder. The prior-spelling candidate is
	// what makes a create with an unsorted non-canonical config
	// ([d, c]) converge on the second plan: the Create projection
	// records the planned order ([d, c], F09), the next refresh
	// sorts it preserving spellings ([c, d]), and borrowing the
	// prior spelling at each landing index rebuilds exactly that
	// refreshed list, while the canonical candidate's leaf0 ("C:")
	// matches neither config ("d") nor prior state ("c"). On
	// create there is no prior state, so a non-canonical spelling
	// ("c") admits only a candidate equal to config, and an
	// unsorted config admits nothing — the planned value stays
	// equal to config, and the Create/Update projection orders the
	// applied state by that planned value (F09) so applied equals
	// planned and core accepts the apply.
	canonicalCandidate := make([]types.Object, len(entries))
	priorSpellingCandidate := make([]types.Object, len(entries))
	preservedCandidate := make([]types.Object, len(entries))
	for i, e := range entries {
		canonicalCandidate[i] = e.canonicalObj
		preservedCandidate[i] = e.plannedObj
		priorSpellingCandidate[i] = e.plannedObj
		if i < len(stateElems) && i < len(stateValid) && stateValid[i] &&
			!stateElems[i].IsNull() && !stateElems[i].IsUnknown() {
			if priorDrive, ok := stateElems[i].Attributes()["drive_letter"].(types.String); ok &&
				!priorDrive.IsNull() && !priorDrive.IsUnknown() {
				if priorCanonical, err := winclient.NormalizePagefileDriveLetter(priorDrive.ValueString()); err == nil &&
					priorCanonical == e.canonical {
					if borrowed, built := pagefileVolumeWithDriveLetter(e.plannedObj, priorDrive.ValueString()); built {
						priorSpellingCandidate[i] = borrowed
					}
				}
			}
		}
	}
	for _, candidate := range [][]types.Object{canonicalCandidate, priorSpellingCandidate, preservedCandidate} {
		if !pagefileVolumesCandidateAllowed(candidate, configElems, stateElems, configValid, stateValid) {
			continue
		}
		vals := make([]attr.Value, len(candidate))
		for i, obj := range candidate {
			vals[i] = obj
		}
		newList, diags := types.ListValue(pagefileVolumeElementObjectType(), vals)
		if diags.HasError() {
			return
		}
		resp.PlanValue = newList
		return
	}
}

// pagefileVolumeWithDriveLetter returns obj with its drive_letter leaf
// replaced by spelling. The second result is false when the rebuilt
// object cannot be constructed (callers treat that as leave-untouched).
func pagefileVolumeWithDriveLetter(obj types.Object, spelling string) (types.Object, bool) {
	attrs := obj.Attributes()
	newAttrs := make(map[string]attr.Value, len(attrs)+1)
	for k, v := range attrs {
		newAttrs[k] = v
	}
	newAttrs["drive_letter"] = types.StringValue(spelling)
	newObj, diags := types.ObjectValue(pagefileVolumeElementAttrTypes(), newAttrs)
	if diags.HasError() {
		return types.Object{}, false
	}
	return newObj, true
}

// pagefileVolumeObjectElements decodes a volumes list value into its
// object elements. The third result is false when the list itself is
// null/unknown or holds a non-object element; per-element validity
// (known, non-null) is reported separately so one unknown element
// does not poison the remaining indexes.
func pagefileVolumeObjectElements(v types.List) ([]types.Object, []bool, bool) {
	if v.IsNull() || v.IsUnknown() {
		return nil, nil, false
	}
	elems := v.Elements()
	objs := make([]types.Object, len(elems))
	valid := make([]bool, len(elems))
	for i, elem := range elems {
		obj, ok := elem.(types.Object)
		if !ok {
			return nil, nil, false
		}
		objs[i] = obj
		valid[i] = !obj.IsUnknown() && !obj.IsNull()
	}
	return objs, valid, true
}

// pagefileVolumesCandidateAllowed reports whether assigning candidate
// (a sorted volumes list: canonical-spelling, prior-spelling or
// spelling-preserved) as the planned value satisfies Terraform core's
// planned-vs-config rule
// (objchange.AssertPlanValid): either the candidate as a whole
// exactly equals the prior-state list (core's whole-value exemption
// for the volumes attribute, which also covers null size leaves of
// no_pagefile elements that the per-leaf rule cannot exempt), or
// every planned leaf exactly equals the config leaf at the same
// index, or exactly equals the prior-state leaf at the same index
// when both config and state leaves are non-null — with the sole
// exception of a null-config computed leaf (no_pagefile,
// Optional+Computed), which core allows a default to fill. Any
// other leaf (a canonicalised spelling with no matching prior leaf,
// a sorted element landing on an index whose config/prior leaves
// differ, a genuine change) makes the candidate inadmissible, and
// the caller leaves the planned value untouched. A nil/empty state
// side (create, or a prior automatic empty list) therefore only
// admits a candidate that is already leaf-for-leaf equal to config.
func pagefileVolumesCandidateAllowed(candidate, configElems, stateElems []types.Object, configValid, stateValid []bool) bool {
	if len(candidate) == len(stateElems) && len(candidate) > 0 {
		matchesPrior := true
		for i := range candidate {
			if !stateValid[i] || !candidate[i].Equal(stateElems[i]) {
				matchesPrior = false
				break
			}
		}
		if matchesPrior {
			return true
		}
	}
	leaves := []string{"drive_letter", "initial_size_mb", "maximum_size_mb", "no_pagefile"}
	for i, candObj := range candidate {
		if i >= len(configElems) || !configValid[i] {
			return false
		}
		candAttrs := candObj.Attributes()
		cfgAttrs := configElems[i].Attributes()
		var stateAttrs map[string]attr.Value
		stateOK := i < len(stateElems) && stateValid[i]
		if stateOK {
			stateAttrs = stateElems[i].Attributes()
		}
		for _, leaf := range leaves {
			cand, ok := candAttrs[leaf]
			if !ok {
				return false
			}
			cfg, ok := cfgAttrs[leaf]
			if !ok {
				return false
			}
			if cand.Equal(cfg) {
				continue
			}
			if leaf == "no_pagefile" && cfg.IsNull() {
				continue
			}
			if stateOK {
				if st, ok := stateAttrs[leaf]; ok && !st.IsNull() && !cfg.IsNull() && cand.Equal(st) {
					continue
				}
			}
			return false
		}
	}
	return true
}

// windowsPagefileVolumesPlanModifierFunc returns the volumes plan modifier.
func windowsPagefileVolumesPlanModifierFunc() planmodifier.List {
	return windowsPagefileVolumesPlanModifier{}
}

// Metadata sets the resource type name ("windows_pagefile").
func (r *windowsPagefileResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_pagefile"
}

// Schema returns the complete TPF schema.
func (r *windowsPagefileResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = windowsPagefileSchemaDefinition(ctx)
}

// windowsPagefileSchemaDefinition returns the resource schema. Extracted
// into a function so it can be unit-tested independently of the resource
// type.
func windowsPagefileSchemaDefinition(ctx context.Context) schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Manages the Windows pagefile (virtual memory) pending configuration of a remote Windows machine over SSH/PowerShell.\n\n" +
			"The pagefile configuration is a **singleton**: the host always has exactly one, so creating this resource never " +
			"provisions anything new — it only writes the pending configuration in place (the registry `PagingFiles` value under " +
			"`HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management` plus the `Win32_ComputerSystem` " +
			"`AutomaticManagedPagefile` flag), and deleting it makes no remote change unless `restore_on_destroy` is set.\n\n" +
			"`automatic_managed=true` lets Windows manage the pagefile size for all drives (`volumes` must then be unset or empty); " +
			"`false` (the default) requires a non-empty `volumes` list of per-volume sizes (`0`/`0` selects the Windows " +
			"system-managed size for that volume) or `no_pagefile=true` assertions. Drift always compares the **pending** " +
			"configuration, while `active_volumes` projects the runtime state actually in use since the last boot.\n\n" +
			"**Changes require a reboot to take effect:** after an apply that changes the pending configuration, " +
			"`reboot_required` is true and a warning diagnostic is emitted. The provider **never reboots the host**.\n\n" +
			"The Terraform resource ID is anchored on `id` (HKLM `MachineGuid`), not on the pagefile configuration, so it " +
			"survives configuration changes. A second `windows_pagefile` resource (or the System Properties GUI) writing the " +
			"same host configuration races this resource — last writer wins for the whole `PagingFiles` value.\n\n" +
			"**Destroy is a no-op by default:** a host cannot be left without a pagefile concept, so `terraform destroy` only " +
			"removes the resource from state unless `restore_on_destroy` re-applies the pre-existing pending configuration.\n\n" +
			"Import format: any non-empty ID (its value is ignored; the live pending configuration is adopted, e.g. `current`).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				Description:         "Terraform resource ID. Equal to the host MachineGuid (HKLM Cryptography MachineGuid), the preferred singleton identity (ADR-0017). Stable across pagefile changes; refreshed from the live host on every Read; a different MachineGuid means a different host.",
				MarkdownDescription: "Terraform resource ID. Equal to the host `MachineGuid` (`HKLM:\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid`), the preferred singleton identity (ADR-0017). Stable across pagefile changes; a different `MachineGuid` means a different host.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"automatic_managed": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
				Description:         "Desired mode. True lets Windows manage the pagefile size for all drives (Win32_ComputerSystem AutomaticManagedPagefile); volumes must then be unset or empty. False selects custom per-volume configuration and requires a non-empty volumes list. Default false. State always reflects the actual pending flag read back from the host.",
				MarkdownDescription: "Desired mode. `true` lets Windows manage the pagefile size for all drives (`Win32_ComputerSystem AutomaticManagedPagefile`); `volumes` must then be unset or empty. `false` (the default) selects custom per-volume configuration and requires a non-empty `volumes` list. State always reflects the actual pending flag read back from the host.",
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
			},
			"volumes": schema.ListNestedAttribute{
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.List{windowsPagefileVolumesPlanModifierFunc()},
				Description:         "Authoritative per-volume pending configuration in custom mode (automatic_managed=false), as a ListNestedAttribute. Refreshed state and import are sorted canonically by drive letter; immediately after an apply the volumes follow the planned (configuration) order until the next refresh sorts them. Each element asserts the complete pending state for that drive: sized volumes become PagingFiles entries, no_pagefile=true elements assert the drive has no entry. In automatic mode state projects an empty list. On import the live pending list is adopted into state, and the configuration must then declare it (or automatic_managed=true); setting an explicit list replaces the whole PagingFiles value.",
				MarkdownDescription: "Authoritative per-volume pending configuration in custom mode (`automatic_managed=false`). Refreshed state and import are sorted canonically by drive letter; immediately after an apply the volumes follow the planned (configuration) order until the next refresh sorts them. Each element asserts the complete pending state for that drive: sized volumes become `PagingFiles` entries, `no_pagefile=true` elements assert the drive has no entry. In automatic mode state projects an empty list. On import the live pending list is adopted into state, and the configuration must then declare it (or `automatic_managed=true`); setting an explicit list replaces the whole `PagingFiles` value.",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"drive_letter": schema.StringAttribute{
							Required:            true,
							Description:         "Volume drive letter, e.g. C:. Accepted spellings are a single letter A-Z with an optional colon, case-insensitive (C, c:, C:). The configured spelling is preserved in state; the canonical upper-case letter plus colon (C:) is used on import and by the data source, which have no configured spelling to preserve.",
							MarkdownDescription: "Volume drive letter, e.g. `C:`. Accepted spellings are a single letter `A`-`Z` with an optional colon, case-insensitive (`C`, `c:`, `C:`). The configured spelling is preserved in state; the canonical upper-case letter plus colon (`C:`) is used on import and by the data source, which have no configured spelling to preserve.",
							Validators: []validator.String{
								stringvalidator.RegexMatches(pagefileDriveLetterRegex, pagefileDriveLetterRegexDesc),
							},
						},
						"initial_size_mb": schema.Int64Attribute{
							Optional:            true,
							Description:         "Initial (minimum) pagefile size in MB. Required unless no_pagefile=true, in which case it must be null. The pair 0/0 is the Windows system-managed-size sentinel for that volume (real size chosen by Windows at boot, contributes 0 to the totals); any custom size must be at least 2 MB. Mixed 0 and non-zero is invalid.",
							MarkdownDescription: "Initial (minimum) pagefile size in MB. Required unless `no_pagefile=true`, in which case it must be `null`. The pair `0`/`0` is the Windows system-managed-size sentinel for that volume (real size chosen by Windows at boot, contributes `0` to the totals); any custom size must be at least `2` MB. Mixed `0` and non-zero is invalid.",
							Validators: []validator.Int64{
								int64validator.Between(0, winclient.PagefileMaxSizeMB),
							},
						},
						"maximum_size_mb": schema.Int64Attribute{
							Optional:            true,
							Description:         "Maximum pagefile size in MB (equal to initial_size_mb means fixed size). Required unless no_pagefile=true, in which case it must be null. Custom values must be at least initial_size_mb and at most the total size of the volume on the host (checked host-side at apply).",
							MarkdownDescription: "Maximum pagefile size in MB (equal to `initial_size_mb` means fixed size). Required unless `no_pagefile=true`, in which case it must be `null`. Custom values must be at least `initial_size_mb` and at most the total size of the volume on the host (checked host-side at apply).",
							Validators: []validator.Int64{
								int64validator.Between(0, winclient.PagefileMaxSizeMB),
							},
						},
						"no_pagefile": schema.BoolAttribute{
							Optional:            true,
							Computed:            true,
							Default:             booldefault.StaticBool(false),
							Description:         "When true, the volume must have no pagefile (no PagingFiles entry for the drive). Mutually exclusive with initial_size_mb and maximum_size_mb. Default false. Import and datasource reads never synthesise no_pagefile elements for absent drives: absence is unbounded, so no_pagefile elements exist only as managed desired configuration.",
							MarkdownDescription: "When `true`, the volume must have no pagefile (no `PagingFiles` entry for the drive). Mutually exclusive with `initial_size_mb` and `maximum_size_mb`. Default: `false`. Import and data source reads never synthesise `no_pagefile` elements for absent drives: absence is unbounded, so `no_pagefile` elements exist only as managed desired configuration.",
						},
					},
				},
			},
			"total_initial_size_mb": schema.Int64Attribute{
				Computed:            true,
				Description:         "Sum of initial_size_mb over all sized pending volumes. System-managed 0/0 entries and no_pagefile volumes contribute 0 (their true boot-time size is unknown to the pending configuration). Zero in automatic mode.",
				MarkdownDescription: "Sum of `initial_size_mb` over all sized pending volumes. System-managed `0`/`0` entries and `no_pagefile` volumes contribute `0`. Zero in automatic mode.",
			},
			"total_maximum_size_mb": schema.Int64Attribute{
				Computed:            true,
				Description:         "Sum of maximum_size_mb over all sized pending volumes. System-managed 0/0 entries and no_pagefile volumes contribute 0. Zero in automatic mode.",
				MarkdownDescription: "Sum of `maximum_size_mb` over all sized pending volumes. System-managed `0`/`0` entries and `no_pagefile` volumes contribute `0`. Zero in automatic mode.",
			},
			"reboot_required": schema.BoolAttribute{
				Computed:            true,
				Description:         "True when the pending configuration differs from the active runtime pagefile state or when the current apply changed the pending configuration. Pagefile changes only take effect after a reboot; the provider emits a warning diagnostic and never reboots.",
				MarkdownDescription: "True when the pending configuration differs from the active runtime pagefile state or when the current apply changed the pending configuration. Pagefile changes only take effect after a reboot; the provider emits a warning diagnostic and never reboots.",
			},
			"active_volumes": schema.ListNestedAttribute{
				Computed:            true,
				Description:         "Active runtime pagefiles from Win32_PageFileUsage as a computed-only ListNestedAttribute sorted by drive letter: the pagefiles actually in use since the last boot. These intentionally differ from volumes after an apply until the host reboots. Informational only: never used for drift (drift compares the pending configuration).",
				MarkdownDescription: "Active runtime pagefiles from `Win32_PageFileUsage`, sorted by drive letter: the pagefiles actually in use since the last boot. These intentionally differ from `volumes` after an apply until the host reboots. Informational only: never used for drift (drift compares the pending configuration).",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"drive_letter": schema.StringAttribute{
							Computed:            true,
							Description:         "Drive letter parsed from the Win32_PageFileUsage Name path, canonical upper-case letter plus colon (C:).",
							MarkdownDescription: "Drive letter parsed from the `Win32_PageFileUsage` Name path, canonical upper-case letter plus colon (`C:`).",
						},
						"allocated_size_mb": schema.Int64Attribute{
							Computed:            true,
							Description:         "AllocatedBaseSize in MB: active allocated pagefile size on the volume.",
							MarkdownDescription: "`AllocatedBaseSize` in MB: active allocated pagefile size on the volume.",
						},
						"current_usage_mb": schema.Int64Attribute{
							Computed:            true,
							Description:         "CurrentUsage in MB at read time (changes constantly; informational, never drift).",
							MarkdownDescription: "`CurrentUsage` in MB at read time (changes constantly; informational, never drift).",
						},
						"peak_usage_mb": schema.Int64Attribute{
							Computed:            true,
							Description:         "PeakUsage in MB since boot (informational, never drift).",
							MarkdownDescription: "`PeakUsage` in MB since boot (informational, never drift).",
						},
					},
				},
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
				Description:         "When true, destroy re-applies the pre-existing pending configuration (automatic flag and PagingFiles entries) captured into private state at Create or import time. Default false: destroy makes no remote change (a host cannot be left without a pagefile concept, so destroy only drops state). Acceptance tests must set this true or restore automatic management in teardown so the shared lab host is never left pagefile-less. If the provider is upgraded while restore_on_destroy is already true and no snapshot exists, the next apply captures the current values as a re-baseline (pre-Terraform values cannot be recovered); on older provider versions toggling restore_on_destroy false to true forces the same capture.",
				MarkdownDescription: "When `true`, destroy re-applies the pre-existing pending configuration (automatic flag and `PagingFiles` entries) captured into private state at Create or import time. Default: `false`: destroy makes no remote change. If the provider is upgraded while restore_on_destroy is already true and no snapshot exists, the next apply captures the current values as a re-baseline (pre-Terraform values cannot be recovered); on older provider versions toggling restore_on_destroy false to true forces the same capture.",
			},

			// Per-operation timeouts (terraform-plugin-framework-timeouts).
			// Create/Read/Update/Delete each default to
			// pagefileDefaultTimeout so a stalled PowerShell/SSH session
			// surfaces a timeout diagnostic instead of blocking Terraform
			// indefinitely.
			"timeouts": timeoutsAttribute(ctx, pagefileTimeoutsOpts),
		},
	}
}

// ---------------------------------------------------------------------------
// ModifyPlan — rescue computed-only outputs when nothing changed (F02)
// ---------------------------------------------------------------------------

// ModifyPlan restores the computed-only outputs (total_initial_size_mb,
// total_maximum_size_mb, reboot_required, active_volumes) from prior
// state when — and only when — every user-configurable planned value
// already equals prior state (F02).
//
// Mechanism: framework v1.19 PlanResourceChange applies defaults, marks
// computed attributes with null config unknown
// (MarkComputedNilsAsUnknown) when the proposed plan differs from prior
// state, then runs attribute plan modifiers, then this resource-level
// ModifyPlan. A non-canonical drive_letter spelling ("c") makes the
// proposed plan differ from the canonical state ("C:"), so the four
// computed-only attributes are marked unknown before the volumes
// modifier canonicalises the planned list back to equality — leaving a
// perpetual update-in-place whose only hunks are the four attributes
// flipping to "(known after apply)". Resource-level ModifyPlan runs
// last and sees the post-canonicalisation plan: if no user-configurable
// attribute differs from state, the next apply is a no-op (empty plan),
// so planning the refreshed state values is sound and the plan goes
// empty. On any genuine change (volumes, automatic_managed,
// restore_on_destroy or timeouts) the outputs stay unknown so apply
// can return fresh values.
//
// Blanket UseStateForUnknown on the four attributes is deliberately NOT
// used: the framework documents that modifier for values known to
// remain the same after an update, but totals/reboot_required/
// active_volumes legitimately change on a genuine update (resize,
// mode flip, usage drift) — pinning the prior values would make core
// reject the fresh apply values as inconsistent (windows_ssh_server
// F12, windows_hostname F01/F02, windows_scheduled_task precedents).
// Restore copies the *refreshed* prior state (Read has already run),
// so computed attributes still refresh from the live host on every
// plan; only the spurious unknown-marking is cancelled. Timeouts are
// part of the gate (unlike the ssh_server trio): a timeouts-only
// change runs Update, whose fresh read-back of active_volumes usage
// may legitimately differ from the pinned prior values.
func (r *windowsPagefileResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || req.State.Raw.IsNull() {
		return // create / destroy
	}
	var plan, state windowsPagefileModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Restore-snapshot detection (#658) runs before the F02 rescue: a
	// known-true flag with no usable snapshot warns and plans
	// restore_snapshot_captured unknown (forcing the one-time
	// re-baselining Update), and the detection wins over the rescue
	// below. A present snapshot (or a false flag) leaves the F02
	// behaviour unchanged. A nil Private (bare requests) probes as
	// no usable snapshot.
	flag, decided := plannedRestoreOnDestroyFlag(ctx, req.Config, req.Plan)
	if decided {
		usable := false
		if req.Private != nil {
			snap, ok := getPagefileSnapshot(ctx, req.Private.GetKey)
			usable = ok && snap != nil
		}
		if applyRestoreSnapshotPlanValue(ctx, resp, flag, usable) {
			return // re-baseline detection wins over the F02 rescue
		}
	}
	if !plan.AutomaticManaged.Equal(state.AutomaticManaged) ||
		!plan.Volumes.Equal(state.Volumes) ||
		!plan.RestoreOnDestroy.Equal(state.RestoreOnDestroy) ||
		!plan.Timeouts.Equal(state.Timeouts) {
		return // genuine change (or unknown planned value): outputs stay unknown
	}
	// Rescue each computed-only output from prior state only when the
	// state value itself is known (a broken/import-intermediate state
	// must not plan nulls over the framework-proposed unknowns).
	if !state.TotalInitialSizeMB.IsNull() && !state.TotalInitialSizeMB.IsUnknown() {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("total_initial_size_mb"), state.TotalInitialSizeMB)...)
	}
	if !state.TotalMaximumSizeMB.IsNull() && !state.TotalMaximumSizeMB.IsUnknown() {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("total_maximum_size_mb"), state.TotalMaximumSizeMB)...)
	}
	if !state.RebootRequired.IsNull() && !state.RebootRequired.IsUnknown() {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("reboot_required"), state.RebootRequired)...)
	}
	if !state.ActiveVolumes.IsNull() && !state.ActiveVolumes.IsUnknown() {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("active_volumes"), state.ActiveVolumes)...)
	}
}

// ---------------------------------------------------------------------------
// ConfigValidators
// ---------------------------------------------------------------------------

// ConfigValidators returns the resource-level cross-field validators: the
// automatic_managed x volumes matrix (volumes forbidden in automatic mode,
// required and non-empty in custom mode).
func (r *windowsPagefileResource) ConfigValidators(_ context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{
		windowsPagefileConfigValidator{},
	}
}

// windowsPagefileConfigValidator enforces the automatic_managed x volumes
// matrix at plan time: volumes are forbidden when automatic_managed=true
// and required (at least one element) when automatic_managed=false (the
// default). The nested size/no_pagefile/duplicate-letter rules are
// enforced by the nested attribute validators above plus the winclient
// input validation at apply time.
type windowsPagefileConfigValidator struct{}

func (v windowsPagefileConfigValidator) Description(_ context.Context) string {
	return "Enforces the automatic_managed x volumes matrix (volumes forbidden in automatic mode, required and non-empty in custom mode)."
}

func (v windowsPagefileConfigValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v windowsPagefileConfigValidator) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var automatic types.Bool
	diags := req.Config.GetAttribute(ctx, path.Root("automatic_managed"), &automatic)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	if automatic.IsUnknown() {
		return
	}
	var volumes types.List
	diags = req.Config.GetAttribute(ctx, path.Root("volumes"), &volumes)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	if volumes.IsUnknown() {
		return
	}
	// A null automatic_managed takes the schema default false (custom mode).
	automaticManaged := !automatic.IsNull() && automatic.ValueBool()

	if volumes.IsNull() {
		if !automaticManaged {
			resp.Diagnostics.AddAttributeError(
				path.Root("volumes"),
				"Missing pagefile volumes",
				"automatic_managed is false (the default), so at least one volume must be configured: set volumes, or set automatic_managed = true to let Windows manage the pagefile size.",
			)
		}
		return
	}
	// Element count via the raw list (ElementsAs into a struct would
	// reject partially unknown elements before the unknown deferral
	// below can run).
	elemCount := len(volumes.Elements())
	if automaticManaged && elemCount > 0 {
		resp.Diagnostics.AddAttributeError(
			path.Root("volumes"),
			"Volumes forbidden in automatic mode",
			"automatic_managed is true: remove volumes (Windows manages the pagefile size for all drives).",
		)
		return
	}
	if !automaticManaged && elemCount == 0 {
		resp.Diagnostics.AddAttributeError(
			path.Root("volumes"),
			"Missing pagefile volumes",
			"automatic_managed is false (the default), so at least one volume must be configured: set volumes, or set automatic_managed = true to let Windows manage the pagefile size.",
		)
		return
	}
	if automaticManaged || elemCount == 0 {
		return
	}
	// Nested rules delegate to the same winclient validation used at apply
	// time so plan and apply cannot drift apart: drive-letter canonical
	// duplicates, no_pagefile/size exclusivity, and the size-pair rules.
	// Null sizes on a sized volume are required-attribute violations the
	// int64 range validators cannot express. Unknown values defer the
	// nested check entirely: an unknown no_pagefile or either size cannot
	// be judged yet (treating unknown as known-false/zero would raise a
	// spurious "Missing pagefile sizes" at validate time). The raw
	// elements are inspected so partially unknown objects decode cleanly.
	input := winclient.PagefileInput{AutomaticManaged: false}
	for _, elem := range volumes.Elements() {
		obj, ok := elem.(types.Object)
		if !ok || obj.IsUnknown() || obj.IsNull() {
			return
		}
		attrs := obj.Attributes()
		driveLetter, _ := attrs["drive_letter"].(types.String)
		initialSize, _ := attrs["initial_size_mb"].(types.Int64)
		maximumSize, _ := attrs["maximum_size_mb"].(types.Int64)
		noPagefileAttr, _ := attrs["no_pagefile"].(types.Bool)
		if driveLetter.IsUnknown() || initialSize.IsUnknown() || maximumSize.IsUnknown() || noPagefileAttr.IsUnknown() {
			return
		}
		noPagefile := !noPagefileAttr.IsNull() && noPagefileAttr.ValueBool()
		if !noPagefile && (initialSize.IsNull() || maximumSize.IsNull()) {
			resp.Diagnostics.AddAttributeError(
				path.Root("volumes"),
				"Missing pagefile sizes",
				fmt.Sprintf("volume %q: initial_size_mb and maximum_size_mb are required unless no_pagefile = true (use the 0/0 pair for a system-managed size).", driveLetter.ValueString()),
			)
			return
		}
		vol := winclient.PagefileVolumeInput{
			DriveLetter: driveLetter.ValueString(),
			NoPagefile:  noPagefile,
		}
		if !initialSize.IsNull() {
			vol.InitialSizeMB = initialSize.ValueInt64()
		}
		if !maximumSize.IsNull() {
			vol.MaximumSizeMB = maximumSize.ValueInt64()
		}
		input.Volumes = append(input.Volumes, vol)
	}
	if err := winclient.ValidatePagefileInput(input); err != nil {
		resp.Diagnostics.AddAttributeError(
			path.Root("volumes"),
			"Invalid pagefile volumes",
			err.Error(),
		)
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

// Configure extracts the shared *winclient.Client from provider data and
// wraps it in a PagefileClient for this resource instance.
func (r *windowsPagefileResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.pagefile = winclient.NewPagefileClient(c)
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

// Create sets the pending pagefile configuration in place via the client's
// idempotent Set funnel and persists the observed state. When
// restore_on_destroy is set, the pre-existing pending configuration is
// captured into private state first so Delete can re-apply it.
func (r *windowsPagefileResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan windowsPagefileModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	createTimeout, diags := plan.Timeouts.Create(ctx, pagefileDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()

	usableAfter := false
	if plan.RestoreOnDestroy.ValueBool() {
		pre, err := r.pagefile.Read(ctx)
		if err != nil {
			addPagefileDiag(&resp.Diagnostics, "Error reading pre-existing windows_pagefile state", err)
			return
		}
		if err := setPagefileSnapshot(ctx, resp.Private.SetKey, pre); err != nil {
			addPagefileDiag(&resp.Diagnostics, "Error capturing pre-existing windows_pagefile state", err)
			return
		}
		if err := setRestoreSnapshotMeta(ctx, resp.Private.SetKey, restoreOriginCreate); err != nil {
			addPagefileDiag(&resp.Diagnostics, "Error capturing pre-existing windows_pagefile state", err)
			return
		}
		usableAfter = true
	}

	in, inDiags := pagefileModelToInput(ctx, plan)
	resp.Diagnostics.Append(inDiags...)
	if resp.Diagnostics.HasError() {
		return
	}

	tflog.Debug(ctx, "Creating windows_pagefile (singleton: setting pending configuration in place)", map[string]any{
		"automatic_managed": in.AutomaticManaged,
		"volumes_count":     len(in.Volumes),
	})

	state, err := r.pagefile.Set(ctx, in)
	if err != nil {
		addPagefileDiag(&resp.Diagnostics, "Create windows_pagefile failed", err)
		return
	}

	// F09: applied state must equal the planned value element-for-
	// element (order and spelling) or core rejects the apply as
	// inconsistent, so Create projects in planned order; the next
	// refresh (Read) sorts state canonically.
	final, projDiags := pagefileStateToModelPlannedOrder(state, plan)
	resp.Diagnostics.Append(projDiags...)
	if resp.Diagnostics.HasError() {
		return
	}
	final.RestoreSnapshotCaptured = restoreSnapshotCapturedValue(plan.RestoreOnDestroy, usableAfter)
	maybeWarnPagefileReboot(&resp.Diagnostics, state)
	addPagefileStateWarnings(&resp.Diagnostics, state)
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

// Read refreshes Terraform state from the live pending pagefile
// configuration. The singleton always exists, so a read failure surfaces
// an error diagnostic instead of silently removing the resource; a changed
// MachineGuid simply refreshes the ID. Drift compares the pending
// configuration only: active_volumes/reboot_required never diff. No
// reboot/state warnings are emitted on refresh — those warnings belong
// to the mutating operations (Create/Update/Delete-restore) only, so a
// pending reboot does not warn on every plan.
func (r *windowsPagefileResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state windowsPagefileModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := state.Timeouts.Read(ctx, pagefileDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	tflog.Debug(ctx, "Reading windows_pagefile (singleton: live pending configuration)")

	live, err := r.pagefile.Read(ctx)
	if err != nil {
		addPagefileDiag(&resp.Diagnostics, "Read windows_pagefile failed", err)
		return
	}

	final, projDiags := pagefileStateToModel(live, state)
	resp.Diagnostics.Append(projDiags...)
	if resp.Diagnostics.HasError() {
		return
	}
	usable := false
	if state.RestoreOnDestroy.ValueBool() && req.Private != nil {
		snap, ok := getPagefileSnapshot(ctx, req.Private.GetKey)
		usable = ok && snap != nil
	}
	final.RestoreSnapshotCaptured = restoreSnapshotCapturedValue(state.RestoreOnDestroy, usable)
	if restoreSnapshotMissing(state.RestoreOnDestroy, usable) {
		addRestoreSnapshotMissingWarning(&resp.Diagnostics)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

// Update applies the new pending configuration in place via the same Set
// funnel as Create (no attribute is ForceNew). An existing restore
// snapshot is never overwritten (restore always returns to the
// pre-existing configuration, not to the previous plan); but when the
// plan enables restore_on_destroy and no snapshot exists yet (the flag
// was flipped false -> true after Create), the live pre-update state is
// captured before Set so a later destroy can still restore.
func (r *windowsPagefileResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan windowsPagefileModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var prior windowsPagefileModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}

	updateTimeout, diags := plan.Timeouts.Update(ctx, pagefileDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	in, inDiags := pagefileModelToInput(ctx, plan)
	resp.Diagnostics.Append(inDiags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Restore snapshot: never overwrite an existing one, but capture the
	// live pre-update state when restore_on_destroy is being enabled on
	// an update that has no snapshot yet (flipped false -> true after
	// Create, which only snapshots at Create/import time). Capture
	// happens before Set so the snapshot is the pre-existing
	// configuration; a capture failure aborts before any host change.
	usableAfter := false
	if plan.RestoreOnDestroy.ValueBool() {
		snap, ok := getPagefileSnapshot(ctx, req.Private.GetKey)
		usableBefore := ok && snap != nil
		if usableBefore {
			// Carry the existing snapshot forward verbatim; never
			// replace it with the pre-update state.
			if err := setPagefileSnapshot(ctx, resp.Private.SetKey, snap); err != nil {
				addPagefileDiag(&resp.Diagnostics, "Error carrying forward pre-existing windows_pagefile state", err)
				return
			}
			if err := carryRestoreSnapshotMeta(ctx, req.Private.GetKey, resp.Private.SetKey); err != nil {
				addPagefileDiag(&resp.Diagnostics, "Error carrying forward pre-existing windows_pagefile state", err)
				return
			}
			usableAfter = true
		} else {
			pre, err := r.pagefile.Read(ctx)
			if err != nil {
				addPagefileDiag(&resp.Diagnostics, "Error reading pre-existing windows_pagefile state", err)
				return
			}
			if err := setPagefileSnapshot(ctx, resp.Private.SetKey, pre); err != nil {
				addPagefileDiag(&resp.Diagnostics, "Error capturing pre-existing windows_pagefile state", err)
				return
			}
			origin := restoreSnapshotCaptureOrigin(prior.RestoreOnDestroy, usableBefore)
			if err := setRestoreSnapshotMeta(ctx, resp.Private.SetKey, origin); err != nil {
				addPagefileDiag(&resp.Diagnostics, "Error capturing pre-existing windows_pagefile state", err)
				return
			}
			if origin == restoreOriginRebaseline {
				addRestoreSnapshotRebaselineWarning(&resp.Diagnostics)
			}
			usableAfter = true
		}
	}

	tflog.Debug(ctx, "Updating windows_pagefile (singleton: applying pending configuration in place)", map[string]any{
		"automatic_managed": in.AutomaticManaged,
		"volumes_count":     len(in.Volumes),
	})

	state, err := r.pagefile.Set(ctx, in)
	if err != nil {
		addPagefileDiag(&resp.Diagnostics, "Update windows_pagefile failed", err)
		return
	}

	// F09: as in Create, applied state must equal the planned value
	// element-for-element; project in planned order (Read sorts on
	// the next refresh).
	final, projDiags := pagefileStateToModelPlannedOrder(state, plan)
	resp.Diagnostics.Append(projDiags...)
	if resp.Diagnostics.HasError() {
		return
	}
	final.RestoreSnapshotCaptured = restoreSnapshotCapturedValue(plan.RestoreOnDestroy, usableAfter)
	maybeWarnPagefileReboot(&resp.Diagnostics, state)
	addPagefileStateWarnings(&resp.Diagnostics, state)
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

// Delete removes the resource from state. By default it makes no remote
// change (a host cannot be left without a pagefile concept, so destroy
// only drops state). With restore_on_destroy it re-applies the snapshot
// captured at Create (or import) time; a missing/corrupt snapshot, or one
// whose MachineID differs from the live host, warns and leaves the host
// untouched instead of guessing.
func (r *windowsPagefileResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state windowsPagefileModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	deleteTimeout, diags := state.Timeouts.Delete(ctx, pagefileDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	tflog.Debug(ctx, "Deleting windows_pagefile", map[string]any{
		"automatic_managed":  state.AutomaticManaged.ValueBool(),
		"restore_on_destroy": state.RestoreOnDestroy.ValueBool(),
	})

	if !state.RestoreOnDestroy.ValueBool() {
		return
	}

	snap, ok := getPagefileSnapshot(ctx, req.Private.GetKey)
	if !ok {
		resp.Diagnostics.AddWarning(
			"Pagefile restore skipped: no snapshot",
			"restore_on_destroy is set, but the pre-existing snapshot of the pending pagefile configuration could not be read "+
				"(it may be corrupt or from an incompatible version). Leaving the host untouched.",
		)
		return
	}
	if snap == nil {
		resp.Diagnostics.AddWarning(
			"Pagefile restore skipped: no snapshot",
			"restore_on_destroy is set, but no pre-existing pending pagefile configuration snapshot was captured "+
				"(the resource may predate snapshotting or the snapshot was lost). Leaving the host untouched.",
		)
		return
	}

	// A snapshot must never be replayed onto a replacement machine: verify
	// the live host still carries the snapshotted MachineGuid first. An
	// empty snapshot MachineID is a mismatch too — the guard requires a
	// non-empty snapshot ID that exactly equals the live host's.
	live, err := r.pagefile.Read(ctx)
	if err != nil {
		addPagefileDiag(&resp.Diagnostics, "Error reading live host before windows_pagefile restore", err)
		return
	}
	liveMachineID := ""
	if live != nil {
		liveMachineID = live.MachineID
	}
	if strings.TrimSpace(snap.MachineID) == "" || snap.MachineID != liveMachineID {
		resp.Diagnostics.AddWarning(
			"Pagefile restore skipped: machine mismatch",
			fmt.Sprintf("restore_on_destroy is set, but the snapshot was captured on machine %s while the live host reports MachineGuid %s. Leaving the host untouched.",
				snap.MachineID, liveMachineID),
		)
		return
	}

	in := pagefileSnapshotToInput(snap)
	if err := winclient.ValidatePagefileInput(in); err != nil {
		resp.Diagnostics.AddWarning(
			"Pagefile restore skipped: invalid snapshot",
			fmt.Sprintf("restore_on_destroy is set, but the captured snapshot is not a valid pending configuration (%v). Leaving the host untouched.", err),
		)
		return
	}

	if req.Private != nil {
		addRestoreSnapshotOriginWarning(&resp.Diagnostics, getRestoreSnapshotMeta(ctx, req.Private.GetKey))
	}

	restored, err := r.pagefile.Set(ctx, in)
	if err != nil {
		addPagefileDiag(&resp.Diagnostics, "Error restoring windows_pagefile", err)
		return
	}
	maybeWarnPagefileReboot(&resp.Diagnostics, restored)
	addPagefileStateWarnings(&resp.Diagnostics, restored)
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

// ImportState adopts the live pending configuration: any non-empty import
// ID is accepted and ignored (the pagefile configuration is a singleton;
// the host MachineGuid becomes the id), and the observed configuration
// becomes the snapshot for a later restore_on_destroy.
func (r *windowsPagefileResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if strings.TrimSpace(req.ID) == "" {
		resp.Diagnostics.AddError(
			"Invalid import ID",
			"Import requires a non-empty ID (its value is ignored; the live pending pagefile configuration is adopted). For example: terraform import windows_pagefile.this current",
		)
		return
	}

	if r.pagefile == nil {
		resp.Diagnostics.AddError("Provider not configured",
			"ImportState needs a configured provider client. Configure the windows provider (or WINDOWS_* environment) and retry the import.")
		return
	}

	tflog.Debug(ctx, "Importing windows_pagefile (singleton: live pending configuration is adopted)")

	// No prior state exists at import time, so a configured timeouts.read
	// cannot be honoured; bound the remote call with the resource default.
	ctx, cancel := context.WithTimeout(ctx, pagefileDefaultTimeout)
	defer cancel()

	live, err := r.pagefile.Read(ctx)
	if err != nil {
		addPagefileDiag(&resp.Diagnostics, "Error importing windows_pagefile", err)
		return
	}

	if err := setPagefileSnapshot(ctx, resp.Private.SetKey, live); err != nil {
		addPagefileDiag(&resp.Diagnostics, "Error capturing pre-existing windows_pagefile state", err)
		return
	}
	if err := setRestoreSnapshotMeta(ctx, resp.Private.SetKey, restoreOriginImport); err != nil {
		addPagefileDiag(&resp.Diagnostics, "Error capturing pre-existing windows_pagefile state", err)
		return
	}

	m, projDiags := pagefileStateToModel(live, windowsPagefileModel{})
	resp.Diagnostics.Append(projDiags...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Import starts from no prior state, so there are no user-configured
	// timeouts to preserve. The zero timeouts.Value carries no attribute
	// types and is rejected by the framework on State.Set — use a typed
	// null instead (the subsequent Read fills in the configured values).
	m.Timeouts = pagefileNullTimeouts()
	m.RestoreOnDestroy = types.BoolValue(false)
	m.RestoreSnapshotCaptured = types.BoolValue(false)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// ---------------------------------------------------------------------------
// Helpers: model <-> input / snapshot
// ---------------------------------------------------------------------------

// pagefileNullTimeouts returns a null timeouts value carrying the schema's
// attribute types. The zero timeouts.Value wraps an object with NO attribute
// types, which the framework rejects on State.Set — the failure mode on
// import, where there is no prior state to copy the value from.
func pagefileNullTimeouts() timeouts.Value {
	attrTypes := map[string]attr.Type{}
	if pagefileTimeoutsOpts.Create {
		attrTypes["create"] = types.StringType
	}
	if pagefileTimeoutsOpts.Read {
		attrTypes["read"] = types.StringType
	}
	if pagefileTimeoutsOpts.Update {
		attrTypes["update"] = types.StringType
	}
	if pagefileTimeoutsOpts.Delete {
		attrTypes["delete"] = types.StringType
	}
	return timeouts.Value{Object: types.ObjectNull(attrTypes)}
}

// pagefileModelToInput converts a Terraform plan/state model into the
// winclient Set input. A null automatic_managed takes the schema default
// false (custom mode). Null sizes on a sized volume are an invalid-size
// error; every other cross-field rule delegates to
// winclient.ValidatePagefileInput so plan and apply cannot drift apart.
func pagefileModelToInput(ctx context.Context, m windowsPagefileModel) (winclient.PagefileInput, diag.Diagnostics) {
	var diags diag.Diagnostics
	in := winclient.PagefileInput{
		AutomaticManaged: !m.AutomaticManaged.IsNull() && !m.AutomaticManaged.IsUnknown() && m.AutomaticManaged.ValueBool(),
	}
	if !m.Volumes.IsNull() && !m.Volumes.IsUnknown() {
		var elems []windowsPagefileVolumeModel
		diags.Append(m.Volumes.ElementsAs(ctx, &elems, false)...)
		if diags.HasError() {
			return in, diags
		}
		for _, e := range elems {
			noPagefile := !e.NoPagefile.IsNull() && !e.NoPagefile.IsUnknown() && e.NoPagefile.ValueBool()
			vol := winclient.PagefileVolumeInput{
				DriveLetter: e.DriveLetter.ValueString(),
				NoPagefile:  noPagefile,
			}
			if !e.InitialSizeMB.IsNull() && !e.InitialSizeMB.IsUnknown() {
				vol.InitialSizeMB = e.InitialSizeMB.ValueInt64()
			}
			if !e.MaximumSizeMB.IsNull() && !e.MaximumSizeMB.IsUnknown() {
				vol.MaximumSizeMB = e.MaximumSizeMB.ValueInt64()
			}
			if !noPagefile && (e.InitialSizeMB.IsNull() || e.InitialSizeMB.IsUnknown() || e.MaximumSizeMB.IsNull() || e.MaximumSizeMB.IsUnknown()) {
				addPagefileDiag(&diags, "Invalid windows_pagefile configuration",
					winclient.NewPagefileError(winclient.PagefileErrorInvalidSize,
						fmt.Sprintf("volume %q: initial_size_mb and maximum_size_mb are required unless no_pagefile = true (use the 0/0 pair for a system-managed size)", vol.DriveLetter), nil,
						map[string]string{"drive_letter": vol.DriveLetter}))
				return in, diags
			}
			in.Volumes = append(in.Volumes, vol)
		}
	}
	if err := winclient.ValidatePagefileInput(in); err != nil {
		addPagefileDiag(&diags, "Invalid windows_pagefile configuration", err)
	}
	return in, diags
}

// pagefileSnapshotToInput converts a captured snapshot into a verbatim
// restore input: the snapshotted flag plus its pending entries. In
// automatic mode the volumes are ignored by Set, matching the live
// projection.
func pagefileSnapshotToInput(snap *winclient.PagefileState) winclient.PagefileInput {
	in := winclient.PagefileInput{AutomaticManaged: snap.AutomaticManaged}
	if snap.AutomaticManaged {
		return in
	}
	for _, v := range snap.Volumes {
		in.Volumes = append(in.Volumes, winclient.PagefileVolumeInput(v))
	}
	return in
}

// ---------------------------------------------------------------------------
// Helpers: state projection
// ---------------------------------------------------------------------------

func pagefileVolumeElementAttrTypes() map[string]attr.Type {
	return map[string]attr.Type{
		"drive_letter":    types.StringType,
		"initial_size_mb": types.Int64Type,
		"maximum_size_mb": types.Int64Type,
		"no_pagefile":     types.BoolType,
	}
}

func pagefileVolumeElementObjectType() attr.Type {
	return types.ObjectType{AttrTypes: pagefileVolumeElementAttrTypes()}
}

func pagefileActiveVolumeElementAttrTypes() map[string]attr.Type {
	return map[string]attr.Type{
		"drive_letter":      types.StringType,
		"allocated_size_mb": types.Int64Type,
		"current_usage_mb":  types.Int64Type,
		"peak_usage_mb":     types.Int64Type,
	}
}

func pagefileActiveVolumeElementObjectType() attr.Type {
	return types.ObjectType{AttrTypes: pagefileActiveVolumeElementAttrTypes()}
}

// pagefileCanonicalLetter returns the canonical (C:) spelling of a drive
// letter, falling back to the upper-cased trimmed spelling when it cannot
// be normalised (defensive; validated inputs always normalise).
func pagefileCanonicalLetter(s string) string {
	if canonical, err := winclient.NormalizePagefileDriveLetter(s); err == nil {
		return canonical
	}
	return strings.ToUpper(strings.TrimSuffix(strings.TrimSpace(s), ":"))
}

// pagefilePriorVolumes extracts the volumes elements of a prior
// plan/state model, or nil when there is nothing to merge/preserve (null,
// unknown, or undecodable — e.g. import).
func pagefilePriorVolumes(prior windowsPagefileModel) []windowsPagefileVolumeModel {
	if prior.Volumes.IsNull() || prior.Volumes.IsUnknown() {
		return nil
	}
	var elems []windowsPagefileVolumeModel
	if diags := prior.Volumes.ElementsAs(context.Background(), &elems, false); diags.HasError() {
		return nil
	}
	return elems
}

// pagefileVolumesToListValue projects merged pending volumes onto a
// Terraform list value (empty list, never null). spelling maps a canonical
// letter to the spelling to persist (the configured spelling is preserved
// when it canonicalises to the observed letter, so C/c/C: spellings
// converge without diffs or inconsistent-result errors).
func pagefileVolumesToListValue(volumes []winclient.PagefileVolume, spelling map[string]string) (types.List, diag.Diagnostics) {
	var diags diag.Diagnostics
	elemType := pagefileVolumeElementObjectType()
	if len(volumes) == 0 {
		lv, d := types.ListValue(elemType, []attr.Value{})
		diags.Append(d...)
		return lv, diags
	}
	vals := make([]attr.Value, 0, len(volumes))
	for _, v := range volumes {
		canonical := pagefileCanonicalLetter(v.DriveLetter)
		drive := canonical
		if s, ok := spelling[canonical]; ok && s != "" {
			drive = s
		}
		var obj types.Object
		var d diag.Diagnostics
		if v.NoPagefile {
			obj, d = types.ObjectValue(pagefileVolumeElementAttrTypes(), map[string]attr.Value{
				"drive_letter":    types.StringValue(drive),
				"initial_size_mb": types.Int64Null(),
				"maximum_size_mb": types.Int64Null(),
				"no_pagefile":     types.BoolValue(true),
			})
		} else {
			obj, d = types.ObjectValue(pagefileVolumeElementAttrTypes(), map[string]attr.Value{
				"drive_letter":    types.StringValue(drive),
				"initial_size_mb": types.Int64Value(v.InitialSizeMB),
				"maximum_size_mb": types.Int64Value(v.MaximumSizeMB),
				"no_pagefile":     types.BoolValue(false),
			})
		}
		diags.Append(d...)
		vals = append(vals, obj)
	}
	lv, d := types.ListValue(elemType, vals)
	diags.Append(d...)
	return lv, diags
}

// pagefileActiveVolumesToListValue projects active runtime volumes onto a
// Terraform list value (empty list, never null), sorted by canonical
// drive letter.
func pagefileActiveVolumesToListValue(actives []winclient.PagefileActiveVolume) (types.List, diag.Diagnostics) {
	var diags diag.Diagnostics
	elemType := pagefileActiveVolumeElementObjectType()
	sorted := append([]winclient.PagefileActiveVolume(nil), actives...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return pagefileCanonicalLetter(sorted[i].DriveLetter) < pagefileCanonicalLetter(sorted[j].DriveLetter)
	})
	if len(sorted) == 0 {
		lv, d := types.ListValue(elemType, []attr.Value{})
		diags.Append(d...)
		return lv, diags
	}
	vals := make([]attr.Value, 0, len(sorted))
	for _, a := range sorted {
		obj, d := types.ObjectValue(pagefileActiveVolumeElementAttrTypes(), map[string]attr.Value{
			"drive_letter":      types.StringValue(pagefileCanonicalLetter(a.DriveLetter)),
			"allocated_size_mb": types.Int64Value(a.AllocatedSizeMB),
			"current_usage_mb":  types.Int64Value(a.CurrentUsageMB),
			"peak_usage_mb":     types.Int64Value(a.PeakUsageMB),
		})
		diags.Append(d...)
		vals = append(vals, obj)
	}
	lv, d := types.ListValue(elemType, vals)
	diags.Append(d...)
	return lv, diags
}

// pagefileStateToModel projects an observed PagefileState into a Terraform
// model in canonical sorted order. It backs the refresh (Read) and
// import paths, which have no planned value constraining the applied
// order: refreshed and imported state is sorted canonically by drive
// letter (spelling preserved from the prior state when present).
func pagefileStateToModel(state *winclient.PagefileState, prior windowsPagefileModel) (windowsPagefileModel, diag.Diagnostics) {
	return pagefileProjectStateToModel(state, prior, false)
}

// pagefileStateToModelPlannedOrder projects an observed PagefileState
// into a Terraform model ordered by the planned volumes (F09). It
// backs Create and Update: Terraform core requires the applied value
// to equal the planned value element-for-element (order, spelling,
// sizes), and the plan modifier may legitimately leave the planned
// list in configuration order (an unsorted create, or a
// reorder+resize update, where no sorted candidate is admissible
// under core's planned-vs-config rule). Projecting the sorted
// read-back there made core reject the apply as inconsistent even
// though the host write had landed. Ordering by plan — sized values
// taken from the read-back keyed by canonical letter, spellings from
// the plan, managed no_pagefile elements at their planned position,
// any read-back element absent from the plan appended sorted — makes
// applied equal planned whenever the read-back matches the plan
// set-wise; the next refresh (Read) sorts state canonically and the
// plan modifier converges an unchanged configuration to that sorted
// state via the whole-list prior exemption.
func pagefileStateToModelPlannedOrder(state *winclient.PagefileState, plan windowsPagefileModel) (windowsPagefileModel, diag.Diagnostics) {
	return pagefileProjectStateToModel(state, plan, true)
}

// pagefileProjectStateToModel is the shared implementation behind
// pagefileStateToModel (plannedOrder=false: canonical sorted order)
// and pagefileStateToModelPlannedOrder (plannedOrder=true: planned
// volumes order). The pending configuration is authoritative: in
// automatic mode volumes project as an empty list with zero totals
// regardless of any vestigial registry entries, and otherwise the
// state volumes are the live pending entries merged with managed
// no_pagefile elements from the prior plan/state (absent drives only,
// so an out-of-band entry on such a drive surfaces as drift instead
// of being hidden). The configured drive-letter spelling is preserved
// when it canonicalises to the observed letter. Totals are recomputed
// from the sized pending entries (0/0 and no_pagefile contribute 0).
// restore_on_destroy intent and the user-configured timeouts are
// preserved from the prior model.
func pagefileProjectStateToModel(state *winclient.PagefileState, prior windowsPagefileModel, plannedOrder bool) (windowsPagefileModel, diag.Diagnostics) {
	var diags diag.Diagnostics
	if state == nil || strings.TrimSpace(state.MachineID) == "" {
		diags.AddError(
			"Host MachineGuid is missing",
			"The host did not report a MachineGuid (HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid), so the stable singleton ID cannot be determined. Verify the host is reachable and the MachineGuid value is readable, then retry.",
		)
		return windowsPagefileModel{}, diags
	}

	priorVolumes := pagefilePriorVolumes(prior)
	spelling := make(map[string]string, len(priorVolumes))
	for _, e := range priorVolumes {
		if e.DriveLetter.IsNull() || e.DriveLetter.IsUnknown() {
			continue
		}
		canonical := pagefileCanonicalLetter(e.DriveLetter.ValueString())
		if _, ok := spelling[canonical]; !ok {
			spelling[canonical] = e.DriveLetter.ValueString()
		}
	}

	var volumes []winclient.PagefileVolume
	var totalInitial, totalMaximum int64
	if !state.AutomaticManaged {
		pending := append([]winclient.PagefileVolume(nil), state.Volumes...)
		sort.SliceStable(pending, func(i, j int) bool {
			return pagefileCanonicalLetter(pending[i].DriveLetter) < pagefileCanonicalLetter(pending[j].DriveLetter)
		})
		volumes = pending
		present := make(map[string]bool, len(pending))
		for _, v := range pending {
			present[pagefileCanonicalLetter(v.DriveLetter)] = true
		}
		for _, e := range priorVolumes {
			if e.NoPagefile.IsNull() || e.NoPagefile.IsUnknown() || !e.NoPagefile.ValueBool() {
				continue
			}
			if e.DriveLetter.IsNull() || e.DriveLetter.IsUnknown() {
				continue
			}
			canonical := pagefileCanonicalLetter(e.DriveLetter.ValueString())
			if present[canonical] {
				continue
			}
			present[canonical] = true
			volumes = append(volumes, winclient.PagefileVolume{DriveLetter: canonical, NoPagefile: true})
		}
		if plannedOrder {
			pagefileOrderVolumesByPlan(volumes, priorVolumes)
		} else {
			sort.SliceStable(volumes, func(i, j int) bool {
				return pagefileCanonicalLetter(volumes[i].DriveLetter) < pagefileCanonicalLetter(volumes[j].DriveLetter)
			})
		}
		totalInitial, totalMaximum = winclient.ComputePagefileTotals(pending)
	}

	volumesList, d := pagefileVolumesToListValue(volumes, spelling)
	diags.Append(d...)
	activeList, d := pagefileActiveVolumesToListValue(state.ActiveVolumes)
	diags.Append(d...)
	if diags.HasError() {
		return windowsPagefileModel{}, diags
	}

	restore := prior.RestoreOnDestroy
	if restore.IsNull() || restore.IsUnknown() {
		restore = types.BoolValue(false)
	}
	captured := prior.RestoreSnapshotCaptured
	if captured.IsNull() || captured.IsUnknown() {
		captured = types.BoolValue(false)
	}
	return windowsPagefileModel{
		ID:                      types.StringValue(strings.TrimSpace(state.MachineID)),
		AutomaticManaged:        types.BoolValue(state.AutomaticManaged),
		Volumes:                 volumesList,
		TotalInitialSizeMB:      types.Int64Value(totalInitial),
		TotalMaximumSizeMB:      types.Int64Value(totalMaximum),
		RebootRequired:          types.BoolValue(state.RebootRequired),
		ActiveVolumes:           activeList,
		RestoreOnDestroy:        restore,
		RestoreSnapshotCaptured: captured,
		Timeouts:                prior.Timeouts,
	}, diags
}

// pagefileOrderVolumesByPlan sorts volumes in place into the order of
// the planned volumes list, keyed by canonical drive letter (F09).
// Elements whose canonical letter appears in the plan take that
// element's planned position (first occurrence wins for a duplicate
// letter, which validation rejects anyway); read-back elements absent
// from the plan — out-of-band drift the sorted projection surfaces —
// are appended after all planned positions in canonical sorted order.
// With no decodable plan elements every volume is an "extra" and the
// result is the canonical sorted order, identical to the refresh
// projection. Element values themselves are untouched: sized values
// come from the read-back, spellings are applied later by
// pagefileVolumesToListValue from the plan-derived spelling map.
func pagefileOrderVolumesByPlan(volumes []winclient.PagefileVolume, plan []windowsPagefileVolumeModel) {
	plannedIndex := make(map[string]int, len(plan))
	for i, e := range plan {
		if e.DriveLetter.IsNull() || e.DriveLetter.IsUnknown() {
			continue
		}
		canonical := pagefileCanonicalLetter(e.DriveLetter.ValueString())
		if _, ok := plannedIndex[canonical]; !ok {
			plannedIndex[canonical] = i
		}
	}
	extraIndex := len(plan)
	sort.SliceStable(volumes, func(i, j int) bool {
		ci := pagefileCanonicalLetter(volumes[i].DriveLetter)
		cj := pagefileCanonicalLetter(volumes[j].DriveLetter)
		ii, iok := plannedIndex[ci]
		if !iok {
			ii = extraIndex
		}
		jj, jok := plannedIndex[cj]
		if !jok {
			jj = extraIndex
		}
		if ii != jj {
			return ii < jj
		}
		return ci < cj
	})
}

// ---------------------------------------------------------------------------
// Helpers: warnings
// ---------------------------------------------------------------------------

// maybeWarnPagefileReboot emits a warning diagnostic (never an error) when
// the pending configuration differs from the active runtime state or this
// apply changed it. Pagefile changes only take effect after a reboot; the
// provider never reboots the host.
func maybeWarnPagefileReboot(diags *diag.Diagnostics, state *winclient.PagefileState) {
	if state == nil || !state.RebootRequired {
		return
	}
	diags.AddWarning(
		"Pagefile changes require a reboot",
		"The pending pagefile configuration differs from the active runtime state (or was just changed): "+
			"pagefile changes require a reboot of the target host to take effect; the windows_pagefile resource never reboots automatically.",
	)
}

// addPagefileStateWarnings surfaces the transient host-side warnings
// (free-space growth, crash-dump sizing, no permanent pagefile) recorded
// on the returned state by Set. They are warnings only, never errors.
func addPagefileStateWarnings(diags *diag.Diagnostics, state *winclient.PagefileState) {
	if state == nil {
		return
	}
	for _, w := range state.Warnings {
		if strings.TrimSpace(w) == "" {
			continue
		}
		diags.AddWarning("Pagefile configuration warning", w)
	}
}

// ---------------------------------------------------------------------------
// Helpers: diagnostics + private-state snapshot
// ---------------------------------------------------------------------------

// addPagefileDiag converts a *winclient.PagefileError into a TPF
// diagnostic, enriching it with context fields when available.
func addPagefileDiag(diags *diag.Diagnostics, summary string, err error) {
	var pe *winclient.PagefileError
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
		if pe.Kind != "" {
			detail += fmt.Sprintf("\n\nKind: %s", pe.Kind)
		}
		diags.AddError(summary+" ["+pe.Kind+"]", detail)
		return
	}
	diags.AddError(summary, err.Error())
}

// setPagefileSnapshot stores the pre-existing pending pagefile state as
// JSON in private state so Delete with restore_on_destroy can re-apply it.
// setKey is a closure over the response Private data (kept injectable so
// unit tests can capture the snapshot without framework internals).
func setPagefileSnapshot(ctx context.Context, setKey func(context.Context, string, []byte) diag.Diagnostics, st *winclient.PagefileState) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	diags := setKey(ctx, pagefilePrivateKey, raw)
	if diags.HasError() {
		return errors.New(diagsToString(diags))
	}
	return nil
}

// getPagefileSnapshot reads the snapshot back. A nil snapshot with a true
// return means "no snapshot captured". getKey is a closure over the request
// Private data.
func getPagefileSnapshot(ctx context.Context, getKey func(context.Context, string) ([]byte, diag.Diagnostics)) (*winclient.PagefileState, bool) {
	raw, diags := getKey(ctx, pagefilePrivateKey)
	if diags.HasError() {
		return nil, false
	}
	if len(raw) == 0 {
		return nil, true
	}
	var st winclient.PagefileState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, false
	}
	return &st, true
}
