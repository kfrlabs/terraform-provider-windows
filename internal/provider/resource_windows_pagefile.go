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
	ID                 types.String   `tfsdk:"id"`
	AutomaticManaged   types.Bool     `tfsdk:"automatic_managed"`
	Volumes            types.List     `tfsdk:"volumes"`
	TotalInitialSizeMB types.Int64    `tfsdk:"total_initial_size_mb"`
	TotalMaximumSizeMB types.Int64    `tfsdk:"total_maximum_size_mb"`
	RebootRequired     types.Bool     `tfsdk:"reboot_required"`
	ActiveVolumes      types.List     `tfsdk:"active_volumes"`
	RestoreOnDestroy   types.Bool     `tfsdk:"restore_on_destroy"`
	Timeouts           timeouts.Value `tfsdk:"timeouts"`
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
//     prior state value (UseStateForUnknown semantics). Without this the
//     computed list becomes unknown on every update — in automatic mode
//     the projected empty list would never settle.
//   - Known planned list: sort the elements by canonical drive letter
//     and canonicalise each drive_letter spelling (C:). State always
//     projects volumes canonically sorted, so an unsorted or
//     non-canonical-spelling configuration would otherwise produce a
//     perpetual diff (and an inconsistent-result error).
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

// PlanModifyList implements planmodifier.List.
func (windowsPagefileVolumesPlanModifier) PlanModifyList(_ context.Context, req planmodifier.ListRequest, resp *planmodifier.ListResponse) {
	if req.ConfigValue.IsNull() && !req.StateValue.IsNull() && !req.StateValue.IsUnknown() &&
		(req.PlanValue.IsUnknown() || req.PlanValue.IsNull()) {
		resp.PlanValue = req.StateValue
		return
	}
	if req.PlanValue.IsNull() || req.PlanValue.IsUnknown() {
		return
	}
	elems := req.PlanValue.Elements()
	if len(elems) == 0 {
		return
	}
	type entry struct {
		canonical string
		value     types.Object
	}
	entries := make([]entry, 0, len(elems))
	for _, elem := range elems {
		obj, ok := elem.(types.Object)
		if !ok || obj.IsUnknown() || obj.IsNull() {
			return
		}
		attrs := obj.Attributes()
		drive, ok := attrs["drive_letter"].(types.String)
		if !ok || drive.IsUnknown() || drive.IsNull() {
			return
		}
		canonical, err := winclient.NormalizePagefileDriveLetter(drive.ValueString())
		if err != nil {
			return
		}
		newAttrs := make(map[string]attr.Value, len(attrs))
		for k, v := range attrs {
			newAttrs[k] = v
		}
		newAttrs["drive_letter"] = types.StringValue(canonical)
		newObj, diags := types.ObjectValue(pagefileVolumeElementAttrTypes(), newAttrs)
		if diags.HasError() {
			return
		}
		entries = append(entries, entry{canonical: canonical, value: newObj})
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].canonical < entries[j].canonical })
	vals := make([]attr.Value, 0, len(entries))
	for _, e := range entries {
		vals = append(vals, e.value)
	}
	newList, diags := types.ListValue(pagefileVolumeElementObjectType(), vals)
	if diags.HasError() {
		return
	}
	resp.PlanValue = newList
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
				Description:         "Terraform resource ID. Equal to the host MachineGuid (HKLM Cryptography MachineGuid). Stable across pagefile changes; singleton identity, refreshed from the live host on every Read.",
				MarkdownDescription: "Terraform resource ID. Equal to the host `MachineGuid` (`HKLM:\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid`). Stable across pagefile changes.",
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
				Description:         "Authoritative per-volume pending configuration in custom mode (automatic_managed=false), as a ListNestedAttribute sorted canonically by drive letter. Each element asserts the complete pending state for that drive: sized volumes become PagingFiles entries, no_pagefile=true elements assert the drive has no entry. In automatic mode state projects an empty list. On import the live pending list is adopted into state, and the configuration must then declare it (or automatic_managed=true); setting an explicit list replaces the whole PagingFiles value.",
				MarkdownDescription: "Authoritative per-volume pending configuration in custom mode (`automatic_managed=false`), sorted canonically by drive letter. Each element asserts the complete pending state for that drive: sized volumes become `PagingFiles` entries, `no_pagefile=true` elements assert the drive has no entry. In automatic mode state projects an empty list. On import the live pending list is adopted into state, and the configuration must then declare it (or `automatic_managed=true`); setting an explicit list replaces the whole `PagingFiles` value.",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"drive_letter": schema.StringAttribute{
							Required:            true,
							Description:         "Volume drive letter, e.g. C:. Accepted spellings are a single letter A-Z with an optional colon, case-insensitive (C, c:, C:). Canonical state spelling is the upper-case letter plus colon (C:).",
							MarkdownDescription: "Volume drive letter, e.g. `C:`. Accepted spellings are a single letter `A`-`Z` with an optional colon, case-insensitive (`C`, `c:`, `C:`). Canonical state spelling is the upper-case letter plus colon (`C:`).",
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
			"restore_on_destroy": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
				Description:         "When true, destroy re-applies the pre-existing pending configuration (automatic flag and PagingFiles entries) captured into private state at Create or import time. Default false: destroy makes no remote change (a host cannot be left without a pagefile concept, so destroy only drops state). Acceptance tests must set this true or restore automatic management in teardown so the shared lab host is never left pagefile-less.",
				MarkdownDescription: "When `true`, destroy re-applies the pre-existing pending configuration (automatic flag and `PagingFiles` entries) captured into private state at Create or import time. Default: `false`: destroy makes no remote change.",
			},

			// Per-operation timeouts (terraform-plugin-framework-timeouts).
			// Create/Read/Update/Delete each default to
			// pagefileDefaultTimeout so a stalled PowerShell/SSH session
			// surfaces a timeout diagnostic instead of blocking Terraform
			// indefinitely.
			"timeouts": timeouts.Attributes(ctx, pagefileTimeoutsOpts),
		},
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

	final, projDiags := pagefileStateToModel(state, plan)
	resp.Diagnostics.Append(projDiags...)
	if resp.Diagnostics.HasError() {
		return
	}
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
	_ = prior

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
	if plan.RestoreOnDestroy.ValueBool() {
		snap, ok := getPagefileSnapshot(ctx, req.Private.GetKey)
		if ok && snap != nil {
			// Carry the existing snapshot forward verbatim; never
			// replace it with the pre-update state.
			if err := setPagefileSnapshot(ctx, resp.Private.SetKey, snap); err != nil {
				addPagefileDiag(&resp.Diagnostics, "Error carrying forward pre-existing windows_pagefile state", err)
				return
			}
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

	final, projDiags := pagefileStateToModel(state, plan)
	resp.Diagnostics.Append(projDiags...)
	if resp.Diagnostics.HasError() {
		return
	}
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
// model. The pending configuration is authoritative: in automatic mode
// volumes project as an empty list with zero totals regardless of any
// vestigial registry entries, and otherwise the state volumes are the
// live pending entries merged with managed no_pagefile elements from the
// prior plan/state (absent drives only, so an out-of-band entry on such a
// drive surfaces as drift instead of being hidden). The configured
// drive-letter spelling is preserved when it canonicalises to the observed
// letter. Totals are recomputed from the sized pending entries
// (0/0 and no_pagefile contribute 0). restore_on_destroy intent and the
// user-configured timeouts are preserved from the prior model.
func pagefileStateToModel(state *winclient.PagefileState, prior windowsPagefileModel) (windowsPagefileModel, diag.Diagnostics) {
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
		sort.SliceStable(volumes, func(i, j int) bool {
			return pagefileCanonicalLetter(volumes[i].DriveLetter) < pagefileCanonicalLetter(volumes[j].DriveLetter)
		})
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
	return windowsPagefileModel{
		ID:                 types.StringValue(strings.TrimSpace(state.MachineID)),
		AutomaticManaged:   types.BoolValue(state.AutomaticManaged),
		Volumes:            volumesList,
		TotalInitialSizeMB: types.Int64Value(totalInitial),
		TotalMaximumSizeMB: types.Int64Value(totalMaximum),
		RebootRequired:     types.BoolValue(state.RebootRequired),
		ActiveVolumes:      activeList,
		RestoreOnDestroy:   restore,
		Timeouts:           prior.Timeouts,
	}, diags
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
