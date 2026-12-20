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
// This is the schema skeleton: the schema, model and validator below are
// complete, while the CRUD/ImportState handlers are stubs that report
// "not implemented" (the implementation lands in the provider-coder
// step). Configure is wired for real so the final code only fills in the
// handlers.
package provider

import (
	"context"
	"regexp"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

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
	var elems []windowsPagefileVolumeModel
	diags = volumes.ElementsAs(ctx, &elems, false)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	if automaticManaged && len(elems) > 0 {
		resp.Diagnostics.AddAttributeError(
			path.Root("volumes"),
			"Volumes forbidden in automatic mode",
			"automatic_managed is true: remove volumes (Windows manages the pagefile size for all drives).",
		)
		return
	}
	if !automaticManaged && len(elems) == 0 {
		resp.Diagnostics.AddAttributeError(
			path.Root("volumes"),
			"Missing pagefile volumes",
			"automatic_managed is false (the default), so at least one volume must be configured: set volumes, or set automatic_managed = true to let Windows manage the pagefile size.",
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
// CRUD + ImportState (skeleton stubs)
// ---------------------------------------------------------------------------

// Create sets the pending pagefile configuration in place via the
// client's idempotent Set funnel and persists the observed state.
//
// Skeleton stub: not implemented yet.
func (r *windowsPagefileResource) Create(_ context.Context, _ resource.CreateRequest, resp *resource.CreateResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_pagefile Create is not implemented yet (schema skeleton).")
}

// Read refreshes Terraform state from the live pending pagefile
// configuration. The singleton always exists, so a read failure surfaces
// an error diagnostic instead of silently removing the resource.
//
// Skeleton stub: not implemented yet.
func (r *windowsPagefileResource) Read(_ context.Context, _ resource.ReadRequest, resp *resource.ReadResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_pagefile Read is not implemented yet (schema skeleton).")
}

// Update applies the new pending configuration in place via the same Set
// funnel as Create (no attribute is ForceNew).
//
// Skeleton stub: not implemented yet.
func (r *windowsPagefileResource) Update(_ context.Context, _ resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_pagefile Update is not implemented yet (schema skeleton).")
}

// Delete removes the resource from state. By default it makes no remote
// change; with restore_on_destroy it re-applies the private-state
// snapshot captured at Create (or import) time.
//
// Skeleton stub: not implemented yet.
func (r *windowsPagefileResource) Delete(_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_pagefile Delete is not implemented yet (schema skeleton).")
}

// ImportState adopts the live pending configuration: any non-empty import
// ID is accepted and ignored (the pagefile configuration is a singleton).
//
// Skeleton stub: not implemented yet.
func (r *windowsPagefileResource) ImportState(_ context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_pagefile ImportState is not implemented yet (schema skeleton).")
}
