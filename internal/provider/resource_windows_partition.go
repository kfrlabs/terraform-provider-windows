// Package provider: windows_partition resource implementation.
//
// This file contains the TPF schema, model, and CRUD + ImportState handlers
// for the windows_partition resource. SSH interaction is delegated to
// winclient.PartitionClient (internal/winclient/partition.go); disk
// selection and the protected-storage guard live in
// internal/winclient/storage_common.go and internal/winclient/disk.go and
// are shared with windows_disk.
//
// The resource manages one partition on a data disk (New-Partition /
// Get-Partition / Resize-Partition / Set-Partition / Remove-Partition),
// including its drive letter. Identity is the
// "<disk_unique_id>|<guid_or_offset>" pair: the partition GUID on GPT disks,
// the byte offset on MBR disks — never the scan-time partition number.
// Deleting the resource destroys the partition and its data: the docs
// strongly recommend `lifecycle { prevent_destroy = true }`.
package provider

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/resourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// partitionDefaultTimeout is the fallback per-operation timeout when the user
// does not provide a `timeouts {}` block. Partition operations (create with
// an explicit letter assignment, grow with a filesystem extension) can take
// minutes on large disks.
const partitionDefaultTimeout = 15 * time.Minute

// Framework interface assertions.
var (
	_ resource.Resource                     = (*windowsPartitionResource)(nil)
	_ resource.ResourceWithConfigure        = (*windowsPartitionResource)(nil)
	_ resource.ResourceWithImportState      = (*windowsPartitionResource)(nil)
	_ resource.ResourceWithConfigValidators = (*windowsPartitionResource)(nil)
	_ resource.ResourceWithModifyPlan       = (*windowsPartitionResource)(nil)
)

// NewWindowsPartitionResource is the constructor registered in provider.go.
func NewWindowsPartitionResource() resource.Resource { return &windowsPartitionResource{} }

// windowsPartitionResource is the TPF resource type for windows_partition.
type windowsPartitionResource struct {
	partitions winclient.WindowsPartitionClient
}

// windowsPartitionModel is the Terraform state/plan model for
// windows_partition.
type windowsPartitionModel struct {
	ID                types.String   `tfsdk:"id"`
	DiskUniqueID      types.String   `tfsdk:"disk_unique_id"`
	SizeBytes         types.Int64    `tfsdk:"size_bytes"`
	UseMaximumSize    types.Bool     `tfsdk:"use_maximum_size"`
	OffsetBytes       types.Int64    `tfsdk:"offset_bytes"`
	DriveLetter       types.String   `tfsdk:"drive_letter"`
	GptType           types.String   `tfsdk:"gpt_type"`
	MbrType           types.String   `tfsdk:"mbr_type"`
	IsHidden          types.Bool     `tfsdk:"is_hidden"`
	IsActive          types.Bool     `tfsdk:"is_active"`
	PartitionNumber   types.Int64    `tfsdk:"partition_number"`
	GUID              types.String   `tfsdk:"guid"`
	AccessPaths       types.List     `tfsdk:"access_paths"`
	IsBoot            types.Bool     `tfsdk:"is_boot"`
	IsSystem          types.Bool     `tfsdk:"is_system"`
	OperationalStatus types.String   `tfsdk:"operational_status"`
	Timeouts          timeouts.Value `tfsdk:"timeouts"`
}

// Metadata sets the resource type name ("windows_partition").
func (r *windowsPartitionResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_partition"
}

// Schema returns the complete TPF schema.
func (r *windowsPartitionResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = windowsPartitionSchemaDefinition(ctx)
}

// driveLetterPattern accepts a single upper-case letter D-Z. Lower-case and
// the reserved A/B/C are rejected at plan time so the configured spelling can
// never differ cosmetically from the upper-cased state (which would show a
// perpetual diff); NormalizeDriveLetter re-checks Go-side as defence in
// depth for direct API use.
var driveLetterPattern = regexp.MustCompile(`^[D-Z]$`)

// windowsPartitionSchemaDefinition returns the windows_partition schema.
//
// disk_unique_id adopts the hosting disk and forces replacement; so do
// offset_bytes, use_maximum_size and the partition types (a different
// offset, extent mode or type is a different partition). size_bytes grows in
// place (shrink is refused with shrink_not_supported). drive_letter,
// is_hidden and is_active update in place.
func windowsPartitionSchemaDefinition(ctx context.Context) schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Manages one partition on a data disk on a remote Windows host via SSH and PowerShell " +
			"(`New-Partition` / `Get-Partition` / `Resize-Partition` / `Set-Partition` / `Remove-Partition`), " +
			"including its drive letter.\n\n" +
			"Identity is `<disk_unique_id>|<guid>` on GPT disks and `<disk_unique_id>|<offset>` on MBR disks " +
			"(partitions have no GUID there): the scan-time partition number is informational only and never " +
			"used to find the partition.\n\n" +
			"Deleting the resource **destroys the partition and its data** (`Remove-Partition`): consider " +
			"`lifecycle { prevent_destroy = true }` for partitions holding data. Protected partitions " +
			"(boot, system, EFI, MSR, recovery, or holding the active pagefile — or whose placement cannot " +
			"be determined, fail closed) are refused with `protected_storage`.\n\n" +
			"If a step after creation fails before state is saved (for example applying `is_hidden`/`is_active`), " +
			"the just-created partition is deleted again; if that rollback fails, the error identifies the orphaned " +
			"partition so it can be removed manually or re-imported.\n\n" +
			"Typical layering is `windows_disk` → `windows_partition` → `windows_volume` (#292): adopt and " +
			"initialize the disk, carve the partition, then format it.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Resource identifier: `<disk_unique_id>|<guid>` on GPT, `<disk_unique_id>|<offset>` on MBR.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"disk_unique_id": schema.StringAttribute{
				Required:    true,
				Description: "Stable Get-Disk UniqueId of the hosting disk (e.g. the `id` of a `windows_disk` resource). ForceNew: a different disk is a different partition.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"size_bytes": schema.Int64Attribute{
				Optional:    true,
				Computed:    true,
				Description: "Desired partition size in bytes. Must be a multiple of 1048576 (1 MiB): the host aligns extents to a 1 MiB boundary and a sub-MiB value would round up and fail the apply. Grows in place (`Resize-Partition`, which extends the file system with it for NTFS/ReFS); shrinking is refused with `shrink_not_supported` in v1. Conflicts with `use_maximum_size`.",
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
				},
				Validators: []validator.Int64{
					int64validator.AtLeast(1),
					partitionSizeValidator{},
				},
			},
			"use_maximum_size": schema.BoolAttribute{
				Optional:    true,
				Description: "Create the partition from the largest free extent (`-UseMaximumSize`) instead of an explicit `size_bytes`. Combined with `offset_bytes`, the offset sets the start of the partition and the size fills the remainder of the extent. Create-only (ForceNew): later growth is not automatic (set `size_bytes` to grow).",
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.RequiresReplace(),
				},
			},
			"offset_bytes": schema.Int64Attribute{
				Optional:    true,
				Computed:    true,
				Description: "Explicit partition offset in bytes (`New-Partition -Offset`). Null (default) places the partition at the first fitting extent. With `use_maximum_size`, the offset sets the start of the partition and the size fills the remainder of the extent. ForceNew.",
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
					int64planmodifier.RequiresReplace(),
				},
				Validators: []validator.Int64{
					int64validator.AtLeast(0),
				},
			},
			"drive_letter": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Single drive letter D-Z (upper-cased), assigned explicitly after creation (`Set-Partition -NewDriveLetter`). Null (default when omitted) leaves the observed letter unmanaged: the plan keeps the prior state and no removal is applied (removing a letter is not supported in v1; destroying the resource removes the partition and its letter). Cannot be combined with `is_hidden = true`. A, B and C are rejected (floppy- and system-reserved). A letter already in use is a `drive_letter_in_use` error.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Validators: []validator.String{
					stringvalidator.RegexMatches(
						driveLetterPattern,
						"must be a single upper-case drive letter D-Z (A, B and C are reserved)",
					),
				},
			},
			"gpt_type": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Description: "GPT partition type: alias `basic_data` (default, `{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}`) or a literal GUID. Protected types — the EFI system GUID, `msr` (Microsoft reserved) and `recovery` — are rejected at plan time: the provider refuses to manage protected partitions, so creating one would leave a partition that Read/Update/Delete then refuse. GPT disks only (validated against the disk style at apply). ForceNew. Conflicts with `mbr_type`. The observed type is recorded in state in canonical form on refresh, update and import (and on create when `gpt_type` is unset): when `gpt_type` is omitted the observed type is adopted into state with no diff, and when it is configured a non-protected out-of-band type change on the host surfaces as drift planning a ForceNew replacement (an out-of-band change to a protected type — the EFI system, MSR or recovery GUID — instead fails refresh with a `protected_storage` read error, because Read refuses protected partitions host-side before projecting their type, so no replacement is planned for that drift). The plan keeps the configured spelling on create (Terraform forbids planning a value that disagrees with non-null config without prior state); the canonical GUID lands in state at apply/refresh, after which the plan converges on it via the prior-state exemption.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
					partitionGPTTypeCanonicalizeModifier{},
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
					partitionProtectedGPTTypeValidator{},
				},
			},
			"mbr_type": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Description: "MBR partition type byte: alias `IFS` (default, `0x07`), `FAT32`, `FAT32_LBA`, `EXTENDED`, `NTFS`, a hex byte (`0x00`-`0xFF`) or a decimal byte (`0`-`255`). The recovery type `0x27` is rejected at plan time: the provider refuses to manage protected partitions, so creating one would leave a partition that Read/Update/Delete then refuse. MBR disks only (validated against the disk style at apply). ForceNew. Conflicts with `gpt_type`. The observed type is recorded in state in canonical `0x..` form on refresh, update and import (and on create when `mbr_type` is unset): when `mbr_type` is omitted the observed type is adopted into state with no diff, and when it is configured a non-protected out-of-band type change on the host surfaces as drift planning a ForceNew replacement (an out-of-band change to the protected recovery type `0x27` instead fails refresh with a `protected_storage` read error, because Read refuses protected partitions host-side before projecting their type, so no replacement is planned for that drift). The plan keeps the configured spelling on create (Terraform forbids planning a value that disagrees with non-null config without prior state); the canonical `0x..` form lands in state at apply/refresh, after which the plan converges on it via the prior-state exemption.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
					partitionMBRTypeCanonicalizeModifier{},
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
					partitionProtectedMBRTypeValidator{},
				},
			},
			"is_hidden": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Whether the partition is hidden (`Set-Partition -IsHidden`). Null (unset) leaves the observed state unmanaged. Cannot be combined with `drive_letter`: hiding a partition drops its drive letter on the host, so the combination never converges.",
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
			},
			"is_active": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Whether the partition is active (`Set-Partition -IsActive`). MBR only. Null (unset) leaves the observed state unmanaged.",
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
			},
			"partition_number": schema.Int64Attribute{
				Computed: true,
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
				},
				Description: "Get-Partition PartitionNumber, as observed on the host. Scan-time assignment, informational only: identity never relies on it.",
			},
			"guid": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Description: "Get-Partition Guid, as observed on the host. The stable identity on GPT disks; empty on MBR disks (whose identity is the offset).",
			},
			"access_paths": schema.ListAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.List{
					listplanmodifier.UseStateForUnknown(),
				},
				ElementType: types.StringType,
				Description: "Get-Partition AccessPaths, as observed on the host.",
			},
			"is_boot": schema.BoolAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
				Description: "Whether the partition is the boot partition, as observed on the host. Boot partitions are refused with protected_storage.",
			},
			"is_system": schema.BoolAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
				Description: "Whether the partition is the system partition, as observed on the host. System partitions are refused with protected_storage.",
			},
			"operational_status": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Description: "Get-Partition OperationalStatus (e.g. Online), as observed on the host.",
			},

			// Per-operation timeouts (terraform-plugin-framework-timeouts).
			"timeouts": timeoutsAttribute(ctx, partitionTimeoutsOpts),
		},
	}
}

// ConfigValidators enforces the mutual exclusions: an explicit size against
// the largest-free-extent mode, a GPT type against an MBR type, and the
// hidden/letter incompatibility (F12): hiding a partition drops its drive
// letter on the host, so is_hidden = true with a drive_letter never
// converges and is refused at plan time.
func (r *windowsPartitionResource) ConfigValidators(_ context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{
		resourcevalidator.Conflicting(
			path.MatchRoot("size_bytes"),
			path.MatchRoot("use_maximum_size"),
		),
		resourcevalidator.Conflicting(
			path.MatchRoot("gpt_type"),
			path.MatchRoot("mbr_type"),
		),
		partitionHiddenLetterValidator{},
	}
}

// partitionHiddenLetterValidator refuses is_hidden = true combined with a
// drive_letter (F12). Hiding a partition drops its drive letter on the host
// (the refresh reads back a letterless, hidden partition), so the planned
// letter diffs forever; unhiding later resurfaces an unexpected
// host-picked letter and the reassignment fails with drive_letter_in_use.
// Either side unknown (or an unset letter) skips validation: the outcome is
// undecidable or already compatible at plan time.
type partitionHiddenLetterValidator struct{}

func (v partitionHiddenLetterValidator) Description(_ context.Context) string {
	return "is_hidden = true cannot be combined with drive_letter."
}

func (v partitionHiddenLetterValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v partitionHiddenLetterValidator) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var hidden types.Bool
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("is_hidden"), &hidden)...)
	var letter types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("drive_letter"), &letter)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if hidden.IsNull() || hidden.IsUnknown() || !hidden.ValueBool() {
		return
	}
	if letter.IsNull() || letter.IsUnknown() || strings.TrimSpace(letter.ValueString()) == "" {
		return
	}
	resp.Diagnostics.AddAttributeError(
		path.Root("drive_letter"),
		"Conflicting attributes",
		fmt.Sprintf("is_hidden = true cannot be combined with drive_letter = %q: hiding a partition drops its drive letter on the host, so the combination never converges. Omit drive_letter (or keep is_hidden = false) and apply in two steps if both must change.", strings.TrimSpace(letter.ValueString())),
	)
}

// partitionSizeValidator enforces the host granularity at plan time (F11):
// New-Partition aligns the extent to a 1 MiB boundary, so a size that is not
// a multiple of 1048576 would round up on the host and abort the apply with
// "inconsistent result after apply" (e.g. 1048575 creates 1048576). Null or
// unknown values are left untouched (use_maximum_size mode, or undecided).
type partitionSizeValidator struct{}

func (v partitionSizeValidator) Description(_ context.Context) string {
	return "size_bytes must be a multiple of 1048576 (1 MiB)."
}

func (v partitionSizeValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v partitionSizeValidator) ValidateInt64(_ context.Context, req validator.Int64Request, resp *validator.Int64Response) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	size := req.ConfigValue.ValueInt64()
	if size%winclient.PartitionSizeAlignmentBytes != 0 {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid size_bytes",
			fmt.Sprintf("size_bytes must be a multiple of %d (1 MiB); got %d.",
				winclient.PartitionSizeAlignmentBytes, size),
		)
	}
}

// partitionProtectedGPTTypeValidator rejects protected GPT types at plan
// time (#548): the EFI system GUID, MSR and recovery. Creating one would
// succeed host-side and then be refused by Read/Update/Delete, bricking
// the resource. Malformed GUIDs are left to the apply-time form check.
type partitionProtectedGPTTypeValidator struct{}

func (v partitionProtectedGPTTypeValidator) Description(_ context.Context) string {
	return "gpt_type must not be a protected partition type (EFI system, MSR or recovery)."
}

func (v partitionProtectedGPTTypeValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v partitionProtectedGPTTypeValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if reason := winclient.ProtectedPartitionTypeReason(req.ConfigValue.ValueString(), ""); reason != "" {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Protected GPT partition type",
			fmt.Sprintf("gpt_type %q is protected: %s. Protected partition types are refused at plan time so no apply can leave a partition the provider then refuses to read or delete.", req.ConfigValue.ValueString(), reason),
		)
	}
}

// partitionProtectedMBRTypeValidator rejects the MBR recovery type 0x27 at
// plan time (#548), for the same bricking reason as the GPT validator.
type partitionProtectedMBRTypeValidator struct{}

func (v partitionProtectedMBRTypeValidator) Description(_ context.Context) string {
	return "mbr_type must not be the protected recovery type 0x27."
}

func (v partitionProtectedMBRTypeValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v partitionProtectedMBRTypeValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if reason := winclient.ProtectedPartitionTypeReason("", req.ConfigValue.ValueString()); reason != "" {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Protected MBR partition type",
			fmt.Sprintf("mbr_type %q is protected: %s. Protected partition types are refused at plan time so no apply can leave a partition the provider then refuses to read or delete.", req.ConfigValue.ValueString(), reason),
		)
	}
}

// ModifyPlan marks access_paths unknown whenever the planned drive letter or
// hidden flag differs from prior state. access_paths is Computed +
// UseStateForUnknown, so without this the plan freezes the pre-update value
// ([Volume], letter absent) while Update re-reads the post-reassignment
// observation ([L:, Volume]): the cardinality change is never described by
// the plan and Terraform aborts with "Provider produced inconsistent result
// after apply" on every legitimate letter reassignment (F05). The same
// applies to hidden toggles (a hidden partition exposes no usable path).
// An unknown letter/flag (undecidable at plan time) also forces unknown:
// the post-apply paths cannot be described either.
func (r *windowsPartitionResource) ModifyPlan(
	ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse,
) {
	if req.Plan.Raw.IsNull() || req.State.Raw.IsNull() {
		return // destroy, or create where everything is already unknown
	}
	var plan, prior windowsPartitionModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if partitionLetterChanged(plan.DriveLetter, prior.DriveLetter) ||
		partitionHiddenChanged(plan.IsHidden, prior.IsHidden) {
		plan.AccessPaths = types.ListUnknown(types.StringType)
		resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
	}
}

// partitionLetterChanged reports whether the planned drive letter outcome
// differs from prior state (null means "no letter"). Either side unknown
// counts as changed: the post-apply access paths are undecidable.
func partitionLetterChanged(plan, prior types.String) bool {
	if plan.IsUnknown() || prior.IsUnknown() {
		return true
	}
	norm := func(v types.String) string {
		if v.IsNull() {
			return ""
		}
		return strings.ToUpper(strings.TrimSpace(v.ValueString()))
	}
	return norm(plan) != norm(prior)
}

// partitionHiddenChanged reports whether the planned hidden flag differs
// from prior state. Either side unknown counts as changed; a null side
// (unmanaged) against a set side counts as changed as well.
func partitionHiddenChanged(plan, prior types.Bool) bool {
	if plan.IsUnknown() || prior.IsUnknown() {
		return true
	}
	if plan.IsNull() != prior.IsNull() {
		return true
	}
	if plan.IsNull() {
		return false
	}
	return plan.ValueBool() != prior.ValueBool()
}

// Configure extracts the shared *winclient.Client from provider data.
func (r *windowsPartitionResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.partitions = winclient.NewPartitionClient(c)
}

// partitionTimeoutsOpts declares which per-operation timeouts the resource
// exposes. Delete removes the partition for real, so every operation binds
// its remote calls.
var partitionTimeoutsOpts = timeouts.Opts{
	Create: true,
	Read:   true,
	Update: true,
	Delete: true,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// partitionNullTimeouts returns a null timeouts value carrying the schema's
// attribute types (same pattern as the disk resource: the zero
// timeouts.Value wraps an object with no attribute types, which the
// framework rejects on State.Set).
func partitionNullTimeouts() timeouts.Value {
	attrTypes := map[string]attr.Type{}
	if partitionTimeoutsOpts.Create {
		attrTypes["create"] = types.StringType
	}
	if partitionTimeoutsOpts.Read {
		attrTypes["read"] = types.StringType
	}
	if partitionTimeoutsOpts.Update {
		attrTypes["update"] = types.StringType
	}
	if partitionTimeoutsOpts.Delete {
		attrTypes["delete"] = types.StringType
	}
	return timeouts.Value{Object: types.ObjectNull(attrTypes)}
}

// partitionModelFromInfo projects an observed PartitionInfo onto a model,
// preserving the operator-owned inputs carried by keep (plan on Create, prior
// state on Read). Partition types follow the observed-projection contract
// (#641): whenever the host reports a type it is stored in canonical form,
// even when keep carries a configured/prior value, so an imported or unset
// type lands in state and an out-of-band type change surfaces as drift (a
// ForceNew replacement at the next plan when a type is configured). An alias
// spelling (basic_data, ifs) still converges with no diff: the canonical
// observed form matches the canonicalised alias, which the plan-time
// canonicalize modifiers fold onto prior state. Only when the host reports
// no type for a style (the field is inapplicable to the disk style) is the
// canonicalised keep value preserved (see partitionGptTypeState).
func partitionModelFromInfo(ctx context.Context, info *winclient.PartitionInfo, keep windowsPartitionModel, tm timeouts.Value) (windowsPartitionModel, diag.Diagnostics) {
	var diags diag.Diagnostics
	if info == nil {
		diags.AddError("Invalid partition identity", "the host returned no partition information")
		return windowsPartitionModel{}, diags
	}
	m := windowsPartitionModel{
		DiskUniqueID:      types.StringValue(info.DiskUniqueID),
		SizeBytes:         types.Int64Value(info.SizeBytes),
		PartitionNumber:   types.Int64Value(int64(info.PartitionNumber)),
		IsHidden:          types.BoolValue(info.IsHidden),
		IsActive:          types.BoolValue(info.IsActive),
		IsBoot:            types.BoolValue(info.IsBoot),
		IsSystem:          types.BoolValue(info.IsSystem),
		OperationalStatus: types.StringValue(info.OperationalStatus),
		Timeouts:          tm,
	}
	id, err := winclient.BuildPartitionID(info.DiskUniqueID, winclient.PartitionResourceKey(info))
	if err != nil {
		diags.AddError("Invalid partition identity", err.Error())
		return windowsPartitionModel{}, diags
	}
	m.ID = types.StringValue(id)
	// A letterless host read carries U+0000 ([char] NUL stringified,
	// which TrimSpace does not remove): strip NUL padding too (F07, same
	// dns_client F01 pattern) so a letterless partition projects null
	// instead of "\x00". parsePartitionInfo already normalises; this is
	// defence in depth for any other PartitionInfo producer.
	letter := strings.ToUpper(strings.Trim(info.DriveLetter, "\x00 \t\n\r\f\v"))
	if letter == "" {
		m.DriveLetter = types.StringNull()
	} else {
		m.DriveLetter = types.StringValue(letter)
	}
	if strings.TrimSpace(info.GUID) == "" {
		m.GUID = types.StringNull()
	} else {
		m.GUID = types.StringValue(strings.TrimSpace(info.GUID))
	}
	paths, perr := types.ListValueFrom(ctx, types.StringType, winclient.CleanPartitionAccessPaths(info.AccessPaths))
	if perr.HasError() {
		diags.Append(perr...)
		return windowsPartitionModel{}, diags
	}
	m.AccessPaths = paths
	// Operator-owned inputs are preserved from keep. Partition types are
	// the exception (#641): the observed host value is projected whenever
	// the host reports one, so unset/imported types are recorded and type
	// drift is visible; the canonicalised keep value is only the fallback
	// for an empty observed value (inapplicable disk style).
	m.UseMaximumSize = keep.UseMaximumSize
	m.GptType = partitionGptTypeState(keep.GptType, info.GptType)
	m.MbrType = partitionMbrTypeState(keep.MbrType, info.MbrType)
	if keep.OffsetBytes.IsNull() || keep.OffsetBytes.IsUnknown() {
		m.OffsetBytes = types.Int64Value(info.OffsetBytes)
	} else {
		m.OffsetBytes = keep.OffsetBytes
	}
	return m, diags
}

// partitionGptTypeState projects the gpt_type state value from the observed
// host type and the preserved keep value (#641 drift contract):
//
//   - observed non-empty: the canonicalised observed value wins, whatever
//     keep holds. A configured alias of the same type converges (both
//     canonicalise to the same GUID, so the plan modifier folds the alias
//     onto prior state with no diff), while a genuinely divergent observed
//     type overwrites state and surfaces as a ForceNew diff at next plan.
//   - observed empty (or the all-zero GUID, the host's no-type sentinel for
//     the inapplicable style — see partitionGptTypeFromObserved): the host
//     reports no GPT type, i.e. the field is inapplicable to the disk style
//     (an MBR partition). Emptiness carries no evidence that a type vanished
//     — a partition always has a type in its own style — so the
//     canonicalised keep value is preserved rather than nulling a
//     configured/prior value on a wrong-style read.
//
// An unknown keep behaves as null (canonicalPartitionGptState), so on the
// create path an unset type (unknown plan) records the observed host
// default instead of null.
func partitionGptTypeState(keep types.String, observed string) types.String {
	if strings.TrimSpace(observed) != "" && !isZeroPartitionGPTType(observed) {
		return partitionGptTypeFromObserved(observed)
	}
	return canonicalPartitionGptState(keep)
}

// partitionMbrTypeState is the mbr_type counterpart of partitionGptTypeState
// (same #641 drift contract, same empty-observed fallback to the
// canonicalised keep value; a canonical 0x00 observed byte counts as empty
// by symmetry with the zero GUID — see partitionMbrTypeFromObserved).
func partitionMbrTypeState(keep types.String, observed string) types.String {
	if strings.TrimSpace(observed) != "" && !isZeroPartitionMBRType(observed) {
		return partitionMbrTypeFromObserved(observed)
	}
	return canonicalPartitionMbrState(keep)
}

// partitionZeroGPTType is the canonical form (upper-case, brace-free) of
// the all-zero GUID. winclient already treats a zero GUID as "no GUID" for
// identity (PartitionResourceKey); a zero GptType is likewise the host's
// no-type sentinel for the inapplicable style, never a real type.
const partitionZeroGPTType = "00000000-0000-0000-0000-000000000000"

// isZeroPartitionGPTType reports whether observed canonicalises to the
// all-zero GUID. Checking the canonicalised form catches every spelling
// the canonicaliser accepts (braced or bare, lower- or upper-case); a
// value it rejects is not a well-formed GUID and never counts as zero
// here (it keeps the raw-projection fallback in
// partitionGptTypeFromObserved).
func isZeroPartitionGPTType(observed string) bool {
	canon, err := winclient.CanonicalizeGPTType(observed)
	return err == nil && canon == partitionZeroGPTType
}

// isZeroPartitionMBRType reports whether observed canonicalises to the
// zero byte 0x00 (from 0x00, 0X0, 0, ...). It is deliberately symmetric
// with isZeroPartitionGPTType: the zero byte is the no-type sentinel for
// the inapplicable style, so an observed 0x00 never seeds mbr_type on a
// GPT partition. A configured 0x00 is unaffected in the resource — the
// empty-observed fallback in partitionMbrTypeState preserves the
// canonicalised keep value — and only an unset/imported observed 0x00
// projects null (in the resource fallback and in the data source).
func isZeroPartitionMBRType(observed string) bool {
	canon, err := winclient.CanonicalizeMBRType(observed)
	return err == nil && canon == "0x00"
}

// partitionGptTypeFromObserved projects a host-reported GptType into state:
// canonicalised (upper-case GUID, no braces) when winclient recognises the
// shape — any well-formed GUID, exotic or not, canonicalises — and the raw
// trimmed host string otherwise. The raw fallback matters: projecting null
// for an unrecognised observed type would re-hide exactly the exotic types
// this projection exists to surface. Empty observed — and an all-zero GUID
// in any braced/cased spelling the canonicaliser accepts — projects null
// (no GPT type). Also used by the windows_partition data source, whose
// gpt_type is computed-only and always observed; there, null is the whole
// zero-GUID handling, while the resource's partitionGptTypeState falls
// through to its canonicalised-keep fallback instead of projecting this
// null over a configured/prior value.
func partitionGptTypeFromObserved(observed string) types.String {
	trimmed := strings.TrimSpace(observed)
	if trimmed == "" || isZeroPartitionGPTType(trimmed) {
		return types.StringNull()
	}
	if canon, err := winclient.CanonicalizeGPTType(trimmed); err == nil && canon != "" {
		return types.StringValue(canon)
	}
	return types.StringValue(trimmed)
}

// partitionMbrTypeFromObserved projects a host-reported MbrType into state:
// canonicalised ("0x.." form) when winclient recognises the shape — alias,
// hex byte or decimal byte, which covers every byte value the host can
// report — and the raw trimmed host string otherwise, never null for a
// non-zero observed value (same raw-fallback rationale as
// partitionGptTypeFromObserved). Empty observed — and a zero byte
// (canonical 0x00), by symmetry with the zero GUID — projects null. Also
// used by the windows_partition data source; in the resource,
// partitionMbrTypeState falls through to its canonicalised-keep fallback
// for a zero observed byte instead of projecting this null.
func partitionMbrTypeFromObserved(observed string) types.String {
	trimmed := strings.TrimSpace(observed)
	if trimmed == "" || isZeroPartitionMBRType(trimmed) {
		return types.StringNull()
	}
	if canon, err := winclient.CanonicalizeMBRType(trimmed); err == nil && canon != "" {
		return types.StringValue(canon)
	}
	return types.StringValue(trimmed)
}

// canonicalPartitionGptState converges a preserved gpt_type value to its
// canonical GUID form; null, empty and invalid values pass through
// untouched (validators report the invalid ones). Unknown values become
// null: the state must be fully known after apply. Callers that have a
// host observation prefer it (partitionGptTypeState); this fallback only
// serves the empty/zero-observed case.
func canonicalPartitionGptState(v types.String) types.String {
	if v.IsNull() {
		return v
	}
	if v.IsUnknown() {
		return types.StringNull()
	}
	if strings.TrimSpace(v.ValueString()) == "" {
		return v
	}
	if canon, err := winclient.CanonicalizeGPTType(v.ValueString()); err == nil && canon != "" {
		return types.StringValue(canon)
	}
	return v
}

// canonicalPartitionMbrState converges a preserved mbr_type value to its
// canonical 0x.. form; null, empty and invalid values pass through untouched
// (validators report the invalid ones). Unknown values become null: the
// state must be fully known after apply. Callers that have a host
// observation prefer it (partitionMbrTypeState); this fallback only serves
// the empty/zero-observed case.
func canonicalPartitionMbrState(v types.String) types.String {
	if v.IsNull() {
		return v
	}
	if v.IsUnknown() {
		return types.StringNull()
	}
	if strings.TrimSpace(v.ValueString()) == "" {
		return v
	}
	if canon, err := winclient.CanonicalizeMBRType(v.ValueString()); err == nil && canon != "" {
		return types.StringValue(canon)
	}
	return v
}

// partitionGPTTypeCanonicalizeModifier converges a configured gpt_type alias
// to its canonical GUID at plan time, but only when the canonical value
// matches the prior state: Terraform forbids planning a value that disagrees
// with a non-null configuration unless it exactly matches prior state (the
// "functionally equivalent" signal), so on create (no prior state) or when
// the type actually changes (replacement), the configured spelling is left
// untouched and the state records the canonical form at apply time.
type partitionGPTTypeCanonicalizeModifier struct{}

func (m partitionGPTTypeCanonicalizeModifier) Description(_ context.Context) string {
	return "Normalises the GPT type alias to its canonical GUID."
}

func (m partitionGPTTypeCanonicalizeModifier) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (m partitionGPTTypeCanonicalizeModifier) PlanModifyString(_ context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	if req.PlanValue.IsNull() || req.PlanValue.IsUnknown() {
		return
	}
	normalised, err := winclient.CanonicalizeGPTType(req.PlanValue.ValueString())
	if err != nil {
		return // the attribute validator reports malformed input
	}
	if req.StateValue.IsNull() || req.StateValue.IsUnknown() {
		return // create (or first plan): leave the configured spelling
	}
	if normalised != req.StateValue.ValueString() {
		return // genuine type change: leave it, RequiresReplace takes over
	}
	resp.PlanValue = types.StringValue(normalised)
}

// partitionMBRTypeCanonicalizeModifier converges a configured mbr_type alias
// or decimal byte to its canonical 0x.. form at plan time, but only when the
// canonical value matches the prior state: Terraform forbids planning a
// value that disagrees with a non-null configuration unless it exactly
// matches prior state (the "functionally equivalent" signal), so on create
// (no prior state) or when the type actually changes (replacement), the
// configured spelling is left untouched and the state records the canonical
// form at apply time.
type partitionMBRTypeCanonicalizeModifier struct{}

func (m partitionMBRTypeCanonicalizeModifier) Description(_ context.Context) string {
	return "Normalises the MBR type to its canonical 0x.. form."
}

func (m partitionMBRTypeCanonicalizeModifier) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (m partitionMBRTypeCanonicalizeModifier) PlanModifyString(_ context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	if req.PlanValue.IsNull() || req.PlanValue.IsUnknown() {
		return
	}
	normalised, err := winclient.CanonicalizeMBRType(req.PlanValue.ValueString())
	if err != nil {
		return // the attribute validator reports malformed input
	}
	if req.StateValue.IsNull() || req.StateValue.IsUnknown() {
		return // create (or first plan): leave the configured spelling
	}
	if normalised != req.StateValue.ValueString() {
		return // genuine type change: leave it, RequiresReplace takes over
	}
	resp.PlanValue = types.StringValue(normalised)
}

// addPartitionDiag converts a winclient.PartitionError into a TPF diagnostic.
func addPartitionDiag(diags *diag.Diagnostics, summary string, err error) {
	var pe *winclient.PartitionError
	if errors.As(err, &pe) {
		detail := pe.Message
		if len(pe.Context) > 0 {
			detail += "\n\nContext:"
			for k, v := range pe.Context {
				detail += fmt.Sprintf("\n  %s = %s", k, v)
			}
		}
		if pe.Cause != nil {
			detail += "\n\nCause: " + pe.Cause.Error()
		}
		if pe.Kind != "" {
			detail += fmt.Sprintf("\n\nKind: %s", pe.Kind)
		}
		diags.AddError(summary, detail)
		return
	}
	diags.AddError(summary, err.Error())
}

// partitionCreateOptionsFromPlan validates the plan's operator-owned inputs
// and renders the winclient Create options: the drive letter is normalized
// (upper-cased D-Z), the partition types resolve to their canonical forms,
// and size-vs-maximum is decided (plan unknown size with no maximum is an
// error: the schema leaves it Computed so the host-reported alignment lands
// in state, but the config must still say how large the partition is).
func partitionCreateOptionsFromPlan(plan windowsPartitionModel) (winclient.PartitionCreateOptions, error) {
	var opts winclient.PartitionCreateOptions
	opts.DiskUniqueID = strings.TrimSpace(plan.DiskUniqueID.ValueString())
	useMax := !plan.UseMaximumSize.IsNull() && !plan.UseMaximumSize.IsUnknown() && plan.UseMaximumSize.ValueBool()
	opts.UseMaximumSize = useMax
	if !useMax {
		if plan.SizeBytes.IsNull() || plan.SizeBytes.IsUnknown() {
			return opts, winclient.NewPartitionError(winclient.PartitionErrorUnknown,
				"size_bytes must be set unless use_maximum_size is true", nil, nil)
		}
		opts.SizeBytes = plan.SizeBytes.ValueInt64()
	}
	if !plan.OffsetBytes.IsNull() && !plan.OffsetBytes.IsUnknown() {
		opts.HasOffset = true
		opts.OffsetBytes = plan.OffsetBytes.ValueInt64()
	}
	if !plan.DriveLetter.IsNull() && !plan.DriveLetter.IsUnknown() && strings.TrimSpace(plan.DriveLetter.ValueString()) != "" {
		letter, err := winclient.NormalizeDriveLetter(plan.DriveLetter.ValueString())
		if err != nil {
			return opts, err
		}
		opts.DriveLetter = letter
	}
	if !plan.GptType.IsNull() && !plan.GptType.IsUnknown() && strings.TrimSpace(plan.GptType.ValueString()) != "" {
		gpt, err := winclient.CanonicalizeGPTType(plan.GptType.ValueString())
		if err != nil {
			return opts, err
		}
		opts.GptType = gpt
	}
	if !plan.MbrType.IsNull() && !plan.MbrType.IsUnknown() && strings.TrimSpace(plan.MbrType.ValueString()) != "" {
		mbr, err := winclient.CanonicalizeMBRType(plan.MbrType.ValueString())
		if err != nil {
			return opts, err
		}
		opts.MbrType = mbr
	}
	if err := winclient.ValidatePartitionCreateOptions(opts); err != nil {
		return opts, err
	}
	return opts, nil
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

// Create carves the partition on the hosting disk (refusing protected,
// offline, read-only or RAW disks fail-closed), checks the free extent,
// assigns the configured letter explicitly, applies the configured
// hidden/active flags, and persists the observed state. If any
// post-Create step fails before state is persisted, the just-created
// partition is rolled back via Delete; if the rollback also fails, the
// diagnostic names the orphaned partition so it can be removed or
// re-imported manually (issue #619).
func (r *windowsPartitionResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan windowsPartitionModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	createTimeout, diags := plan.Timeouts.Create(ctx, partitionDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()

	opts, err := partitionCreateOptionsFromPlan(plan)
	if err != nil {
		addPartitionDiag(&resp.Diagnostics, "Create windows_partition failed", err)
		return
	}

	tflog.Debug(ctx, "windows_partition Create", map[string]interface{}{"disk_unique_id": opts.DiskUniqueID})

	info, err := r.partitions.Create(ctx, opts)
	if err != nil {
		addPartitionDiag(&resp.Diagnostics, "Create windows_partition failed", err)
		return
	}
	if info == nil {
		// A (nil, nil) return breaks the client contract (Create re-reads
		// and returns the observed state); without an identity there is
		// nothing safe to roll back, so fail without touching the host.
		resp.Diagnostics.AddError("Create windows_partition failed", "partition creation returned no partition information; the created partition could not be identified for rollback")
		return
	}

	// Compensation contract (issue #619): from here on a real partition
	// exists on the host but Terraform state has not been persisted yet, so
	// any failure before resp.State.Set succeeds must roll the partition
	// back instead of returning a bare diagnostic and orphaning it (an
	// orphan consumes the letter/extent and blocks an immediate retry).
	// Capture the created identity BEFORE SetFlags can reassign info (it
	// returns nil on error): rollback must never dereference a possibly-nil
	// info. Delete is safe here — it is the same guarded delete as destroy
	// (winclient refuses protected partitions), and this partition was just
	// created by us on a disk Create already validated non-protected. The
	// rollback uses the create ctx as-is (no WithoutCancel plumbing): if the
	// deadline caused the original failure the Delete may also fail, which
	// the double-failure diagnostic reports rather than hiding either error.
	createdDiskID := info.DiskUniqueID
	createdKey := winclient.PartitionResourceKey(info)
	createdLetter := info.DriveLetter
	createdOffset := info.OffsetBytes
	createdSize := info.SizeBytes
	rollbackCreatedPartition := func(origErr error) {
		identity := fmt.Sprintf("disk %q key %q letter %q offset %d size %d", createdDiskID, createdKey, createdLetter, createdOffset, createdSize)
		if derr := r.partitions.Delete(ctx, createdDiskID, createdKey); derr != nil {
			detail := fmt.Sprintf("rollback delete failed: %v; orphaned partition %s; it may be orphaned — remove it manually or re-import it with id %q", derr, identity, createdDiskID+"|"+createdKey)
			if origErr != nil {
				detail = fmt.Sprintf("%v (%s)", origErr, detail)
			}
			resp.Diagnostics.AddError("Create windows_partition failed", detail)
			return
		}
		detail := fmt.Sprintf("rolled back: deleted the partially created partition %s", identity)
		if origErr != nil {
			detail = fmt.Sprintf("%v (%s)", origErr, detail)
		}
		resp.Diagnostics.AddError("Create windows_partition failed", detail)
	}

	// New-Partition carries no hidden/active switches, so configured flags
	// that differ from the observed state need an explicit Set-Partition
	// (same diff-gated write as Update).
	var wantHidden, wantActive *bool
	if !plan.IsHidden.IsNull() && !plan.IsHidden.IsUnknown() && plan.IsHidden.ValueBool() != info.IsHidden {
		v := plan.IsHidden.ValueBool()
		wantHidden = &v
	}
	if !plan.IsActive.IsNull() && !plan.IsActive.IsUnknown() && plan.IsActive.ValueBool() != info.IsActive {
		v := plan.IsActive.ValueBool()
		wantActive = &v
	}
	if wantHidden != nil || wantActive != nil {
		info, err = r.partitions.SetFlags(ctx, createdDiskID, createdKey, wantHidden, wantActive)
		if err != nil {
			rollbackCreatedPartition(err)
			return
		}
	}
	// Refresh the captured identity from the latest observed info when
	// available (identity is stable across SetFlags, but rollback below
	// must prefer the freshest non-nil info and never a nil one).
	if info != nil {
		createdDiskID = info.DiskUniqueID
		createdKey = winclient.PartitionResourceKey(info)
		createdLetter = info.DriveLetter
		createdOffset = info.OffsetBytes
		createdSize = info.SizeBytes
	}

	m, diags := partitionModelFromInfo(ctx, info, plan, plan.Timeouts)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		rollbackCreatedPartition(nil)
		return
	}
	// The state keeps the normalized letter (upper-cased D-Z). A configured
	// partition type keeps the planned spelling here: on create there is no
	// prior state, so the plan must equal the configuration and the state
	// must equal the plan. The canonical form lands in state on the next
	// refresh (Read projects the observed canonical type), after which the
	// plan modifier converges on it via the prior-state exemption — the
	// configured canonical form was applied to the host at create, so the
	// observed read-back canonicalises to the same value and no replacement
	// is planned. When no type is configured (null/unknown plan) this
	// override does not fire and the observed projection from
	// partitionModelFromInfo stands, recording the host default type.
	if opts.DriveLetter != "" {
		m.DriveLetter = types.StringValue(opts.DriveLetter)
	}
	if !plan.GptType.IsNull() && !plan.GptType.IsUnknown() {
		m.GptType = plan.GptType
	}
	if !plan.MbrType.IsNull() && !plan.MbrType.IsUnknown() {
		m.MbrType = plan.MbrType
	}
	stateDiags := resp.State.Set(ctx, m)
	resp.Diagnostics.Append(stateDiags...)
	if stateDiags.HasError() {
		rollbackCreatedPartition(nil)
		return
	}
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

// Read refreshes Terraform state from the live host by the (disk, key) ID. A
// vanished disk or partition removes the resource from state; partition
// types are projected from the observed host value in canonical form (#641),
// so an out-of-band type change lands in state and plans as drift.
func (r *windowsPartitionResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state windowsPartitionModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	readTimeout, diags := state.Timeouts.Read(ctx, partitionDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	disk, key, err := winclient.ParsePartitionID(state.ID.ValueString())
	if err != nil {
		addPartitionDiag(&resp.Diagnostics, "Read windows_partition failed", err)
		return
	}
	tflog.Debug(ctx, "windows_partition Read", map[string]interface{}{"id": state.ID.ValueString()})

	info, err := r.partitions.Read(ctx, disk, key)
	if err != nil {
		addPartitionDiag(&resp.Diagnostics, "Read windows_partition failed", err)
		return
	}
	if info == nil {
		resp.State.RemoveResource(ctx)
		return
	}
	m, diags := partitionModelFromInfo(ctx, info, state, state.Timeouts)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, m)...)
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

// Update grows the partition in place, assigns the drive letter (null leaves
// it unmanaged: no removal is applied), and enforces the hidden/active
// flags. Disk, offset, maximum-size mode and partition types force
// replacement via RequiresReplace, so Update never sees them change;
// shrinking is refused with shrink_not_supported.
func (r *windowsPartitionResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, prior windowsPartitionModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	updateTimeout, diags := plan.Timeouts.Update(ctx, partitionDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	disk, key, err := winclient.ParsePartitionID(prior.ID.ValueString())
	if err != nil {
		addPartitionDiag(&resp.Diagnostics, "Update windows_partition failed", err)
		return
	}
	tflog.Debug(ctx, "windows_partition Update", map[string]interface{}{"id": prior.ID.ValueString()})

	info, err := r.partitions.Read(ctx, disk, key)
	if err != nil {
		addPartitionDiag(&resp.Diagnostics, "Update windows_partition failed", err)
		return
	}
	if info == nil {
		resp.Diagnostics.AddError(
			"Partition not found",
			fmt.Sprintf("No partition %q was found on the target host; it may have been removed out of band.", prior.ID.ValueString()),
		)
		return
	}

	// Grow (shrink refused). A null or unknown planned size keeps the
	// observed size: the attribute is Computed so removing it from config
	// does not mean "shrink to nothing".
	if !plan.SizeBytes.IsNull() && !plan.SizeBytes.IsUnknown() {
		desired := plan.SizeBytes.ValueInt64()
		grow, derr := winclient.DecidePartitionResize(info.SizeBytes, desired)
		if derr != nil {
			addPartitionDiag(&resp.Diagnostics, "Update windows_partition failed", derr)
			return
		}
		if grow {
			info, err = r.partitions.Grow(ctx, disk, key, desired)
			if err != nil {
				addPartitionDiag(&resp.Diagnostics, "Update windows_partition failed", err)
				return
			}
		}
	}

	// Hidden / active flags first. Null (unset) leaves the flag unmanaged;
	// only a set value that differs from the observed state triggers a
	// write. Flags run before the drive letter on purpose (F06): assigning
	// a letter to a hidden partition silently does not take effect on
	// Windows (success reported, letter unchanged), so the mask must be
	// lifted before the assignment or the correction never converges.
	var wantHidden, wantActive *bool
	if !plan.IsHidden.IsNull() && !plan.IsHidden.IsUnknown() && plan.IsHidden.ValueBool() != info.IsHidden {
		v := plan.IsHidden.ValueBool()
		wantHidden = &v
	}
	if !plan.IsActive.IsNull() && !plan.IsActive.IsUnknown() && plan.IsActive.ValueBool() != info.IsActive {
		v := plan.IsActive.ValueBool()
		wantActive = &v
	}
	if wantHidden != nil || wantActive != nil {
		info, err = r.partitions.SetFlags(ctx, disk, key, wantHidden, wantActive)
		if err != nil {
			addPartitionDiag(&resp.Diagnostics, "Update windows_partition failed", err)
			return
		}
	}

	// Drive letter assignment. Null (or unknown) leaves the letter unmanaged
	// (F13): the plan keeps the prior state via UseStateForUnknown and no
	// write is applied — the provider never removes the letter. Only a set
	// value that differs from the observed state triggers a write.
	if !plan.DriveLetter.IsNull() && !plan.DriveLetter.IsUnknown() && strings.TrimSpace(plan.DriveLetter.ValueString()) != "" {
		wantLetter, err := winclient.NormalizeDriveLetter(plan.DriveLetter.ValueString())
		if err != nil {
			addPartitionDiag(&resp.Diagnostics, "Update windows_partition failed", err)
			return
		}
		if wantLetter != info.DriveLetter {
			info, err = r.partitions.SetDriveLetter(ctx, disk, key, wantLetter)
			if err != nil {
				addPartitionDiag(&resp.Diagnostics, "Update windows_partition failed", err)
				return
			}
		}

		// The letter write must have converged: a silent non-application
		// (F06: hidden mask, letter already taken between read and write)
		// used to be persisted as-is and surfaced as a triple "inconsistent
		// result" plus a perpetual diff. Fail honestly instead of persisting
		// a state that disagrees with the plan.
		if wantLetter != info.DriveLetter {
			resp.Diagnostics.AddError(
				"Update windows_partition failed",
				fmt.Sprintf("the drive letter change did not converge: planned %q but the host reports %q after apply; re-plan and retry, and check whether the partition is hidden or the letter is in use.", wantLetter, info.DriveLetter),
			)
			return
		}
	}

	m, diags := partitionModelFromInfo(ctx, info, plan, plan.Timeouts)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, m)...)
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

// Delete guards (never system/boot/recovery/MSR/pagefile partitions) then
// destroys the partition and its data with Remove-Partition. A missing
// partition is success.
func (r *windowsPartitionResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state windowsPartitionModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	deleteTimeout, diags := state.Timeouts.Delete(ctx, partitionDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	disk, key, err := winclient.ParsePartitionID(state.ID.ValueString())
	if err != nil {
		addPartitionDiag(&resp.Diagnostics, "Delete windows_partition failed", err)
		return
	}
	tflog.Debug(ctx, "windows_partition Delete: destroying the partition and its data",
		map[string]interface{}{"id": state.ID.ValueString()})

	if err := r.partitions.Delete(ctx, disk, key); err != nil {
		addPartitionDiag(&resp.Diagnostics, "Delete windows_partition failed", err)
		return
	}
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

// ImportState adopts an existing partition by its ID
// ("<disk_unique_id>|<guid_or_offset>").
func (r *windowsPartitionResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	disk, key, err := winclient.ParsePartitionID(strings.TrimSpace(req.ID))
	if err != nil {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("Import ID must be \"<disk_unique_id>|<guid_or_offset>\"; got %q.", req.ID))
		return
	}
	tflog.Debug(ctx, "Importing windows_partition", map[string]interface{}{"id": req.ID})

	// No prior state exists at import time, so a configured timeouts block
	// cannot be honoured; bound the remote call with the resource default.
	ctx, cancel := context.WithTimeout(ctx, partitionDefaultTimeout)
	defer cancel()

	info, err := r.partitions.Read(ctx, disk, key)
	if err != nil {
		addPartitionDiag(&resp.Diagnostics, "Error importing windows_partition", err)
		return
	}
	if info == nil {
		resp.Diagnostics.AddError(
			"Partition not found",
			fmt.Sprintf("No partition %q was found on the target host.", req.ID),
		)
		return
	}

	empty := windowsPartitionModel{
		UseMaximumSize: types.BoolNull(),
		GptType:        types.StringNull(),
		MbrType:        types.StringNull(),
		Timeouts:       partitionNullTimeouts(),
	}
	// An import cannot know whether the partition was created with an
	// explicit size or the maximum extent: the observed values anchor the
	// state. Write size_bytes with the observed exact size to converge
	// with no diff (a use_maximum_size config never converges: the flag is
	// create-only metadata whose origin the import cannot recover, so
	// null -> true forces a replacement by design — do NOT apply that
	// plan on a data partition). Drive letter, flags, size, and the
	// style-matching type are recorded from the observed state; only
	// use_maximum_size and the non-matching style stay null. The partition
	// type matching the disk style (GUID on GPT, offset-keyed MBR) is
	// populated from the observed state in canonical form by
	// partitionModelFromInfo (#641: with an all-null keep model, the
	// observed projection is what fills gpt_type/mbr_type) so the
	// RequiresReplace pair does not force a destructive cycle; the other
	// style stays null because the host reports no type for it.
	m, diags := partitionModelFromInfo(ctx, info, empty, empty.Timeouts)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, m)...)
}
