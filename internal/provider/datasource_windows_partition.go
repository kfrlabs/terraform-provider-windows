// Package provider: windows_partition data source implementation.
//
// Reads the observed state of one existing partition on a remote Windows
// host without managing it. Lookup is by disk_unique_id plus exactly one of
// guid (GPT) or offset_bytes (MBR), and reuses the sibling resource's
// winclient.WindowsPartitionClient (no new winclient code).
//
// Identity is the (disk, key) pair: the partition GUID on GPT disks, the
// byte offset on MBR disks — never the scan-time partition number, which is
// returned computed-only for display.
package provider

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	dstimeouts "github.com/hashicorp/terraform-plugin-framework-timeouts/datasource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/datasourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	datasourceschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ datasource.DataSource                     = (*windowsPartitionDataSource)(nil)
	_ datasource.DataSourceWithConfigure        = (*windowsPartitionDataSource)(nil)
	_ datasource.DataSourceWithConfigValidators = (*windowsPartitionDataSource)(nil)
)

// NewWindowsPartitionDataSource is the constructor registered in provider.go.
func NewWindowsPartitionDataSource() datasource.DataSource {
	return &windowsPartitionDataSource{}
}

// windowsPartitionDataSource is the TPF data source type for
// windows_partition. It reuses the sibling resource's
// winclient.WindowsPartitionClient as-is.
type windowsPartitionDataSource struct {
	partitions winclient.WindowsPartitionClient
}

// partitionDSDefaultTimeout bounds the data source Read when the
// configuration omits the `timeouts` block. It reuses the sibling resource
// default (partitionDefaultTimeout) so a stalled session surfaces a timeout
// diagnostic instead of blocking plan forever.
const partitionDSDefaultTimeout = partitionDefaultTimeout

// windowsPartitionDataSourceModel is the Terraform state model for the
// windows_partition data source.
type windowsPartitionDataSourceModel struct {
	ID                types.String     `tfsdk:"id"`
	DiskUniqueID      types.String     `tfsdk:"disk_unique_id"`
	GUID              types.String     `tfsdk:"guid"`
	OffsetBytes       types.Int64      `tfsdk:"offset_bytes"`
	PartitionNumber   types.Int64      `tfsdk:"partition_number"`
	SizeBytes         types.Int64      `tfsdk:"size_bytes"`
	DriveLetter       types.String     `tfsdk:"drive_letter"`
	GptType           types.String     `tfsdk:"gpt_type"`
	MbrType           types.String     `tfsdk:"mbr_type"`
	IsHidden          types.Bool       `tfsdk:"is_hidden"`
	IsActive          types.Bool       `tfsdk:"is_active"`
	IsBoot            types.Bool       `tfsdk:"is_boot"`
	IsSystem          types.Bool       `tfsdk:"is_system"`
	OperationalStatus types.String     `tfsdk:"operational_status"`
	AccessPaths       types.List       `tfsdk:"access_paths"`
	Timeouts          dstimeouts.Value `tfsdk:"timeouts"`
}

// partitionDSGUIDPattern accepts a GPT partition GUID with optional
// surrounding braces (the same spelling winclient.CanonicalizeGPTType
// accepts). Null/unknown values skip attribute validation automatically.
var partitionDSGUIDPattern = regexp.MustCompile(`^\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?$`)

// Metadata sets the data source type name ("windows_partition", the same
// Terraform type name as the sibling resource per ADR-0009).
func (d *windowsPartitionDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_partition"
}

// Schema returns the TPF schema for the windows_partition data source.
func (d *windowsPartitionDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = datasourceschema.Schema{
		MarkdownDescription: "Reads one existing partition on a remote Windows host via SSH and PowerShell " +
			"(`Get-Partition`) without managing it.\n\n" +
			"Lookup is by `disk_unique_id` (the stable `Get-Disk` UniqueId of the hosting disk) plus exactly " +
			"one of `guid` (the partition GUID on GPT disks, braces tolerated) or `offset_bytes` (the " +
			"partition byte offset on MBR disks). The scan-time partition number is informational only " +
			"(`partition_number`) and is never used for identity. Protected partitions (boot, system, EFI, " +
			"MSR, recovery, or holding the active pagefile — or whose placement cannot be determined, fail " +
			"closed) are refused with `protected_storage`. A missing disk or partition is an error (data " +
			"sources have no state removal).",
		Attributes: map[string]datasourceschema.Attribute{
			"id": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Data source identifier: `<disk_unique_id>|<guid>` on GPT, `<disk_unique_id>|<offset>` on MBR.",
			},
			"disk_unique_id": datasourceschema.StringAttribute{
				Required:    true,
				Description: "Stable Get-Disk UniqueId of the hosting disk (e.g. the id of a windows_disk resource).",
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"guid": datasourceschema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Partition GUID (GPT disks). Lookup key on GPT; empty on MBR disks. Exactly one of guid / offset_bytes must be set.",
				Validators: []validator.String{
					stringvalidator.RegexMatches(
						partitionDSGUIDPattern,
						"must be a GUID with optional surrounding braces (e.g. 3d5a2c1e-9b4f-4e6a-8c7d-1a2b3c4d5e6f)",
					),
				},
			},
			"offset_bytes": datasourceschema.Int64Attribute{
				Optional:    true,
				Computed:    true,
				Description: "Partition byte offset (MBR identity; Get-Partition Offset). Lookup key on MBR. Exactly one of guid / offset_bytes must be set.",
				Validators: []validator.Int64{
					int64validator.AtLeast(0),
				},
			},
			"partition_number": datasourceschema.Int64Attribute{
				Computed:    true,
				Description: "Get-Partition PartitionNumber as observed. Scan-time assignment, informational only; never used for identity.",
			},
			"size_bytes": datasourceschema.Int64Attribute{
				Computed:    true,
				Description: "Partition size in bytes as observed on the host.",
			},
			"drive_letter": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Assigned drive letter (upper-cased D-Z), or null when the partition has none.",
			},
			"gpt_type": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Get-Partition GptType in canonical GUID form (GPT disks only; null otherwise).",
			},
			"mbr_type": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Get-Partition MbrType in canonical 0x.. form (MBR disks only; null otherwise).",
			},
			"is_hidden": datasourceschema.BoolAttribute{
				Computed:    true,
				Description: "Whether the partition is hidden (Get-Partition IsHidden).",
			},
			"is_active": datasourceschema.BoolAttribute{
				Computed:    true,
				Description: "Whether the partition is active (Get-Partition IsActive; MBR only).",
			},
			"is_boot": datasourceschema.BoolAttribute{
				Computed:    true,
				Description: "Whether the partition is the boot partition.",
			},
			"is_system": datasourceschema.BoolAttribute{
				Computed:    true,
				Description: "Whether the partition is the system partition.",
			},
			"operational_status": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Get-Partition OperationalStatus (e.g. Online) as observed.",
			},
			"access_paths": datasourceschema.ListAttribute{
				Computed:    true,
				ElementType: types.StringType,
				Description: "Get-Partition AccessPaths as observed (cleaned of blank/NUL-padded entries).",
			},
			// Read timeout (terraform-plugin-framework-timeouts): bounds the
			// remote lookup so a stalled session surfaces a timeout
			// diagnostic instead of blocking plan forever.
			// Absent configuration falls back to partitionDSDefaultTimeout.
			"timeouts": dsTimeoutsAttribute(ctx),
		},
	}
}

// ConfigValidators enforces ExactlyOneOf over the two partition keys. The
// hosting disk (disk_unique_id) is always required alongside the key.
func (d *windowsPartitionDataSource) ConfigValidators(_ context.Context) []datasource.ConfigValidator {
	return []datasource.ConfigValidator{
		datasourcevalidator.ExactlyOneOf(
			path.MatchRoot("guid"),
			path.MatchRoot("offset_bytes"),
		),
	}
}

// Configure extracts the shared *winclient.Client from provider data.
func (d *windowsPartitionDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	d.partitions = winclient.NewPartitionClient(c)
}

// Read fetches the observed partition state from the remote Windows host by
// calling the sibling resource's WindowsPartitionClient.Read. A nil result
// or a typed error surfaces as a diagnostic (data sources never silently
// clear state).
func (d *windowsPartitionDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config windowsPartitionDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := config.Timeouts.Read(ctx, partitionDSDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	if d.partitions == nil {
		resp.Diagnostics.AddError(
			"Provider not configured",
			"Read needs a configured provider client. Configure the windows provider (or WINDOWS_* environment) and retry.",
		)
		return
	}

	disk := strings.TrimSpace(config.DiskUniqueID.ValueString())
	key, ok := partitionDSLookupKeyFromTF(config.GUID, config.OffsetBytes)
	if disk == "" || !ok {
		resp.Diagnostics.AddError(
			"Missing partition lookup",
			"disk_unique_id plus exactly one of guid and offset_bytes must be set.",
		)
		return
	}

	tflog.Debug(ctx, "windows_partition data source Read start", map[string]interface{}{
		"disk_unique_id": disk,
		"key":            key,
	})

	info, err := d.partitions.Read(ctx, disk, key)
	if err != nil {
		addPartitionDiag(&resp.Diagnostics, fmt.Sprintf("Read data source windows_partition (%s|%s) failed", disk, key), err)
		return
	}
	if info == nil {
		resp.Diagnostics.AddError(
			fmt.Sprintf("Data source not found: windows_partition (%s|%s)", disk, key),
			fmt.Sprintf("No partition with key %q on disk %q was found on the target host.", key, disk),
		)
		return
	}

	id, err := winclient.BuildPartitionID(info.DiskUniqueID, winclient.PartitionResourceKey(info))
	if err != nil {
		addPartitionDiag(&resp.Diagnostics, "Read data source windows_partition failed", err)
		return
	}

	paths, perr := types.ListValueFrom(ctx, types.StringType, winclient.CleanPartitionAccessPaths(info.AccessPaths))
	resp.Diagnostics.Append(perr...)
	if resp.Diagnostics.HasError() {
		return
	}

	state := windowsPartitionDataSourceModel{
		ID:              types.StringValue(id),
		DiskUniqueID:    types.StringValue(info.DiskUniqueID),
		GUID:            partitionDSStringOrNull(info.GUID),
		OffsetBytes:     types.Int64Value(info.OffsetBytes),
		PartitionNumber: types.Int64Value(int64(info.PartitionNumber)),
		SizeBytes:       types.Int64Value(info.SizeBytes),
		DriveLetter:     partitionDSStringOrNull(info.DriveLetter),
		// Types are projected through the sibling resource's observed-value
		// helpers (#641): the host spelling (decimal MBR byte, braced/lower-
		// case GUID) is canonicalised to the documented canonical form,
		// with a raw-trimmed fallback for unrecognised host spellings
		// instead of the bare host string partitionDSStringOrNull gave.
		GptType:           partitionGptTypeFromObserved(info.GptType),
		MbrType:           partitionMbrTypeFromObserved(info.MbrType),
		IsHidden:          types.BoolValue(info.IsHidden),
		IsActive:          types.BoolValue(info.IsActive),
		IsBoot:            types.BoolValue(info.IsBoot),
		IsSystem:          types.BoolValue(info.IsSystem),
		OperationalStatus: types.StringValue(info.OperationalStatus),
		AccessPaths:       paths,
		Timeouts:          config.Timeouts,
	}

	tflog.Debug(ctx, "windows_partition data source Read end", map[string]interface{}{
		"id": state.ID.ValueString(),
	})

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// partitionDSLookupKeyFromTF builds the (disk, key) identity key from the
// Terraform guid / offset_bytes lookup values. The second return is false
// when the values do not carry exactly one key (the schema ExactlyOneOf
// validator normally prevents this; the check is defence in depth for
// direct API use). Unknown values count as unset so a still-unknown lookup
// surfaces as "none set" rather than a comparison against garbage. A GUID
// key is upper-cased with braces tolerated; an offset key renders as a
// decimal string.
func partitionDSLookupKeyFromTF(guid types.String, offset types.Int64) (string, bool) {
	set := 0
	guidKey := ""
	if !guid.IsNull() && !guid.IsUnknown() && strings.Trim(strings.TrimSpace(guid.ValueString()), "{} ") != "" {
		set++
		guidKey = strings.ToUpper(strings.Trim(strings.TrimSpace(guid.ValueString()), "{} "))
	}
	offsetSet := !offset.IsNull() && !offset.IsUnknown()
	if offsetSet {
		set++
	}
	if set != 1 {
		return "", false
	}
	if offsetSet {
		return strconv.FormatInt(offset.ValueInt64(), 10), true
	}
	return guidKey, true
}

// partitionDSStringOrNull maps an empty observed string to null so absent
// host-side values (a letterless partition, an MBR GUID, an unset type) do
// not pin an empty string into state.
func partitionDSStringOrNull(s string) types.String {
	if strings.TrimSpace(s) == "" {
		return types.StringNull()
	}
	return types.StringValue(s)
}
