// Package provider: windows_pagefile data source implementation.
//
// Singleton data source — no lookup keys. Reads the current Windows
// pagefile configuration of the remote host (pending automatic-managed
// flag, per-volume configuration, totals, active runtime pagefiles and
// whether a reboot is required for pending changes to take effect).
// Input-only resource attributes (restore_on_destroy) are absent from
// this data source. It reuses the twin resource's PagefileClient.Read;
// no new winclient file is introduced for the data source.
//
// Spec alignment: windows_pagefile data source spec (issue #498).
package provider

import (
	"context"

	dstimeouts "github.com/hashicorp/terraform-plugin-framework-timeouts/datasource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	datasourceschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ datasource.DataSource              = (*windowsPagefileDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*windowsPagefileDataSource)(nil)
)

// NewWindowsPagefileDataSource is the constructor registered in provider.go.
func NewWindowsPagefileDataSource() datasource.DataSource {
	return &windowsPagefileDataSource{}
}

// windowsPagefileDataSource is the TPF data source type for windows_pagefile.
type windowsPagefileDataSource struct {
	client winclient.PagefileClient
}

// pagefileDSDefaultTimeout bounds the data source Read when the configuration
// omits the `timeouts` block, matching the sibling resource default so a
// stalled session surfaces a timeout diagnostic instead of blocking plan
// forever.
const pagefileDSDefaultTimeout = pagefileDefaultTimeout

// windowsPagefileDataSourceVolumeModel is one element of the volumes list.
type windowsPagefileDataSourceVolumeModel struct {
	DriveLetter   types.String `tfsdk:"drive_letter"`
	InitialSizeMB types.Int64  `tfsdk:"initial_size_mb"`
	MaximumSizeMB types.Int64  `tfsdk:"maximum_size_mb"`
	NoPagefile    types.Bool   `tfsdk:"no_pagefile"`
}

// windowsPagefileDataSourceActiveVolumeModel is one element of the
// active_volumes list (computed-only runtime projection).
type windowsPagefileDataSourceActiveVolumeModel struct {
	DriveLetter     types.String `tfsdk:"drive_letter"`
	AllocatedSizeMB types.Int64  `tfsdk:"allocated_size_mb"`
	CurrentUsageMB  types.Int64  `tfsdk:"current_usage_mb"`
	PeakUsageMB     types.Int64  `tfsdk:"peak_usage_mb"`
}

// windowsPagefileDataSourceModel is the Terraform state model for the
// windows_pagefile data source. All attributes are computed: the
// pagefile configuration is a singleton per host, so there are no
// lookup keys.
type windowsPagefileDataSourceModel struct {
	ID                 types.String     `tfsdk:"id"`
	AutomaticManaged   types.Bool       `tfsdk:"automatic_managed"`
	Volumes            types.List       `tfsdk:"volumes"`
	TotalInitialSizeMB types.Int64      `tfsdk:"total_initial_size_mb"`
	TotalMaximumSizeMB types.Int64      `tfsdk:"total_maximum_size_mb"`
	RebootRequired     types.Bool       `tfsdk:"reboot_required"`
	ActiveVolumes      types.List       `tfsdk:"active_volumes"`
	Timeouts           dstimeouts.Value `tfsdk:"timeouts"`
}

// Metadata sets the data source type name ("windows_pagefile").
func (d *windowsPagefileDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_pagefile"
}

// Schema returns the TPF schema for the windows_pagefile data source.
func (d *windowsPagefileDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = datasourceschema.Schema{
		MarkdownDescription: "Reads the current Windows pagefile configuration of a remote host without " +
			"managing it. This is a **singleton** data source — no lookup keys are required.\n\n" +
			"Exposes the pending `automatic_managed` mode, the per-volume `volumes` configuration " +
			"read from the `PagingFiles` registry value, `total_initial_size_mb` / " +
			"`total_maximum_size_mb`, whether a reboot is required for pending changes to take " +
			"effect (`reboot_required`), and the active runtime `active_volumes` from " +
			"`Win32_PageFileUsage`.\n\n" +
			"The Terraform data source ID is the stable machine ID (HKLM MachineGuid).",
		Attributes: map[string]datasourceschema.Attribute{
			"id": datasourceschema.StringAttribute{
				Computed:            true,
				Description:         "Data source ID. Equal to the host MachineGuid (HKLM Cryptography MachineGuid), synthesised on every read; never a placeholder when the value is unreadable (that is an error).",
				MarkdownDescription: "Data source ID. Equal to the host `MachineGuid` (`HKLM:\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid`), synthesised on every read; never a placeholder when the value is unreadable (that is an error).",
			},
			"automatic_managed": datasourceschema.BoolAttribute{
				Computed:            true,
				Description:         "Actual pending mode: true when Windows automatically manages the pagefile size for all drives (Win32_ComputerSystem AutomaticManagedPagefile).",
				MarkdownDescription: "Actual pending mode: `true` when Windows automatically manages the pagefile size for all drives (`Win32_ComputerSystem AutomaticManagedPagefile`).",
			},
			"volumes": datasourceschema.ListNestedAttribute{
				Computed:            true,
				Description:         "Pending per-volume pagefile configuration read from the PagingFiles registry value, sorted canonically by drive letter. Empty list in automatic mode or when no entry exists. Only drives with a registry entry appear: a drive absent from the list has no pending pagefile, but the datasource never synthesises no_pagefile assertions for absent drives, so no_pagefile is always false here. restore_on_destroy (a resource-only input) is absent from this datasource, following the windows_timezone datasource precedent.",
				MarkdownDescription: "Pending per-volume pagefile configuration read from the `PagingFiles` registry value, sorted canonically by drive letter. Empty list in automatic mode or when no entry exists. Only drives with a registry entry appear: a drive absent from the list has no pending pagefile, but the datasource never synthesises `no_pagefile` assertions for absent drives, so `no_pagefile` is always false here. `restore_on_destroy` (a resource-only input) is absent from this datasource.",
				NestedObject: datasourceschema.NestedAttributeObject{
					Attributes: map[string]datasourceschema.Attribute{
						"drive_letter": datasourceschema.StringAttribute{
							Computed:            true,
							Description:         "Canonical upper-case drive letter plus colon (C:) parsed from the registry entry path; a wildcard ? entry resolves to the system drive letter.",
							MarkdownDescription: "Canonical upper-case drive letter plus colon (`C:`) parsed from the registry entry path; a wildcard `?` entry resolves to the system drive letter.",
						},
						"initial_size_mb": datasourceschema.Int64Attribute{
							Computed:            true,
							Description:         "Pending initial pagefile size in MB. Zero together with maximum_size_mb=0 is the system-managed-size sentinel for that volume.",
							MarkdownDescription: "Pending initial pagefile size in MB. `0` together with `maximum_size_mb=0` is the system-managed-size sentinel for that volume.",
						},
						"maximum_size_mb": datasourceschema.Int64Attribute{
							Computed:            true,
							Description:         "Pending maximum pagefile size in MB. Zero together with initial_size_mb=0 is the system-managed-size sentinel for that volume.",
							MarkdownDescription: "Pending maximum pagefile size in MB. `0` together with `initial_size_mb=0` is the system-managed-size sentinel for that volume.",
						},
						"no_pagefile": datasourceschema.BoolAttribute{
							Computed:            true,
							Description:         "Always false in this datasource: listed volumes are exactly the drives present in the pending registry value. Use the resource to assert no_pagefile on a specific drive.",
							MarkdownDescription: "Always `false` in this datasource: listed volumes are exactly the drives present in the pending registry value. Use the resource to assert `no_pagefile` on a specific drive.",
						},
					},
				},
			},
			"total_initial_size_mb": datasourceschema.Int64Attribute{
				Computed:            true,
				Description:         "Sum of initial_size_mb over pending volumes (0/0 system-managed entries contribute 0). Zero in automatic mode.",
				MarkdownDescription: "Sum of `initial_size_mb` over pending volumes (`0`/`0` system-managed entries contribute `0`). Zero in automatic mode.",
			},
			"total_maximum_size_mb": datasourceschema.Int64Attribute{
				Computed:            true,
				Description:         "Sum of maximum_size_mb over pending volumes (0/0 system-managed entries contribute 0). Zero in automatic mode.",
				MarkdownDescription: "Sum of `maximum_size_mb` over pending volumes (`0`/`0` system-managed entries contribute `0`). Zero in automatic mode.",
			},
			"reboot_required": datasourceschema.BoolAttribute{
				Computed:            true,
				Description:         "True when the pending configuration differs from the active runtime pagefile state (pending letter set vs Win32_PageFileUsage, allocated sizes outside the pending range), i.e. a reboot is needed for the pending configuration to take effect. Computed with the same semantics as the twin resource (see its reboot_semantics).",
				MarkdownDescription: "True when the pending configuration differs from the active runtime pagefile state (pending letter set vs `Win32_PageFileUsage`, allocated sizes outside the pending range), i.e. a reboot is needed for the pending configuration to take effect. Computed with the same semantics as the twin resource.",
			},
			"active_volumes": datasourceschema.ListNestedAttribute{
				Computed:            true,
				Description:         "Active runtime pagefiles from Win32_PageFileUsage, sorted by drive letter: allocated, current and peak usage in MB since boot. Informational only; these differ from volumes while a reboot is pending.",
				MarkdownDescription: "Active runtime pagefiles from `Win32_PageFileUsage`, sorted by drive letter: allocated, current and peak usage in MB since boot. Informational only; these differ from `volumes` while a reboot is pending.",
				NestedObject: datasourceschema.NestedAttributeObject{
					Attributes: map[string]datasourceschema.Attribute{
						"drive_letter": datasourceschema.StringAttribute{
							Computed:            true,
							Description:         "Canonical upper-case drive letter plus colon (C:) parsed from the Win32_PageFileUsage Name path.",
							MarkdownDescription: "Canonical upper-case drive letter plus colon (`C:`) parsed from the `Win32_PageFileUsage` Name path.",
						},
						"allocated_size_mb": datasourceschema.Int64Attribute{
							Computed:            true,
							Description:         "AllocatedBaseSize in MB of the active pagefile on the volume.",
							MarkdownDescription: "`AllocatedBaseSize` in MB of the active pagefile on the volume.",
						},
						"current_usage_mb": datasourceschema.Int64Attribute{
							Computed:            true,
							Description:         "CurrentUsage in MB at read time (informational only).",
							MarkdownDescription: "`CurrentUsage` in MB at read time (informational only).",
						},
						"peak_usage_mb": datasourceschema.Int64Attribute{
							Computed:            true,
							Description:         "PeakUsage in MB since boot (informational only).",
							MarkdownDescription: "`PeakUsage` in MB since boot (informational only).",
						},
					},
				},
			},
			// Read timeout (terraform-plugin-framework-timeouts): bounds the
			// remote lookup so a stalled session surfaces a timeout
			// diagnostic instead of blocking plan forever. Absent
			// configuration falls back to pagefileDSDefaultTimeout.
			"timeouts": dstimeouts.Attributes(ctx),
		},
	}
}

// Configure extracts the shared *winclient.Client from provider data via
// the shared configuredClient helper (windows_timezone / windows_ntp
// twin pattern) and wraps it in the twin resource's PagefileClient.
func (d *windowsPagefileDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	d.client = winclient.NewPagefileClient(c)
}

// Read fetches the current pagefile configuration from the remote
// Windows host via the twin resource's PagefileClient.Read.
func (d *windowsPagefileDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config windowsPagefileDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := config.Timeouts.Read(ctx, pagefileDSDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	_, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	resp.Diagnostics.AddError("not implemented", "windows_pagefile data source Read is not implemented yet.")
}
