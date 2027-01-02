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
	"sort"
	"strings"

	dstimeouts "github.com/hashicorp/terraform-plugin-framework-timeouts/datasource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	datasourceschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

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
				Description:         "Data source ID. Equal to the host MachineGuid (HKLM Cryptography MachineGuid), synthesised on every read; never a placeholder when the value is unreadable (that is an error). This is the preferred singleton identity (ADR-0017), mirroring the twin resource.",
				MarkdownDescription: "Data source ID. Equal to the host `MachineGuid` (`HKLM:\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid`), synthesised on every read; never a placeholder when the value is unreadable (that is an error). This is the preferred singleton identity (ADR-0017), mirroring the twin resource.",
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
				Description:         "True when the pending configuration differs from the active runtime pagefile state (pending letter set vs Win32_PageFileUsage, allocated sizes outside the pending range), i.e. a reboot is needed for the pending configuration to take effect. Computed with the same semantics as the twin resource.",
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
			"timeouts": dsTimeoutsAttribute(ctx),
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
// Windows host via the twin resource's PagefileClient.Read. The
// pagefile configuration is a singleton, so there are no lookup keys:
// the read always targets the one configuration of the configured host
// and synthesises the Terraform ID from the host MachineGuid. A data
// source never clears state when the entity is missing — the singleton
// always exists on a Windows host, so any failure (transport, access,
// WMI, or an unreadable MachineGuid) surfaces as an error diagnostic.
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
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	if d.client == nil {
		resp.Diagnostics.AddError("Provider not configured",
			"windows_pagefile data source Read needs a configured provider client. Configure the windows provider (or WINDOWS_* environment) and retry.")
		return
	}

	tflog.Debug(ctx, "windows_pagefile data source Read start")

	live, err := d.client.Read(ctx)
	if err != nil {
		addPagefileDiag(&resp.Diagnostics, operationFailedTitle("Read", "windows_pagefile"), err)
		return
	}

	final, projDiags := pagefileDataSourceStateToModel(live, config.Timeouts)
	resp.Diagnostics.Append(projDiags...)
	if resp.Diagnostics.HasError() {
		return
	}

	tflog.Debug(ctx, "windows_pagefile data source Read end", map[string]interface{}{
		"automatic_managed": final.AutomaticManaged.ValueBool(),
		"id":                final.ID.ValueString(),
	})

	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

// pagefileDataSourceStateToModel projects an observed PagefileState
// (from the twin resource's PagefileClient.Read) onto the data source
// model, mirroring the resource Read projection without any managed
// state: only the pending configuration is projected (no_pagefile
// assertions are never synthesised for absent drives and are always
// false here), automatic mode projects an empty volumes list with
// zero totals regardless of any vestigial registry entries, totals
// are recomputed from the sized pending entries (0/0 system-managed
// entries contribute 0), and active_volumes / reboot_required pass
// through from the client state. The Terraform ID is the host
// MachineGuid; a nil state or an unreadable MachineGuid is an error,
// never a placeholder ID (windows_timezone data source precedent).
func pagefileDataSourceStateToModel(state *winclient.PagefileState, timeouts dstimeouts.Value) (windowsPagefileDataSourceModel, diag.Diagnostics) {
	var diags diag.Diagnostics
	if state == nil || strings.TrimSpace(state.MachineID) == "" {
		diags.AddError(
			operationFailedTitle("Read", "windows_pagefile"),
			"The host did not report a MachineGuid (HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid), so the stable singleton ID cannot be determined. Verify the host is reachable and the MachineGuid value is readable, then retry.",
		)
		return windowsPagefileDataSourceModel{}, diags
	}

	var volumes []winclient.PagefileVolume
	var totalInitial, totalMaximum int64
	if !state.AutomaticManaged {
		pending := append([]winclient.PagefileVolume(nil), state.Volumes...)
		sort.SliceStable(pending, func(i, j int) bool {
			return pagefileCanonicalLetter(pending[i].DriveLetter) < pagefileCanonicalLetter(pending[j].DriveLetter)
		})
		for i := range pending {
			pending[i].NoPagefile = false
		}
		volumes = pending
		totalInitial, totalMaximum = winclient.ComputePagefileTotals(pending)
	}

	volumesList, d := pagefileDataSourceVolumesToListValue(volumes)
	diags.Append(d...)
	activeList, d := pagefileActiveVolumesToListValue(state.ActiveVolumes)
	diags.Append(d...)
	if diags.HasError() {
		return windowsPagefileDataSourceModel{}, diags
	}

	return windowsPagefileDataSourceModel{
		ID:                 types.StringValue(strings.TrimSpace(state.MachineID)),
		AutomaticManaged:   types.BoolValue(state.AutomaticManaged),
		Volumes:            volumesList,
		TotalInitialSizeMB: types.Int64Value(totalInitial),
		TotalMaximumSizeMB: types.Int64Value(totalMaximum),
		RebootRequired:     types.BoolValue(state.RebootRequired),
		ActiveVolumes:      activeList,
		Timeouts:           timeouts,
	}, diags
}

// pagefileDataSourceVolumesToListValue projects pending volumes onto a
// Terraform list value (empty list, never null). Unlike the resource
// projection, no_pagefile is always false here: listed volumes are
// exactly the drives present in the pending registry value, so no
// null-size no_pagefile elements are ever synthesised.
func pagefileDataSourceVolumesToListValue(volumes []winclient.PagefileVolume) (types.List, diag.Diagnostics) {
	var diags diag.Diagnostics
	elemType := pagefileVolumeElementObjectType()
	if len(volumes) == 0 {
		lv, d := types.ListValue(elemType, []attr.Value{})
		diags.Append(d...)
		return lv, diags
	}
	vals := make([]attr.Value, 0, len(volumes))
	for _, v := range volumes {
		obj, d := types.ObjectValue(pagefileVolumeElementAttrTypes(), map[string]attr.Value{
			"drive_letter":    types.StringValue(pagefileCanonicalLetter(v.DriveLetter)),
			"initial_size_mb": types.Int64Value(v.InitialSizeMB),
			"maximum_size_mb": types.Int64Value(v.MaximumSizeMB),
			"no_pagefile":     types.BoolValue(false),
		})
		diags.Append(d...)
		vals = append(vals, obj)
	}
	lv, d := types.ListValue(elemType, vals)
	diags.Append(d...)
	return lv, diags
}
