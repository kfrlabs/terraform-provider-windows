// Package provider: windows_winget_package data source implementation.
//
// Read-only data source returning the state of a single winget-managed
// package on a remote Windows host. Mirrors the windows_winget_package
// resource Read path by executing winget.exe directly over SSH.
//
// REUSES the existing winclient.WingetPackageClient interface from the
// twin resource — no new winclient files, no new client interface, no new
// State type.
//
// Spec alignment: windows_winget_package data source spec v1 (2026-05-09).
package provider

import (
	"context"
	"fmt"
	"regexp"
	"time"

	dstimeouts "github.com/hashicorp/terraform-plugin-framework-timeouts/datasource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	datasourceschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ datasource.DataSource              = (*windowsWingetPackageDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*windowsWingetPackageDataSource)(nil)
)

// NewWindowsWingetPackageDataSource is the constructor registered in provider.go.
func NewWindowsWingetPackageDataSource() datasource.DataSource {
	return &windowsWingetPackageDataSource{}
}

// windowsWingetPackageDataSource is the TPF data source type for
// windows_winget_package. The client field reuses the twin resource's
// WingetPackageClient interface as-is (no dedicated DS interface).
type windowsWingetPackageDataSource struct {
	client winclient.WingetPackageClient
}

// wpDSDefaultTimeout bounds the data source Read when the configuration
// omits the `timeouts` block, matching the sibling resource default so a
// stalled session surfaces a timeout diagnostic instead of blocking plan
// forever (issue #197).
const wpDSDefaultTimeout = 30 * time.Minute

// windowsWingetPackageDataSourceModel is the Terraform state model for the
// data source. Field tags match attribute keys in the schema below.
type windowsWingetPackageDataSourceModel struct {
	ID                types.String     `tfsdk:"id"`
	PackageID         types.String     `tfsdk:"package_id"`
	Source            types.String     `tfsdk:"source"`
	Name              types.String     `tfsdk:"name"`
	InstalledVersion  types.String     `tfsdk:"installed_version"`
	AvailableVersion  types.String     `tfsdk:"available_version"`
	IsInstalled       types.Bool       `tfsdk:"is_installed"`
	IsUpdateAvailable types.Bool       `tfsdk:"is_update_available"`
	Timeouts          dstimeouts.Value `tfsdk:"timeouts"`
}

// Metadata sets the data source type name ("windows_winget_package").
func (d *windowsWingetPackageDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_winget_package"
}

// Schema returns the TPF schema for the windows_winget_package data source.
func (d *windowsWingetPackageDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = datasourceschema.Schema{
		MarkdownDescription: "Reads the state of a single winget-managed package on a remote Windows host " +
			"by executing `winget.exe` directly over SSH. " +
			"Returns a Terraform error if the package is absent from both the winget catalog and ARP.",

		Attributes: map[string]datasourceschema.Attribute{
			"id": datasourceschema.StringAttribute{
				Computed: true,
				MarkdownDescription: "Synthesized data source id formatted as `\"<source>:<package_id>\"`. " +
					"Recomputed on every Read.",
			},

			"package_id": datasourceschema.StringAttribute{
				Required: true,
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 255),
					stringvalidator.RegexMatches(
						regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+\-]*(\.[A-Za-z0-9][A-Za-z0-9._+\-]*)*$`),
						"must be a valid winget package id (alphanumerics, dots, underscores, plus, hyphens)",
					),
				},
				MarkdownDescription: "Winget package identifier (e.g. `Microsoft.PowerShell`). " +
					"Exact-match lookup key; case-insensitive `Equals` comparison applied client-side.",
			},

			"source": datasourceschema.StringAttribute{
				Optional: true,
				Computed: true,
				Validators: []validator.String{
					stringvalidator.OneOf("winget", "msstore", ""),
				},
				MarkdownDescription: "Winget source to query. One of `winget`, `msstore`, or `\"\"` (ARP-only entries). " +
					"Optional input; defaults to `winget` when not set. Echoed back as computed so users can read " +
					"the effective value (set to `\"\"` when the match is detected as ARP-only).",
			},

			"name": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "`DisplayName` as reported by winget for the matched package.",
			},

			"installed_version": datasourceschema.StringAttribute{
				Computed: true,
				MarkdownDescription: "Currently installed version on the target host. " +
					"Empty string when the package is present in the catalog but not installed. " +
					"Unparseable `winget list` output, or an empty or " +
					"ellipsis-truncated version remaining after the `winget export` " +
					"fallback, fails the operation with an error instead of " +
					"recording an empty version; fix the winget parse/export " +
					"failure, uninstall the package, or remove from state to escape.",
			},

			"available_version": datasourceschema.StringAttribute{
				Computed: true,
				MarkdownDescription: "Latest version known from the source catalog. " +
					"Empty string means unknown (ARP-only entry, no catalog row, or " +
					"availability probe degraded), NOT 'already latest' as a guarantee.",
			},

			"is_installed": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "`true` when `installed_version` is non-empty.",
			},

			"is_update_available": datasourceschema.BoolAttribute{
				Computed: true,
				MarkdownDescription: "`true` exactly when `available_version` is strictly newer than " +
					"`installed_version` (both non-empty, per the provider's version comparison). " +
					"`false` when equal (numeric-normalised), older, empty/unknown, or not clearly " +
					"newer (differing non-numeric remainders).",
			},

			// Read timeout (terraform-plugin-framework-timeouts): bounds the
			// remote lookup so a stalled session surfaces a timeout
			// diagnostic instead of blocking plan forever (issue #197).
			// Absent configuration falls back to wpDSDefaultTimeout.
			"timeouts": dsTimeoutsAttribute(ctx),
		},
	}
}

// Configure extracts the shared *winclient.Client from provider data and
// constructs the WingetPackageClient (reusing the resource's client).
func (d *windowsWingetPackageDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	d.client = winclient.NewWingetPackageClient(c)
}

// Read fetches the winget package state from the remote Windows host by
// calling the twin resource's WingetPackageClient.Read. The lookup key is
// (package_id, source) where an unset/empty `source` defaults to `"winget"`
// (echoed back as Computed). A nil state from the client triggers a
// `not_found` diagnostic (data sources never silently clear state). Typed
// *winclient.WingetPackageError values are surfaced via addWPDiag, mirroring
// the resource Read path so module_missing / source_unreachable / transport
// errors propagate the same context.
//
// id formula (per spec.operations.read.notes): `"<source>:<package_id>"`,
// with the effective source after defaulting.
func (d *windowsWingetPackageDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config windowsWingetPackageDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := config.Timeouts.Read(ctx, wpDSDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	packageID := config.PackageID.ValueString()

	// Default source to "winget" when unset/null/empty (spec DS attr default).
	source := config.Source.ValueString()
	if config.Source.IsNull() || config.Source.IsUnknown() || source == "" {
		source = "winget"
	}

	tflog.Debug(ctx, "windows_winget_package data source Read", map[string]interface{}{
		"package_id": packageID,
		"source":     source,
	})

	remote, err := d.client.Read(ctx, packageID, source)
	if err != nil {
		addWPDiag(&resp.Diagnostics, err, "data source Read")
		return
	}

	// Data-source not_found: NEVER clear state — surface an explicit error
	// (anti-drift rule for data sources, distinct from the resource Read path
	// which removes the resource on EC-3).
	if remote == nil {
		resp.Diagnostics.AddError(
			fmt.Sprintf("windows_winget_package not_found: %s:%s", source, packageID),
			fmt.Sprintf(
				"Winget package %q is not installed on the target host "+
					"(no matching entry reported by `winget list` from source %q).",
				packageID, source,
			),
		)
		return
	}

	// Compute the effective source echoed back to state. The client may have
	// detected an ARP-only entry and reported Source="" — preserve that signal.
	effectiveSource := source
	if remote.Source != "" {
		effectiveSource = remote.Source
	} else if remote.InstalledVersion != "" && remote.Source == "" {
		// ARP-only match: the client signals this with an empty Source.
		effectiveSource = ""
	}

	out := windowsWingetPackageDataSourceModel{
		ID:                types.StringValue(source + ":" + packageID),
		PackageID:         types.StringValue(packageID),
		Source:            types.StringValue(effectiveSource),
		Name:              types.StringValue(remote.Name),
		InstalledVersion:  types.StringValue(remote.InstalledVersion),
		AvailableVersion:  types.StringValue(remote.AvailableVersion),
		IsInstalled:       types.BoolValue(remote.InstalledVersion != ""),
		IsUpdateAvailable: types.BoolValue(winclient.WingetVersionIsNewer(remote.AvailableVersion, remote.InstalledVersion)),
		Timeouts:          config.Timeouts,
	}

	tflog.Debug(ctx, "windows_winget_package data source Read end", map[string]interface{}{
		"id":           out.ID.ValueString(),
		"is_installed": out.IsInstalled.ValueBool(),
	})

	resp.Diagnostics.Append(resp.State.Set(ctx, &out)...)
}
