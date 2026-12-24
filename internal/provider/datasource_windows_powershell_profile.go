// Package provider: windows_powershell_profile data source implementation.
//
// Read-only twin of the windows_powershell_profile resource: reads the
// observed metadata (resolved path, SHA-256, size, last write time) of an
// existing PowerShell profile file on a remote Windows host, without
// managing it. Metadata-only by design (windows_file data source
// precedent, issue #206 decision): profile content is never returned, so
// host script bytes (which may embed secrets via content_wo) are not
// persisted into Terraform state on every read. Errors when the profile
// file is absent; never returns empty state.
//
// REUSES the existing winclient.PowershellProfileClient interface from
// the twin resource — no new winclient files, no new client interface,
// no new dedicated State type (ADR-0009). The twin client's Read resolves
// the path host-side from (edition, profile_type) and observes metadata
// only via the delegated FileClient.Read; the byte-transferring
// ReadContent path stays reserved for resource import.
//
// Spec alignment: windows_powershell_profile data source spec v1
// (issue #526).
package provider

import (
	"context"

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
	_ datasource.DataSource              = (*windowsPowershellProfileDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*windowsPowershellProfileDataSource)(nil)
)

// NewWindowsPowershellProfileDataSource is the constructor registered in
// provider.go.
func NewWindowsPowershellProfileDataSource() datasource.DataSource {
	return &windowsPowershellProfileDataSource{}
}

// windowsPowershellProfileDataSource is the TPF data source type for
// windows_powershell_profile. The client field reuses the twin
// resource's PowershellProfileClient interface as-is (no dedicated DS
// interface).
type windowsPowershellProfileDataSource struct {
	client winclient.PowershellProfileClient
}

// powershellProfileDSDefaultTimeout bounds the data source Read when the
// configuration omits the `timeouts` block. It reuses the sibling
// resource default (powershellProfileDefaultTimeout) so a stalled
// session surfaces a timeout diagnostic instead of blocking plan forever
// (windows_file data source precedent).
const powershellProfileDSDefaultTimeout = powershellProfileDefaultTimeout

// windowsPowershellProfileDataSourceModel is the Terraform state/config
// model for the windows_powershell_profile data source. Field tags match
// attribute keys in the schema below.
type windowsPowershellProfileDataSourceModel struct {
	ID            types.String     `tfsdk:"id"`
	Edition       types.String     `tfsdk:"edition"`
	ProfileType   types.String     `tfsdk:"profile_type"`
	Path          types.String     `tfsdk:"path"`
	ContentSHA256 types.String     `tfsdk:"content_sha256"`
	SizeBytes     types.Int64      `tfsdk:"size_bytes"`
	LastWriteTime types.String     `tfsdk:"last_write_time"`
	Timeouts      dstimeouts.Value `tfsdk:"timeouts"`
}

// Metadata sets the data source type name ("windows_powershell_profile").
func (d *windowsPowershellProfileDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_powershell_profile"
}

// Schema returns the TPF schema for the windows_powershell_profile data
// source. Lookup keys (edition, profile_type) are Required with no
// default; all other attributes are Computed. No PlanModifiers and no
// defaults (data sources have no plan to modify).
func (d *windowsPowershellProfileDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = datasourceschema.Schema{
		MarkdownDescription: "Reads the observed metadata (resolved path, SHA-256, size, last write " +
			"time) of an existing PowerShell profile file on a remote Windows host " +
			"without managing it. Metadata-only by design: profile content is " +
			"never returned, so host script bytes (which may embed secrets via " +
			"`content_wo`) are not persisted into Terraform state. Use the " +
			"digest for existence checks, `triggers` blocks and pre-deploy reads.\n\n" +
			"**CurrentUser semantics**: `current_user_*` profile types resolve " +
			"against the SSH session account's profile, not an interactive " +
			"operator's.\n\n" +
			"Returns an error when the profile file does not exist on the target host.",

		Attributes: map[string]datasourceschema.Attribute{
			"id": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Data source identifier, synthesised as \"<edition>:<profile_type>\" (identical to the twin resource ID and its import format).",
			},

			"edition": datasourceschema.StringAttribute{
				Required: true,
				Validators: []validator.String{
					stringvalidator.OneOf(powershellProfileEditions...),
				},
				MarkdownDescription: "Target PowerShell edition whose profile to read. `pwsh` = PowerShell 7, `powershell` = Windows PowerShell 5.1. Lookup key: no default on the data source, both keys must be given.",
			},

			"profile_type": datasourceschema.StringAttribute{
				Required: true,
				Validators: []validator.String{
					stringvalidator.OneOf(powershellProfileTypes...),
				},
				MarkdownDescription: "Which `$PROFILE` property to read: `all_users_all_hosts`, `all_users_current_host`, `current_user_all_hosts`, or `current_user_current_host`. CurrentUser means the SSH session account's profile, not an interactive operator's.",
			},

			"path": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Absolute resolved profile path on the host, resolved host-side from (edition, profile_type) via the `$PROFILE` probe.",
			},

			"content_sha256": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "SHA-256 digest (lowercase hex) of the profile file as observed on the host, computed host-side; use for existence checks, `triggers` blocks and pre-deploy reads.",
			},

			"size_bytes": datasourceschema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "Size of the profile file in bytes, as observed on the host.",
			},

			"last_write_time": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Last write timestamp of the profile file, ISO 8601 UTC, as observed on the host.",
			},

			// Read timeout (terraform-plugin-framework-timeouts): bounds the
			// remote lookup so a stalled session surfaces a timeout
			// diagnostic instead of blocking plan forever. Absent
			// configuration falls back to powershellProfileDSDefaultTimeout
			// (10m, mirroring the twin resource).
			"timeouts": dstimeouts.Attributes(ctx),
		},
	}
}

// Configure extracts the shared *winclient.Client from provider data and
// constructs the PowershellProfileClient (reusing the twin resource's
// client).
func (d *windowsPowershellProfileDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	d.client = winclient.NewWindowsPowershellProfileClient(c)
}

// Read fetches the observed profile metadata from the remote Windows
// host via the twin resource's PowershellProfileClient.Read.
//
// STUB: not implemented yet (Phase 2 skeleton). The implementation will
// resolve the path host-side from (edition, profile_type) via the twin
// client, synthesise id = "<edition>:<profile_type>", and surface an
// absent profile file as a "Data source not found" error diagnostic
// (data sources never silently clear state), never transferring content.
func (d *windowsPowershellProfileDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config windowsPowershellProfileDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := config.Timeouts.Read(ctx, powershellProfileDSDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	tflog.Debug(ctx, "windows_powershell_profile data source Read", map[string]interface{}{
		"edition":      config.Edition.ValueString(),
		"profile_type": config.ProfileType.ValueString(),
	})

	resp.Diagnostics.AddError("not implemented", "windows_powershell_profile data source Read is not implemented yet")
}
