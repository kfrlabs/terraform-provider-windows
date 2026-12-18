// Package provider: windows_capability data source implementation.
//
// Reads the observed state of a single Windows Capability (Feature on
// Demand) on a remote host via SSH and PowerShell, without managing its
// lifecycle. Backed by Get-WindowsCapability (DISM module), reusing the
// twin windows_capability resource client (winclient.CapabilityClient).
//
// Spec alignment: windows_capability twin data source spec v1 (issue #500).
// Singular lookup by exact name only; the plural windows_capabilities list
// data source proposed in #500 is out of scope for this generation.
package provider

import (
	"context"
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
	_ datasource.DataSource              = (*windowsCapabilityDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*windowsCapabilityDataSource)(nil)
)

// NewWindowsCapabilityDataSource is the constructor registered in provider.go.
func NewWindowsCapabilityDataSource() datasource.DataSource {
	return &windowsCapabilityDataSource{}
}

// windowsCapabilityDataSource is the TPF data source type for windows_capability.
type windowsCapabilityDataSource struct {
	client winclient.CapabilityClient
}

// capabilityDSDefaultTimeout bounds the data source Read when the configuration
// omits the `timeouts` block, matching the shared 30m default of the twin
// resource (capabilityDefaultTimeout) so a stalled session surfaces a timeout
// diagnostic instead of blocking plan forever.
const capabilityDSDefaultTimeout = 30 * time.Minute

// windowsCapabilityDataSourceModel is the Terraform state/config model for the
// windows_capability data source.
type windowsCapabilityDataSourceModel struct {
	ID             types.String     `tfsdk:"id"`
	Name           types.String     `tfsdk:"name"`
	DisplayName    types.String     `tfsdk:"display_name"`
	Installed      types.Bool       `tfsdk:"installed"`
	InstallState   types.String     `tfsdk:"install_state"`
	RestartPending types.Bool       `tfsdk:"restart_pending"`
	Timeouts       dstimeouts.Value `tfsdk:"timeouts"`
}

// Metadata sets the data source type name ("windows_capability").
func (d *windowsCapabilityDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_capability"
}

// Schema returns the TPF schema for the windows_capability data source.
func (d *windowsCapabilityDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = datasourceschema.Schema{
		MarkdownDescription: "Reads the observed state of a single Windows Capability (Feature on Demand) " +
			"on a remote host via SSH and PowerShell, without managing its lifecycle. " +
			"Backed by `Get-WindowsCapability` (DISM module), reusing the twin " +
			"`windows_capability` resource client. Succeeds for every catalog-known " +
			"capability whatever its state (including NotPresent/Staged/pending, with " +
			"`installed=false` unless Installed); errors only when the host enumerates " +
			"no object for the name.",

		Attributes: map[string]datasourceschema.Attribute{
			"id": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Data source identifier; equal to the host-returned canonical capability name.",
			},
			"name": datasourceschema.StringAttribute{
				Required: true,
				Validators: []validator.String{
					// capabilityNameRegex is shared with the twin resource
					// (resource_windows_capability.go).
					stringvalidator.RegexMatches(capabilityNameRegex,
						"name must be an exact capability name matching ^[A-Za-z0-9][A-Za-z0-9._~-]{0,511}$ (no wildcards or whitespace)."),
				},
				Description: "Exact capability name to look up, as enumerated by Get-WindowsCapability, usually Name~~~~Version (e.g. OpenSSH.Server~~~~0.0.1.0). Wildcards and empty names are rejected. On Read, name is set from the host-returned Name (canonical casing wins).",
			},
			"display_name": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Human-readable DisplayName reported by Get-WindowsCapability for the capability.",
			},
			"installed": datasourceschema.BoolAttribute{
				Computed:    true,
				Description: "True exactly when install_state is Installed.",
			},
			"install_state": datasourceschema.StringAttribute{
				// Pure-Computed: no schema validator (mirror
				// windows_feature); an unexpected host spelling must
				// surface as a Read-time error diagnostic.
				Computed:    true,
				Description: "Observed State from Get-WindowsCapability - one of Installed, NotPresent, Staged, InstallPending or UninstallPending.",
			},
			"restart_pending": datasourceschema.BoolAttribute{
				Computed:    true,
				Description: "True when the OS exposes a pending-reboot flag (Component Based Servicing RebootPending, WindowsUpdate RebootRequired, or PendingFileRenameOperations probe, as in windows_feature).",
			},
			// Read timeout (terraform-plugin-framework-timeouts): bounds the
			// remote lookup so a stalled session surfaces a timeout
			// diagnostic instead of blocking plan forever. Absent
			// configuration falls back to capabilityDSDefaultTimeout.
			// Added per provider convention (shared 30m default of the
			// twin resource); not a spec attribute.
			"timeouts": dstimeouts.Attributes(ctx),
		},
	}
}

// Configure extracts the shared *winclient.Client from provider data and
// constructs the CapabilityClient (the twin resource's client, as-is).
func (d *windowsCapabilityDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	d.client = winclient.NewCapabilityClient(c)
}

// Read fetches the capability state from the remote Windows host via the
// twin resource's CapabilityClient.Read.
//
// STUB (schema-architect): implementation lands in provider-coder step.
func (d *windowsCapabilityDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config windowsCapabilityDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := config.Timeouts.Read(ctx, capabilityDSDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	tflog.Debug(ctx, "windows_capability data source Read", map[string]interface{}{
		"name": config.Name.ValueString(),
	})

	resp.Diagnostics.AddError("not implemented", "windows_capability data source Read is not implemented yet.")
}
