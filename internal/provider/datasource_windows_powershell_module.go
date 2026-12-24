// Package provider: windows_powershell_module data source implementation.
//
// Read-only twin of the windows_powershell_module resource: reads the
// observed AllUsers-scope state of a PowerShell module on a remote Windows
// host via PSResourceGet over SSH + PowerShell, without managing it.
// Errors clearly when the module (or the pinned version) is absent.
//
// REUSES the existing winclient.PowershellModuleClient interface from the
// twin resource — no new winclient files, no new client interface, no new
// dedicated State type (ADR-0009).
//
// Spec alignment: windows_powershell_module data source spec v1 (issue #525).
package provider

import (
	"context"
	"regexp"
	"time"

	dstimeouts "github.com/hashicorp/terraform-plugin-framework-timeouts/datasource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	datasourceschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ datasource.DataSource              = (*windowsPowershellModuleDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*windowsPowershellModuleDataSource)(nil)
)

// NewWindowsPowershellModuleDataSource is the constructor registered in provider.go.
func NewWindowsPowershellModuleDataSource() datasource.DataSource {
	return &windowsPowershellModuleDataSource{}
}

// windowsPowershellModuleDataSource is the TPF data source type for
// windows_powershell_module. The client field reuses the twin resource's
// PowershellModuleClient interface as-is (no dedicated DS interface).
type windowsPowershellModuleDataSource struct {
	client winclient.PowershellModuleClient
}

// powershellModuleDSDefaultTimeout bounds the data source Read when the
// configuration omits the `timeouts` block, falling back to the 30m twin
// resource default so a stalled session surfaces a timeout diagnostic
// instead of blocking plan forever.
const powershellModuleDSDefaultTimeout = 30 * time.Minute

// windowsPowershellModuleDataSourceModel is the Terraform state/config
// model for the windows_powershell_module data source. Field tags match
// attribute keys in the schema below.
type windowsPowershellModuleDataSourceModel struct {
	ID               types.String     `tfsdk:"id"`
	Name             types.String     `tfsdk:"name"`
	Version          types.String     `tfsdk:"version"`
	Repository       types.String     `tfsdk:"repository"`
	InstalledVersion types.String     `tfsdk:"installed_version"`
	Description      types.String     `tfsdk:"description"`
	Timeouts         dstimeouts.Value `tfsdk:"timeouts"`
}

// Metadata sets the data source type name ("windows_powershell_module").
func (d *windowsPowershellModuleDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_powershell_module"
}

// Schema returns the TPF schema for the windows_powershell_module data source.
func (d *windowsPowershellModuleDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = datasourceschema.Schema{
		MarkdownDescription: "Reads the observed AllUsers-scope state of a PowerShell module " +
			"on a remote Windows host via PSResourceGet over SSH + PowerShell, " +
			"without managing it. Errors clearly when the module (or the pinned " +
			"version) is absent.",

		Attributes: map[string]datasourceschema.Attribute{
			"id": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Synthesized data source id — the canonical module name as reported by the installed PSResourceGet object (host casing wins). Recomputed on every Read.",
			},

			"name": datasourceschema.StringAttribute{
				Required: true,
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 256),
					stringvalidator.RegexMatches(
						regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`),
						"must start with an alphanumeric character and contain only "+
							"alphanumeric characters, dots (.), underscores (_), and hyphens (-)",
					),
				},
				MarkdownDescription: "Module name to look up in AllUsers scope (exact-match lookup key, host-side case-insensitive; canonical casing echoed back). The only required lookup key.",
			},

			"version": datasourceschema.StringAttribute{
				Optional: true,
				Computed: true,
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 128),
					stringvalidator.RegexMatches(
						regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+\-]*$`),
						"must start with an alphanumeric character and contain only "+
							"alphanumeric characters, dots (.), underscores (_), "+
							"plus signs (+), and hyphens (-)",
					),
				},
				MarkdownDescription: "Optional exact-version filter — when set, only that AllUsers version satisfies the lookup (absent pin => not_found); when unset, the highest installed AllUsers version is observed. Echoes the observed installed_version when unset, the requested pin when set.",
			},

			"repository": datasourceschema.StringAttribute{
				Optional: true,
				Computed: true,
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 128),
					stringvalidator.RegexMatches(
						regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._\-]*$`),
						"must start with an alphanumeric character and contain only "+
							"alphanumeric characters, dots (.), underscores (_), and hyphens (-)",
					),
				},
				MarkdownDescription: "Repository name echoed for correlation with the twin resource (default PSGallery when unset). NOT observed from the installed module (Get-InstalledPSResource does not report its source repository) and NOT used to filter the lookup — presence is AllUsers-scope based regardless of origin repository once installed.",
			},

			"installed_version": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Version actually present in AllUsers scope — the filtered pin when version is set, otherwise the highest installed version.",
			},

			"description": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Description reported by the installed module metadata (Get-InstalledPSResource Description, Get-Module -ListAvailable manifest fallback). Empty when the module publishes none.",
			},

			// Read timeout (terraform-plugin-framework-timeouts): bounds the
			// remote lookup so a stalled session surfaces a timeout
			// diagnostic instead of blocking plan forever. Absent
			// configuration falls back to powershellModuleDSDefaultTimeout.
			"timeouts": dstimeouts.Attributes(ctx),
		},
	}
}

// Configure extracts the shared *winclient.Client from provider data and
// constructs the PowershellModuleClient (reusing the twin resource's client).
func (d *windowsPowershellModuleDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	d.client = winclient.NewWindowsPowershellModuleClient(c)
}

// Read fetches the PowerShell module state from the remote Windows host
// via the twin resource's PowershellModuleClient.Read.
func (d *windowsPowershellModuleDataSource) Read(_ context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_powershell_module data source Read is not implemented yet.")
}
