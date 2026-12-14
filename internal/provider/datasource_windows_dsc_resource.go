// Package provider: windows_dsc_resource data source implementation (skeleton).
//
// Read-only view of one Windows DSC resource instance via the Test/Get path
// (never Set). Reuses the twin resource winclient interface
// (winclient.WindowsDSCResourceClient); no new winclient file.
//
// Spec alignment: windows_dsc_resource datasource spec (2026-12-14).
// Framework:       terraform-plugin-framework v1.19.0.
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

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ datasource.DataSource              = (*windowsDSCResourceDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*windowsDSCResourceDataSource)(nil)
)

// NewWindowsDSCResourceDataSource is the constructor registered in provider.go.
func NewWindowsDSCResourceDataSource() datasource.DataSource {
	return &windowsDSCResourceDataSource{}
}

// windowsDSCResourceDataSource is the TPF data source type for
// windows_dsc_resource. It reuses the twin resource client interface as-is.
type windowsDSCResourceDataSource struct {
	dsc winclient.WindowsDSCResourceClient
}

// dscResourceDSDefaultTimeout bounds the data source Read when the
// configuration omits the `timeouts` block, matching the twin resource read
// default (Test/Get round trip).
const dscResourceDSDefaultTimeout = 10 * time.Minute

// windowsDSCResourceDataSourceModel is the Terraform state/config model for
// the windows_dsc_resource data source.
type windowsDSCResourceDataSourceModel struct {
	ID                    types.String     `tfsdk:"id"`
	ModuleName            types.String     `tfsdk:"module_name"`
	ModuleVersion         types.String     `tfsdk:"module_version"`
	ResourceName          types.String     `tfsdk:"resource_name"`
	Properties            types.Dynamic    `tfsdk:"properties"`
	InDesiredState        types.Bool       `tfsdk:"in_desired_state"`
	CurrentStateJSON      types.String     `tfsdk:"current_state_json"`
	ResolvedModuleVersion types.String     `tfsdk:"resolved_module_version"`
	RebootRequired        types.Bool       `tfsdk:"reboot_required"`
	Timeouts              dstimeouts.Value `tfsdk:"timeouts"`
}

// Metadata sets the data source type name ("windows_dsc_resource").
func (d *windowsDSCResourceDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_dsc_resource"
}

// Schema returns the TPF schema for the windows_dsc_resource data source.
func (d *windowsDSCResourceDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = datasourceschema.Schema{
		MarkdownDescription: "Reads the live state of one Windows DSC resource instance on a remote host " +
			"via `Invoke-DscResource` (`Test`/`Get`, never `Set`) over SSH and PowerShell.\n\n" +
			"Lookup keys are `module_name` + `resource_name`; `module_version` optionally pins the " +
			"version (unset = highest installed, echoed in `resolved_module_version`) and `properties` " +
			"optionally supplies the `Test`/`Get` input object. A missing module or resource is a " +
			"read error (`module_not_found` / `resource_not_found`); no credential inputs are taken " +
			"(resources needing a mandatory `PSCredential` surface `missing_property`). " +
			"Windows PowerShell 5.1 only (DSC 1.1): PowerShell 7 / DSCv3 is not supported.",

		Attributes: map[string]datasourceschema.Attribute{
			"id": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Data source identifier, synthesised by the provider (not configured).",
			},
			"module_name": datasourceschema.StringAttribute{
				Required:    true,
				Description: "DSC module name (for example PSDesiredStateConfiguration).",
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"resource_name": datasourceschema.StringAttribute{
				Required:    true,
				Description: "DSC resource name within the module (for example Environment).",
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"module_version": datasourceschema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Exact DSC module version to query. When unset, the highest installed version is used and reported in resolved_module_version.",
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"properties": datasourceschema.DynamicAttribute{
				Optional: true,
				Computed: true,
				MarkdownDescription: "Desired DSC resource properties as an object (for example " +
					"`{ Ensure = \"Present\", Name = \"FOO\" }`). Property names are " +
					"case-insensitive and validated against the live `Get-DscResource` schema; values are " +
					"coerced pure-Go. PSCredential properties are not supported here (no credential inputs " +
					"on this data source). Null/empty means schema defaults; mandatory schema properties " +
					"still required.",
			},
			"in_desired_state": datasourceschema.BoolAttribute{
				Computed:    true,
				Description: "Outcome of the Invoke-DscResource -Method Test call: true when the host reports the desired state for the given properties.",
			},
			"current_state_json": datasourceschema.StringAttribute{
				Computed: true,
				Description: "Redacted Invoke-DscResource -Method Get output as canonical JSON " +
					"(credential-like values dropped, nulls omitted, schema-declared properties only). Informational only.",
			},
			"resolved_module_version": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Module version the read ran against: the pinned module_version, or the highest installed version.",
			},
			"reboot_required": datasourceschema.BoolAttribute{
				Computed:    true,
				Description: "Whether the Test path reported RebootRequired. Advisory only: the provider never reboots the node.",
			},
			// Read timeout (terraform-plugin-framework-timeouts): bounds the
			// remote Test/Get round trip so a stalled session surfaces a
			// timeout diagnostic instead of blocking plan forever.
			// Absent configuration falls back to dscResourceDSDefaultTimeout.
			"timeouts": dstimeouts.Attributes(ctx),
		},
	}
}

// Configure extracts the shared *winclient.Client from provider data and
// constructs the twin resource client.
func (d *windowsDSCResourceDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	d.dsc = winclient.NewDSCResourceClient(c)
}

// Read reports the live DSC state without changing the host (Test plus Get,
// never Set). Skeleton stub: provider-coder implements the Test/Get round
// trip via d.dsc.Read.
func (d *windowsDSCResourceDataSource) Read(_ context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	resp.Diagnostics.AddError(
		"not implemented",
		"windows_dsc_resource data source Read is not implemented",
	)
}
