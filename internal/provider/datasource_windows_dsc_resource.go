// Package provider: windows_dsc_resource data source implementation.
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
	"encoding/json"
	"strings"
	"time"

	dstimeouts "github.com/hashicorp/terraform-plugin-framework-timeouts/datasource/timeouts"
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
					"on this data source). This data source has no write-only channel: secret-sounding " +
					"values supplied here persist in state and plan, so avoid them: " +
					"`current_state_json` redacts secret-sounding Get values of every type at every " +
					"nesting depth, which does not cover values you supply as input. Null/empty means " +
					"schema defaults; mandatory schema properties " +
					"still required.",
			},
			"in_desired_state": datasourceschema.BoolAttribute{
				Computed:    true,
				Description: "Outcome of the Invoke-DscResource -Method Test call: true when the host reports the desired state for the given properties.",
			},
			"current_state_json": datasourceschema.StringAttribute{
				Computed: true,
				Description: "Redacted Invoke-DscResource -Method Get output as canonical JSON " +
					"(credential-like values dropped, other top-level secret-sounding types dropped, " +
					"and secret-sounding string properties and nested entries replaced by a " +
					"deterministic `<redacted:sha256:<hex>>` placeholder (SHA-256 of the canonical " +
					"JSON of the value, issue #638) so a changed host value changes the placeholder — " +
					"innocuous property names are not covered by the name heuristic — nulls omitted, " +
					"schema-declared properties only). Informational only.",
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
			"timeouts": dsTimeoutsAttribute(ctx),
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

// Read reports the live DSC state without changing the host (Test plus
// Get, never Set). It reuses the twin resource client Read as-is with an
// empty credential map (no credential inputs on this data source by design).
// A missing module or resource is a read error: data sources have no state
// to drop, so the plan fails with a guided diagnostic.
func (d *windowsDSCResourceDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config windowsDSCResourceDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := config.Timeouts.Read(ctx, dscResourceDSDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	if d.dsc == nil {
		resp.Diagnostics.AddError(
			"Provider not configured",
			"Read needs a configured provider client. Configure the windows provider (or WINDOWS_* environment) and retry.",
		)
		return
	}

	moduleName := strings.TrimSpace(config.ModuleName.ValueString())
	resourceName := strings.TrimSpace(config.ResourceName.ValueString())
	if moduleName == "" || resourceName == "" {
		resp.Diagnostics.AddError(
			"Missing DSC lookup",
			"module_name and resource_name must both be set to read a windows_dsc_resource data source.",
		)
		return
	}
	moduleVersion := ""
	// An unknown module_version counts as unset: the value is not known until
	// apply, so the read falls back to the highest installed version.
	if !config.ModuleVersion.IsNull() && !config.ModuleVersion.IsUnknown() {
		moduleVersion = strings.TrimSpace(config.ModuleVersion.ValueString())
		if moduleVersion == "" {
			resp.Diagnostics.AddError(
				"Missing DSC lookup",
				"module_name and resource_name must both be set, and module_version must be either unset or a non-blank version.",
			)
			return
		}
	}

	props, diags := dscDynamicToGo(ctx, config.Properties, path.Root("properties"))
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	tflog.Debug(ctx, "windows_dsc_resource data source Read start", map[string]interface{}{
		"module":   moduleName,
		"resource": resourceName,
	})

	input := winclient.DSCEnsureInput{
		ModuleName:    moduleName,
		ModuleVersion: moduleVersion,
		ResourceName:  resourceName,
		Properties:    props,
		Credentials:   map[string]winclient.DSCredential{},
	}
	result, err := d.dsc.Read(ctx, input)
	if err != nil {
		addDSCDiag(&resp.Diagnostics, "Read data source windows_dsc_resource failed", err)
		return
	}
	if result == nil {
		resp.Diagnostics.AddError(
			"Data source not found: windows_dsc_resource ("+moduleName+"|"+resourceName+")",
			"No DSC resource \""+resourceName+"\" in module \""+moduleName+"\" was found on the target host. "+
				"The module may not be installed, the pinned module_version may not match, or the resource "+
				"name may be misspelled.",
		)
		return
	}
	if result.ID == "" {
		resp.Diagnostics.AddError(
			"windows_dsc_resource data source read returned no ID",
			"The DSC read completed but returned no resource ID. This is a provider bug: "+
				"report it with the module and resource names.",
		)
		return
	}

	currentState := result.CurrentState
	if currentState == nil {
		currentState = map[string]any{}
	}
	stateJSON, err := json.Marshal(currentState)
	if err != nil {
		resp.Diagnostics.AddError(
			"windows_dsc_resource failed to encode observed state",
			"The DSC Get output could not be encoded as JSON: "+err.Error(),
		)
		return
	}

	state := windowsDSCResourceDataSourceModel{
		ID:                    types.StringValue(result.ID),
		ModuleName:            types.StringValue(moduleName),
		ModuleVersion:         config.ModuleVersion,
		ResourceName:          types.StringValue(resourceName),
		Properties:            config.Properties,
		InDesiredState:        types.BoolValue(result.InDesiredState),
		CurrentStateJSON:      types.StringValue(string(stateJSON)),
		ResolvedModuleVersion: types.StringValue(result.ResolvedModuleVersion),
		RebootRequired:        types.BoolValue(result.RebootRequired),
		Timeouts:              config.Timeouts,
	}

	tflog.Debug(ctx, "windows_dsc_resource data source Read end", map[string]interface{}{
		"id": state.ID.ValueString(),
	})

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}
