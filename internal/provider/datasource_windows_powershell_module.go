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
	"errors"
	"fmt"
	"regexp"
	"strings"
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
//
// The lookup key is the required `name` with the optional `version` as an
// exact-version filter (spec.operations.lookup.keys): when `version` is
// set only that AllUsers version satisfies the lookup, otherwise the
// highest installed AllUsers version is observed. The twin client returns
// (nil, nil) for an absent module (including CurrentUser-only and inbox
// $PSHOME-only matches); a data source never clears state silently, so
// that shape — and a typed not_found error — surfaces an explicit
// not_found diagnostic naming the module, the AllUsers scope and the pin
// when set. Other typed errors (e.g. module_missing when the host lacks
// pwsh >= 7.4 with PSResourceGet) propagate via addPowershellModuleDiag,
// mirroring the twin resource Read path.
//
// id synthesis (spec.operations.read.notes): id = "<canonical_name>",
// the bare canonical module name with host casing, recomputed on every
// Read. `version` echoes the requested pin when set and the observed
// installed_version when unset; `repository` is echoed from config
// (default PSGallery when unset) and is deliberately not observed from
// the installed module, matching the resource's config-echoed semantics.
func (d *windowsPowershellModuleDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config windowsPowershellModuleDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := config.Timeouts.Read(ctx, powershellModuleDSDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	if d.client == nil {
		resp.Diagnostics.AddError("windows_powershell_module client is not configured", "The windows_powershell_module client has not been configured; check the provider configuration.")
		return
	}

	name := powershellModuleStringValue(config.Name)
	versionFilter := powershellModuleStringValue(config.Version)

	tflog.Debug(ctx, "windows_powershell_module data source Read", map[string]interface{}{
		"name":    name,
		"version": versionFilter,
	})

	st, err := d.client.Read(ctx, name, versionFilter)
	if err != nil {
		if winclient.IsPowershellModuleError(err, winclient.PowershellModuleErrorNotFound) || errors.Is(err, winclient.ErrPowershellModuleNotFound) {
			resp.Diagnostics.AddError(
				fmt.Sprintf("Data source not found: windows_powershell_module %q (not_found)", name),
				fmt.Sprintf(
					"PowerShell module %q was not found in AllUsers scope on the target host%s. "+
						"Verify the module is installed in AllUsers scope with Get-InstalledPSResource -Name %s -Scope AllUsers on the target; modules installed only in CurrentUser scope or only as inbox ($PSHOME) modules are not observable here. Original error: %v",
					name, powershellModulePinNote(versionFilter), name, err,
				),
			)
			return
		}
		addPowershellModuleDiag(&resp.Diagnostics, err, "data source Read")
		return
	}

	// Data-source not_found: NEVER clear state — surface an explicit error
	// (the twin client signals absence as (nil, nil), and an empty host
	// name likewise means no AllUsers-managed module was found).
	if st == nil || strings.TrimSpace(st.Name) == "" {
		resp.Diagnostics.AddError(
			fmt.Sprintf("Data source not found: windows_powershell_module %q (not_found)", name),
			fmt.Sprintf(
				"PowerShell module %q was not found in AllUsers scope on the target host%s. "+
					"Verify the module is installed in AllUsers scope with Get-InstalledPSResource -Name %s -Scope AllUsers on the target; modules installed only in CurrentUser scope or only as inbox ($PSHOME) modules are not observable here.",
				name, powershellModulePinNote(versionFilter), name,
			),
		)
		return
	}

	canonicalName := strings.TrimSpace(st.Name)

	// version is Optional+Computed: echo the requested pin when set,
	// otherwise echo the observed installed version.
	version := st.InstalledVersion
	if versionFilter != "" {
		version = versionFilter
	}

	// repository is Optional+Computed and config-echoed (not observed):
	// echo the configured value, defaulting to PSGallery when unset.
	// Get-InstalledPSResource does not report the source repository, so
	// the observed PowershellModuleState.Repository is deliberately not
	// used here — presence is AllUsers-scope based regardless of origin.
	repository := powershellModuleStringValue(config.Repository)
	if repository == "" {
		repository = "PSGallery"
	}

	out := windowsPowershellModuleDataSourceModel{
		ID:               types.StringValue(canonicalName),
		Name:             types.StringValue(canonicalName),
		Version:          types.StringValue(version),
		Repository:       types.StringValue(repository),
		InstalledVersion: types.StringValue(st.InstalledVersion),
		Description:      types.StringValue(st.Description),
		Timeouts:         config.Timeouts,
	}

	tflog.Debug(ctx, "windows_powershell_module data source Read end", map[string]interface{}{
		"id":                out.ID.ValueString(),
		"installed_version": out.InstalledVersion.ValueString(),
	})

	resp.Diagnostics.Append(resp.State.Set(ctx, &out)...)
}

// powershellModulePinNote renders the pinned-version suffix used in
// not_found diagnostics, or "" when no version filter is set.
func powershellModulePinNote(versionFilter string) string {
	if versionFilter == "" {
		return ""
	}
	return fmt.Sprintf(" at pinned version %q", versionFilter)
}
