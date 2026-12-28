// Package provider: windows_feature data source implementation.
//
// Reads the observed state of a Windows Server role or feature without
// managing its lifecycle. All write-only input attributes of the resource
// (include_sub_features, include_management_tools, source, restart) are
// absent from this data source.
package provider

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	dstimeouts "github.com/hashicorp/terraform-plugin-framework-timeouts/datasource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ datasource.DataSource              = (*windowsFeatureDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*windowsFeatureDataSource)(nil)
)

// NewWindowsFeatureDataSource is the constructor registered in provider.go.
func NewWindowsFeatureDataSource() datasource.DataSource {
	return &windowsFeatureDataSource{}
}

// windowsFeatureDataSource is the TPF data source type for windows_feature.
type windowsFeatureDataSource struct {
	feat winclient.WindowsFeatureClient
}

// featureDSDefaultTimeout bounds the data source Read when the configuration
// omits the `timeouts` block, matching the sibling resource default so a
// stalled session surfaces a timeout diagnostic instead of blocking plan
// forever (issue #197).
const featureDSDefaultTimeout = 30 * time.Minute

// windowsFeatureDataSourceModel is the Terraform state model for the
// windows_feature data source.
type windowsFeatureDataSourceModel struct {
	ID             types.String `tfsdk:"id"`
	Name           types.String `tfsdk:"name"`
	DisplayName    types.String `tfsdk:"display_name"`
	Description    types.String `tfsdk:"description"`
	Installed      types.Bool   `tfsdk:"installed"`
	RestartPending types.Bool   `tfsdk:"restart_pending"`
	InstallState   types.String `tfsdk:"install_state"`
	// ObservedSubfeatures mirrors the resource's computed
	// observed_subfeatures (#687): the shared winclient Read returns
	// the recursive tree both ways. The resource-only
	// `management_tools` verified set is deliberately NOT mirrored:
	// it is install-time identity state persisted by the resource,
	// and a data-source Read never runs the identity probe, so
	// exposing it here would always be an empty/misleading value.
	ObservedSubfeatures types.List       `tfsdk:"observed_subfeatures"`
	Timeouts            dstimeouts.Value `tfsdk:"timeouts"`
}

// Metadata sets the data source type name ("windows_feature").
func (d *windowsFeatureDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_feature"
}

// Schema returns the TPF schema for the windows_feature data source.
func (d *windowsFeatureDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Reads the observed state of a Windows Server role or feature without " +
			"managing its lifecycle. Backed by `Get-WindowsFeature` (ServerManager module).\n\n" +
			"`Read` also walks the recursive `SubFeatures` tree and reports it as " +
			"`observed_subfeatures` (`<name>=<install_state>` entries sorted by name, #687), " +
			"mirroring the resource's drift-observation attribute. The resource's persisted " +
			"verified `management_tools` identity set is install-time state and is not " +
			"exposed here.\n\n" +
			"Returns an error when the named feature does not exist on the target host.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Data source identifier; equal to the feature short name.",
			},
			"name": schema.StringAttribute{
				Required: true,
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
				Description:         "Technical name of the Windows feature to look up (e.g. Web-Server, DNS, RSAT-AD-PowerShell).",
				MarkdownDescription: "Technical name of the Windows feature to look up (e.g. `Web-Server`, `DNS`, `RSAT-AD-PowerShell`).",
			},
			"display_name": schema.StringAttribute{
				Computed:    true,
				Description: "Human-readable display name reported by Get-WindowsFeature.",
			},
			"description": schema.StringAttribute{
				Computed:    true,
				Description: "Description string returned by Get-WindowsFeature.",
			},
			"installed": schema.BoolAttribute{
				Computed:    true,
				Description: "True when InstallState=Installed.",
			},
			"restart_pending": schema.BoolAttribute{
				Computed:    true,
				Description: "True if the OS reports a pending reboot flag related to this feature.",
			},
			"install_state": schema.StringAttribute{
				Computed:    true,
				Description: "Current install state: Installed, Available, or Removed.",
			},
			"observed_subfeatures": schema.ListAttribute{
				ElementType: types.StringType,
				Computed:    true,
				Description: "Observed recursive sub-feature states as `<name>=<install_state>` entries sorted by " +
					"name (case-insensitive), from walking the SubFeatures tree (#687). Empty when the feature " +
					"has no sub-features. Mirrors the resource attribute of the same name.",
			},
			// Read timeout (terraform-plugin-framework-timeouts): bounds the
			// remote lookup so a stalled session surfaces a timeout
			// diagnostic instead of blocking plan forever (issue #197).
			// Absent configuration falls back to featureDSDefaultTimeout.
			"timeouts": dsTimeoutsAttribute(ctx),
		},
	}
}

// Configure extracts the shared *winclient.Client from provider data.
func (d *windowsFeatureDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	d.feat = winclient.NewFeatureClient(c)
}

// Read fetches the feature state from the remote Windows host.
func (d *windowsFeatureDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config windowsFeatureDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := config.Timeouts.Read(ctx, featureDSDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	name := config.Name.ValueString()
	tflog.Debug(ctx, "windows_feature data source Read start", map[string]interface{}{"name": name})

	info, err := d.feat.Read(ctx, name)
	if err != nil {
		var fe *winclient.FeatureError
		if errors.As(err, &fe) && fe.Kind == winclient.FeatureErrorNotFound {
			resp.Diagnostics.AddError(
				fmt.Sprintf("Data source not found: windows_feature %q", name),
				fmt.Sprintf("No Windows feature named %q was found on the target host. "+
					"Verify the name with Get-WindowsFeature on the target.", name),
			)
			return
		}
		addFeatureDiag(&resp.Diagnostics, fmt.Sprintf("Read windows_feature %q failed", name), err)
		return
	}
	if info == nil {
		resp.Diagnostics.AddError(
			fmt.Sprintf("Data source not found: windows_feature %q", name),
			fmt.Sprintf("No Windows feature named %q was found on the target host.", name),
		)
		return
	}

	observedEntries := make([]string, 0, len(info.SubFeatures))
	sortedSubs := append([]winclient.FeatureSubfeatureState(nil), info.SubFeatures...)
	sort.Slice(sortedSubs, func(i, j int) bool {
		li, lj := strings.ToLower(sortedSubs[i].Name), strings.ToLower(sortedSubs[j].Name)
		if li != lj {
			return li < lj
		}
		return sortedSubs[i].Name < sortedSubs[j].Name
	})
	for _, sf := range sortedSubs {
		if sf.Name == "" {
			continue
		}
		observedEntries = append(observedEntries, sf.Name+"="+sf.InstallState)
	}

	state := windowsFeatureDataSourceModel{
		ID:                  types.StringValue(info.Name),
		Name:                types.StringValue(info.Name),
		DisplayName:         types.StringValue(info.DisplayName),
		Description:         types.StringValue(info.Description),
		Installed:           types.BoolValue(info.Installed),
		RestartPending:      types.BoolValue(info.RestartPending),
		InstallState:        types.StringValue(info.InstallState),
		ObservedSubfeatures: featureStringListValue(observedEntries),
		Timeouts:            config.Timeouts,
	}

	tflog.Debug(ctx, "windows_feature data source Read end", map[string]interface{}{
		"name":          state.Name.ValueString(),
		"install_state": state.InstallState.ValueString(),
	})

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}
