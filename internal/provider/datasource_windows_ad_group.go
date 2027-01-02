// Package provider: windows_ad_group data source implementation.
//
// Reads an existing Active Directory group by sAMAccountName,
// distinguished name or objectGUID, exposing its attributes without
// managing the object. Reuses the twin resource's
// winclient.ADGroupClient. Group membership is not exposed here
// (future #535).
//
// Spec alignment: windows_ad_group data source spec (issue #533,
// foundation #531, ADR-0015), twin of windows_ad_group.
package provider

import (
	"context"
	"fmt"
	"strings"
	"time"

	dstimeouts "github.com/hashicorp/terraform-plugin-framework-timeouts/datasource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/datasourcevalidator"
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
	_ datasource.DataSource                     = (*windowsADGroupDataSource)(nil)
	_ datasource.DataSourceWithConfigure        = (*windowsADGroupDataSource)(nil)
	_ datasource.DataSourceWithConfigValidators = (*windowsADGroupDataSource)(nil)
)

// NewWindowsADGroupDataSource is the constructor registered in provider.go.
func NewWindowsADGroupDataSource() datasource.DataSource {
	return &windowsADGroupDataSource{}
}

// windowsADGroupDataSource is the TPF data source type for windows_ad_group.
type windowsADGroupDataSource struct {
	client winclient.ADGroupClient
}

// adGroupDSDefaultTimeout bounds the data source Read when the configuration
// omits the `timeouts` block, matching the sibling resource default so a
// stalled session surfaces a timeout diagnostic instead of blocking plan
// forever (windows_ad_user twin precedent).
const adGroupDSDefaultTimeout = 10 * time.Minute

// windowsADGroupDataSourceModel is the Terraform state/config model for
// the windows_ad_group data source.
type windowsADGroupDataSourceModel struct {
	ID                types.String     `tfsdk:"id"`
	SamAccountName    types.String     `tfsdk:"sam_account_name"`
	DistinguishedName types.String     `tfsdk:"distinguished_name"`
	ObjectGUID        types.String     `tfsdk:"object_guid"`
	Name              types.String     `tfsdk:"name"`
	Scope             types.String     `tfsdk:"scope"`
	Category          types.String     `tfsdk:"category"`
	Path              types.String     `tfsdk:"path"`
	Description       types.String     `tfsdk:"description"`
	DisplayName       types.String     `tfsdk:"display_name"`
	HomePage          types.String     `tfsdk:"home_page"`
	ManagedBy         types.String     `tfsdk:"managed_by"`
	SID               types.String     `tfsdk:"sid"`
	Timeouts          dstimeouts.Value `tfsdk:"timeouts"`
}

// Metadata sets the data source type name ("windows_ad_group").
func (d *windowsADGroupDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_ad_group"
}

// Schema returns the TPF schema for the windows_ad_group data source.
func (d *windowsADGroupDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = datasourceschema.Schema{
		MarkdownDescription: "Reads an existing Active Directory group by sAMAccountName, distinguished " +
			"name or objectGUID, exposing its attributes without managing the object. " +
			"Exactly one of `sam_account_name`, `distinguished_name`, `object_guid` must be set. " +
			"Group membership is not exposed by this data source.",

		Attributes: map[string]datasourceschema.Attribute{
			// ---- Lookup keys (ExactlyOneOf) ----
			"sam_account_name": datasourceschema.StringAttribute{
				Optional: true,
				Computed: true,
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 20),
					adUserNameValidator{},
				},
				Description: "Pre-Windows-2000 name (-SamAccountName). Lookup key: exactly one of sam_account_name, distinguished_name, object_guid must be set.",
			},
			"distinguished_name": datasourceschema.StringAttribute{
				Optional: true,
				Computed: true,
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
					stringvalidator.RegexMatches(
						adUserManagerDNRegex,
						"when used as lookup key, must be a distinguished name (e.g. \"CN=Team,OU=Groups,DC=example,DC=com\")",
					),
				},
				Description: "Distinguished name of the group object, as returned by AD in canonical escaped form (e.g. \\#Hash) irrespective of the lookup spelling used (sam_account_name, distinguished_name or object_guid; escaped or unescaped DN). Lookup key: exactly one of sam_account_name, distinguished_name, object_guid must be set.",
			},
			"object_guid": datasourceschema.StringAttribute{
				Optional: true,
				Computed: true,
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
					stringvalidator.RegexMatches(
						adUserObjectGUIDRegex,
						"when used as lookup key, must be a GUID (braced or unbraced, e.g. \"d7a1c2e4-1234-4abc-9def-0123456789ab\")",
					),
				},
				Description: "ObjectGUID of the group object (unbraced lowercase GUID string; a braced GUID input is normalised). Lookup key: exactly one of sam_account_name, distinguished_name, object_guid must be set. Equal to id after read.",
			},
			// ---- Identity (computed) ----
			"id": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Data source ID: the objectGUID as an unbraced lowercase GUID string, synthesized as id = \"<objectGUID>\". Stable across rename/move.",
			},
			"name": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "CN of the group (-Name) as returned by AD.",
			},
			"scope": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Group scope (-GroupScope: DomainLocal, Global or Universal) as returned by AD.",
			},
			"category": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Group category (-GroupCategory: Security or Distribution) as returned by AD.",
			},
			"path": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Distinguished name of the containing container/OU, derived as the parent DN of distinguished_name (first RDN stripped, escaped commas respected). As returned by AD in canonical escaped form (e.g. \\#B) irrespective of the lookup spelling used (sam_account_name, distinguished_name or object_guid; escaped or unescaped DN). The resource twin preserves the configured spelling for path in state, so textual resource==data equality can fail when the configuration uses an unescaped DN spelling; compare canonically or configure the escaped form.",
			},
			"description": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Free-text description (-Description); empty string when unset in AD.",
			},
			"display_name": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Display name (-DisplayName) as returned by AD.",
			},
			"home_page": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Home page URL (-HomePage); empty string when unset in AD.",
			},
			"managed_by": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Distinguished name of the manager object (-ManagedBy); empty string when unset in AD. As returned by AD in canonical escaped DN form irrespective of the lookup spelling used (sam_account_name, distinguished_name or object_guid; escaped or unescaped DN). The resource twin preserves the configured spelling/form for managed_by in state, so textual resource==data equality can fail when the configuration uses an unescaped DN spelling or a GUID/SID/sAMAccountName form; compare canonically or configure the escaped DN form.",
			},
			"sid": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Security identifier (S-1-5-21-...) of the group object as returned by AD.",
			},
			// Read timeout (terraform-plugin-framework-timeouts): bounds the
			// remote lookup so a stalled session surfaces a timeout
			// diagnostic instead of blocking plan forever.
			// Absent configuration falls back to adGroupDSDefaultTimeout.
			"timeouts": dsTimeoutsAttribute(ctx),
		},
	}
}

// ConfigValidators enforces ExactlyOneOf(sam_account_name, distinguished_name, object_guid).
func (d *windowsADGroupDataSource) ConfigValidators(_ context.Context) []datasource.ConfigValidator {
	return []datasource.ConfigValidator{
		datasourcevalidator.ExactlyOneOf(
			path.MatchRoot("sam_account_name"),
			path.MatchRoot("distinguished_name"),
			path.MatchRoot("object_guid"),
		),
	}
}

// Configure extracts the shared *winclient.Client from provider data and
// constructs the twin resource's ADGroupClient.
func (d *windowsADGroupDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	d.client = winclient.NewWindowsADGroupClient(c)
}

// Read fetches the Active Directory group state from the remote
// Windows host, looking the group up by exactly one of
// sam_account_name, distinguished_name or object_guid (enforced by
// ConfigValidators; the precedence below mirrors the
// windows_ad_user twin for callers that bypass planning). The chosen
// value is passed as a single -Identity argument to the twin
// resource's winclient Read: a sAMAccountName resolves
// case-insensitively, a DN (including escaped commas) resolves as a
// distinguished name, and an object_guid has its braces stripped (and
// is lowercased) before lookup. A missing group is an error
// diagnostic naming the lookup key — a data source never removes
// itself from state silently.
func (d *windowsADGroupDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config windowsADGroupDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := config.Timeouts.Read(ctx, adGroupDSDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	keyName, identity := adGroupDSLookupIdentity(config)
	if identity == "" {
		resp.Diagnostics.AddError(
			"No lookup key configured",
			"Exactly one of sam_account_name, distinguished_name or object_guid must be set to read a windows_ad_group data source.",
		)
		return
	}

	tflog.Debug(ctx, "windows_ad_group data source Read start", map[string]interface{}{
		"lookup_key": keyName,
		"identity":   identity,
	})

	st, err := d.client.Read(ctx, identity)
	if err != nil && !winclient.IsADGroupError(err, winclient.ADGroupErrorNotFound) {
		addADGroupDiag(&resp.Diagnostics, operationFailedTitle("Read", "windows_ad_group"), err)
		return
	}
	if err != nil || st == nil {
		// The twin client's Read surfaces a missing group either as
		// a typed not_found error or as (nil, nil); both mean "no
		// such group" here, never a silent removal.
		resp.Diagnostics.AddError(
			fmt.Sprintf("Data source not found: windows_ad_group %s %q", keyName, identity),
			fmt.Sprintf("No Active Directory group found with %s %q.", keyName, identity),
		)
		return
	}

	state := adGroupDSModelFromState(st)
	state.Timeouts = config.Timeouts

	tflog.Debug(ctx, "windows_ad_group data source Read end", map[string]interface{}{
		"id": state.ID.ValueString(),
	})

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// adGroupDSLookupIdentity selects the single configured lookup key
// and returns its attribute name together with the -Identity value to
// look up. Empty strings count as unset. Precedence is
// sam_account_name, then distinguished_name, then object_guid —
// ExactlyOneOf normally guarantees precisely one is set.
func adGroupDSLookupIdentity(config windowsADGroupDataSourceModel) (keyName, identity string) {
	if !config.SamAccountName.IsNull() && !config.SamAccountName.IsUnknown() {
		if v := config.SamAccountName.ValueString(); v != "" {
			return "sam_account_name", v
		}
	}
	if !config.DistinguishedName.IsNull() && !config.DistinguishedName.IsUnknown() {
		if v := config.DistinguishedName.ValueString(); v != "" {
			return "distinguished_name", v
		}
	}
	if !config.ObjectGUID.IsNull() && !config.ObjectGUID.IsUnknown() {
		if v := config.ObjectGUID.ValueString(); v != "" {
			return "object_guid", normalizeADGroupDSObjectGUID(v)
		}
	}
	return "", ""
}

// normalizeADGroupDSObjectGUID strips optional surrounding braces
// and lowercases an object_guid lookup key, matching the unbraced
// lowercase form the winclient state ID uses. The winclient lookup
// applies the same normalisation, so this is belt-and-braces for the
// identity handed to (and reported by) the lookup.
func normalizeADGroupDSObjectGUID(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "{")
	s = strings.TrimSuffix(s, "}")
	return strings.ToLower(strings.TrimSpace(s))
}

// adGroupDSModelFromState converts observed winclient state into the
// data source model, applying the same normalisation as the resource
// read (adGroupModelFromState): plain strings keep "" when AD holds
// no value, and both id and object_guid carry the object's unbraced
// lowercase GUID. Timeouts is left unset here; the caller preserves
// the configured value.
func adGroupDSModelFromState(st *winclient.ADGroupState) windowsADGroupDataSourceModel {
	return windowsADGroupDataSourceModel{
		ID:                types.StringValue(st.ID),
		SamAccountName:    types.StringValue(st.SamAccountName),
		DistinguishedName: types.StringValue(st.DistinguishedName),
		ObjectGUID:        types.StringValue(st.ID),
		Name:              types.StringValue(st.Name),
		Scope:             types.StringValue(st.Scope),
		Category:          types.StringValue(st.Category),
		Path:              types.StringValue(st.Path),
		Description:       types.StringValue(st.Description),
		DisplayName:       types.StringValue(st.DisplayName),
		HomePage:          types.StringValue(st.HomePage),
		ManagedBy:         types.StringValue(st.ManagedBy),
		SID:               types.StringValue(st.SID),
	}
}
