// Package provider: windows_ad_organizational_unit data source implementation.
//
// Reads an existing Active Directory organizational unit by
// distinguished name or objectGUID, exposing its attributes without
// managing the object. Reuses the twin resource's
// winclient.ADOrganizationalUnitClient (reuses_resource_client: true).
//
// Spec alignment: windows_ad_organizational_unit data source spec
// (issue #532, foundation #531, ADR-0015), twin of
// windows_ad_organizational_unit.
package provider

import (
	"context"
	"fmt"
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
	_ datasource.DataSource                     = (*windowsADOrganizationalUnitDataSource)(nil)
	_ datasource.DataSourceWithConfigure        = (*windowsADOrganizationalUnitDataSource)(nil)
	_ datasource.DataSourceWithConfigValidators = (*windowsADOrganizationalUnitDataSource)(nil)
)

// NewWindowsADOrganizationalUnitDataSource is the constructor registered in provider.go.
func NewWindowsADOrganizationalUnitDataSource() datasource.DataSource {
	return &windowsADOrganizationalUnitDataSource{}
}

// windowsADOrganizationalUnitDataSource is the TPF data source type
// for windows_ad_organizational_unit.
type windowsADOrganizationalUnitDataSource struct {
	client winclient.ADOrganizationalUnitClient
}

// adOrganizationalUnitDSDefaultTimeout bounds the data source Read
// when the configuration omits the `timeouts` block, matching the
// sibling resource default so a stalled session surfaces a timeout
// diagnostic instead of blocking plan forever (windows_ad_user twin
// precedent).
const adOrganizationalUnitDSDefaultTimeout = 10 * time.Minute

// windowsADOrganizationalUnitDataSourceModel is the Terraform
// state/config model for the windows_ad_organizational_unit data
// source.
type windowsADOrganizationalUnitDataSourceModel struct {
	ID                              types.String     `tfsdk:"id"`
	DistinguishedName               types.String     `tfsdk:"distinguished_name"`
	ObjectGUID                      types.String     `tfsdk:"object_guid"`
	Name                            types.String     `tfsdk:"name"`
	Path                            types.String     `tfsdk:"path"`
	Description                     types.String     `tfsdk:"description"`
	DisplayName                     types.String     `tfsdk:"display_name"`
	ManagedBy                       types.String     `tfsdk:"managed_by"`
	StreetAddress                   types.String     `tfsdk:"street_address"`
	City                            types.String     `tfsdk:"city"`
	State                           types.String     `tfsdk:"state"`
	PostalCode                      types.String     `tfsdk:"postal_code"`
	Country                         types.String     `tfsdk:"country"`
	ProtectedFromAccidentalDeletion types.Bool       `tfsdk:"protected_from_accidental_deletion"`
	Timeouts                        dstimeouts.Value `tfsdk:"timeouts"`
}

// Metadata sets the data source type name ("windows_ad_organizational_unit").
func (d *windowsADOrganizationalUnitDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_ad_organizational_unit"
}

// Schema returns the TPF schema for the windows_ad_organizational_unit data source.
func (d *windowsADOrganizationalUnitDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = datasourceschema.Schema{
		MarkdownDescription: "Reads an existing Active Directory organizational unit by distinguished " +
			"name or objectGUID, exposing its attributes without managing the object. " +
			"Exactly one of `distinguished_name`, `object_guid` must be set.",

		Attributes: map[string]datasourceschema.Attribute{
			// ---- Lookup keys (ExactlyOneOf) ----
			"distinguished_name": datasourceschema.StringAttribute{
				Optional: true,
				Computed: true,
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
					stringvalidator.RegexMatches(
						adUserManagerDNRegex,
						"when used as lookup key, must be a distinguished name (e.g. \"OU=Sales,DC=example,DC=com\")",
					),
				},
				Description: "Distinguished name of the organizational unit object, as returned by AD in canonical escaped form (e.g. \\#Hash) irrespective of the lookup spelling used (distinguished_name or object_guid; escaped or unescaped DN). Lookup key: exactly one of distinguished_name, object_guid must be set.",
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
				Description: "ObjectGUID of the organizational unit object (unbraced lowercase GUID string; a braced GUID input is normalised). Lookup key: exactly one of distinguished_name, object_guid must be set. Equal to id after read.",
			},
			// ---- Identity (computed) ----
			"id": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Data source ID: the objectGUID as an unbraced lowercase GUID string, synthesized as id = \"<objectGUID>\". Stable across rename/move.",
			},
			"name": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "OU name (-Name, the RDN value) as returned by AD.",
			},
			"path": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Distinguished name of the containing container/OU, derived as the parent DN of distinguished_name (first RDN stripped, escaped commas respected). As returned by AD in canonical escaped form (e.g. \\#B) irrespective of the lookup spelling used (distinguished_name or object_guid; escaped or unescaped DN). The resource twin preserves the configured spelling for path in state, so textual resource==data equality can fail when the configuration uses an unescaped DN spelling; compare canonically or configure the escaped form.",
			},
			"description": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Free-text description (-Description); empty string when unset in AD.",
			},
			"display_name": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Display name (-DisplayName); empty string when unset in AD.",
			},
			"managed_by": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Distinguished name of the managing user or group (-ManagedBy); empty string when unset in AD. As returned by AD in canonical escaped form (e.g. \\#Hash) irrespective of the lookup spelling used (distinguished_name or object_guid; escaped or unescaped DN). The resource twin preserves the configured spelling for managed_by in state, so textual resource==data equality can fail when the configuration uses an unescaped DN spelling; compare canonically or configure the escaped form.",
			},
			"street_address": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Street address (-StreetAddress, LDAP \"street\"); empty string when unset in AD.",
			},
			"city": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "City (-City); empty string when unset in AD.",
			},
			"state": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "State/province (-State); empty string when unset in AD.",
			},
			"postal_code": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Postal code (-PostalCode); empty string when unset in AD.",
			},
			"country": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Country code (-Country); empty string when unset in AD.",
			},
			"protected_from_accidental_deletion": datasourceschema.BoolAttribute{
				Computed:    true,
				Description: "True when the OU is protected from accidental deletion (-ProtectedFromAccidentalDeletion).",
			},
			// Read timeout (terraform-plugin-framework-timeouts): bounds the
			// remote lookup so a stalled session surfaces a timeout
			// diagnostic instead of blocking plan forever.
			// Absent configuration falls back to
			// adOrganizationalUnitDSDefaultTimeout.
			"timeouts": dsTimeoutsAttribute(ctx),
		},
	}
}

// ConfigValidators enforces ExactlyOneOf(distinguished_name, object_guid).
func (d *windowsADOrganizationalUnitDataSource) ConfigValidators(_ context.Context) []datasource.ConfigValidator {
	return []datasource.ConfigValidator{
		datasourcevalidator.ExactlyOneOf(
			path.MatchRoot("distinguished_name"),
			path.MatchRoot("object_guid"),
		),
	}
}

// Configure extracts the shared *winclient.Client from provider data and
// constructs the twin resource's ADOrganizationalUnitClient.
func (d *windowsADOrganizationalUnitDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	d.client = winclient.NewWindowsADOrganizationalUnitClient(c)
}

// Read fetches the Active Directory OU state from the remote Windows
// host, looking the OU up by exactly one of distinguished_name or
// object_guid (enforced by ConfigValidators; the precedence below
// mirrors the windows_ad_user twin for callers that bypass
// planning). The chosen value is passed as a single -Identity
// argument to the twin resource's winclient Read: a DN (including
// escaped commas) resolves as a distinguished name, and an
// object_guid has its braces stripped (and is lowercased) before
// lookup. A missing OU is an error diagnostic naming the lookup
// key — a data source never removes itself from state silently.
func (d *windowsADOrganizationalUnitDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config windowsADOrganizationalUnitDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := config.Timeouts.Read(ctx, adOrganizationalUnitDSDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	keyName, identity := adOrganizationalUnitDSLookupIdentity(config)
	if identity == "" {
		resp.Diagnostics.AddError(
			"No lookup key configured",
			"Exactly one of distinguished_name or object_guid must be set to read a windows_ad_organizational_unit data source.",
		)
		return
	}

	tflog.Debug(ctx, "windows_ad_organizational_unit data source Read start", map[string]interface{}{
		"lookup_key": keyName,
		"identity":   identity,
	})

	st, err := d.client.Read(ctx, identity)
	if err != nil && !winclient.IsADOrganizationalUnitError(err, winclient.ADOrganizationalUnitErrorNotFound) {
		addADOrganizationalUnitDiag(&resp.Diagnostics, operationFailedTitle("Read", "windows_ad_organizational_unit"), err)
		return
	}
	if err != nil || st == nil {
		// The twin client's Read surfaces a missing OU either as
		// a typed not_found error or as (nil, nil); both mean
		// "no such OU" here, never a silent removal.
		resp.Diagnostics.AddError(
			fmt.Sprintf("Data source not found: windows_ad_organizational_unit %s %q", keyName, identity),
			fmt.Sprintf("No Active Directory organizational unit found with %s %q.", keyName, identity),
		)
		return
	}

	state := adOrganizationalUnitDSModelFromState(st)
	state.Timeouts = config.Timeouts

	tflog.Debug(ctx, "windows_ad_organizational_unit data source Read end", map[string]interface{}{
		"id": state.ID.ValueString(),
	})

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// adOrganizationalUnitDSLookupIdentity selects the single configured
// lookup key and returns its attribute name together with the
// -Identity value to look up. Empty strings count as unset.
// Precedence is distinguished_name, then object_guid — ExactlyOneOf
// normally guarantees precisely one is set.
func adOrganizationalUnitDSLookupIdentity(config windowsADOrganizationalUnitDataSourceModel) (keyName, identity string) {
	if !config.DistinguishedName.IsNull() && !config.DistinguishedName.IsUnknown() {
		if v := config.DistinguishedName.ValueString(); v != "" {
			return "distinguished_name", v
		}
	}
	if !config.ObjectGUID.IsNull() && !config.ObjectGUID.IsUnknown() {
		if v := config.ObjectGUID.ValueString(); v != "" {
			return "object_guid", normalizeADUserDSObjectGUID(v)
		}
	}
	return "", ""
}

// adOrganizationalUnitDSModelFromState converts observed winclient
// state into the data source model: plain strings keep "" when AD
// holds no value, and both id and object_guid carry the object's
// unbraced lowercase GUID. Timeouts is left unset here; the caller
// preserves the configured value.
func adOrganizationalUnitDSModelFromState(st *winclient.ADOrganizationalUnitState) windowsADOrganizationalUnitDataSourceModel {
	return windowsADOrganizationalUnitDataSourceModel{
		ID:                              types.StringValue(st.ID),
		DistinguishedName:               types.StringValue(st.DistinguishedName),
		ObjectGUID:                      types.StringValue(st.ID),
		Name:                            types.StringValue(st.Name),
		Path:                            types.StringValue(st.Path),
		Description:                     types.StringValue(st.Description),
		DisplayName:                     types.StringValue(st.DisplayName),
		ManagedBy:                       types.StringValue(st.ManagedBy),
		StreetAddress:                   types.StringValue(st.StreetAddress),
		City:                            types.StringValue(st.City),
		State:                           types.StringValue(st.State),
		PostalCode:                      types.StringValue(st.PostalCode),
		Country:                         types.StringValue(st.Country),
		ProtectedFromAccidentalDeletion: types.BoolValue(st.Protected),
	}
}
