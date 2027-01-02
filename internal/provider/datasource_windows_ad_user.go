// Package provider: windows_ad_user data source implementation.
//
// Reads an existing Active Directory user by sAMAccountName,
// distinguished name or objectGUID, exposing its non-secret
// attributes without managing the object. Reuses the twin
// resource's winclient.ADUserClient (reuses_resource_client: true).
//
// Spec alignment: windows_ad_user data source spec (issue #534,
// foundation #531, ADR-0015), twin of windows_ad_user.
package provider

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	dstimeouts "github.com/hashicorp/terraform-plugin-framework-timeouts/datasource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/datasourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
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
	_ datasource.DataSource                     = (*windowsADUserDataSource)(nil)
	_ datasource.DataSourceWithConfigure        = (*windowsADUserDataSource)(nil)
	_ datasource.DataSourceWithConfigValidators = (*windowsADUserDataSource)(nil)
)

// NewWindowsADUserDataSource is the constructor registered in provider.go.
func NewWindowsADUserDataSource() datasource.DataSource {
	return &windowsADUserDataSource{}
}

// windowsADUserDataSource is the TPF data source type for windows_ad_user.
type windowsADUserDataSource struct {
	client winclient.ADUserClient
}

// adUserDSDefaultTimeout bounds the data source Read when the configuration
// omits the `timeouts` block, matching the sibling resource default so a
// stalled session surfaces a timeout diagnostic instead of blocking plan
// forever (windows_local_user twin precedent).
const adUserDSDefaultTimeout = 10 * time.Minute

// adUserObjectGUIDRegex recognises a braced or unbraced GUID-shaped
// object_guid lookup key.
var adUserObjectGUIDRegex = regexp.MustCompile(`^(\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$`)

// windowsADUserDataSourceModel is the Terraform state/config model for
// the windows_ad_user data source.
type windowsADUserDataSourceModel struct {
	ID                     types.String     `tfsdk:"id"`
	SamAccountName         types.String     `tfsdk:"sam_account_name"`
	DistinguishedName      types.String     `tfsdk:"distinguished_name"`
	ObjectGUID             types.String     `tfsdk:"object_guid"`
	Name                   types.String     `tfsdk:"name"`
	UserPrincipalName      types.String     `tfsdk:"user_principal_name"`
	Path                   types.String     `tfsdk:"path"`
	GivenName              types.String     `tfsdk:"given_name"`
	Surname                types.String     `tfsdk:"surname"`
	Initials               types.String     `tfsdk:"initials"`
	OtherName              types.String     `tfsdk:"other_name"`
	DisplayName            types.String     `tfsdk:"display_name"`
	Description            types.String     `tfsdk:"description"`
	Enabled                types.Bool       `tfsdk:"enabled"`
	AccountExpirationDate  types.String     `tfsdk:"account_expiration_date"`
	ChangePasswordAtLogon  types.Bool       `tfsdk:"change_password_at_logon"`
	CannotChangePassword   types.Bool       `tfsdk:"cannot_change_password"`
	PasswordNeverExpires   types.Bool       `tfsdk:"password_never_expires"`
	PasswordNotRequired    types.Bool       `tfsdk:"password_not_required"`
	SmartcardLogonRequired types.Bool       `tfsdk:"smartcard_logon_required"`
	AccountNotDelegated    types.Bool       `tfsdk:"account_not_delegated"`
	Title                  types.String     `tfsdk:"title"`
	Department             types.String     `tfsdk:"department"`
	Division               types.String     `tfsdk:"division"`
	Company                types.String     `tfsdk:"company"`
	Organization           types.String     `tfsdk:"organization"`
	Office                 types.String     `tfsdk:"office"`
	EmployeeID             types.String     `tfsdk:"employee_id"`
	EmployeeNumber         types.String     `tfsdk:"employee_number"`
	Manager                types.String     `tfsdk:"manager"`
	EmailAddress           types.String     `tfsdk:"email_address"`
	OfficePhone            types.String     `tfsdk:"office_phone"`
	MobilePhone            types.String     `tfsdk:"mobile_phone"`
	HomePhone              types.String     `tfsdk:"home_phone"`
	Fax                    types.String     `tfsdk:"fax"`
	HomePage               types.String     `tfsdk:"home_page"`
	StreetAddress          types.String     `tfsdk:"street_address"`
	POBox                  types.String     `tfsdk:"po_box"`
	City                   types.String     `tfsdk:"city"`
	State                  types.String     `tfsdk:"state"`
	PostalCode             types.String     `tfsdk:"postal_code"`
	Country                types.String     `tfsdk:"country"`
	HomeDirectory          types.String     `tfsdk:"home_directory"`
	HomeDrive              types.String     `tfsdk:"home_drive"`
	ProfilePath            types.String     `tfsdk:"profile_path"`
	ScriptPath             types.String     `tfsdk:"script_path"`
	LogonWorkstations      types.List       `tfsdk:"logon_workstations"`
	SID                    types.String     `tfsdk:"sid"`
	Timeouts               dstimeouts.Value `tfsdk:"timeouts"`
}

// Metadata sets the data source type name ("windows_ad_user").
func (d *windowsADUserDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_ad_user"
}

// Schema returns the TPF schema for the windows_ad_user data source.
func (d *windowsADUserDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = datasourceschema.Schema{
		MarkdownDescription: "Reads an existing Active Directory user by sAMAccountName, distinguished " +
			"name or objectGUID, exposing its non-secret attributes without managing the object. " +
			"Exactly one of `sam_account_name`, `distinguished_name`, `object_guid` must be set.",

		Attributes: map[string]datasourceschema.Attribute{
			// ---- Lookup keys (ExactlyOneOf) ----
			"sam_account_name": datasourceschema.StringAttribute{
				Optional: true,
				Computed: true,
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 20),
					adUserNameValidator{},
				},
				Description: "Pre-Windows-2000 logon name (-SamAccountName). Lookup key: exactly one of sam_account_name, distinguished_name, object_guid must be set.",
			},
			"distinguished_name": datasourceschema.StringAttribute{
				Optional: true,
				Computed: true,
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
					stringvalidator.RegexMatches(
						adUserManagerDNRegex,
						"when used as lookup key, must be a distinguished name (e.g. \"CN=Jane Doe,OU=People,DC=example,DC=com\")",
					),
				},
				Description: "Distinguished name of the user object, as returned by AD in canonical escaped form (e.g. \\#Hash) irrespective of the lookup spelling used (sam_account_name, distinguished_name or object_guid; escaped or unescaped DN). Lookup key: exactly one of sam_account_name, distinguished_name, object_guid must be set.",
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
				Description: "ObjectGUID of the user object (unbraced lowercase GUID string; a braced GUID input is normalised). Lookup key: exactly one of sam_account_name, distinguished_name, object_guid must be set. Equal to id after read.",
			},
			// ---- Identity (computed) ----
			"id": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Data source ID: the objectGUID as an unbraced lowercase GUID string, synthesized as id = \"<objectGUID>\". Stable across rename/move.",
			},
			"name": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "CN of the user (-Name) as returned by AD.",
			},
			"user_principal_name": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "User principal name (-UserPrincipalName) as returned by AD.",
			},
			"path": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Distinguished name of the containing container/OU, derived as the parent DN of distinguished_name (first RDN stripped, escaped commas respected). As returned by AD in canonical escaped form (e.g. \\#B) irrespective of the lookup spelling used (sam_account_name, distinguished_name or object_guid; escaped or unescaped DN). The resource twin preserves the configured spelling for path in state, so textual resource==data equality can fail when the configuration uses an unescaped DN spelling; compare canonically or configure the escaped form.",
			},
			"given_name": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "First name (-GivenName); empty string when unset in AD.",
			},
			"surname": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Last name (-Surname); empty string when unset in AD.",
			},
			"initials": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Middle initials (-Initials); empty string when unset in AD.",
			},
			"other_name": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Middle/other name (-OtherName); empty string when unset in AD.",
			},
			"display_name": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Display name (-DisplayName) as returned by AD.",
			},
			"description": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Free-text description (-Description); empty string when unset in AD.",
			},
			// ---- Account (computed) ----
			"enabled": datasourceschema.BoolAttribute{
				Computed:    true,
				Description: "Whether the account is enabled (-Enabled).",
			},
			"account_expiration_date": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Account expiry (-AccountExpirationDate) in canonical RFC3339 UTC second-precision Z form; null when the account never expires.",
			},
			"change_password_at_logon": datasourceschema.BoolAttribute{
				Computed:    true,
				Description: "True when the user must change password at next logon, derived from pwdLastSet == 0 (PasswordLastSet null or 1601 sentinel).",
			},
			"cannot_change_password": datasourceschema.BoolAttribute{
				Computed:    true,
				Description: "True when the user may not change their own password (-CannotChangePassword).",
			},
			"password_never_expires": datasourceschema.BoolAttribute{
				Computed:    true,
				Description: "True when the password never expires (-PasswordNeverExpires).",
			},
			"password_not_required": datasourceschema.BoolAttribute{
				Computed:    true,
				Description: "True when the account may have no password (-PasswordNotRequired).",
			},
			"smartcard_logon_required": datasourceschema.BoolAttribute{
				Computed:    true,
				Description: "True when smart-card logon is required (-SmartcardLogonRequired).",
			},
			"account_not_delegated": datasourceschema.BoolAttribute{
				Computed:    true,
				Description: "True when the account is marked not-trusted-for-delegation (-AccountNotDelegated).",
			},
			// ---- Organization (computed) ----
			"title": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Job title (-Title); empty string when unset in AD.",
			},
			"department": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Department (-Department); empty string when unset in AD.",
			},
			"division": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Division (-Division); empty string when unset in AD.",
			},
			"company": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Company (-Company); empty string when unset in AD.",
			},
			"organization": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Organization (-Organization); empty string when unset in AD.",
			},
			"office": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Office location (-Office); empty string when unset in AD.",
			},
			"employee_id": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Employee ID (-EmployeeID); empty string when unset in AD.",
			},
			"employee_number": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Employee number (-EmployeeNumber); empty string when unset in AD.",
			},
			"manager": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Distinguished name of the manager user (-Manager); empty string when unset in AD. As returned by AD in canonical escaped form (e.g. \\#Hash) irrespective of the lookup spelling used (sam_account_name, distinguished_name or object_guid; escaped or unescaped DN). The resource twin preserves the configured spelling for manager in state, so textual resource==data equality can fail when the configuration uses an unescaped DN spelling; compare canonically or configure the escaped form.",
			},
			// ---- Contact (computed) ----
			"email_address": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Email address (-EmailAddress); empty string when unset in AD.",
			},
			"office_phone": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Office phone (-OfficePhone); empty string when unset in AD.",
			},
			"mobile_phone": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Mobile phone (-MobilePhone); empty string when unset in AD.",
			},
			"home_phone": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Home phone (-HomePhone); empty string when unset in AD.",
			},
			"fax": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Fax number (-Fax); empty string when unset in AD.",
			},
			"home_page": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Home page URL (-HomePage); empty string when unset in AD.",
			},
			// ---- Address (computed) ----
			"street_address": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Street address (-StreetAddress); empty string when unset in AD.",
			},
			"po_box": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "PO box (-POBox); empty string when unset in AD.",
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
			// ---- Profile (computed) ----
			"home_directory": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Home directory UNC path (-HomeDirectory); empty string when unset in AD.",
			},
			"home_drive": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Home drive letter (-HomeDrive); empty string when unset in AD.",
			},
			"profile_path": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Profile path (-ProfilePath); empty string when unset in AD.",
			},
			"script_path": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Logon script path (-ScriptPath); empty string when unset in AD.",
			},
			"logon_workstations": datasourceschema.ListAttribute{
				Computed:    true,
				ElementType: types.StringType,
				Description: "Computer names this user may log on from (-LogonWorkstations); null when unrestricted in AD (never an empty list in state).",
			},
			"sid": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Security identifier (S-1-5-21-...) of the user object as returned by AD.",
			},
			// Read timeout (terraform-plugin-framework-timeouts): bounds the
			// remote lookup so a stalled session surfaces a timeout
			// diagnostic instead of blocking plan forever.
			// Absent configuration falls back to adUserDSDefaultTimeout.
			"timeouts": dsTimeoutsAttribute(ctx),
		},
	}
}

// ConfigValidators enforces ExactlyOneOf(sam_account_name, distinguished_name, object_guid).
func (d *windowsADUserDataSource) ConfigValidators(_ context.Context) []datasource.ConfigValidator {
	return []datasource.ConfigValidator{
		datasourcevalidator.ExactlyOneOf(
			path.MatchRoot("sam_account_name"),
			path.MatchRoot("distinguished_name"),
			path.MatchRoot("object_guid"),
		),
	}
}

// Configure extracts the shared *winclient.Client from provider data and
// constructs the twin resource's ADUserClient.
func (d *windowsADUserDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	d.client = winclient.NewWindowsADUserClient(c)
}

// Read fetches the Active Directory user state from the remote
// Windows host, looking the user up by exactly one of
// sam_account_name, distinguished_name or object_guid (enforced by
// ConfigValidators; the precedence below mirrors the
// windows_local_user twin for callers that bypass planning). The
// chosen value is passed as a single -Identity argument to the
// twin resource's winclient Read: a sAMAccountName resolves
// case-insensitively, a DN (including escaped commas) resolves as
// a distinguished name, and an object_guid has its braces stripped
// (and is lowercased) before lookup. A missing user is an error
// diagnostic naming the lookup key — a data source never removes
// itself from state silently.
func (d *windowsADUserDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config windowsADUserDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := config.Timeouts.Read(ctx, adUserDSDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	keyName, identity := adUserDSLookupIdentity(config)
	if identity == "" {
		resp.Diagnostics.AddError(
			"No lookup key configured",
			"Exactly one of sam_account_name, distinguished_name or object_guid must be set to read a windows_ad_user data source.",
		)
		return
	}

	tflog.Debug(ctx, "windows_ad_user data source Read start", map[string]interface{}{
		"lookup_key": keyName,
		"identity":   identity,
	})

	st, err := d.client.Read(ctx, identity)
	if err != nil && !winclient.IsADUserError(err, winclient.ADUserErrorNotFound) {
		addADUserDiag(&resp.Diagnostics, operationFailedTitle("Read", "windows_ad_user"), err)
		return
	}
	if err != nil || st == nil {
		// The twin client's Read surfaces a missing user either
		// as a typed not_found error or as (nil, nil); both mean
		// "no such user" here, never a silent removal.
		resp.Diagnostics.AddError(
			fmt.Sprintf("Data source not found: windows_ad_user %s %q", keyName, identity),
			fmt.Sprintf("No Active Directory user found with %s %q.", keyName, identity),
		)
		return
	}

	state := adUserDSModelFromState(st)
	state.Timeouts = config.Timeouts

	tflog.Debug(ctx, "windows_ad_user data source Read end", map[string]interface{}{
		"id": state.ID.ValueString(),
	})

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// adUserDSLookupIdentity selects the single configured lookup key
// and returns its attribute name together with the -Identity value
// to look up. Empty strings count as unset. Precedence is
// sam_account_name, then distinguished_name, then object_guid —
// ExactlyOneOf normally guarantees precisely one is set.
func adUserDSLookupIdentity(config windowsADUserDataSourceModel) (keyName, identity string) {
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
			return "object_guid", normalizeADUserDSObjectGUID(v)
		}
	}
	return "", ""
}

// normalizeADUserDSObjectGUID strips optional surrounding braces
// and lowercases an object_guid lookup key, matching the unbraced
// lowercase form the winclient state ID uses. The winclient lookup
// applies the same normalisation, so this is belt-and-braces for
// the identity handed to (and reported by) the lookup.
func normalizeADUserDSObjectGUID(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "{")
	s = strings.TrimSuffix(s, "}")
	return strings.ToLower(strings.TrimSpace(s))
}

// adUserDSModelFromState converts observed winclient state into
// the data source model, applying the same normalisation as the
// resource read (adUserModelFromState): plain strings keep ""
// when AD holds no value, account_expiration_date maps "" to
// null (never expires), logon_workstations maps nil to a null
// list (unrestricted), and both id and object_guid carry the
// object's unbraced lowercase GUID. Timeouts is left unset here;
// the caller preserves the configured value.
func adUserDSModelFromState(st *winclient.ADUserState) windowsADUserDataSourceModel {
	m := windowsADUserDataSourceModel{
		ID:                     types.StringValue(st.ID),
		SamAccountName:         types.StringValue(st.SamAccountName),
		DistinguishedName:      types.StringValue(st.DistinguishedName),
		ObjectGUID:             types.StringValue(st.ID),
		Name:                   types.StringValue(st.Name),
		UserPrincipalName:      types.StringValue(st.UserPrincipalName),
		Path:                   types.StringValue(st.Path),
		GivenName:              types.StringValue(st.GivenName),
		Surname:                types.StringValue(st.Surname),
		Initials:               types.StringValue(st.Initials),
		OtherName:              types.StringValue(st.OtherName),
		DisplayName:            types.StringValue(st.DisplayName),
		Description:            types.StringValue(st.Description),
		Enabled:                types.BoolValue(st.Enabled),
		ChangePasswordAtLogon:  types.BoolValue(st.ChangePasswordAtLogon),
		CannotChangePassword:   types.BoolValue(st.CannotChangePassword),
		PasswordNeverExpires:   types.BoolValue(st.PasswordNeverExpires),
		PasswordNotRequired:    types.BoolValue(st.PasswordNotRequired),
		SmartcardLogonRequired: types.BoolValue(st.SmartcardLogonRequired),
		AccountNotDelegated:    types.BoolValue(st.AccountNotDelegated),
		Title:                  types.StringValue(st.Title),
		Department:             types.StringValue(st.Department),
		Division:               types.StringValue(st.Division),
		Company:                types.StringValue(st.Company),
		Organization:           types.StringValue(st.Organization),
		Office:                 types.StringValue(st.Office),
		EmployeeID:             types.StringValue(st.EmployeeID),
		EmployeeNumber:         types.StringValue(st.EmployeeNumber),
		Manager:                types.StringValue(st.Manager),
		EmailAddress:           types.StringValue(st.EmailAddress),
		OfficePhone:            types.StringValue(st.OfficePhone),
		MobilePhone:            types.StringValue(st.MobilePhone),
		HomePhone:              types.StringValue(st.HomePhone),
		Fax:                    types.StringValue(st.Fax),
		HomePage:               types.StringValue(st.HomePage),
		StreetAddress:          types.StringValue(st.StreetAddress),
		POBox:                  types.StringValue(st.POBox),
		City:                   types.StringValue(st.City),
		State:                  types.StringValue(st.State),
		PostalCode:             types.StringValue(st.PostalCode),
		Country:                types.StringValue(st.Country),
		HomeDirectory:          types.StringValue(st.HomeDirectory),
		HomeDrive:              types.StringValue(st.HomeDrive),
		ProfilePath:            types.StringValue(st.ProfilePath),
		ScriptPath:             types.StringValue(st.ScriptPath),
		SID:                    types.StringValue(st.SID),
	}

	if st.AccountExpirationDate != "" {
		m.AccountExpirationDate = types.StringValue(st.AccountExpirationDate)
	} else {
		m.AccountExpirationDate = types.StringNull()
	}

	if st.LogonWorkstations == nil {
		m.LogonWorkstations = types.ListNull(types.StringType)
	} else {
		elems := make([]attr.Value, 0, len(st.LogonWorkstations))
		for _, v := range st.LogonWorkstations {
			elems = append(elems, types.StringValue(v))
		}
		m.LogonWorkstations = types.ListValueMust(types.StringType, elems)
	}

	return m
}
