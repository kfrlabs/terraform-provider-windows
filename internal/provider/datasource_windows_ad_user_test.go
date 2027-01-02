// Package provider — unit tests for windows_ad_user data source.
//
// These tests exercise the data source Metadata, Schema, ConfigValidators,
// Configure and Read handlers without SSH. The fakeADUserClient defined in
// resource_windows_ad_user_test.go (same package) is reused: the data source
// deliberately reuses the twin resource's winclient.ADUserClient, whose Read
// is already covered in internal/winclient/ad_user_client_impl_test.go, so
// no Create/Update/Delete tests exist here.
//
// Edge cases covered:
//
//	Metadata / Constructor / Schema — 49 attributes, lookup keys
//	                                    Optional+Computed, everything else
//	                                    Computed-only, no password_wo*
//	Read (happy, sam)               — lookup by sAMAccountName, full TF
//	                                    mapping incl. id/object_guid synthesis
//	Read (happy, DN)                — lookup by distinguished_name
//	Read (happy, GUID)              — braced/uppercase object_guid is
//	                                    normalised (unbraced lowercase)
//	Read (sentinels)                — "" expiry -> null, nil workstations
//	                                    -> null list; set values propagate
//	Read (not_found)                — typed not_found and (nil,nil) both
//	                                    become a not-found error diagnostic
//	                                    naming the lookup key (never silent)
//	Read (other errors)             — permission / server_unreachable /
//	                                    authentication / module_missing /
//	                                    unknown / plain errors surface their
//	                                    diagnostic, never as not-found
//	Read (guards)                   — no lookup key -> error, no remote call;
//	                                    timeouts.read bounds the Read context
//	                                    (default 10m + custom value)
package provider

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	datasourceschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	schemavalidator "github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// Schema-shaped helpers (built from the live data source schema type)
// ---------------------------------------------------------------------------

func dsADUserSchema(t *testing.T) datasourceschema.Schema {
	t.Helper()
	d := &windowsADUserDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Schema diags: %v", resp.Diagnostics)
	}
	if len(resp.Schema.Attributes) == 0 {
		t.Fatal("Schema() produced empty schema")
	}
	return resp.Schema
}

func dsADUserObjType(t *testing.T) tftypes.Object {
	t.Helper()
	typ := dsADUserSchema(t).Type().TerraformType(context.Background())
	objTyp, ok := typ.(tftypes.Object)
	if !ok {
		t.Fatalf("schema terraform type = %T, want tftypes.Object", typ)
	}
	return objTyp
}

// dsADUserObj builds a complete raw config object: every attribute null
// except any overrides.
func dsADUserObj(t *testing.T, overrides map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	objTyp := dsADUserObjType(t)
	vals := make(map[string]tftypes.Value, len(objTyp.AttributeTypes))
	for name, typ := range objTyp.AttributeTypes {
		vals[name] = tftypes.NewValue(typ, nil)
	}
	for k, v := range overrides {
		if _, ok := objTyp.AttributeTypes[k]; !ok {
			t.Fatalf("unknown attribute %q in overrides", k)
		}
		vals[k] = v
	}
	return tftypes.NewValue(objTyp, vals)
}

func dsADUserConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	return tfsdk.Config{Schema: dsADUserSchema(t), Raw: dsADUserObj(t, overrides)}
}

func dsADUserStr(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }

// dsADUserDoRead drives one Read against fake with the given config overrides.
func dsADUserDoRead(t *testing.T, fake winclient.ADUserClient, overrides map[string]tftypes.Value) *datasource.ReadResponse {
	t.Helper()
	ds := &windowsADUserDataSource{client: fake}
	cfg := dsADUserConfig(t, overrides)
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: dsADUserSchema(t)}}
	ds.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)
	return resp
}

func dsADUserStateModel(t *testing.T, resp *datasource.ReadResponse) windowsADUserDataSourceModel {
	t.Helper()
	var m windowsADUserDataSourceModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("Get state: %v", diags)
	}
	return m
}

func dsADUserJoinedDiags(resp *datasource.ReadResponse) string {
	return strings.Join(luDiagDetails(resp.Diagnostics), "\n")
}

// ---------------------------------------------------------------------------
// Metadata / constructor
// ---------------------------------------------------------------------------

func TestADUserDataSource_Metadata(t *testing.T) {
	d := &windowsADUserDataSource{}
	resp := &datasource.MetadataResponse{}
	d.Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_ad_user" {
		t.Errorf("TypeName = %q, want windows_ad_user", resp.TypeName)
	}
}

func TestADUserDataSource_Constructor_NotNil(t *testing.T) {
	ds := NewWindowsADUserDataSource()
	if ds == nil {
		t.Fatal("NewWindowsADUserDataSource() returned nil")
	}
	if _, ok := ds.(*windowsADUserDataSource); !ok {
		t.Fatalf("constructor returned %T, want *windowsADUserDataSource", ds)
	}
	var _ datasource.DataSource = (*windowsADUserDataSource)(nil)
	var _ datasource.DataSourceWithConfigure = (*windowsADUserDataSource)(nil)
	var _ datasource.DataSourceWithConfigValidators = (*windowsADUserDataSource)(nil)
}

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

func TestADUserDataSource_Schema_HasAllAttributes(t *testing.T) {
	s := dsADUserSchema(t)
	want := []string{
		"id", "sam_account_name", "distinguished_name", "object_guid",
		"name", "user_principal_name", "path",
		"given_name", "surname", "initials", "other_name", "display_name", "description",
		"enabled", "account_expiration_date", "change_password_at_logon",
		"cannot_change_password", "password_never_expires", "password_not_required",
		"smartcard_logon_required", "account_not_delegated",
		"title", "department", "division", "company", "organization", "office",
		"employee_id", "employee_number", "manager",
		"email_address", "office_phone", "mobile_phone", "home_phone", "fax", "home_page",
		"street_address", "po_box", "city", "state", "postal_code", "country",
		"home_directory", "home_drive", "profile_path", "script_path", "logon_workstations",
		"sid", "timeouts",
	}
	for _, k := range want {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
	if len(s.Attributes) != len(want) {
		t.Errorf("schema has %d attributes, want %d", len(s.Attributes), len(want))
	}
	// A data source must never expose the write-only password material.
	for _, k := range []string{"password_wo", "password_wo_version"} {
		if _, ok := s.Attributes[k]; ok {
			t.Errorf("data source must NOT expose write/manage-only attribute %q", k)
		}
	}
}

func TestADUserDataSource_Schema_OptionalComputedShape(t *testing.T) {
	s := dsADUserSchema(t)

	strAttr := func(name string) datasourceschema.StringAttribute {
		t.Helper()
		a, ok := s.Attributes[name].(datasourceschema.StringAttribute)
		if !ok {
			t.Fatalf("%s is %T, want StringAttribute", name, s.Attributes[name])
		}
		return a
	}

	// Lookup keys: Optional+Computed (set by the user OR populated by read).
	for _, n := range []string{"sam_account_name", "distinguished_name", "object_guid"} {
		a := strAttr(n)
		if !a.Optional || !a.Computed || a.Required {
			t.Errorf("%s must be Optional+Computed, got Optional=%t Computed=%t Required=%t", n, a.Optional, a.Computed, a.Required)
		}
		if len(a.Validators) == 0 {
			t.Errorf("%s must carry validators", n)
		}
	}

	// Everything else (except timeouts): Computed only.
	computedOnlyStrings := []string{
		"id", "name", "user_principal_name", "path",
		"given_name", "surname", "initials", "other_name", "display_name", "description",
		"account_expiration_date",
		"title", "department", "division", "company", "organization", "office",
		"employee_id", "employee_number", "manager",
		"email_address", "office_phone", "mobile_phone", "home_phone", "fax", "home_page",
		"street_address", "po_box", "city", "state", "postal_code", "country",
		"home_directory", "home_drive", "profile_path", "script_path", "sid",
	}
	for _, n := range computedOnlyStrings {
		a := strAttr(n)
		if !a.Computed || a.Optional || a.Required {
			t.Errorf("%s must be Computed only, got Optional=%t Computed=%t Required=%t", n, a.Optional, a.Computed, a.Required)
		}
	}
	for _, n := range []string{
		"enabled", "change_password_at_logon", "cannot_change_password",
		"password_never_expires", "password_not_required",
		"smartcard_logon_required", "account_not_delegated",
	} {
		a, ok := s.Attributes[n].(datasourceschema.BoolAttribute)
		if !ok {
			t.Fatalf("%s is %T, want BoolAttribute", n, s.Attributes[n])
		}
		if !a.Computed || a.Optional || a.Required {
			t.Errorf("%s must be Computed only, got Optional=%t Computed=%t Required=%t", n, a.Optional, a.Computed, a.Required)
		}
	}
	lw, ok := s.Attributes["logon_workstations"].(datasourceschema.ListAttribute)
	if !ok {
		t.Fatalf("logon_workstations is %T, want ListAttribute", s.Attributes["logon_workstations"])
	}
	if !lw.Computed || lw.Optional || lw.Required {
		t.Error("logon_workstations must be Computed only")
	}
	if !lw.ElementType.Equal(types.StringType) {
		t.Errorf("logon_workstations element type = %v, want StringType", lw.ElementType)
	}
	if _, ok := s.Attributes["timeouts"]; !ok {
		t.Error("schema missing timeouts attribute")
	}
}

// TestADUserDataSource_Schema_LookupKeyValidators pins the plan-time guards
// on the three lookup keys when they are used as keys: length bounds, no
// surrounding whitespace on the sAMAccountName, DN shape, GUID shape.
func TestADUserDataSource_Schema_LookupKeyValidators(t *testing.T) {
	s := dsADUserSchema(t)
	run := func(attr string, val types.String) bool {
		t.Helper()
		a, ok := s.Attributes[attr].(datasourceschema.StringAttribute)
		if !ok {
			t.Fatalf("%s is %T, want StringAttribute", attr, s.Attributes[attr])
		}
		resp := &schemavalidator.StringResponse{}
		for _, v := range a.Validators {
			v.ValidateString(context.Background(), schemavalidator.StringRequest{
				Path:           path.Root(attr),
				PathExpression: path.MatchRoot(attr),
				ConfigValue:    val,
			}, resp)
		}
		return resp.Diagnostics.HasError()
	}

	// Null/unknown skip validation everywhere.
	for _, attr := range []string{"sam_account_name", "distinguished_name", "object_guid"} {
		if run(attr, types.StringNull()) || run(attr, types.StringUnknown()) {
			t.Errorf("%s null/unknown must skip validation", attr)
		}
	}

	// sam_account_name: LengthBetween(1,20) + no surrounding whitespace.
	if run("sam_account_name", types.StringValue("jdoe")) {
		t.Error("valid sam_account_name must pass")
	}
	if !run("sam_account_name", types.StringValue("")) {
		t.Error("empty sam_account_name must fail (empty counts as unset, rejected when present)")
	}
	if !run("sam_account_name", types.StringValue(strings.Repeat("a", 21))) {
		t.Error("21-char sam_account_name must fail LengthBetween(1,20)")
	}
	if !run("sam_account_name", types.StringValue(" jdoe")) {
		t.Error("leading-space sam_account_name must fail")
	}

	// distinguished_name: LengthAtLeast(1) + DN regex (escaped commas ok).
	if run("distinguished_name", types.StringValue("CN=Jane Doe,OU=People,DC=lab,DC=priv")) {
		t.Error("valid DN must pass")
	}
	if run("distinguished_name", types.StringValue(`CN=Doe\, John,OU=People,DC=lab,DC=priv`)) {
		t.Error("DN with escaped comma must pass")
	}
	if !run("distinguished_name", types.StringValue("not-a-dn")) {
		t.Error("non-DN distinguished_name must fail")
	}
	if !run("distinguished_name", types.StringValue("")) {
		t.Error("empty distinguished_name must fail")
	}

	// object_guid: LengthAtLeast(1) + GUID regex (braced or unbraced).
	for _, good := range []string{
		adUserTestGUID,
		strings.ToUpper(adUserTestGUID),
		"{" + adUserTestGUID + "}",
		"{" + strings.ToUpper(adUserTestGUID) + "}",
	} {
		if run("object_guid", types.StringValue(good)) {
			t.Errorf("object_guid %q must pass", good)
		}
	}
	for _, bad := range []string{"", "not-a-guid", "a1b2c3d4-1111-2222-3333-44445555666", "{a1b2c3d4-1111-2222-3333-444455556666"} {
		if !run("object_guid", types.StringValue(bad)) {
			t.Errorf("object_guid %q must fail", bad)
		}
	}
}

// ---------------------------------------------------------------------------
// ConfigValidators — ExactlyOneOf(sam_account_name, distinguished_name, object_guid)
// ---------------------------------------------------------------------------

func TestADUserDataSource_ConfigValidators_ExactlyOneOf(t *testing.T) {
	d := &windowsADUserDataSource{}
	validators := d.ConfigValidators(context.Background())
	if len(validators) != 1 {
		t.Fatalf("ConfigValidators len = %d, want 1 (ExactlyOneOf)", len(validators))
	}
	desc := validators[0].Description(context.Background()) + "\n" + validators[0].MarkdownDescription(context.Background())
	for _, want := range []string{"sam_account_name", "distinguished_name", "object_guid"} {
		if !strings.Contains(desc, want) {
			t.Errorf("ExactlyOneOf description should mention %q, got: %q", want, desc)
		}
	}

	run := func(overrides map[string]tftypes.Value) bool {
		t.Helper()
		resp := &datasource.ValidateConfigResponse{}
		validators[0].ValidateDataSource(context.Background(), datasource.ValidateConfigRequest{
			Config: dsADUserConfig(t, overrides),
		}, resp)
		return resp.Diagnostics.HasError()
	}

	// Zero keys set -> error.
	if !run(nil) {
		t.Error("zero lookup keys must fail ExactlyOneOf")
	}
	// Empty string counts as unset at the Read layer, but ExactlyOneOf at
	// plan time treats a present empty string as set — the LengthAtLeast
	// validators reject it. Pin only the unambiguous cases here.
	// Exactly one key (each spelling) -> pass.
	for name, overrides := range map[string]map[string]tftypes.Value{
		"sam":  {"sam_account_name": dsADUserStr("jdoe")},
		"dn":   {"distinguished_name": dsADUserStr("CN=Jane Doe,OU=People,DC=lab,DC=priv")},
		"guid": {"object_guid": dsADUserStr(adUserTestGUID)},
	} {
		if run(overrides) {
			t.Errorf("exactly-one lookup key (%s) must pass ExactlyOneOf", name)
		}
	}
	// Two keys set -> error.
	if !run(map[string]tftypes.Value{
		"sam_account_name":   dsADUserStr("jdoe"),
		"distinguished_name": dsADUserStr("CN=Jane Doe,OU=People,DC=lab,DC=priv"),
	}) {
		t.Error("two lookup keys (sam+DN) must fail ExactlyOneOf")
	}
	if !run(map[string]tftypes.Value{
		"sam_account_name": dsADUserStr("jdoe"),
		"object_guid":      dsADUserStr(adUserTestGUID),
	}) {
		t.Error("two lookup keys (sam+guid) must fail ExactlyOneOf")
	}
	if !run(map[string]tftypes.Value{
		"distinguished_name": dsADUserStr("CN=Jane Doe,OU=People,DC=lab,DC=priv"),
		"object_guid":        dsADUserStr(adUserTestGUID),
	}) {
		t.Error("two lookup keys (DN+guid) must fail ExactlyOneOf")
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func TestADUserDataSource_Configure_Nil(t *testing.T) {
	d := &windowsADUserDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData must be a silent no-op, got: %v", resp.Diagnostics)
	}
	if d.client != nil {
		t.Error("nil ProviderData must leave client unset")
	}
}

func TestADUserDataSource_Configure_WrongType(t *testing.T) {
	d := &windowsADUserDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: "not-a-client"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("wrong ProviderData type must error")
	}
}

func TestADUserDataSource_Configure_Valid(t *testing.T) {
	c, err := winclient.New(winclient.Config{
		Host: "winad01", Username: "u", Password: "p",
		Timeout: 30 * time.Second, InsecureIgnoreHostKey: winclient.BoolPtr(true),
	})
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	d := &windowsADUserDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: c}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Configure with client: %v", resp.Diagnostics)
	}
	if _, ok := d.client.(*winclient.ADUserClientImpl); !ok {
		t.Errorf("client is %T, want *winclient.ADUserClientImpl", d.client)
	}
}

// ---------------------------------------------------------------------------
// Pure helpers — lookup identity selection + GUID normalisation
// ---------------------------------------------------------------------------

func TestADUserDataSource_LookupIdentity(t *testing.T) {
	str := func(s string) types.String { return types.StringValue(s) }
	cases := []struct {
		name      string
		config    windowsADUserDataSourceModel
		wantKey   string
		wantIdent string
	}{
		{
			name:      "sam wins",
			config:    windowsADUserDataSourceModel{SamAccountName: str("jdoe"), DistinguishedName: str("CN=X,DC=lab,DC=priv"), ObjectGUID: str(adUserTestGUID)},
			wantKey:   "sam_account_name",
			wantIdent: "jdoe",
		},
		{
			name:      "dn when sam null",
			config:    windowsADUserDataSourceModel{SamAccountName: types.StringNull(), DistinguishedName: str("CN=Jane Doe,OU=People,DC=lab,DC=priv")},
			wantKey:   "distinguished_name",
			wantIdent: "CN=Jane Doe,OU=People,DC=lab,DC=priv",
		},
		{
			name:      "dn when sam empty string",
			config:    windowsADUserDataSourceModel{SamAccountName: str(""), DistinguishedName: str("CN=Jane Doe,OU=People,DC=lab,DC=priv")},
			wantKey:   "distinguished_name",
			wantIdent: "CN=Jane Doe,OU=People,DC=lab,DC=priv",
		},
		{
			name:      "guid when sam/dn unknown",
			config:    windowsADUserDataSourceModel{SamAccountName: types.StringUnknown(), DistinguishedName: types.StringUnknown(), ObjectGUID: str(adUserTestGUID)},
			wantKey:   "object_guid",
			wantIdent: adUserTestGUID,
		},
		{
			name:      "braced uppercase guid normalised",
			config:    windowsADUserDataSourceModel{ObjectGUID: str("{" + strings.ToUpper(adUserTestGUID) + "}")},
			wantKey:   "object_guid",
			wantIdent: adUserTestGUID,
		},
		{
			name:      "no key configured",
			config:    windowsADUserDataSourceModel{SamAccountName: types.StringNull(), DistinguishedName: types.StringNull(), ObjectGUID: types.StringNull()},
			wantKey:   "",
			wantIdent: "",
		},
		{
			name:      "all empty strings count as unset",
			config:    windowsADUserDataSourceModel{SamAccountName: str(""), DistinguishedName: str(""), ObjectGUID: str("")},
			wantKey:   "",
			wantIdent: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, identity := adUserDSLookupIdentity(tc.config)
			if key != tc.wantKey || identity != tc.wantIdent {
				t.Errorf("got (%q, %q), want (%q, %q)", key, identity, tc.wantKey, tc.wantIdent)
			}
		})
	}
}

func TestADUserDataSource_NormalizeObjectGUID(t *testing.T) {
	cases := []struct{ in, want string }{
		{adUserTestGUID, adUserTestGUID},
		{strings.ToUpper(adUserTestGUID), adUserTestGUID},
		{"{" + adUserTestGUID + "}", adUserTestGUID},
		{"{" + strings.ToUpper(adUserTestGUID) + "}", adUserTestGUID},
		{"  " + adUserTestGUID + "  ", adUserTestGUID},
		{"", ""},
	}
	for _, tc := range cases {
		if got := normalizeADUserDSObjectGUID(tc.in); got != tc.want {
			t.Errorf("normalize(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// ---------------------------------------------------------------------------
// Read — happy path by sAMAccountName (full TF mapping incl. id synthesis)
// ---------------------------------------------------------------------------

func TestADUserDataSource_Read_BySamAccountName_HappyPath(t *testing.T) {
	st := adUserSampleADState()
	// Distinctive values for every bool/expiry/workstation branch.
	st.Enabled = true
	st.ChangePasswordAtLogon = true
	st.CannotChangePassword = false
	st.PasswordNeverExpires = true
	st.PasswordNotRequired = false
	st.SmartcardLogonRequired = true
	st.AccountNotDelegated = true
	st.AccountExpirationDate = "2099-01-01T00:00:00Z"
	st.LogonWorkstations = []string{"WS01", "WS02"}

	fake := &fakeADUserClient{readOut: st}
	resp := dsADUserDoRead(t, fake, map[string]tftypes.Value{
		"sam_account_name": dsADUserStr("jdoe"),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", dsADUserJoinedDiags(resp))
	}
	if fake.readCalls != 1 {
		t.Errorf("Read calls = %d, want 1", fake.readCalls)
	}
	if fake.readID != "jdoe" {
		t.Errorf("Read identity = %q, want jdoe", fake.readID)
	}

	m := dsADUserStateModel(t, resp)

	// id synthesis: id == object_guid == unbraced lowercase GUID from state.
	if m.ID.ValueString() != adUserTestGUID {
		t.Errorf("id = %q, want %q", m.ID.ValueString(), adUserTestGUID)
	}
	if m.ObjectGUID.ValueString() != adUserTestGUID {
		t.Errorf("object_guid = %q, want %q (id synthesis)", m.ObjectGUID.ValueString(), adUserTestGUID)
	}
	if m.ObjectGUID.ValueString() != m.ID.ValueString() {
		t.Errorf("object_guid %q must equal id %q", m.ObjectGUID.ValueString(), m.ID.ValueString())
	}

	// Identity / profile strings.
	for _, tc := range []struct{ name, got, want string }{
		{"sam_account_name", m.SamAccountName.ValueString(), st.SamAccountName},
		{"distinguished_name", m.DistinguishedName.ValueString(), st.DistinguishedName},
		{"name", m.Name.ValueString(), st.Name},
		{"user_principal_name", m.UserPrincipalName.ValueString(), st.UserPrincipalName},
		{"path", m.Path.ValueString(), st.Path},
		{"given_name", m.GivenName.ValueString(), st.GivenName},
		{"surname", m.Surname.ValueString(), st.Surname},
		{"initials", m.Initials.ValueString(), st.Initials},
		{"other_name", m.OtherName.ValueString(), st.OtherName},
		{"display_name", m.DisplayName.ValueString(), st.DisplayName},
		{"description", m.Description.ValueString(), st.Description},
		{"sid", m.SID.ValueString(), st.SID},
		{"title", m.Title.ValueString(), st.Title},
		{"department", m.Department.ValueString(), st.Department},
		{"division", m.Division.ValueString(), st.Division},
		{"company", m.Company.ValueString(), st.Company},
		{"organization", m.Organization.ValueString(), st.Organization},
		{"office", m.Office.ValueString(), st.Office},
		{"employee_id", m.EmployeeID.ValueString(), st.EmployeeID},
		{"employee_number", m.EmployeeNumber.ValueString(), st.EmployeeNumber},
		{"manager", m.Manager.ValueString(), st.Manager},
		{"email_address", m.EmailAddress.ValueString(), st.EmailAddress},
		{"office_phone", m.OfficePhone.ValueString(), st.OfficePhone},
		{"mobile_phone", m.MobilePhone.ValueString(), st.MobilePhone},
		{"home_phone", m.HomePhone.ValueString(), st.HomePhone},
		{"fax", m.Fax.ValueString(), st.Fax},
		{"home_page", m.HomePage.ValueString(), st.HomePage},
		{"street_address", m.StreetAddress.ValueString(), st.StreetAddress},
		{"po_box", m.POBox.ValueString(), st.POBox},
		{"city", m.City.ValueString(), st.City},
		{"state", m.State.ValueString(), st.State},
		{"postal_code", m.PostalCode.ValueString(), st.PostalCode},
		{"country", m.Country.ValueString(), st.Country},
		{"home_directory", m.HomeDirectory.ValueString(), st.HomeDirectory},
		{"home_drive", m.HomeDrive.ValueString(), st.HomeDrive},
		{"profile_path", m.ProfilePath.ValueString(), st.ProfilePath},
		{"script_path", m.ScriptPath.ValueString(), st.ScriptPath},
		{"account_expiration_date", m.AccountExpirationDate.ValueString(), st.AccountExpirationDate},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %q, want %q", tc.name, tc.got, tc.want)
		}
	}

	// Bools.
	if !m.Enabled.ValueBool() || !m.ChangePasswordAtLogon.ValueBool() ||
		m.CannotChangePassword.ValueBool() || !m.PasswordNeverExpires.ValueBool() ||
		m.PasswordNotRequired.ValueBool() || !m.SmartcardLogonRequired.ValueBool() ||
		!m.AccountNotDelegated.ValueBool() {
		t.Errorf("bool mapping wrong: enabled=%t change_pw=%t cannot=%t never_expires=%t not_required=%t smartcard=%t not_delegated=%t",
			m.Enabled.ValueBool(), m.ChangePasswordAtLogon.ValueBool(), m.CannotChangePassword.ValueBool(),
			m.PasswordNeverExpires.ValueBool(), m.PasswordNotRequired.ValueBool(),
			m.SmartcardLogonRequired.ValueBool(), m.AccountNotDelegated.ValueBool())
	}

	// Logon workstations list.
	var elems []types.String
	if diags := m.LogonWorkstations.ElementsAs(context.Background(), &elems, false); diags.HasError() {
		t.Fatalf("logon_workstations ElementsAs: %v", diags)
	}
	if len(elems) != 2 || elems[0].ValueString() != "WS01" || elems[1].ValueString() != "WS02" {
		t.Errorf("logon_workstations = %v, want [WS01 WS02]", elems)
	}
	if m.AccountExpirationDate.IsNull() {
		t.Error("set account_expiration_date must be a value, got null")
	}
}

// TestADUserDataSource_Read_SentinelMapping pins the never-expires /
// unrestricted normalisation: "" expiry -> null, nil workstations -> null
// list (never an empty list), plain strings keep "".
func TestADUserDataSource_Read_SentinelMapping(t *testing.T) {
	st := adUserSampleADState()
	st.AccountExpirationDate = ""
	st.LogonWorkstations = nil
	st.GivenName = ""

	fake := &fakeADUserClient{readOut: st}
	resp := dsADUserDoRead(t, fake, map[string]tftypes.Value{
		"sam_account_name": dsADUserStr("jdoe"),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", dsADUserJoinedDiags(resp))
	}
	m := dsADUserStateModel(t, resp)
	if !m.AccountExpirationDate.IsNull() {
		t.Errorf("empty expiry must be null (never expires), got %q", m.AccountExpirationDate.ValueString())
	}
	if !m.LogonWorkstations.IsNull() {
		t.Errorf("nil workstations must be a null list (unrestricted), got %v", m.LogonWorkstations)
	}
	// Plain unset strings stay "" (not null).
	if m.GivenName.IsNull() || m.GivenName.ValueString() != "" {
		t.Errorf("given_name must be \"\" when unset in AD, got %q (null=%t)", m.GivenName.ValueString(), m.GivenName.IsNull())
	}
	if m.ID.ValueString() != adUserTestGUID {
		t.Errorf("id synthesis broken: %q", m.ID.ValueString())
	}
}

// ---------------------------------------------------------------------------
// Read — happy path by distinguished_name and by object_guid
// ---------------------------------------------------------------------------

func TestADUserDataSource_Read_ByDistinguishedName_HappyPath(t *testing.T) {
	st := adUserSampleADState()
	fake := &fakeADUserClient{readOut: st}
	resp := dsADUserDoRead(t, fake, map[string]tftypes.Value{
		"distinguished_name": dsADUserStr(st.DistinguishedName),
	})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", dsADUserJoinedDiags(resp))
	}
	if fake.readID != st.DistinguishedName {
		t.Errorf("Read identity = %q, want DN %q", fake.readID, st.DistinguishedName)
	}
	m := dsADUserStateModel(t, resp)
	if m.SamAccountName.ValueString() != "jdoe" {
		t.Errorf("sam_account_name must be populated by read, got %q", m.SamAccountName.ValueString())
	}
	if m.DistinguishedName.ValueString() != st.DistinguishedName {
		t.Errorf("distinguished_name = %q", m.DistinguishedName.ValueString())
	}
	if m.ID.ValueString() != adUserTestGUID || m.ObjectGUID.ValueString() != adUserTestGUID {
		t.Errorf("id/object_guid synthesis = %q/%q, want %q", m.ID.ValueString(), m.ObjectGUID.ValueString(), adUserTestGUID)
	}
}

func TestADUserDataSource_Read_ByObjectGUID_HappyPath(t *testing.T) {
	cases := []struct {
		name    string
		config  string
		wantErr bool
	}{
		{"unbraced lowercase", adUserTestGUID, false},
		{"unbraced uppercase", strings.ToUpper(adUserTestGUID), false},
		{"braced uppercase", "{" + strings.ToUpper(adUserTestGUID) + "}", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := adUserSampleADState()
			fake := &fakeADUserClient{readOut: st}
			resp := dsADUserDoRead(t, fake, map[string]tftypes.Value{
				"object_guid": dsADUserStr(tc.config),
			})
			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected error: %v", dsADUserJoinedDiags(resp))
			}
			// Braces stripped, lowercased before lookup.
			if fake.readID != adUserTestGUID {
				t.Errorf("Read identity = %q, want normalised %q", fake.readID, adUserTestGUID)
			}
			m := dsADUserStateModel(t, resp)
			if m.ID.ValueString() != adUserTestGUID {
				t.Errorf("id = %q, want %q", m.ID.ValueString(), adUserTestGUID)
			}
			if m.ObjectGUID.ValueString() != adUserTestGUID {
				t.Errorf("object_guid = %q, want %q", m.ObjectGUID.ValueString(), adUserTestGUID)
			}
			if m.SamAccountName.ValueString() != "jdoe" {
				t.Errorf("sam_account_name must be populated by read, got %q", m.SamAccountName.ValueString())
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Read — not_found (typed error and (nil, nil))
// ---------------------------------------------------------------------------

func TestADUserDataSource_Read_NotFound_TypedError(t *testing.T) {
	cases := []struct {
		name      string
		overrides map[string]tftypes.Value
		wantKey   string
		wantIdent string
	}{
		{
			name:      "by sam",
			overrides: map[string]tftypes.Value{"sam_account_name": dsADUserStr("ghost")},
			wantKey:   "sam_account_name",
			wantIdent: "ghost",
		},
		{
			name:      "by dn",
			overrides: map[string]tftypes.Value{"distinguished_name": dsADUserStr("CN=Ghost,DC=lab,DC=priv")},
			wantKey:   "distinguished_name",
			wantIdent: "CN=Ghost,DC=lab,DC=priv",
		},
		{
			name:      "by braced guid names normalised identity",
			overrides: map[string]tftypes.Value{"object_guid": dsADUserStr("{" + strings.ToUpper(adUserTestGUID) + "}")},
			wantKey:   "object_guid",
			wantIdent: adUserTestGUID,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeADUserClient{
				readErr: winclient.NewADUserError(winclient.ADUserErrorNotFound, "user not found", nil, nil),
			}
			resp := dsADUserDoRead(t, fake, tc.overrides)
			if !resp.Diagnostics.HasError() {
				t.Fatal("typed not_found must produce an error diagnostic (data sources never remove silently)")
			}
			joined := dsADUserJoinedDiags(resp)
			if !strings.Contains(joined, "not found") {
				t.Errorf("diagnostic must be a not_found error, got: %q", joined)
			}
			if !strings.Contains(joined, tc.wantKey) || !strings.Contains(joined, tc.wantIdent) {
				t.Errorf("diagnostic must name the lookup key %s %q, got: %q", tc.wantKey, tc.wantIdent, joined)
			}
			if fake.readCalls != 1 {
				t.Errorf("Read calls = %d, want 1", fake.readCalls)
			}
		})
	}
}

func TestADUserDataSource_Read_NotFound_NilResult(t *testing.T) {
	fake := &fakeADUserClient{readOut: nil, readErr: nil}
	resp := dsADUserDoRead(t, fake, map[string]tftypes.Value{
		"sam_account_name": dsADUserStr("ghost"),
	})
	if !resp.Diagnostics.HasError() {
		t.Fatal("(nil, nil) from the twin client must produce a not-found error diagnostic")
	}
	joined := dsADUserJoinedDiags(resp)
	if !strings.Contains(joined, "not found") || !strings.Contains(joined, "ghost") {
		t.Errorf("unexpected diagnostic: %q", joined)
	}
}

// ---------------------------------------------------------------------------
// Read — other errors surface their diagnostic (never as not-found)
// ---------------------------------------------------------------------------

func TestADUserDataSource_Read_OtherErrors(t *testing.T) {
	cases := []struct {
		name    string
		err     error
		wantSub string
		notSub  string
	}{
		{
			name:    "permission denied",
			err:     winclient.NewADUserError(winclient.ADUserErrorPermission, "access denied", errors.New("cause-detail"), nil),
			wantSub: "permission_denied",
		},
		{
			name:    "server unreachable",
			err:     winclient.NewADUserError(winclient.ADUserErrorServerUnreachable, "DC unreachable", nil, nil),
			wantSub: "server_unreachable",
		},
		{
			name:    "authentication failed",
			err:     winclient.NewADUserError(winclient.ADUserErrorAuthentication, "credential rejected", nil, nil),
			wantSub: "authentication_failed",
		},
		{
			name:    "module missing",
			err:     winclient.NewADUserError(winclient.ADUserErrorModuleMissing, "RSAT module missing", nil, nil),
			wantSub: "module_missing",
		},
		{
			name:    "timeout / unknown parsed failure",
			err:     winclient.NewADUserError(winclient.ADUserErrorUnknown, "SSH timeout", nil, nil),
			wantSub: "unknown",
		},
		{
			name:    "plain transport error",
			err:     errors.New("dial tcp: i/o timeout"),
			wantSub: "i/o timeout",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeADUserClient{readErr: tc.err}
			resp := dsADUserDoRead(t, fake, map[string]tftypes.Value{
				"sam_account_name": dsADUserStr("jdoe"),
			})
			if !resp.Diagnostics.HasError() {
				t.Fatal("other client errors must produce an error diagnostic")
			}
			joined := dsADUserJoinedDiags(resp)
			if !strings.Contains(joined, tc.wantSub) {
				t.Errorf("diagnostic missing %q, got: %q", tc.wantSub, joined)
			}
			// A DC that cannot be reached / a permission failure must never
			// look like a missing user.
			if strings.Contains(joined, "Data source not found") {
				t.Errorf("non-not_found error must not surface as not-found, got: %q", joined)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Read — guards (no lookup key; timeouts bounding)
// ---------------------------------------------------------------------------

func TestADUserDataSource_Read_NoLookupKey(t *testing.T) {
	for name, overrides := range map[string]map[string]tftypes.Value{
		"all null":  nil,
		"all empty": {"sam_account_name": dsADUserStr(""), "distinguished_name": dsADUserStr(""), "object_guid": dsADUserStr("")},
		"sam empty": {"sam_account_name": dsADUserStr("")},
	} {
		t.Run(name, func(t *testing.T) {
			fake := &fakeADUserClient{readOut: adUserSampleADState()}
			resp := dsADUserDoRead(t, fake, overrides)
			if !resp.Diagnostics.HasError() {
				t.Fatal("Read without a lookup key must error")
			}
			joined := dsADUserJoinedDiags(resp)
			if !strings.Contains(joined, "No lookup key") {
				t.Errorf("diagnostic must explain the missing lookup key, got: %q", joined)
			}
			if fake.readCalls != 0 {
				t.Errorf("guard must make no remote call, got %d calls", fake.readCalls)
			}
		})
	}
}

// deadlineADUserClientDS wraps the shared fake to capture the context
// deadline the data source Read executes under.
type deadlineADUserClientDS struct {
	*fakeADUserClient
	deadline time.Time
	ok       bool
}

func (f *deadlineADUserClientDS) Read(ctx context.Context, id string) (*winclient.ADUserState, error) {
	f.deadline, f.ok = ctx.Deadline()
	return f.fakeADUserClient.Read(ctx, id)
}

// TestADUserDataSource_Read_BoundedByTimeouts verifies the data source Read
// runs under a deadline derived from `timeouts.read`:
// adUserDSDefaultTimeout when the block is absent, the configured value
// when set.
func TestADUserDataSource_Read_BoundedByTimeouts(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name       string
		customRead string // empty = absent timeouts block (default)
		want       time.Duration
	}{
		{"default", "", adUserDSDefaultTimeout},
		{"custom", "8s", 8 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &deadlineADUserClientDS{fakeADUserClient: &fakeADUserClient{
				readOut: adUserSampleADState(),
			}}
			ds := &windowsADUserDataSource{client: fake}
			cfg := dsADUserConfig(t, map[string]tftypes.Value{
				"sam_account_name": dsADUserStr("jdoe"),
			})
			if tc.customRead != "" {
				cfg = dsConfigWithReadTimeout(t, cfg, tc.customRead)
			}
			resp := &datasource.ReadResponse{State: tfsdk.State{Schema: dsADUserSchema(t)}}
			ds.Read(ctx, datasource.ReadRequest{Config: cfg}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected error: %v", dsADUserJoinedDiags(resp))
			}
			if !fake.ok {
				t.Fatal("Read ran without a context deadline; timeouts.read is not bound")
			}
			if remaining := time.Until(fake.deadline); remaining <= 0 || remaining > tc.want {
				t.Errorf("Read deadline in %v, want (0, %v]", remaining, tc.want)
			}
		})
	}
}

// TestADUserDataSource_ModelFromState_Direct pins adUserDSModelFromState
// without the Read handler (id/object_guid synthesis + sentinel mapping).
func TestADUserDataSource_ModelFromState_Direct(t *testing.T) {
	st := adUserSampleADState()
	st.AccountExpirationDate = ""
	st.LogonWorkstations = []string{"WS01"}
	m := adUserDSModelFromState(st)
	if m.ID.ValueString() != adUserTestGUID || m.ObjectGUID.ValueString() != adUserTestGUID {
		t.Errorf("id/object_guid = %q/%q, want %q", m.ID.ValueString(), m.ObjectGUID.ValueString(), adUserTestGUID)
	}
	if !m.AccountExpirationDate.IsNull() {
		t.Errorf("empty expiry must be null, got %q", m.AccountExpirationDate.ValueString())
	}
	var elems []types.String
	if diags := m.LogonWorkstations.ElementsAs(context.Background(), &elems, false); diags.HasError() || len(elems) != 1 || elems[0].ValueString() != "WS01" {
		t.Errorf("workstations = %v (diags %v), want [WS01]", elems, diags)
	}
}
