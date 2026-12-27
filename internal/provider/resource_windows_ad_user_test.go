// Package provider — unit tests for windows_ad_user resource.
//
// These tests exercise the schema, validators, plan/state conversions,
// ModifyPlan/ConfigValidator guards and the CRUD/Import handlers without
// SSH: a fakeADUserClient is injected into windowsADUserResource.client.
//
// Spec points pinned here (issue #534):
//   - nothing is ForceNew (rename/move/set in place; no RequiresReplace)
//   - password_wo is WriteOnly+Sensitive and AlsoRequires password_wo_version
//   - account_expiration_date is Optional-only RFC3339-UTC-Z validated
//   - change_password_at_logon conflicts with password_never_expires=true
//   - enabled=true at create requires password material or
//     password_not_required=true (ModifyPlan + Create pre-flight)
//   - rotation without password_wo material is a pre-flight error
//   - ADR-0012: partial Create/Update failures persist observed state
//     without advancing password_wo_version
//   - Read of a vanished user removes state; Delete not_found is success
//   - Import by sAMAccountName/GUID/DN leaves password markers null
package provider

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// Fake client
// ---------------------------------------------------------------------------

type fakeADUserClient struct {
	createOut      *winclient.ADUserState
	createErr      error
	createInput    winclient.ADUserInput
	createPassword string
	createCalls    int
	readOut        *winclient.ADUserState
	readErr        error
	readID         string
	readCalls      int
	updateOut      *winclient.ADUserState
	updateErr      error
	updateID       string
	updatePrior    *winclient.ADUserState
	updateInput    winclient.ADUserInput
	updatePassword string
	updateCalls    int
	deleteErr      error
	deleteID       string
	deleteCalls    int
	importOut      *winclient.ADUserState
	importErr      error
	importIdentity string
	importCalls    int
}

func (f *fakeADUserClient) Create(_ context.Context, input winclient.ADUserInput, password string) (*winclient.ADUserState, error) {
	f.createCalls++
	f.createInput = input
	f.createPassword = password
	return f.createOut, f.createErr
}
func (f *fakeADUserClient) Read(_ context.Context, id string) (*winclient.ADUserState, error) {
	f.readCalls++
	f.readID = id
	return f.readOut, f.readErr
}
func (f *fakeADUserClient) Update(_ context.Context, id string, prior *winclient.ADUserState, input winclient.ADUserInput, password string) (*winclient.ADUserState, error) {
	f.updateCalls++
	f.updateID = id
	f.updatePrior = prior
	f.updateInput = input
	f.updatePassword = password
	return f.updateOut, f.updateErr
}
func (f *fakeADUserClient) Delete(_ context.Context, id string) error {
	f.deleteCalls++
	f.deleteID = id
	return f.deleteErr
}
func (f *fakeADUserClient) Import(_ context.Context, identity string) (*winclient.ADUserState, error) {
	f.importCalls++
	f.importIdentity = identity
	return f.importOut, f.importErr
}

// ---------------------------------------------------------------------------
// Schema / raw tftypes helpers
// ---------------------------------------------------------------------------

const adUserTestGUID = "a1b2c3d4-1111-2222-3333-444455556666"

func adUserTestSchema(t *testing.T) rschema.Schema {
	t.Helper()
	r := &windowsADUserResource{}
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Schema() diags: %v", resp.Diagnostics)
	}
	if len(resp.Schema.Attributes) == 0 {
		t.Fatal("Schema() produced empty schema")
	}
	return resp.Schema
}

func adUserTestObjectType(t *testing.T) tftypes.Object {
	t.Helper()
	typ := adUserTestSchema(t).Type().TerraformType(context.Background())
	obj, ok := typ.(tftypes.Object)
	if !ok {
		t.Fatalf("TerraformType is %T, want tftypes.Object", typ)
	}
	return obj
}

func adStrV(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
func adBoolV(b bool) tftypes.Value  { return tftypes.NewValue(tftypes.Bool, b) }
func adNumV(i int64) tftypes.Value  { return tftypes.NewValue(tftypes.Number, int(i)) }
func adNullStrV() tftypes.Value     { return tftypes.NewValue(tftypes.String, nil) }
func adListV(vals ...string) tftypes.Value {
	elems := make([]tftypes.Value, 0, len(vals))
	for _, v := range vals {
		elems = append(elems, adStrV(v))
	}
	return tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, elems)
}

// adUserObj builds a complete raw object: every attribute null except the
// two required identity attributes (and any overrides).
func adUserObj(t *testing.T, overrides map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	objType := adUserTestObjectType(t)
	base := make(map[string]tftypes.Value, len(objType.AttributeTypes))
	for name, at := range objType.AttributeTypes {
		base[name] = tftypes.NewValue(at, nil)
	}
	base["name"] = adStrV("Jane Doe")
	base["sam_account_name"] = adStrV("jdoe")
	base["enabled"] = adBoolV(false)
	for k, v := range overrides {
		if _, ok := objType.AttributeTypes[k]; !ok {
			t.Fatalf("adUserObj override %q is not a schema attribute", k)
		}
		base[k] = v
	}
	return tftypes.NewValue(objType, base)
}

func adUserTimeoutsV(t *testing.T, op, d string) tftypes.Value {
	t.Helper()
	objType := adUserTestObjectType(t)
	toType, ok := objType.AttributeTypes["timeouts"].(tftypes.Object)
	if !ok {
		t.Fatalf("timeouts type is %T", objType.AttributeTypes["timeouts"])
	}
	vals := map[string]tftypes.Value{
		"create": adNullStrV(),
		"read":   adNullStrV(),
		"update": adNullStrV(),
		"delete": adNullStrV(),
	}
	vals[op] = adStrV(d)
	return tftypes.NewValue(toType, vals)
}

func adUserModelFromRaw(t *testing.T, raw tftypes.Value) windowsADUserModel {
	t.Helper()
	s := adUserTestSchema(t)
	st := tfsdk.State{Schema: s, Raw: raw}
	var m windowsADUserModel
	if diags := st.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("Get model from raw: %v", diags)
	}
	return m
}

func adUserSampleADState() *winclient.ADUserState {
	return &winclient.ADUserState{
		ID:                     adUserTestGUID,
		DistinguishedName:      "CN=Jane Doe,OU=People,DC=lab,DC=priv",
		SID:                    "S-1-5-21-111-222-333-1105",
		Name:                   "Jane Doe",
		SamAccountName:         "jdoe",
		UserPrincipalName:      "jdoe@lab.priv",
		Path:                   "OU=People,DC=lab,DC=priv",
		GivenName:              "Jane",
		Surname:                "Doe",
		Initials:               "Q",
		OtherName:              "Quinn",
		DisplayName:            "Jane Doe",
		Description:            "old desc",
		Enabled:                false,
		ChangePasswordAtLogon:  false,
		PasswordLastSet:        "2026-01-02T03:04:05Z",
		CannotChangePassword:   true,
		SmartcardLogonRequired: true,
		Title:                  "Manager",
		Department:             "Engineering",
		Division:               "Platform",
		Company:                "Example Inc",
		Organization:           "Example Org",
		Office:                 "Room 1",
		EmployeeID:             "E100",
		EmployeeNumber:         "42",
		Manager:                "CN=Boss,OU=People,DC=lab,DC=priv",
		EmailAddress:           "jdoe@lab.priv",
		OfficePhone:            "111",
		MobilePhone:            "222",
		HomePhone:              "333",
		Fax:                    "444",
		HomePage:               "https://example.test/jdoe",
		StreetAddress:          "1 Main St",
		POBox:                  "PO 9",
		City:                   "Cityville",
		State:                  "ST",
		PostalCode:             "12345",
		Country:                "FR",
		HomeDirectory:          `\\srv\jdoe`,
		HomeDrive:              "H:",
		ProfilePath:            `\\srv\profiles\jdoe`,
		ScriptPath:             "logon.bat",
	}
}

func adUserStringValidators(t *testing.T, attr string) []validator.String {
	t.Helper()
	s := adUserTestSchema(t)
	a, ok := s.Attributes[attr].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("attribute %q is not a StringAttribute (%T)", attr, s.Attributes[attr])
	}
	return a.Validators
}

// adUserRunStringValidators runs attr's validators against val. When cfgRaw
// is non-nil it is attached as the tfsdk.Config (needed by AlsoRequires).
func adUserRunStringValidators(t *testing.T, attr string, val types.String, cfgRaw *tftypes.Value) diag.Diagnostics {
	t.Helper()
	s := adUserTestSchema(t)
	req := validator.StringRequest{
		Path:           path.Root(attr),
		PathExpression: path.MatchRoot(attr),
		ConfigValue:    val,
	}
	if cfgRaw != nil {
		req.Config = tfsdk.Config{Schema: s, Raw: *cfgRaw}
	}
	resp := &validator.StringResponse{}
	for _, v := range adUserStringValidators(t, attr) {
		v.ValidateString(context.Background(), req, resp)
	}
	return resp.Diagnostics
}

func adUserHasError(diags diag.Diagnostics) bool { return diags.HasError() }

// ---------------------------------------------------------------------------
// Metadata + schema shape
// ---------------------------------------------------------------------------

func TestADUserMetadata(t *testing.T) {
	r := &windowsADUserResource{}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), resource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_ad_user" {
		t.Errorf("TypeName = %q, want windows_ad_user", resp.TypeName)
	}
}

func TestADUserSchema_HasAllAttributes(t *testing.T) {
	s := adUserTestSchema(t)
	want := []string{
		"id", "name", "sam_account_name", "user_principal_name", "path",
		"given_name", "surname", "initials", "other_name", "display_name", "description",
		"enabled", "account_expiration_date", "change_password_at_logon",
		"cannot_change_password", "password_never_expires", "password_not_required",
		"smartcard_logon_required", "account_not_delegated",
		"title", "department", "division", "company", "organization", "office",
		"employee_id", "employee_number", "manager",
		"email_address", "office_phone", "mobile_phone", "home_phone", "fax", "home_page",
		"street_address", "po_box", "city", "state", "postal_code", "country",
		"home_directory", "home_drive", "profile_path", "script_path", "logon_workstations",
		"password_wo", "password_wo_version",
		"distinguished_name", "sid", "timeouts",
	}
	for _, k := range want {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
}

func TestADUserSchema_IdentityAndPasswordShape(t *testing.T) {
	s := adUserTestSchema(t)

	strAttr := func(name string) rschema.StringAttribute {
		a, ok := s.Attributes[name].(rschema.StringAttribute)
		if !ok {
			t.Fatalf("%s is %T, want StringAttribute", name, s.Attributes[name])
		}
		return a
	}
	name := strAttr("name")
	if !name.Required || name.Computed || name.Optional {
		t.Error("name must be Required only")
	}
	sam := strAttr("sam_account_name")
	if !sam.Required || sam.Computed || sam.Optional {
		t.Error("sam_account_name must be Required only")
	}
	for _, computed := range []string{"id", "distinguished_name", "sid"} {
		a := strAttr(computed)
		if !a.Computed || a.Required || a.Optional {
			t.Errorf("%s must be Computed only", computed)
		}
	}
	// account_expiration_date: Optional only (removal clears; not Computed).
	exp := strAttr("account_expiration_date")
	if !exp.Optional || exp.Computed || exp.Required {
		t.Error("account_expiration_date must be Optional only")
	}
	// password_wo: WriteOnly + Sensitive + Optional, never Required/Computed.
	pw := strAttr("password_wo")
	if !pw.WriteOnly || !pw.Sensitive || !pw.Optional || pw.Required || pw.Computed {
		t.Errorf("password_wo shape wrong: WriteOnly=%t Sensitive=%t Optional=%t Required=%t Computed=%t",
			pw.WriteOnly, pw.Sensitive, pw.Optional, pw.Required, pw.Computed)
	}
	// password_wo_version is a plain optional Int64.
	ver, ok := s.Attributes["password_wo_version"].(rschema.Int64Attribute)
	if !ok {
		t.Fatalf("password_wo_version is %T, want Int64Attribute", s.Attributes["password_wo_version"])
	}
	if !ver.Optional || ver.Computed || ver.WriteOnly {
		t.Error("password_wo_version must be Optional only")
	}
	if len(ver.Validators) == 0 {
		t.Error("password_wo_version must carry a range validator (>= 1)")
	}
	// logon_workstations: Optional-only list of strings.
	lw, ok := s.Attributes["logon_workstations"].(rschema.ListAttribute)
	if !ok {
		t.Fatalf("logon_workstations is %T, want ListAttribute", s.Attributes["logon_workstations"])
	}
	if !lw.Optional || lw.Computed || lw.Required {
		t.Error("logon_workstations must be Optional only")
	}
	if !lw.ElementType.Equal(types.StringType) {
		t.Errorf("logon_workstations element type = %v, want StringType", lw.ElementType)
	}
}

func TestADUserSchema_NoForceNewAnywhere(t *testing.T) {
	// Spec: nothing is ForceNew — name renames, path moves, all else sets.
	// Pin it: no plan modifier on any attribute may describe replacement.
	s := adUserTestSchema(t)
	for name, a := range s.Attributes {
		var mods []struct{ desc, md string }
		switch attr := a.(type) {
		case rschema.StringAttribute:
			for _, pm := range attr.PlanModifiers {
				mods = append(mods, struct{ desc, md string }{pm.Description(context.Background()), pm.MarkdownDescription(context.Background())})
			}
		case rschema.BoolAttribute:
			for _, pm := range attr.PlanModifiers {
				mods = append(mods, struct{ desc, md string }{pm.Description(context.Background()), pm.MarkdownDescription(context.Background())})
			}
		case rschema.Int64Attribute:
			for _, pm := range attr.PlanModifiers {
				mods = append(mods, struct{ desc, md string }{pm.Description(context.Background()), pm.MarkdownDescription(context.Background())})
			}
		case rschema.ListAttribute:
			for _, pm := range attr.PlanModifiers {
				mods = append(mods, struct{ desc, md string }{pm.Description(context.Background()), pm.MarkdownDescription(context.Background())})
			}
		}
		for _, m := range mods {
			combined := strings.ToLower(m.desc + " " + m.md)
			if strings.Contains(combined, "replace") || strings.Contains(combined, "recreate") || strings.Contains(combined, "force") && strings.Contains(combined, "new") {
				t.Errorf("attribute %q appears to have a RequiresReplace-style modifier: %q", name, combined)
			}
		}
	}
}

func TestADUserSchema_ComputedDefaultsAndUseStateForUnknown(t *testing.T) {
	s := adUserTestSchema(t)
	strAttr := func(name string) rschema.StringAttribute {
		a, ok := s.Attributes[name].(rschema.StringAttribute)
		if !ok {
			t.Fatalf("%s is %T, want StringAttribute", name, s.Attributes[name])
		}
		return a
	}
	// Plain strings: Optional+Computed with a static "" default (clearing).
	for _, n := range []string{"given_name", "surname", "initials", "other_name", "description",
		"title", "department", "division", "company", "organization", "office",
		"employee_id", "employee_number", "manager", "email_address", "office_phone",
		"mobile_phone", "home_phone", "fax", "home_page", "street_address", "po_box",
		"city", "state", "postal_code", "country", "home_directory", "home_drive",
		"profile_path", "script_path"} {
		a := strAttr(n)
		if !a.Optional || !a.Computed {
			t.Errorf("%s must be Optional+Computed", n)
		}
		if a.Default == nil {
			t.Errorf("%s must carry the static \"\" default (clearing contract)", n)
		}
	}
	// UPN/path/display_name: Optional+Computed, NO default, UseStateForUnknown.
	for _, n := range []string{"user_principal_name", "path", "display_name"} {
		a := strAttr(n)
		if !a.Optional || !a.Computed || a.Default != nil {
			t.Errorf("%s must be Optional+Computed with no default", n)
		}
		if len(a.PlanModifiers) != 1 || !reflect.DeepEqual(a.PlanModifiers[0], stringplanmodifier.UseStateForUnknown()) {
			t.Errorf("%s must carry exactly UseStateForUnknown, got %v", n, a.PlanModifiers)
		}
	}
	// change_password_at_logon: Optional+Computed, no default, UseStateForUnknown.
	cpl, ok := s.Attributes["change_password_at_logon"].(rschema.BoolAttribute)
	if !ok {
		t.Fatalf("change_password_at_logon is %T", s.Attributes["change_password_at_logon"])
	}
	if !cpl.Optional || !cpl.Computed || cpl.Default != nil {
		t.Error("change_password_at_logon must be Optional+Computed with no static default")
	}
	if len(cpl.PlanModifiers) != 1 || !reflect.DeepEqual(cpl.PlanModifiers[0], boolplanmodifier.UseStateForUnknown()) {
		t.Errorf("change_password_at_logon must carry UseStateForUnknown, got %v", cpl.PlanModifiers)
	}
	// Bool flags with static false defaults.
	for _, n := range []string{"enabled", "cannot_change_password", "password_never_expires",
		"password_not_required", "smartcard_logon_required", "account_not_delegated"} {
		a, ok := s.Attributes[n].(rschema.BoolAttribute)
		if !ok {
			t.Fatalf("%s is %T, want BoolAttribute", n, s.Attributes[n])
		}
		if !a.Optional || !a.Computed || a.Default == nil {
			t.Errorf("%s must be Optional+Computed with a static false default", n)
		}
	}
}

func TestADUserSchema_PasswordWoRequiresVersion(t *testing.T) {
	validators := adUserStringValidators(t, "password_wo")
	found := false
	for _, v := range validators {
		if strings.Contains(v.Description(context.Background()), "password_wo_version") {
			found = true
		}
	}
	if !found {
		t.Error("password_wo must AlsoRequires password_wo_version")
	}
	// Behaviour with a full config: set-without-version errors, set-with
	// passes, unset passes.
	secret := "UserSecret!sentinel-9xQ"
	cfgNoVer := adUserObj(t, map[string]tftypes.Value{"password_wo": adStrV(secret)})
	if !adUserHasError(adUserRunStringValidators(t, "password_wo", types.StringValue(secret), &cfgNoVer)) {
		t.Error("password_wo without password_wo_version must error")
	}
	cfgVer := adUserObj(t, map[string]tftypes.Value{"password_wo": adStrV(secret), "password_wo_version": adNumV(1)})
	if adUserHasError(adUserRunStringValidators(t, "password_wo", types.StringValue(secret), &cfgVer)) {
		t.Error("password_wo with password_wo_version must pass")
	}
	if adUserHasError(adUserRunStringValidators(t, "password_wo", types.StringNull(), &cfgNoVer)) {
		t.Error("unset password_wo must pass")
	}
	// Line-break guard wired (shared helper from secret validator tests).
	s := adUserTestSchema(t)
	assertSecretAttrGuarded(t, path.Root("password_wo"), secretAttrValidators(t, s, "password_wo"))
}

func TestADUserSchema_PasswordWoVersionRange(t *testing.T) {
	s := adUserTestSchema(t)
	ver, ok := s.Attributes["password_wo_version"].(rschema.Int64Attribute)
	if !ok {
		t.Fatalf("password_wo_version is %T, want Int64Attribute", s.Attributes["password_wo_version"])
	}
	for _, tc := range []struct {
		val     types.Int64
		wantErr bool
	}{
		{types.Int64Null(), false},
		{types.Int64Unknown(), false},
		{types.Int64Value(0), true},
		{types.Int64Value(-3), true},
		{types.Int64Value(1), false},
		{types.Int64Value(99), false},
	} {
		resp := &validator.Int64Response{}
		for _, v := range ver.Validators {
			v.ValidateInt64(context.Background(), validator.Int64Request{
				Path: path.Root("password_wo_version"), ConfigValue: tc.val,
			}, resp)
		}
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("version %v: HasError=%t want %t (%v)", tc.val, resp.Diagnostics.HasError(), tc.wantErr, resp.Diagnostics)
		}
	}
}

// TestADUserSchema_ClearLDAPNamesInDescriptions pins the -Clear LDAP
// display names documented in the schema descriptions to the names
// Set-ADUser -Clear actually accepts (review Medium 1): otherName is
// middleName, organization is o, office is
// physicalDeliveryOfficeName and logon_workstations clears via
// userWorkStations as a comma-separated string.
func TestADUserSchema_ClearLDAPNamesInDescriptions(t *testing.T) {
	s := adUserTestSchema(t)
	strDesc := func(name string) string {
		a, ok := s.Attributes[name].(rschema.StringAttribute)
		if !ok {
			t.Fatalf("%s is %T, want StringAttribute", name, s.Attributes[name])
		}
		return a.Description
	}
	for _, tc := range []struct {
		attr, want, notWant string
	}{
		{"other_name", "Clear via -Clear middleName.", "Clear via -Clear otherName"},
		{"organization", "Clear via -Clear o.", "Clear via -Clear organization"},
		{"office", "Clear via -Clear physicalDeliveryOfficeName.", "Clear via -Clear office"},
	} {
		desc := strDesc(tc.attr)
		if !strings.Contains(desc, tc.want) {
			t.Errorf("%s description %q must contain %q", tc.attr, desc, tc.want)
		}
		if strings.Contains(desc, tc.notWant) {
			t.Errorf("%s description %q must not contain the wrong LDAP name %q", tc.attr, desc, tc.notWant)
		}
	}
	lw, ok := s.Attributes["logon_workstations"].(rschema.ListAttribute)
	if !ok {
		t.Fatalf("logon_workstations is %T, want ListAttribute", s.Attributes["logon_workstations"])
	}
	for _, want := range []string{"comma-separated string", "-Clear userWorkStations"} {
		if !strings.Contains(lw.Description, want) {
			t.Errorf("logon_workstations description %q must contain %q", lw.Description, want)
		}
	}
	if strings.Contains(lw.Description, "string[]") {
		t.Errorf("logon_workstations description %q must not claim string[] (AD stores one comma-separated string)", lw.Description)
	}
}

// ---------------------------------------------------------------------------
// Validators (direct + via schema)
// ---------------------------------------------------------------------------

func TestADUserNameValidator(t *testing.T) {
	v := adUserNameValidator{}
	if v.Description(context.Background()) == "" || v.MarkdownDescription(context.Background()) == "" {
		t.Fatal("validator descriptions must be non-empty")
	}
	run := func(val types.String) bool {
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), validator.StringRequest{Path: path.Root("name"), ConfigValue: val}, resp)
		return resp.Diagnostics.HasError()
	}
	if run(types.StringNull()) || run(types.StringUnknown()) {
		t.Error("null/unknown must skip validation")
	}
	for _, bad := range []string{"", "   ", " alice", "alice ", "\t"} {
		if !run(types.StringValue(bad)) {
			t.Errorf("name %q must error", bad)
		}
	}
	for _, good := range []string{"alice", "Jane Doe", "svc-backup_1"} {
		if run(types.StringValue(good)) {
			t.Errorf("name %q must pass", good)
		}
	}
}

func TestADUserAccountExpirationDateValidator(t *testing.T) {
	v := adUserAccountExpirationDateValidator{}
	if v.Description(context.Background()) == "" || v.MarkdownDescription(context.Background()) == "" {
		t.Fatal("validator descriptions must be non-empty")
	}
	run := func(val types.String) bool {
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), validator.StringRequest{Path: path.Root("account_expiration_date"), ConfigValue: val}, resp)
		return resp.Diagnostics.HasError()
	}
	for _, skip := range []types.String{types.StringNull(), types.StringUnknown()} {
		if run(skip) {
			t.Errorf("value %v must skip validation", skip)
		}
	}
	// "" is rejected: never-expires is expressed by omission/null.
	if !run(types.StringValue("")) {
		t.Error("empty account_expiration_date must error (omit the attribute for never-expires)")
	}
	if run(types.StringValue("2099-01-01T00:00:00Z")) {
		t.Error("canonical Z timestamp must pass")
	}
	for _, bad := range []string{
		"2099-01-01T00:00:00+01:00", // non-Z offset rejected (settled point 1)
		"2099-01-01T00:00:00.5Z",    // fractional seconds rejected
		"2099-13-01T00:00:00Z",      // regex passes, time.Parse rejects
		"2099-01-01",                // date only
		"not-a-date",
	} {
		if !run(types.StringValue(bad)) {
			t.Errorf("expiry %q must error", bad)
		}
	}
}

func TestADUserLogonWorkstationsValidator(t *testing.T) {
	v := adUserLogonWorkstationsValidator{}
	if v.Description(context.Background()) == "" || v.MarkdownDescription(context.Background()) == "" {
		t.Fatal("validator descriptions must be non-empty")
	}
	run := func(val types.List) bool {
		resp := &validator.ListResponse{}
		v.ValidateList(context.Background(), validator.ListRequest{Path: path.Root("logon_workstations"), ConfigValue: val}, resp)
		return resp.Diagnostics.HasError()
	}
	if run(types.ListNull(types.StringType)) || run(types.ListUnknown(types.StringType)) {
		t.Error("null/unknown list must skip validation")
	}
	goodList := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("WS01"), types.StringValue("WS-02")})
	if run(goodList) {
		t.Error("valid workstations must pass")
	}
	for _, bad := range [][]string{{""}, {"WS 01"}, {"WS,01"}, {"WS01", "bad\there"}} {
		if !run(types.ListValueMust(types.StringType, stringAttrValues(bad))) {
			t.Errorf("workstations %v must error", bad)
		}
	}
	// Schema wiring: SizeAtLeast(1) — an explicit empty list is rejected.
	emptyDiags := adUserRunListValidators(t, "logon_workstations", types.ListValueMust(types.StringType, []attr.Value{}))
	if !emptyDiags.HasError() {
		t.Error("explicit empty logon_workstations list must error (SizeAtLeast 1)")
	}
}

// stringAttrValues keeps the ListValueMust call sites short.
func stringAttrValues(ss []string) []attr.Value {
	out := make([]attr.Value, 0, len(ss))
	for _, s := range ss {
		out = append(out, types.StringValue(s))
	}
	return out
}

func adUserRunListValidators(t *testing.T, attr string, val types.List) diag.Diagnostics {
	t.Helper()
	s := adUserTestSchema(t)
	a, ok := s.Attributes[attr].(rschema.ListAttribute)
	if !ok {
		t.Fatalf("%s is %T, want ListAttribute", attr, s.Attributes[attr])
	}
	resp := &validator.ListResponse{}
	for _, v := range a.Validators {
		v.ValidateList(context.Background(), validator.ListRequest{Path: path.Root(attr), ConfigValue: val}, resp)
	}
	return resp.Diagnostics
}

func TestADUserSchemaRegexValidators(t *testing.T) {
	cases := []struct {
		attr string
		good []string
		bad  []string
	}{
		{"name", []string{"Jane Doe", "user-1"}, []string{"a/b", "a,b", "a=b", `a"b`, "a|b", "a[b"}},
		{"sam_account_name", []string{"jdoe", "svc-1"}, []string{"a/b", "a,b", "a:b", "a+b"}},
		{"user_principal_name", []string{"jdoe@lab.priv"}, []string{"no-at-sign", "a b@lab.priv", "@lab.priv"}},
		{"manager", []string{"", "CN=Boss,OU=People,DC=lab,DC=priv", `CN=Doe\, John,OU=People,DC=lab,DC=priv`, `CN=Boss,OU=Sales\, EMEA,DC=lab,DC=priv`}, []string{"not-a-dn", "CN", "CN=Doe, John,DC=lab,DC=priv"}},
		{"path", []string{"OU=People,DC=lab,DC=priv"}, []string{""}},
		{"display_name", []string{"Jane Doe"}, []string{""}},
		{"country", []string{"", "FR", "us"}, []string{"FRA", "F1", "F"}},
		{"home_drive", []string{"", "H:", "z:"}, []string{"H", "HH:", "1:"}},
	}
	for _, tc := range cases {
		t.Run(tc.attr, func(t *testing.T) {
			for _, g := range tc.good {
				if adUserHasError(adUserRunStringValidators(t, tc.attr, types.StringValue(g), nil)) {
					t.Errorf("%s %q must pass validators", tc.attr, g)
				}
			}
			for _, b := range tc.bad {
				if !adUserHasError(adUserRunStringValidators(t, tc.attr, types.StringValue(b), nil)) {
					t.Errorf("%s %q must fail validators", tc.attr, b)
				}
			}
		})
	}
	// Length bounds on the required identity attributes.
	longName := strings.Repeat("a", 65)
	if !adUserHasError(adUserRunStringValidators(t, "name", types.StringValue(longName), nil)) {
		t.Error("65-char name must fail LengthBetween(1,64)")
	}
	longSam := strings.Repeat("a", 21)
	if !adUserHasError(adUserRunStringValidators(t, "sam_account_name", types.StringValue(longSam), nil)) {
		t.Error("21-char sam_account_name must fail LengthBetween(1,20)")
	}
	if !adUserHasError(adUserRunStringValidators(t, "name", types.StringValue(""), nil)) {
		t.Error("empty name must fail validators (adversarial walk contract)")
	}
}

// TestADUserSchema_LengthValidators pins the live-verified AD
// rangeUpper bounds (LAB-AD-01, run 2612270041, F10/F08): title 128,
// description 1024, user_principal_name 1024. Values at the bound
// must pass, one over must fail at plan time instead of reaching AD
// and failing apply with an untyped error. The bounds are character
// (rune) limits, enforced with stringvalidator.UTF8LengthAtMost: the
// byte-counting LengthAtMost would wrongly plan-reject legitimate
// multi-byte values at/under the limit (e.g. 128-rune é/漢 titles),
// so multi-byte boundary cases are pinned alongside the ASCII ones.
func TestADUserSchema_LengthValidators(t *testing.T) {
	upnAt := func(total int) string {
		suffix := "@lab.priv"
		return strings.Repeat("a", total-len(suffix)) + suffix
	}
	cases := []struct {
		attr string
		ok   []string
		bad  []string
	}{
		{
			attr: "title",
			ok: []string{
				"",
				strings.Repeat("y", 128),
				// 128 runes / 256 UTF-8 bytes: must pass (UTF8, not bytes).
				strings.Repeat("é", 128),
				// 128 CJK runes / 384 UTF-8 bytes: must pass.
				strings.Repeat("漢", 128),
			},
			bad: []string{
				strings.Repeat("y", 129),
				strings.Repeat("é", 129),
			},
		},
		{
			attr: "description",
			ok: []string{
				"",
				strings.Repeat("x", 1024),
				// 1024 runes / 2048 UTF-8 bytes: must pass.
				strings.Repeat("é", 1024),
			},
			bad: []string{
				strings.Repeat("x", 1025),
				strings.Repeat("é", 1025),
			},
		},
		{
			attr: "user_principal_name",
			ok: []string{
				upnAt(1024),
				// 1024 runes with a multi-byte local part must pass.
				strings.Repeat("é", 1024-len("@lab.priv")) + "@lab.priv",
			},
			bad: []string{upnAt(1025)},
		},
	}
	for _, tc := range cases {
		t.Run(tc.attr, func(t *testing.T) {
			for _, g := range tc.ok {
				if adUserHasError(adUserRunStringValidators(t, tc.attr, types.StringValue(g), nil)) {
					t.Errorf("%s length %d must pass validators", tc.attr, utf8.RuneCountInString(g))
				}
			}
			for _, b := range tc.bad {
				if !adUserHasError(adUserRunStringValidators(t, tc.attr, types.StringValue(b), nil)) {
					t.Errorf("%s length %d must fail validators", tc.attr, utf8.RuneCountInString(b))
				}
			}
			// Null/unknown skip validation (unset attributes).
			if adUserHasError(adUserRunStringValidators(t, tc.attr, types.StringNull(), nil)) {
				t.Errorf("%s null must skip validators", tc.attr)
			}
			if adUserHasError(adUserRunStringValidators(t, tc.attr, types.StringUnknown(), nil)) {
				t.Errorf("%s unknown must skip validators", tc.attr)
			}
		})
	}
}

// TestADUserSchema_LengthValidatorsF20 pins the F20 rangeUpper
// bounds live-probed on LAB-AD-01 (run 2612270133, probes
// p_schema2/p_limits): given_name/surname/department/company/
// other_name/organization 64, initials 6, office 128, employee_id
// 16, division 256, employee_number 512, display_name 256 (the
// last three of the audit sweep — middleName/o/displayName — are
// confirmed by the same schema probe). At-limit values (ASCII and
// multi-byte, proving rune counting) must pass; limit+1 must fail
// at plan time instead of reaching AD. "" passes (UTF8LengthAtMost
// accepts empty; the -Clear contract) except on display_name,
// which carries LengthAtLeast(1).
func TestADUserSchema_LengthValidatorsF20(t *testing.T) {
	bounds := map[string]int{
		"given_name":      64,
		"surname":         64,
		"initials":        6,
		"other_name":      64,
		"display_name":    256,
		"department":      64,
		"division":        256,
		"company":         64,
		"organization":    64,
		"office":          128,
		"employee_id":     16,
		"employee_number": 512,
	}
	for attr, limit := range bounds {
		t.Run(attr, func(t *testing.T) {
			ok := []string{
				strings.Repeat("a", limit),
				// limit runes / 2x bytes: must pass (UTF8, not bytes).
				strings.Repeat("é", limit),
			}
			if attr != "display_name" {
				ok = append(ok, "")
			}
			for _, g := range ok {
				if adUserHasError(adUserRunStringValidators(t, attr, types.StringValue(g), nil)) {
					t.Errorf("%s %d-rune value must pass validators", attr, utf8.RuneCountInString(g))
				}
			}
			for _, b := range []string{strings.Repeat("a", limit+1), strings.Repeat("é", limit+1)} {
				if !adUserHasError(adUserRunStringValidators(t, attr, types.StringValue(b), nil)) {
					t.Errorf("%s %d-rune value must fail validators (limit %d)", attr, utf8.RuneCountInString(b), limit)
				}
			}
			if adUserHasError(adUserRunStringValidators(t, attr, types.StringNull(), nil)) {
				t.Errorf("%s null must skip validators", attr)
			}
			if adUserHasError(adUserRunStringValidators(t, attr, types.StringUnknown(), nil)) {
				t.Errorf("%s unknown must skip validators", attr)
			}
		})
	}
}

// TestADUserSchema_EmailAddressLengthValidatorF27 pins the F27
// mail rangeUpper=256 bound live-probed on LAB-AD-01 (run
// 2612270400): 256-rune values (ASCII and multi-byte é,
// proving rune counting via UTF8LengthAtMost) must pass, 257
// must fail at plan time instead of reaching AD. "" passes
// (clear semantics); null/unknown skip. Per F26 (expected
// limitation): AD mail is DirectoryString and accepts
// non-ASCII/format-edge values verbatim, so NO ASCII/regex/
// format validator may be added — café@lab.priv must still
// pass validators.
func TestADUserSchema_EmailAddressLengthValidatorF27(t *testing.T) {
	const limit = 256
	ok := []string{
		strings.Repeat("a", limit),
		strings.Repeat("é", limit), // limit runes / 2x bytes: must pass (UTF8, not bytes).
		"",
		"café@lab.priv",            // F26: non-ASCII AD-legal, no format/ASCII validator.
		"has space and [brackets]", // F26 accepted set (verbatim in AD).
		"missing-at-sign",          // F26 accepted set (verbatim in AD).
	}
	for _, g := range ok {
		if adUserHasError(adUserRunStringValidators(t, "email_address", types.StringValue(g), nil)) {
			t.Errorf("email_address %d-rune value %q must pass validators", utf8.RuneCountInString(g), g)
		}
	}
	for _, b := range []string{strings.Repeat("a", limit+1), strings.Repeat("é", limit+1)} {
		if !adUserHasError(adUserRunStringValidators(t, "email_address", types.StringValue(b), nil)) {
			t.Errorf("email_address %d-rune value must fail validators (limit %d)", utf8.RuneCountInString(b), limit)
		}
	}
	if adUserHasError(adUserRunStringValidators(t, "email_address", types.StringNull(), nil)) {
		t.Error("email_address null must skip validators")
	}
	if adUserHasError(adUserRunStringValidators(t, "email_address", types.StringUnknown(), nil)) {
		t.Error("email_address unknown must skip validators")
	}
}

func TestADUserConfigValidator_ChangePasswordConflictsWithNeverExpires(t *testing.T) {
	r := &windowsADUserResource{}
	validators := r.ConfigValidators(context.Background())
	if len(validators) != 1 {
		t.Fatalf("ConfigValidators len = %d, want 1", len(validators))
	}
	cv := adUserConfigValidator{}
	if !strings.Contains(cv.Description(context.Background()), "password_never_expires") {
		t.Errorf("description must name the conflict, got %q", cv.Description(context.Background()))
	}
	s := adUserTestSchema(t)
	run := func(overrides map[string]tftypes.Value) bool {
		resp := &resource.ValidateConfigResponse{}
		cv.ValidateResource(context.Background(), resource.ValidateConfigRequest{
			Config: tfsdk.Config{Schema: s, Raw: adUserObj(t, overrides)},
		}, resp)
		return resp.Diagnostics.HasError()
	}
	if !run(map[string]tftypes.Value{"change_password_at_logon": adBoolV(true), "password_never_expires": adBoolV(true)}) {
		t.Error("change=true + never_expires=true must error")
	}
	if run(map[string]tftypes.Value{"change_password_at_logon": adBoolV(true), "password_never_expires": adBoolV(false)}) {
		t.Error("change=true + never_expires=false must pass")
	}
	if run(map[string]tftypes.Value{"change_password_at_logon": adBoolV(false), "password_never_expires": adBoolV(true)}) {
		t.Error("change=false + never_expires=true must pass")
	}
	// Null change_password_at_logon (omitted) skips the check.
	if run(map[string]tftypes.Value{"password_never_expires": adBoolV(true)}) {
		t.Error("null change_password_at_logon must skip the conflict check")
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func TestADUserConfigure(t *testing.T) {
	r := &windowsADUserResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() || r.client != nil {
		t.Error("nil ProviderData must be a silent no-op")
	}

	r2 := &windowsADUserResource{}
	resp2 := &resource.ConfigureResponse{}
	r2.Configure(context.Background(), resource.ConfigureRequest{ProviderData: "not-a-client"}, resp2)
	if !resp2.Diagnostics.HasError() {
		t.Error("wrong ProviderData type must error")
	}

	c, err := winclient.New(winclient.Config{
		Host: "winad01", Username: "u", Password: "p",
		Timeout: 30 * time.Second, InsecureIgnoreHostKey: winclient.BoolPtr(true),
	})
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	r3 := &windowsADUserResource{}
	resp3 := &resource.ConfigureResponse{}
	r3.Configure(context.Background(), resource.ConfigureRequest{ProviderData: c}, resp3)
	if resp3.Diagnostics.HasError() {
		t.Fatalf("Configure with client: %v", resp3.Diagnostics)
	}
	if _, ok := r3.client.(*winclient.ADUserClientImpl); !ok {
		t.Errorf("client is %T, want *winclient.ADUserClientImpl", r3.client)
	}
}

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

func TestADUserEffectivePasswordAndVersionChanged(t *testing.T) {
	planWith := func(pw types.String) windowsADUserModel { return windowsADUserModel{PasswordWO: pw} }
	cfgWith := func(pw types.String) windowsADUserModel { return windowsADUserModel{PasswordWO: pw} }

	if got := effectiveADUserPassword(planWith(types.StringNull()), cfgWith(types.StringValue("cfg-secret"))); got != "cfg-secret" {
		t.Errorf("config must win, got %q", got)
	}
	if got := effectiveADUserPassword(planWith(types.StringValue("plan-secret")), cfgWith(types.StringNull())); got != "plan-secret" {
		t.Errorf("plan fallback must apply, got %q", got)
	}
	if got := effectiveADUserPassword(planWith(types.StringValue("plan-secret")), cfgWith(types.StringValue(""))); got != "plan-secret" {
		t.Errorf("empty config must fall back to plan, got %q", got)
	}
	if got := effectiveADUserPassword(planWith(types.StringNull()), cfgWith(types.StringUnknown())); got != "" {
		t.Errorf("unknown/null must yield \"\", got %q", got)
	}

	changed := func(plan, prior types.Int64) bool {
		return adUserPasswordVersionChanged(windowsADUserModel{PasswordWoVersion: plan}, windowsADUserModel{PasswordWoVersion: prior})
	}
	if changed(types.Int64Value(1), types.Int64Value(1)) {
		t.Error("equal versions must not count as rotation")
	}
	if !changed(types.Int64Value(2), types.Int64Value(1)) {
		t.Error("bumped version must count as rotation")
	}
	if !changed(types.Int64Value(1), types.Int64Null()) {
		t.Error("null -> 1 must count as rotation (post-import first set)")
	}
	if changed(types.Int64Null(), types.Int64Null()) {
		t.Error("both null must not count as rotation")
	}
	if changed(types.Int64Unknown(), types.Int64Value(1)) || changed(types.Int64Value(1), types.Int64Unknown()) {
		t.Error("unknown versions must never count as rotation")
	}
}

func TestADUserEnabledWithoutPassword(t *testing.T) {
	cases := []struct {
		enabled, notRequired types.Bool
		want                 bool
	}{
		{types.BoolValue(true), types.BoolValue(false), true},
		{types.BoolValue(true), types.BoolNull(), true},
		{types.BoolValue(true), types.BoolUnknown(), true},
		{types.BoolValue(true), types.BoolValue(true), false},
		{types.BoolValue(false), types.BoolValue(false), false},
		{types.BoolNull(), types.BoolValue(false), false},
		{types.BoolUnknown(), types.BoolValue(false), false},
	}
	for i, tc := range cases {
		if got := adUserEnabledWithoutPassword(tc.enabled, tc.notRequired); got != tc.want {
			t.Errorf("case %d: got %t want %t", i, got, tc.want)
		}
	}
}

func TestADUserPlanToInput(t *testing.T) {
	raw := adUserObj(t, map[string]tftypes.Value{
		"user_principal_name":      adStrV("jane@lab.priv"),
		"path":                     adStrV("OU=People,DC=lab,DC=priv"),
		"display_name":             adStrV("Jane Doe"),
		"description":              adStrV("desc"),
		"given_name":               adStrV("Jane"),
		"title":                    adStrV("Manager"),
		"manager":                  adStrV("CN=Boss,OU=People,DC=lab,DC=priv"),
		"po_box":                   adStrV("PO 9"),
		"enabled":                  adBoolV(true),
		"password_never_expires":   adBoolV(true),
		"account_expiration_date":  adStrV("2099-01-01T00:00:00Z"),
		"change_password_at_logon": adBoolV(true),
		"logon_workstations":       adListV("WS01", "WS02"),
	})
	m := adUserModelFromRaw(t, raw)
	in, diags := planToADUserInput(context.Background(), m)
	if diags.HasError() {
		t.Fatalf("planToADUserInput diags: %v", diags)
	}
	if in.Name != "Jane Doe" || in.SamAccountName != "jdoe" || in.GivenName != "Jane" ||
		in.Description != "desc" || in.Title != "Manager" || in.Manager == "" || in.POBox != "PO 9" {
		t.Errorf("scalar mapping wrong: %+v", in)
	}
	if in.UserPrincipalName == nil || *in.UserPrincipalName != "jane@lab.priv" {
		t.Errorf("UPN pointer = %v", in.UserPrincipalName)
	}
	if in.Path == nil || *in.Path != "OU=People,DC=lab,DC=priv" {
		t.Errorf("Path pointer = %v", in.Path)
	}
	if in.DisplayName == nil || *in.DisplayName != "Jane Doe" {
		t.Errorf("DisplayName pointer = %v", in.DisplayName)
	}
	if in.AccountExpirationDate == nil || *in.AccountExpirationDate != "2099-01-01T00:00:00Z" {
		t.Errorf("expiry pointer = %v", in.AccountExpirationDate)
	}
	if in.ChangePasswordAtLogon == nil || !*in.ChangePasswordAtLogon {
		t.Errorf("change pointer = %v", in.ChangePasswordAtLogon)
	}
	if len(in.LogonWorkstations) != 2 || in.LogonWorkstations[1] != "WS02" {
		t.Errorf("logon workstations = %v", in.LogonWorkstations)
	}
	if !in.Enabled || !in.PasswordNeverExpires {
		t.Errorf("bool mapping wrong: %+v", in)
	}

	// Null/empty pointer fields stay nil (never an explicit clear).
	m2 := adUserModelFromRaw(t, adUserObj(t, map[string]tftypes.Value{
		"user_principal_name": adStrV(""),
		"path":                adNullStrV(),
		"display_name":        adNullStrV(),
	}))
	in2, diags2 := planToADUserInput(context.Background(), m2)
	if diags2.HasError() {
		t.Fatalf("planToADUserInput(nulls) diags: %v", diags2)
	}
	if in2.UserPrincipalName != nil || in2.Path != nil || in2.DisplayName != nil || in2.AccountExpirationDate != nil || in2.ChangePasswordAtLogon != nil {
		t.Errorf("null/empty pointer fields must stay nil: %+v", in2)
	}
	if in2.LogonWorkstations != nil {
		t.Errorf("null logon list must stay nil, got %v", in2.LogonWorkstations)
	}
}

func TestADUserModelFromStateAndBack(t *testing.T) {
	st := adUserSampleADState()
	st.AccountExpirationDate = "2099-01-01T00:00:00Z"
	st.LogonWorkstations = []string{"WS01", "WS02"}
	m := adUserModelFromState(st)

	if m.ID.ValueString() != adUserTestGUID || m.SID.ValueString() != st.SID || m.DistinguishedName.ValueString() != st.DistinguishedName {
		t.Errorf("identity mapping wrong: %+v", m)
	}
	if m.GivenName.ValueString() != "Jane" || m.Title.ValueString() != "Manager" || m.POBox.ValueString() != "PO 9" {
		t.Errorf("plain string mapping wrong")
	}
	if m.Description.ValueString() != "old desc" {
		t.Errorf("description = %q", m.Description.ValueString())
	}
	if m.AccountExpirationDate.ValueString() != "2099-01-01T00:00:00Z" {
		t.Errorf("expiry = %q", m.AccountExpirationDate.ValueString())
	}
	if m.ChangePasswordAtLogon.ValueBool() || !m.CannotChangePassword.ValueBool() || !m.SmartcardLogonRequired.ValueBool() {
		t.Errorf("bool mapping wrong")
	}
	ctx := context.Background()
	var lws []types.String
	if diags := m.LogonWorkstations.ElementsAs(ctx, &lws, false); diags.HasError() || len(lws) != 2 {
		t.Errorf("logon list = %v diags %v", lws, diags)
	}

	// Empty expiry / nil workstations map to null (never-expires / unrestricted).
	st2 := adUserSampleADState()
	m2 := adUserModelFromState(st2)
	if !m2.AccountExpirationDate.IsNull() {
		t.Errorf("empty expiry must be null, got %q", m2.AccountExpirationDate.ValueString())
	}
	if !m2.LogonWorkstations.IsNull() {
		t.Error("nil logon workstations must be a null list")
	}

	// Round trip: model -> winclient state (the Update diff prior).
	back, diags := adUserStateFromModel(ctx, m)
	if diags.HasError() {
		t.Fatalf("adUserStateFromModel: %v", diags)
	}
	if back.ID != st.ID || back.SamAccountName != st.SamAccountName || back.Title != "Manager" ||
		back.AccountExpirationDate != "2099-01-01T00:00:00Z" || len(back.LogonWorkstations) != 2 {
		t.Errorf("round trip wrong: %+v", back)
	}
}

func TestADUserAddDiag(t *testing.T) {
	var diags diag.Diagnostics
	err := winclient.NewADUserError(winclient.ADUserErrorPermission, "access denied", errors.New("cause-detail"),
		map[string]string{"host": "winad01"})
	addADUserDiag(&diags, "Create windows_ad_user failed", err)
	if !diags.HasError() {
		t.Fatal("typed error must produce a diagnostic")
	}
	joined := strings.Join(luDiagDetails(diags), "\n")
	for _, want := range []string{"access denied", "permission_denied", "cause-detail", "winad01"} {
		if !strings.Contains(joined, want) {
			t.Errorf("diagnostic missing %q in %q", want, joined)
		}
	}

	var diags2 diag.Diagnostics
	addADUserDiag(&diags2, "Oops", errors.New("plain boom"))
	if !diags2.HasError() || !strings.Contains(luDiagDetails(diags2)[0], "plain boom") {
		t.Errorf("plain error mapping wrong: %v", luDiagDetails(diags2))
	}
}

// ---------------------------------------------------------------------------
// ModifyPlan (create-scoped enabled guard)
// ---------------------------------------------------------------------------

func adUserModifyPlanReq(t *testing.T, planRaw, stateRaw, configRaw tftypes.Value) (resource.ModifyPlanRequest, *resource.ModifyPlanResponse) {
	t.Helper()
	s := adUserTestSchema(t)
	req := resource.ModifyPlanRequest{
		Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
		State:  tfsdk.State{Schema: s, Raw: stateRaw},
		Config: tfsdk.Config{Schema: s, Raw: configRaw},
	}
	resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: planRaw}}
	return req, resp
}

func TestADUserModifyPlan_CreateGuard(t *testing.T) {
	objType := adUserTestObjectType(t)
	nullRaw := tftypes.NewValue(objType, nil)
	secret := "UserSecret!sentinel-9xQ"

	// Create, enabled, no password anywhere -> error on `enabled`.
	plan := adUserObj(t, map[string]tftypes.Value{"enabled": adBoolV(true), "password_not_required": adBoolV(false)})
	req, resp := adUserModifyPlanReq(t, plan, nullRaw, plan)
	(&windowsADUserResource{}).ModifyPlan(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("create enabled-without-password must error in ModifyPlan")
	}

	// Create, enabled, password_not_required=true -> ok.
	plan2 := adUserObj(t, map[string]tftypes.Value{"enabled": adBoolV(true), "password_not_required": adBoolV(true)})
	req, resp = adUserModifyPlanReq(t, plan2, nullRaw, plan2)
	(&windowsADUserResource{}).ModifyPlan(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("password_not_required must satisfy the guard: %v", resp.Diagnostics)
	}

	// Create, enabled, WriteOnly password present in CONFIG only
	// (plan carries null for WriteOnly) -> ok.
	plan3 := adUserObj(t, map[string]tftypes.Value{"enabled": adBoolV(true), "password_not_required": adBoolV(false)})
	config3 := adUserObj(t, map[string]tftypes.Value{"enabled": adBoolV(true), "password_not_required": adBoolV(false), "password_wo": adStrV(secret), "password_wo_version": adNumV(1)})
	req, resp = adUserModifyPlanReq(t, plan3, nullRaw, config3)
	(&windowsADUserResource{}).ModifyPlan(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("config password_wo must satisfy the guard: %v", resp.Diagnostics)
	}

	// Create, disabled, no password -> ok.
	plan4 := adUserObj(t, map[string]tftypes.Value{"enabled": adBoolV(false)})
	req, resp = adUserModifyPlanReq(t, plan4, nullRaw, plan4)
	(&windowsADUserResource{}).ModifyPlan(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("disabled create must pass: %v", resp.Diagnostics)
	}

	// Update (state present), enabled, no password in config -> ok:
	// the guard is create-scoped (password may have been set earlier).
	state5 := adUserObj(t, map[string]tftypes.Value{"id": adStrV(adUserTestGUID)})
	req, resp = adUserModifyPlanReq(t, plan, state5, plan)
	(&windowsADUserResource{}).ModifyPlan(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("update must not apply the create guard: %v", resp.Diagnostics)
	}

	// Destroy (null plan) -> no-op even with state present.
	req, resp = adUserModifyPlanReq(t, nullRaw, state5, nullRaw)
	(&windowsADUserResource{}).ModifyPlan(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("destroy plan must be a no-op: %v", resp.Diagnostics)
	}
}

// TestADUserModifyPlan_UpdateMarksDNUnknownOnMoveOrRename pins F02:
// a successful move (path change) or rename (name change) changes the
// distinguished name, so ModifyPlan must mark it unknown in the plan
// instead of letting UseStateForUnknown carry the prior DN as a known
// value (which Terraform core rejects as inconsistent after apply).
// Unchanged updates keep the prior DN, and unknown planned path/name
// values never trigger marking (and never error).
func TestADUserModifyPlan_UpdateMarksDNUnknownOnMoveOrRename(t *testing.T) {
	ctx := context.Background()
	unkStr := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	const oldPath = "OU=People,DC=lab,DC=priv"
	const oldDN = "CN=Jane Doe,OU=People,DC=lab,DC=priv"

	stateRaw := adUserObj(t, map[string]tftypes.Value{
		"id":                 adStrV(adUserTestGUID),
		"path":               adStrV(oldPath),
		"distinguished_name": adStrV(oldDN),
	})

	run := func(t *testing.T, planRaw tftypes.Value) windowsADUserModel {
		t.Helper()
		req, resp := adUserModifyPlanReq(t, planRaw, stateRaw, planRaw)
		(&windowsADUserResource{}).ModifyPlan(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("ModifyPlan diagnostics: %v", resp.Diagnostics)
		}
		var m windowsADUserModel
		if diags := resp.Plan.Get(ctx, &m); diags.HasError() {
			t.Fatalf("plan Get after ModifyPlan: %v", diags)
		}
		return m
	}
	planWith := func(overrides map[string]tftypes.Value) tftypes.Value {
		base := map[string]tftypes.Value{
			"id":                 adStrV(adUserTestGUID),
			"path":               adStrV(oldPath),
			"distinguished_name": adStrV(oldDN),
		}
		for k, v := range overrides {
			base[k] = v
		}
		return adUserObj(t, base)
	}

	t.Run("path change marks DN unknown", func(t *testing.T) {
		m := run(t, planWith(map[string]tftypes.Value{"path": adStrV("OU=Other,DC=lab,DC=priv")}))
		if !m.DistinguishedName.IsUnknown() {
			t.Errorf("distinguished_name = %v, want unknown after a planned move", m.DistinguishedName)
		}
		if m.Path.ValueString() != "OU=Other,DC=lab,DC=priv" {
			t.Errorf("path = %q, want the planned new path preserved", m.Path.ValueString())
		}
	})

	t.Run("name change marks DN unknown", func(t *testing.T) {
		m := run(t, planWith(map[string]tftypes.Value{"name": adStrV("Jane Smith")}))
		if !m.DistinguishedName.IsUnknown() {
			t.Errorf("distinguished_name = %v, want unknown after a planned rename", m.DistinguishedName)
		}
		if m.Path.ValueString() != oldPath {
			t.Errorf("path = %q, want the unchanged parent DN preserved", m.Path.ValueString())
		}
	})

	t.Run("no path or name change preserves DN from state", func(t *testing.T) {
		m := run(t, planWith(nil))
		if m.DistinguishedName.IsUnknown() || m.DistinguishedName.IsNull() {
			t.Fatalf("distinguished_name = %v, want the known prior value preserved", m.DistinguishedName)
		}
		if m.DistinguishedName.ValueString() != oldDN {
			t.Errorf("distinguished_name = %q, want %q", m.DistinguishedName.ValueString(), oldDN)
		}
	})

	// Unknown planned path/name is reachable on update via a
	// same-apply cross-resource computed value: it resolves at apply
	// and may move/rename the object, so DN must be marked unknown
	// exactly like a known-different value (Equal is false for
	// unknown != known).
	t.Run("unknown planned path marks DN unknown", func(t *testing.T) {
		m := run(t, planWith(map[string]tftypes.Value{"path": unkStr}))
		if !m.DistinguishedName.IsUnknown() {
			t.Errorf("distinguished_name = %v, want unknown when planned path is unknown", m.DistinguishedName)
		}
	})

	t.Run("unknown planned name marks DN unknown", func(t *testing.T) {
		m := run(t, planWith(map[string]tftypes.Value{"name": unkStr}))
		if !m.DistinguishedName.IsUnknown() {
			t.Errorf("distinguished_name = %v, want unknown when planned name is unknown", m.DistinguishedName)
		}
	})
}

// TestADUserDNCanonicalisation_F19 pins mechanism B
// (spelling-preserving echo) for the four convergence directions.
// AD returns DNs in escaped canonical form; the configuration may
// spell the same DN unescaped. Create must echo the planned
// spelling, ModifyPlan must fold a spelling-only update diff back
// to the prior spelling without marking distinguished_name unknown,
// Update must echo the planned spelling, and Read must keep the
// recorded spelling — while genuine DN changes still surface.
func TestADUserDNCanonicalisation_F19(t *testing.T) {
	ctx := context.Background()
	const (
		pathEscaped   = `OU=tfacc-OU (A \#B),DC=lab,DC=priv`
		pathUnescaped = `OU=tfacc-OU (A #B),DC=lab,DC=priv`
		mgrEscaped    = `CN=Doe\, John mgr \#Hash,CN=Users,DC=lab,DC=priv`
		mgrUnescaped  = `CN=Doe\, John mgr #Hash,CN=Users,DC=lab,DC=priv`
		dnEscaped     = `CN=tfacc-dn1 \#Hash,OU=tfacc-OU (A \#B),DC=lab,DC=priv`
	)
	s := adUserTestSchema(t)

	observedEscaped := func() *winclient.ADUserState {
		st := adUserSampleADState()
		st.Name = "tfacc-dn1 #Hash"
		st.DistinguishedName = dnEscaped
		st.Path = pathEscaped
		st.Manager = mgrEscaped
		return st
	}

	t.Run("create with unescaped DNs echoes planned spelling", func(t *testing.T) {
		fake := &fakeADUserClient{createOut: observedEscaped()}
		r := &windowsADUserResource{client: fake}
		planRaw := adUserObj(t, map[string]tftypes.Value{
			"name": adStrV("tfacc-dn1 #Hash"), "path": adStrV(pathUnescaped), "manager": adStrV(mgrUnescaped),
		})
		req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: s, Raw: planRaw}, Config: tfsdk.Config{Schema: s, Raw: planRaw}}
		resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
		r.Create(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Create diags: %v", luDiagDetails(resp.Diagnostics))
		}
		var out windowsADUserModel
		if diags := resp.State.Get(ctx, &out); diags.HasError() {
			t.Fatalf("Get state: %v", diags)
		}
		if out.Path.ValueString() != pathUnescaped {
			t.Errorf("state path = %q, want planned spelling %q", out.Path.ValueString(), pathUnescaped)
		}
		if out.Manager.ValueString() != mgrUnescaped {
			t.Errorf("state manager = %q, want planned spelling %q", out.Manager.ValueString(), mgrUnescaped)
		}
		// name is not a DN: the raw "#" spelling passes through.
		if out.Name.ValueString() != "tfacc-dn1 #Hash" {
			t.Errorf("state name = %q, want raw %q", out.Name.ValueString(), "tfacc-dn1 #Hash")
		}
		if out.DistinguishedName.ValueString() != dnEscaped {
			t.Errorf("state distinguished_name = %q, want AD-canonical %q", out.DistinguishedName.ValueString(), dnEscaped)
		}
	})

	t.Run("create with escaped DNs keeps escaped spelling", func(t *testing.T) {
		fake := &fakeADUserClient{createOut: observedEscaped()}
		r := &windowsADUserResource{client: fake}
		planRaw := adUserObj(t, map[string]tftypes.Value{
			"name": adStrV("tfacc-dn1 #Hash"), "path": adStrV(pathEscaped), "manager": adStrV(mgrEscaped),
		})
		req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: s, Raw: planRaw}, Config: tfsdk.Config{Schema: s, Raw: planRaw}}
		resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
		r.Create(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Create diags: %v", luDiagDetails(resp.Diagnostics))
		}
		var out windowsADUserModel
		if diags := resp.State.Get(ctx, &out); diags.HasError() {
			t.Fatalf("Get state: %v", diags)
		}
		if out.Path.ValueString() != pathEscaped || out.Manager.ValueString() != mgrEscaped {
			t.Errorf("state path/manager = %q/%q, want escaped spellings", out.Path.ValueString(), out.Manager.ValueString())
		}
	})

	modifyPlan := func(t *testing.T, priorPath, priorMgr, planPath, planMgr string) windowsADUserModel {
		t.Helper()
		stateRaw := adUserObj(t, map[string]tftypes.Value{
			"id": adStrV(adUserTestGUID), "path": adStrV(priorPath), "manager": adStrV(priorMgr),
			"distinguished_name": adStrV(dnEscaped),
		})
		planRaw := adUserObj(t, map[string]tftypes.Value{
			"id": adStrV(adUserTestGUID), "path": adStrV(planPath), "manager": adStrV(planMgr),
			"distinguished_name": adStrV(dnEscaped),
		})
		req, resp := adUserModifyPlanReq(t, planRaw, stateRaw, planRaw)
		(&windowsADUserResource{}).ModifyPlan(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("ModifyPlan diags: %v", resp.Diagnostics)
		}
		var m windowsADUserModel
		if diags := resp.Plan.Get(ctx, &m); diags.HasError() {
			t.Fatalf("plan Get after ModifyPlan: %v", diags)
		}
		return m
	}

	t.Run("escaped state to unescaped config folds plan, DN stays known", func(t *testing.T) {
		m := modifyPlan(t, pathEscaped, mgrEscaped, pathUnescaped, mgrUnescaped)
		if m.Path.ValueString() != pathEscaped {
			t.Errorf("planned path = %q, want folded prior spelling %q", m.Path.ValueString(), pathEscaped)
		}
		if m.Manager.ValueString() != mgrEscaped {
			t.Errorf("planned manager = %q, want folded prior spelling %q", m.Manager.ValueString(), mgrEscaped)
		}
		if m.DistinguishedName.IsUnknown() {
			t.Error("distinguished_name must stay known for a spelling-only path difference")
		}
	})

	t.Run("unescaped state to escaped config folds plan, DN stays known", func(t *testing.T) {
		m := modifyPlan(t, pathUnescaped, mgrUnescaped, pathEscaped, mgrEscaped)
		if m.Path.ValueString() != pathUnescaped {
			t.Errorf("planned path = %q, want folded prior spelling %q", m.Path.ValueString(), pathUnescaped)
		}
		if m.Manager.ValueString() != mgrUnescaped {
			t.Errorf("planned manager = %q, want folded prior spelling %q", m.Manager.ValueString(), mgrUnescaped)
		}
		if m.DistinguishedName.IsUnknown() {
			t.Error("distinguished_name must stay known for a spelling-only path difference")
		}
	})

	t.Run("spaced and case variants fold too", func(t *testing.T) {
		m := modifyPlan(t, pathEscaped, mgrEscaped,
			`ou=tfacc-ou (a #b), dc=LAB, dc=priv`, mgrUnescaped)
		if m.Path.ValueString() != pathEscaped {
			t.Errorf("planned path = %q, want folded prior spelling %q", m.Path.ValueString(), pathEscaped)
		}
		if m.DistinguishedName.IsUnknown() {
			t.Error("distinguished_name must stay known for a spelling-only path difference")
		}
	})

	t.Run("genuinely different path still marks DN unknown", func(t *testing.T) {
		m := modifyPlan(t, pathEscaped, mgrEscaped,
			`OU=tfacc-OU (A #C),DC=lab,DC=priv`, mgrEscaped)
		if !m.DistinguishedName.IsUnknown() {
			t.Error("distinguished_name must be unknown after a genuine move")
		}
		if m.Path.ValueString() != `OU=tfacc-OU (A #C),DC=lab,DC=priv` {
			t.Errorf("planned path = %q, want the genuine new path", m.Path.ValueString())
		}
	})

	update := func(t *testing.T, priorPath, priorMgr, planPath, planMgr string, out *winclient.ADUserState) windowsADUserModel {
		t.Helper()
		fake := &fakeADUserClient{updateOut: out}
		r := &windowsADUserResource{client: fake}
		stateRaw := adUserObj(t, map[string]tftypes.Value{
			"id": adStrV(adUserTestGUID), "path": adStrV(priorPath), "manager": adStrV(priorMgr),
			"distinguished_name": adStrV(dnEscaped), "description": adStrV("old desc"),
		})
		planRaw := adUserObj(t, map[string]tftypes.Value{
			"id": adStrV(adUserTestGUID), "path": adStrV(planPath), "manager": adStrV(planMgr),
			"distinguished_name": adStrV(dnEscaped), "description": adStrV("new desc"),
		})
		req := resource.UpdateRequest{
			Plan: tfsdk.Plan{Schema: s, Raw: planRaw}, State: tfsdk.State{Schema: s, Raw: stateRaw},
			Config: tfsdk.Config{Schema: s, Raw: planRaw},
		}
		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: stateRaw}}
		r.Update(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Update diags: %v", luDiagDetails(resp.Diagnostics))
		}
		var m windowsADUserModel
		if diags := resp.State.Get(ctx, &m); diags.HasError() {
			t.Fatalf("Get state: %v", diags)
		}
		return m
	}

	t.Run("update escaped state to unescaped plan echoes plan spelling", func(t *testing.T) {
		m := update(t, pathEscaped, mgrEscaped, pathUnescaped, mgrUnescaped, observedEscaped())
		if m.Path.ValueString() != pathUnescaped || m.Manager.ValueString() != mgrUnescaped {
			t.Errorf("state path/manager = %q/%q, want unescaped plan spellings", m.Path.ValueString(), m.Manager.ValueString())
		}
	})

	t.Run("update unescaped state to escaped plan echoes plan spelling", func(t *testing.T) {
		m := update(t, pathUnescaped, mgrUnescaped, pathEscaped, mgrEscaped, observedEscaped())
		if m.Path.ValueString() != pathEscaped || m.Manager.ValueString() != mgrEscaped {
			t.Errorf("state path/manager = %q/%q, want escaped plan spellings", m.Path.ValueString(), m.Manager.ValueString())
		}
	})

	t.Run("read keeps recorded spelling, surfaces genuine drift", func(t *testing.T) {
		fake := &fakeADUserClient{readOut: observedEscaped()}
		r := &windowsADUserResource{client: fake}
		stateRaw := adUserObj(t, map[string]tftypes.Value{
			"id": adStrV(adUserTestGUID), "path": adStrV(pathUnescaped), "manager": adStrV(mgrUnescaped),
		})
		st := tfsdk.State{Schema: s, Raw: stateRaw}
		req := resource.ReadRequest{State: st}
		resp := &resource.ReadResponse{State: st}
		r.Read(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Read diags: %v", luDiagDetails(resp.Diagnostics))
		}
		var out windowsADUserModel
		if diags := resp.State.Get(ctx, &out); diags.HasError() {
			t.Fatalf("Get state: %v", diags)
		}
		if out.Path.ValueString() != pathUnescaped || out.Manager.ValueString() != mgrUnescaped {
			t.Errorf("refreshed path/manager = %q/%q, want recorded unescaped spellings", out.Path.ValueString(), out.Manager.ValueString())
		}

		drifted := observedEscaped()
		drifted.Path = `OU=Other,DC=lab,DC=priv`
		fake.readOut = drifted
		resp2 := &resource.ReadResponse{State: st}
		r.Read(ctx, req, resp2)
		if resp2.Diagnostics.HasError() {
			t.Fatalf("Read (drift) diags: %v", luDiagDetails(resp2.Diagnostics))
		}
		var out2 windowsADUserModel
		if diags := resp2.State.Get(ctx, &out2); diags.HasError() {
			t.Fatalf("Get state (drift): %v", diags)
		}
		if out2.Path.ValueString() != `OU=Other,DC=lab,DC=priv` {
			t.Errorf("drifted path = %q, want observed %q", out2.Path.ValueString(), `OU=Other,DC=lab,DC=priv`)
		}
	})
}

// ---------------------------------------------------------------------------
// Create handler
// ---------------------------------------------------------------------------

func TestADUserCreate_HandlerHappyPaths(t *testing.T) {
	secret := "UserSecret!sentinel-9xQ"

	t.Run("disabled without password", func(t *testing.T) {
		fake := &fakeADUserClient{createOut: adUserSampleADState()}
		r := &windowsADUserResource{client: fake}
		s := adUserTestSchema(t)
		planRaw := adUserObj(t, map[string]tftypes.Value{
			"description": adStrV("old desc"), "given_name": adStrV("Jane"),
		})
		req := resource.CreateRequest{
			Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
			Config: tfsdk.Config{Schema: s, Raw: planRaw},
		}
		resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
		r.Create(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Create diags: %v", luDiagDetails(resp.Diagnostics))
		}
		if fake.createCalls != 1 || fake.createPassword != "" {
			t.Errorf("calls=%d password=%q, want 1/empty", fake.createCalls, fake.createPassword)
		}
		if fake.createInput.Name != "Jane Doe" || fake.createInput.SamAccountName != "jdoe" || fake.createInput.GivenName != "Jane" {
			t.Errorf("input = %+v", fake.createInput)
		}
		var st windowsADUserModel
		if diags := resp.State.Get(context.Background(), &st); diags.HasError() {
			t.Fatalf("Get state: %v", diags)
		}
		if st.ID.ValueString() != adUserTestGUID || st.SamAccountName.ValueString() != "jdoe" {
			t.Errorf("state = %+v", st)
		}
		if !st.PasswordWoVersion.IsNull() {
			t.Errorf("version must mirror the (null) plan version, got %v", st.PasswordWoVersion)
		}
		// WriteOnly material must never land in state.
		if !st.PasswordWO.IsNull() && !st.PasswordWO.IsUnknown() && st.PasswordWO.ValueString() != "" {
			t.Errorf("password_wo leaked into state: %q", st.PasswordWO.ValueString())
		}
	})

	t.Run("enabled with config password", func(t *testing.T) {
		fake := &fakeADUserClient{createOut: adUserSampleADState()}
		r := &windowsADUserResource{client: fake}
		s := adUserTestSchema(t)
		// Plan password_wo is null at apply time (WriteOnly); config carries it.
		planRaw := adUserObj(t, map[string]tftypes.Value{
			"enabled": adBoolV(true), "password_wo_version": adNumV(1),
		})
		configRaw := adUserObj(t, map[string]tftypes.Value{
			"enabled": adBoolV(true), "password_wo_version": adNumV(1), "password_wo": adStrV(secret),
		})
		req := resource.CreateRequest{
			Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
			Config: tfsdk.Config{Schema: s, Raw: configRaw},
		}
		resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
		r.Create(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Create diags: %v", luDiagDetails(resp.Diagnostics))
		}
		if fake.createPassword != secret {
			t.Errorf("client password = %q, want the config WriteOnly value", fake.createPassword)
		}
		var st windowsADUserModel
		if diags := resp.State.Get(context.Background(), &st); diags.HasError() {
			t.Fatalf("Get state: %v", diags)
		}
		if st.PasswordWoVersion.ValueInt64() != 1 {
			t.Errorf("version = %v, want 1", st.PasswordWoVersion)
		}
		if !st.PasswordWO.IsNull() {
			t.Errorf("password_wo must be null in state, got %v (%q)", st.PasswordWO, st.PasswordWO.ValueString())
		}
	})
}

func TestADUserCreate_HandlerGuardsAndPartialFailure(t *testing.T) {
	s := adUserTestSchema(t)

	t.Run("enabled without password is pre-flight, no remote call", func(t *testing.T) {
		fake := &fakeADUserClient{}
		r := &windowsADUserResource{client: fake}
		planRaw := adUserObj(t, map[string]tftypes.Value{"enabled": adBoolV(true), "password_not_required": adBoolV(false)})
		req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: s, Raw: planRaw}, Config: tfsdk.Config{Schema: s, Raw: planRaw}}
		resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
		r.Create(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected enabled-without-password diagnostic")
		}
		if fake.createCalls != 0 {
			t.Errorf("pre-flight guard made %d remote calls, want 0", fake.createCalls)
		}
	})

	t.Run("already exists error-only", func(t *testing.T) {
		fake := &fakeADUserClient{createErr: winclient.NewADUserError(winclient.ADUserErrorAlreadyExists, "user already exists", nil, nil)}
		r := &windowsADUserResource{client: fake}
		planRaw := adUserObj(t, nil)
		req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: s, Raw: planRaw}, Config: tfsdk.Config{Schema: s, Raw: planRaw}}
		resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
		r.Create(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected already_exists diagnostic")
		}
		// Error-only contract (nil state from the client): the handler
		// only calls State.Set when the returned state is non-nil, so
		// no GUID-bearing state may appear. (The zero tftypes.Value Raw
		// of an untouched tfsdk.State cannot be safely interrogated, so
		// the observable contract pinned here is the diagnostic itself,
		// complementing the partial-failure case below which does
		// persist state.)
	})

	t.Run("partial failure persists state without advancing version", func(t *testing.T) {
		fake := &fakeADUserClient{
			createOut: adUserSampleADState(), // disabled observed account
			createErr: winclient.NewADUserError(winclient.ADUserErrorPasswordPolicy, "password rejected by policy", nil, nil),
		}
		r := &windowsADUserResource{client: fake}
		planRaw := adUserObj(t, map[string]tftypes.Value{
			"enabled": adBoolV(true), "password_wo_version": adNumV(1),
		})
		configRaw := adUserObj(t, map[string]tftypes.Value{
			"enabled": adBoolV(true), "password_wo_version": adNumV(1), "password_wo": adStrV("UserSecret!sentinel-9xQ"),
		})
		req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: s, Raw: planRaw}, Config: tfsdk.Config{Schema: s, Raw: configRaw}}
		resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
		r.Create(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected partial-failure diagnostic")
		}
		var st windowsADUserModel
		if diags := resp.State.Get(context.Background(), &st); diags.HasError() {
			t.Fatalf("partial state must be persisted (Get): %v", diags)
		}
		if st.ID.ValueString() != adUserTestGUID || st.Enabled.ValueBool() {
			t.Errorf("persisted state = id %q enabled %v, want observed disabled account", st.ID.ValueString(), st.Enabled.ValueBool())
		}
		if !st.PasswordWoVersion.IsNull() {
			t.Errorf("password_wo_version must NOT advance on partial failure, got %v", st.PasswordWoVersion)
		}
	})
}

// ---------------------------------------------------------------------------
// Read handler
// ---------------------------------------------------------------------------

func TestADUserRead_Handler(t *testing.T) {
	s := adUserTestSchema(t)

	t.Run("happy path preserves version and timeouts", func(t *testing.T) {
		fake := &fakeADUserClient{readOut: adUserSampleADState()}
		r := &windowsADUserResource{client: fake}
		stateRaw := adUserObj(t, map[string]tftypes.Value{
			"id":                  adStrV(adUserTestGUID),
			"password_wo_version": adNumV(3),
			"timeouts":            adUserTimeoutsV(t, "read", "7m"),
		})
		st := tfsdk.State{Schema: s, Raw: stateRaw}
		req := resource.ReadRequest{State: st}
		resp := &resource.ReadResponse{State: st}
		r.Read(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Read diags: %v", luDiagDetails(resp.Diagnostics))
		}
		if fake.readID != adUserTestGUID {
			t.Errorf("read id = %q", fake.readID)
		}
		var out windowsADUserModel
		if diags := resp.State.Get(context.Background(), &out); diags.HasError() {
			t.Fatalf("Get state: %v", diags)
		}
		if out.PasswordWoVersion.ValueInt64() != 3 {
			t.Errorf("password_wo_version must be preserved from prior state, got %v", out.PasswordWoVersion)
		}
		if out.Title.ValueString() != "Manager" || out.SamAccountName.ValueString() != "jdoe" {
			t.Errorf("refreshed state wrong: %+v", out)
		}
	})

	t.Run("vanished user removes state", func(t *testing.T) {
		fake := &fakeADUserClient{readOut: nil, readErr: nil}
		r := &windowsADUserResource{client: fake}
		stateRaw := adUserObj(t, map[string]tftypes.Value{"id": adStrV(adUserTestGUID)})
		st := tfsdk.State{Schema: s, Raw: stateRaw}
		req := resource.ReadRequest{State: st}
		resp := &resource.ReadResponse{State: st}
		r.Read(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Read diags: %v", luDiagDetails(resp.Diagnostics))
		}
		if !resp.State.Raw.IsNull() {
			t.Error("state must be removed when the user vanished")
		}
	})

	t.Run("remote error surfaces", func(t *testing.T) {
		fake := &fakeADUserClient{readErr: winclient.NewADUserError(winclient.ADUserErrorPermission, "denied", nil, nil)}
		r := &windowsADUserResource{client: fake}
		stateRaw := adUserObj(t, map[string]tftypes.Value{"id": adStrV(adUserTestGUID)})
		st := tfsdk.State{Schema: s, Raw: stateRaw}
		req := resource.ReadRequest{State: st}
		resp := &resource.ReadResponse{State: st}
		r.Read(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected read diagnostic")
		}
	})
}

// ---------------------------------------------------------------------------
// Update handler
// ---------------------------------------------------------------------------

func TestADUserUpdate_Handler(t *testing.T) {
	s := adUserTestSchema(t)
	secret := "UserSecret!sentinel-9xQ"
	priorRaw := func(overrides map[string]tftypes.Value) tftypes.Value {
		base := map[string]tftypes.Value{
			"id": adStrV(adUserTestGUID), "description": adStrV("old desc"),
			"password_wo_version": adNumV(1), "enabled": adBoolV(false),
		}
		for k, v := range overrides {
			base[k] = v
		}
		return adUserObj(t, base)
	}

	t.Run("in-place update without rotation", func(t *testing.T) {
		fake := &fakeADUserClient{updateOut: adUserSampleADState()}
		r := &windowsADUserResource{client: fake}
		planRaw := adUserObj(t, map[string]tftypes.Value{
			"id": adStrV(adUserTestGUID), "description": adStrV("new desc"),
			"password_wo_version": adNumV(1), "enabled": adBoolV(false),
		})
		req := resource.UpdateRequest{
			Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
			State:  tfsdk.State{Schema: s, Raw: priorRaw(nil)},
			Config: tfsdk.Config{Schema: s, Raw: planRaw},
		}
		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: priorRaw(nil)}}
		r.Update(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Update diags: %v", luDiagDetails(resp.Diagnostics))
		}
		if fake.updateCalls != 1 || fake.updatePassword != "" {
			t.Errorf("calls=%d password=%q, want 1 with no rotation", fake.updateCalls, fake.updatePassword)
		}
		if fake.updateID != adUserTestGUID || fake.updateInput.Description != "new desc" {
			t.Errorf("update args id=%q input.Description=%q", fake.updateID, fake.updateInput.Description)
		}
		if fake.updatePrior == nil || fake.updatePrior.Description != "old desc" {
			t.Errorf("prior passed to client = %+v", fake.updatePrior)
		}
		var out windowsADUserModel
		if diags := resp.State.Get(context.Background(), &out); diags.HasError() {
			t.Fatalf("Get state: %v", diags)
		}
		if out.PasswordWoVersion.ValueInt64() != 1 {
			t.Errorf("version must stay at plan value 1, got %v", out.PasswordWoVersion)
		}
	})

	t.Run("rotation with config password", func(t *testing.T) {
		fake := &fakeADUserClient{updateOut: adUserSampleADState()}
		r := &windowsADUserResource{client: fake}
		planRaw := priorRaw(map[string]tftypes.Value{"password_wo_version": adNumV(2)})
		configRaw := priorRaw(map[string]tftypes.Value{"password_wo_version": adNumV(2), "password_wo": adStrV(secret)})
		req := resource.UpdateRequest{
			Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
			State:  tfsdk.State{Schema: s, Raw: priorRaw(nil)},
			Config: tfsdk.Config{Schema: s, Raw: configRaw},
		}
		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: priorRaw(nil)}}
		r.Update(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Update diags: %v", luDiagDetails(resp.Diagnostics))
		}
		if fake.updatePassword != secret {
			t.Errorf("rotation password = %q, want config value", fake.updatePassword)
		}
		var out windowsADUserModel
		if diags := resp.State.Get(context.Background(), &out); diags.HasError() {
			t.Fatalf("Get state: %v", diags)
		}
		if out.PasswordWoVersion.ValueInt64() != 2 {
			t.Errorf("version must advance to plan 2 on success, got %v", out.PasswordWoVersion)
		}
	})

	t.Run("rotation without material is pre-flight", func(t *testing.T) {
		fake := &fakeADUserClient{}
		r := &windowsADUserResource{client: fake}
		planRaw := priorRaw(map[string]tftypes.Value{"password_wo_version": adNumV(2)})
		req := resource.UpdateRequest{
			Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
			State:  tfsdk.State{Schema: s, Raw: priorRaw(nil)},
			Config: tfsdk.Config{Schema: s, Raw: planRaw},
		}
		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: priorRaw(nil)}}
		r.Update(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected rotation-without-material diagnostic")
		}
		if fake.updateCalls != 0 {
			t.Errorf("pre-flight made %d remote calls, want 0", fake.updateCalls)
		}
	})

	t.Run("partial failure restores prior version", func(t *testing.T) {
		fake := &fakeADUserClient{
			updateOut: adUserSampleADState(),
			updateErr: winclient.NewADUserError(winclient.ADUserErrorPasswordPolicy, "policy rejection", nil, nil),
		}
		r := &windowsADUserResource{client: fake}
		planRaw := priorRaw(map[string]tftypes.Value{"password_wo_version": adNumV(2)})
		configRaw := priorRaw(map[string]tftypes.Value{"password_wo_version": adNumV(2), "password_wo": adStrV(secret)})
		req := resource.UpdateRequest{
			Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
			State:  tfsdk.State{Schema: s, Raw: priorRaw(nil)},
			Config: tfsdk.Config{Schema: s, Raw: configRaw},
		}
		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: priorRaw(nil)}}
		r.Update(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected partial-failure diagnostic")
		}
		var out windowsADUserModel
		if diags := resp.State.Get(context.Background(), &out); diags.HasError() {
			t.Fatalf("partial state must be persisted: %v", diags)
		}
		if out.PasswordWoVersion.ValueInt64() != 1 {
			t.Errorf("version must be restored from prior (1), got %v", out.PasswordWoVersion)
		}
	})
}

// ---------------------------------------------------------------------------
// Delete handler
// ---------------------------------------------------------------------------

func TestADUserDelete_Handler(t *testing.T) {
	s := adUserTestSchema(t)
	stateRaw := adUserObj(t, map[string]tftypes.Value{"id": adStrV(adUserTestGUID)})

	fake := &fakeADUserClient{}
	r := &windowsADUserResource{client: fake}
	st := tfsdk.State{Schema: s, Raw: stateRaw}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: st}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete diags: %v", luDiagDetails(resp.Diagnostics))
	}
	if fake.deleteID != adUserTestGUID || fake.deleteCalls != 1 {
		t.Errorf("delete calls=%d id=%q", fake.deleteCalls, fake.deleteID)
	}

	// not_found from the client is swallowed by the handler too
	// (defense in depth: the winclient already treats it as success).
	fake2 := &fakeADUserClient{deleteErr: winclient.NewADUserError(winclient.ADUserErrorNotFound, "gone", nil, nil)}
	r2 := &windowsADUserResource{client: fake2}
	resp2 := &resource.DeleteResponse{}
	r2.Delete(context.Background(), resource.DeleteRequest{State: st}, resp2)
	if resp2.Diagnostics.HasError() {
		t.Errorf("typed not_found must be success, got %v", luDiagDetails(resp2.Diagnostics))
	}

	fake3 := &fakeADUserClient{deleteErr: winclient.NewADUserError(winclient.ADUserErrorPermission, "denied", nil, nil)}
	r3 := &windowsADUserResource{client: fake3}
	resp3 := &resource.DeleteResponse{}
	r3.Delete(context.Background(), resource.DeleteRequest{State: st}, resp3)
	if !resp3.Diagnostics.HasError() {
		t.Error("permission_denied delete must error")
	}
}

// ---------------------------------------------------------------------------
// Import handler
// ---------------------------------------------------------------------------

func TestADUserImport_Handler(t *testing.T) {
	s := adUserTestSchema(t)

	t.Run("happy path trims identity and nulls password markers", func(t *testing.T) {
		fake := &fakeADUserClient{importOut: adUserSampleADState()}
		r := &windowsADUserResource{client: fake}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: "  jdoe  "}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Import diags: %v", luDiagDetails(resp.Diagnostics))
		}
		if fake.importIdentity != "jdoe" {
			t.Errorf("identity = %q, want trimmed jdoe", fake.importIdentity)
		}
		var out windowsADUserModel
		if diags := resp.State.Get(context.Background(), &out); diags.HasError() {
			t.Fatalf("Get imported state: %v", diags)
		}
		if out.ID.ValueString() != adUserTestGUID || out.SamAccountName.ValueString() != "jdoe" {
			t.Errorf("imported identity fields wrong: %+v", out)
		}
		if !out.PasswordWoVersion.IsNull() {
			t.Errorf("password_wo_version must be null after import, got %v", out.PasswordWoVersion)
		}
	})

	t.Run("empty identity", func(t *testing.T) {
		fake := &fakeADUserClient{}
		r := &windowsADUserResource{client: fake}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: "   "}, resp)
		if !resp.Diagnostics.HasError() || fake.importCalls != 0 {
			t.Errorf("empty identity: diags=%v calls=%d, want error + 0 calls", resp.Diagnostics, fake.importCalls)
		}
	})

	t.Run("nil client", func(t *testing.T) {
		r := &windowsADUserResource{}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: "jdoe"}, resp)
		if !resp.Diagnostics.HasError() {
			t.Error("nil client import must error, not panic")
		}
	})

	t.Run("not found and typed error", func(t *testing.T) {
		fake := &fakeADUserClient{importErr: winclient.NewADUserError(winclient.ADUserErrorNotFound, "no such user", nil, nil)}
		r := &windowsADUserResource{client: fake}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: "ghost"}, resp)
		if !resp.Diagnostics.HasError() {
			t.Error("import not_found must error")
		}
		if !strings.Contains(luDiagDetails(resp.Diagnostics)[0], "not_found") {
			t.Errorf("diagnostic must carry the kind: %v", luDiagDetails(resp.Diagnostics))
		}

		fake2 := &fakeADUserClient{importOut: nil, importErr: nil}
		r2 := &windowsADUserResource{client: fake2}
		resp2 := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
		r2.ImportState(context.Background(), resource.ImportStateRequest{ID: "ghost"}, resp2)
		if !resp2.Diagnostics.HasError() {
			t.Error("import returning (nil, nil) must error as not found")
		}
	})
}
