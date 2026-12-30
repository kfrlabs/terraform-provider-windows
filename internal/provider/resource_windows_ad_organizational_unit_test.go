// Package provider — unit tests for windows_ad_organizational_unit resource.
//
// These tests exercise the schema, validators, plan/state conversions,
// ModifyPlan DN handling and the CRUD/Import handlers without SSH: a
// fakeADOrganizationalUnitClient is injected into
// windowsADOrganizationalUnitResource.client.
//
// Spec points pinned here (issue #532):
//   - nothing is ForceNew (rename/move/set in place; no RequiresReplace)
//   - plain strings are Optional+Computed with a static "" default
//     (clear on update, omit on create); path is a non-clearable DN
//   - protected_from_accidental_deletion defaults to true
//   - managed_by is a DN only (the cmdlet rejects a GUID, lab-proven)
//   - ADR-0012: partial Create/Update failures persist observed state
//   - Read of a vanished OU removes state; Delete not_found is success
//   - Import by GUID or DN; destroy of a protected OU surfaces the
//     typed actionable diagnostic
package provider

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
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

type fakeADOrganizationalUnitClient struct {
	createOut   *winclient.ADOrganizationalUnitState
	createErr   error
	createInput winclient.ADOrganizationalUnitInput
	createCalls int
	readOut     *winclient.ADOrganizationalUnitState
	readErr     error
	readID      string
	readCalls   int
	updateOut   *winclient.ADOrganizationalUnitState
	updateErr   error
	updateID    string
	updatePrior *winclient.ADOrganizationalUnitState
	updateInput winclient.ADOrganizationalUnitInput
	updateCalls int
	deleteErr   error
	deleteID    string
	deleteCalls int
	importOut   *winclient.ADOrganizationalUnitState
	importErr   error
	importIdent string
	importCalls int
}

func (f *fakeADOrganizationalUnitClient) Create(_ context.Context, input winclient.ADOrganizationalUnitInput) (*winclient.ADOrganizationalUnitState, error) {
	f.createCalls++
	f.createInput = input
	return f.createOut, f.createErr
}
func (f *fakeADOrganizationalUnitClient) Read(_ context.Context, id string) (*winclient.ADOrganizationalUnitState, error) {
	f.readCalls++
	f.readID = id
	return f.readOut, f.readErr
}
func (f *fakeADOrganizationalUnitClient) Update(_ context.Context, id string, prior *winclient.ADOrganizationalUnitState, input winclient.ADOrganizationalUnitInput) (*winclient.ADOrganizationalUnitState, error) {
	f.updateCalls++
	f.updateID = id
	f.updatePrior = prior
	f.updateInput = input
	return f.updateOut, f.updateErr
}
func (f *fakeADOrganizationalUnitClient) Delete(_ context.Context, id string) error {
	f.deleteCalls++
	f.deleteID = id
	return f.deleteErr
}
func (f *fakeADOrganizationalUnitClient) Import(_ context.Context, identity string) (*winclient.ADOrganizationalUnitState, error) {
	f.importCalls++
	f.importIdent = identity
	return f.importOut, f.importErr
}

// ---------------------------------------------------------------------------
// Schema / raw tftypes helpers (adStrV/adBoolV/adNullStrV shared with the
// windows_ad_user tests in this package)
// ---------------------------------------------------------------------------

const adOrgUnitTestGUID = "b2c3d4e5-2222-3333-4444-555566667777"

func adOrgUnitTestSchema(t *testing.T) rschema.Schema {
	t.Helper()
	r := &windowsADOrganizationalUnitResource{}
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

func adOrgUnitTestObjectType(t *testing.T) tftypes.Object {
	t.Helper()
	typ := adOrgUnitTestSchema(t).Type().TerraformType(context.Background())
	obj, ok := typ.(tftypes.Object)
	if !ok {
		t.Fatalf("TerraformType is %T, want tftypes.Object", typ)
	}
	return obj
}

// adOrgUnitObj builds a complete raw object: every attribute null except
// the required name (and the protected default) plus any overrides.
func adOrgUnitObj(t *testing.T, overrides map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	objType := adOrgUnitTestObjectType(t)
	base := make(map[string]tftypes.Value, len(objType.AttributeTypes))
	for name, at := range objType.AttributeTypes {
		base[name] = tftypes.NewValue(at, nil)
	}
	base["name"] = adStrV("Sales")
	base["protected_from_accidental_deletion"] = adBoolV(true)
	for k, v := range overrides {
		if _, ok := objType.AttributeTypes[k]; !ok {
			t.Fatalf("adOrgUnitObj override %q is not a schema attribute", k)
		}
		base[k] = v
	}
	return tftypes.NewValue(objType, base)
}

func adOrgUnitTimeoutsV(t *testing.T, op, d string) tftypes.Value {
	t.Helper()
	objType := adOrgUnitTestObjectType(t)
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

func adOrgUnitModelFromRaw(t *testing.T, raw tftypes.Value) windowsADOrganizationalUnitModel {
	t.Helper()
	s := adOrgUnitTestSchema(t)
	st := tfsdk.State{Schema: s, Raw: raw}
	var m windowsADOrganizationalUnitModel
	if diags := st.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("Get model from raw: %v", diags)
	}
	return m
}

func adOrgUnitSampleState() *winclient.ADOrganizationalUnitState {
	return &winclient.ADOrganizationalUnitState{
		ID:                adOrgUnitTestGUID,
		DistinguishedName: "OU=Sales,OU=People,DC=lab,DC=priv",
		Name:              "Sales",
		Path:              "OU=People,DC=lab,DC=priv",
		Description:       "old desc",
		DisplayName:       "Sales Display",
		ManagedBy:         "CN=Boss,OU=People,DC=lab,DC=priv",
		StreetAddress:     "1 Main St",
		City:              "Cityville",
		State:             "ST",
		PostalCode:        "12345",
		Country:           "FR",
		Protected:         true,
	}
}

func adOrgUnitRunStringValidators(t *testing.T, attr string, val types.String) diag.Diagnostics {
	t.Helper()
	s := adOrgUnitTestSchema(t)
	a, ok := s.Attributes[attr].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("attribute %q is not a StringAttribute (%T)", attr, s.Attributes[attr])
	}
	resp := &validator.StringResponse{}
	for _, v := range a.Validators {
		v.ValidateString(context.Background(), validator.StringRequest{
			Path:           path.Root(attr),
			PathExpression: path.MatchRoot(attr),
			ConfigValue:    val,
		}, resp)
	}
	return resp.Diagnostics
}

func adOrgUnitHasError(diags diag.Diagnostics) bool { return diags.HasError() }

// ---------------------------------------------------------------------------
// Metadata + schema shape
// ---------------------------------------------------------------------------

func TestADOrganizationalUnitMetadata(t *testing.T) {
	r := &windowsADOrganizationalUnitResource{}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), resource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_ad_organizational_unit" {
		t.Errorf("TypeName = %q, want windows_ad_organizational_unit", resp.TypeName)
	}
}

func TestADOrganizationalUnitSchema_HasAllAttributes(t *testing.T) {
	s := adOrgUnitTestSchema(t)
	want := []string{
		"id", "name", "path", "description", "display_name", "managed_by",
		"street_address", "city", "state", "postal_code", "country",
		"protected_from_accidental_deletion", "distinguished_name", "timeouts",
	}
	for _, k := range want {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
	if len(s.Attributes) != len(want) {
		t.Errorf("schema has %d attributes, want %d", len(s.Attributes), len(want))
	}
}

func TestADOrganizationalUnitSchema_Shape(t *testing.T) {
	s := adOrgUnitTestSchema(t)
	strAttr := func(name string) rschema.StringAttribute {
		a, ok := s.Attributes[name].(rschema.StringAttribute)
		if !ok {
			t.Fatalf("%s is %T, want StringAttribute", name, s.Attributes[name])
		}
		return a
	}

	// name: Required only.
	name := strAttr("name")
	if !name.Required || name.Computed || name.Optional {
		t.Error("name must be Required only")
	}
	// path: Optional+Computed, NO default, exactly UseStateForUnknown
	// (cannot be cleared; omission = unchanged / domain root at create).
	p := strAttr("path")
	if !p.Optional || !p.Computed || p.Default != nil {
		t.Error("path must be Optional+Computed with no default")
	}
	if len(p.PlanModifiers) != 1 || !reflect.DeepEqual(p.PlanModifiers[0], stringplanmodifier.UseStateForUnknown()) {
		t.Errorf("path must carry exactly UseStateForUnknown, got %v", p.PlanModifiers)
	}
	// Plain strings: Optional+Computed with a static "" default.
	for _, n := range []string{"description", "display_name", "managed_by",
		"street_address", "city", "state", "postal_code", "country"} {
		a := strAttr(n)
		if !a.Optional || !a.Computed {
			t.Errorf("%s must be Optional+Computed", n)
		}
		if a.Default == nil {
			t.Errorf("%s must carry the static \"\" default (clearing contract)", n)
		}
	}
	// protected_from_accidental_deletion: Optional+Computed, static true default.
	prot, ok := s.Attributes["protected_from_accidental_deletion"].(rschema.BoolAttribute)
	if !ok {
		t.Fatalf("protected_from_accidental_deletion is %T, want BoolAttribute", s.Attributes["protected_from_accidental_deletion"])
	}
	if !prot.Optional || !prot.Computed || prot.Default == nil {
		t.Error("protected_from_accidental_deletion must be Optional+Computed with a static default (true)")
	}
	// id / distinguished_name: Computed only with UseStateForUnknown.
	for _, n := range []string{"id", "distinguished_name"} {
		a := strAttr(n)
		if !a.Computed || a.Required || a.Optional {
			t.Errorf("%s must be Computed only", n)
		}
		if len(a.PlanModifiers) != 1 || !reflect.DeepEqual(a.PlanModifiers[0], stringplanmodifier.UseStateForUnknown()) {
			t.Errorf("%s must carry exactly UseStateForUnknown, got %v", n, a.PlanModifiers)
		}
	}
}

func TestADOrganizationalUnitSchema_NoForceNewAnywhere(t *testing.T) {
	// Spec: nothing is ForceNew — name renames, path moves, all else sets.
	s := adOrgUnitTestSchema(t)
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
		}
		for _, m := range mods {
			combined := strings.ToLower(m.desc + " " + m.md)
			if strings.Contains(combined, "replace") || strings.Contains(combined, "recreate") {
				t.Errorf("attribute %q appears to have a RequiresReplace-style modifier: %q", name, combined)
			}
		}
	}
}

// TestADOrganizationalUnitSchema_ClearLDAPNamesInDescriptions pins the
// -Clear LDAP display names documented in the schema descriptions to
// the names Set-ADOrganizationalUnit -Clear actually accepts
// (lab-verified 2026-12-30): street_address clears via "street".
func TestADOrganizationalUnitSchema_ClearLDAPNamesInDescriptions(t *testing.T) {
	s := adOrgUnitTestSchema(t)
	strDesc := func(name string) string {
		a, ok := s.Attributes[name].(rschema.StringAttribute)
		if !ok {
			t.Fatalf("%s is %T, want StringAttribute", name, s.Attributes[name])
		}
		return a.Description
	}
	for _, tc := range []struct{ attr, want, notWant string }{
		{"description", "Clear via -Clear description.", ""},
		{"display_name", "Clear via -Clear displayName.", ""},
		{"managed_by", "Clear via -Clear managedBy.", ""},
		{"street_address", "Clear via -Clear street.", "Clear via -Clear streetAddress"},
		{"city", "Clear via -Clear l.", ""},
		{"state", "Clear via -Clear st.", ""},
		{"postal_code", "Clear via -Clear postalCode.", ""},
		{"country", "Clear via -Clear c.", ""},
	} {
		desc := strDesc(tc.attr)
		if !strings.Contains(desc, tc.want) {
			t.Errorf("%s description %q must contain %q", tc.attr, desc, tc.want)
		}
		if tc.notWant != "" && strings.Contains(desc, tc.notWant) {
			t.Errorf("%s description %q must not contain the wrong LDAP name %q", tc.attr, desc, tc.notWant)
		}
	}
}

// ---------------------------------------------------------------------------
// Validators
// ---------------------------------------------------------------------------

func TestADOrganizationalUnitNameValidator(t *testing.T) {
	v := adOUNameValidator{}
	if v.Description(context.Background()) == "" || v.MarkdownDescription(context.Background()) == "" {
		t.Fatal("validator descriptions must be non-empty")
	}
	run := func(val types.String) (bool, string) {
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), validator.StringRequest{Path: path.Root("name"), ConfigValue: val}, resp)
		return resp.Diagnostics.HasError(), strings.Join(luDiagDetails(resp.Diagnostics), "\n")
	}
	if hasErr, _ := run(types.StringNull()); hasErr {
		t.Error("null must skip validation")
	}
	if hasErr, _ := run(types.StringUnknown()); hasErr {
		t.Error("unknown must skip validation")
	}
	for _, bad := range []string{"", "   ", " Sales", "Sales ", "\t"} {
		hasErr, detail := run(types.StringValue(bad))
		if !hasErr {
			t.Errorf("OU name %q must error", bad)
		}
		if !strings.Contains(detail, "OU name") {
			t.Errorf("OU name %q diagnostic must use the OU name wording, got: %q", bad, detail)
		}
	}
	for _, good := range []string{"Sales", "Sales EMEA", "Team-1"} {
		if hasErr, _ := run(types.StringValue(good)); hasErr {
			t.Errorf("OU name %q must pass", good)
		}
	}
}

func TestADOrganizationalUnitSchemaRegexValidators(t *testing.T) {
	cases := []struct {
		attr string
		good []string
		bad  []string
	}{
		{"name", []string{"Sales", "Sales EMEA"}, []string{"a/b", "a,b", "a=b", `a"b`, "a|b", "a[b", " leading", "trailing ", "   "}},
		{"path", []string{"OU=People,DC=lab,DC=priv"}, []string{""}},
		{"managed_by", []string{"", "CN=Boss,OU=People,DC=lab,DC=priv", `CN=Doe\, John,OU=People,DC=lab,DC=priv`},
			// A GUID is rejected: the cmdlet wants a DN (lab-proven).
			[]string{adOrgUnitTestGUID, "{" + adOrgUnitTestGUID + "}", "not-a-dn", "CN"}},
		{"country", []string{"", "FR", "us"}, []string{"FRA", "F1", "F"}},
	}
	for _, tc := range cases {
		t.Run(tc.attr, func(t *testing.T) {
			for _, g := range tc.good {
				if adOrgUnitHasError(adOrgUnitRunStringValidators(t, tc.attr, types.StringValue(g))) {
					t.Errorf("%s %q must pass validators", tc.attr, g)
				}
			}
			for _, b := range tc.bad {
				if !adOrgUnitHasError(adOrgUnitRunStringValidators(t, tc.attr, types.StringValue(b))) {
					t.Errorf("%s %q must fail validators", tc.attr, b)
				}
			}
			for _, skip := range []types.String{types.StringNull(), types.StringUnknown()} {
				if adOrgUnitHasError(adOrgUnitRunStringValidators(t, tc.attr, skip)) {
					t.Errorf("%s %v must skip validators", tc.attr, skip)
				}
			}
		})
	}
	// Length bounds: name 64, description 1024, display_name 256 (rune counts).
	if adOrgUnitHasError(adOrgUnitRunStringValidators(t, "name", types.StringValue(strings.Repeat("a", 64)))) {
		t.Error("64-char name must pass LengthBetween(1,64)")
	}
	if !adOrgUnitHasError(adOrgUnitRunStringValidators(t, "name", types.StringValue(strings.Repeat("a", 65)))) {
		t.Error("65-char name must fail LengthBetween(1,64)")
	}
	for attr, limit := range map[string]int{"description": 1024, "display_name": 256} {
		if adOrgUnitHasError(adOrgUnitRunStringValidators(t, attr, types.StringValue(strings.Repeat("é", limit)))) {
			t.Errorf("%s %d-rune value must pass (UTF8 length, not bytes)", attr, limit)
		}
		if !adOrgUnitHasError(adOrgUnitRunStringValidators(t, attr, types.StringValue(strings.Repeat("é", limit+1)))) {
			t.Errorf("%s %d-rune value must fail (limit %d)", attr, utf8.RuneCountInString(strings.Repeat("é", limit+1)), limit)
		}
		if adOrgUnitHasError(adOrgUnitRunStringValidators(t, attr, types.StringValue(""))) {
			t.Errorf("%s \"\" must pass (clear contract)", attr)
		}
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func TestADOrganizationalUnitConfigure(t *testing.T) {
	r := &windowsADOrganizationalUnitResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() || r.client != nil {
		t.Error("nil ProviderData must be a silent no-op")
	}

	r2 := &windowsADOrganizationalUnitResource{}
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
	r3 := &windowsADOrganizationalUnitResource{}
	resp3 := &resource.ConfigureResponse{}
	r3.Configure(context.Background(), resource.ConfigureRequest{ProviderData: c}, resp3)
	if resp3.Diagnostics.HasError() {
		t.Fatalf("Configure with client: %v", resp3.Diagnostics)
	}
	if _, ok := r3.client.(*winclient.ADOrganizationalUnitClientImpl); !ok {
		t.Errorf("client is %T, want *winclient.ADOrganizationalUnitClientImpl", r3.client)
	}
}

// ---------------------------------------------------------------------------
// Pure helpers: conversions + diagnostic
// ---------------------------------------------------------------------------

func TestADOrganizationalUnitPlanToInput(t *testing.T) {
	raw := adOrgUnitObj(t, map[string]tftypes.Value{
		"path":           adStrV("OU=People,DC=lab,DC=priv"),
		"description":    adStrV("desc"),
		"display_name":   adStrV("Sales Display"),
		"managed_by":     adStrV("CN=Boss,OU=People,DC=lab,DC=priv"),
		"street_address": adStrV("1 Main St"),
		"city":           adStrV("Cityville"),
		"country":        adStrV("FR"),
	})
	m := adOrgUnitModelFromRaw(t, raw)
	in := planToADOrganizationalUnitInput(m)
	if in.Name != "Sales" || in.Description != "desc" || in.DisplayName != "Sales Display" ||
		in.ManagedBy == "" || in.StreetAddress != "1 Main St" || in.City != "Cityville" || in.Country != "FR" {
		t.Errorf("scalar mapping wrong: %+v", in)
	}
	if in.Path == nil || *in.Path != "OU=People,DC=lab,DC=priv" {
		t.Errorf("Path pointer = %v", in.Path)
	}
	if !in.ProtectedFromAccidentalDeletion {
		t.Error("protected flag must come from the plan (true here)")
	}

	// Null/empty path stays nil (not configured); plain "" stay "".
	m2 := adOrgUnitModelFromRaw(t, adOrgUnitObj(t, map[string]tftypes.Value{
		"path":                               adStrV(""),
		"protected_from_accidental_deletion": adBoolV(false),
	}))
	in2 := planToADOrganizationalUnitInput(m2)
	if in2.Path != nil {
		t.Errorf("empty path must stay nil, got %v", *in2.Path)
	}
	if in2.ProtectedFromAccidentalDeletion {
		t.Error("protected false must map through")
	}
}

func TestADOrganizationalUnitModelFromStateAndBack(t *testing.T) {
	st := adOrgUnitSampleState()
	m := adOUModelFromState(st)
	if m.ID.ValueString() != adOrgUnitTestGUID || m.DistinguishedName.ValueString() != st.DistinguishedName ||
		m.Path.ValueString() != st.Path {
		t.Errorf("identity mapping wrong: %+v", m)
	}
	if m.Description.ValueString() != "old desc" || m.ManagedBy.ValueString() != st.ManagedBy ||
		m.StreetAddress.ValueString() != "1 Main St" || m.Country.ValueString() != "FR" {
		t.Errorf("plain string mapping wrong: %+v", m)
	}
	if !m.ProtectedFromAccidentalDeletion.ValueBool() {
		t.Error("protected mapping wrong (sample state is protected)")
	}

	back := adOUStateFromModel(m)
	if back.ID != st.ID || back.Name != st.Name || back.Path != st.Path ||
		back.ManagedBy != st.ManagedBy || !back.Protected {
		t.Errorf("round trip wrong: %+v", back)
	}

	st.Protected = false
	if adOUModelFromState(st).ProtectedFromAccidentalDeletion.ValueBool() {
		t.Error("unprotected state must map to false")
	}
}

func TestADOrganizationalUnitAddDiag(t *testing.T) {
	var diags diag.Diagnostics
	err := winclient.NewADOrganizationalUnitError(winclient.ADOrganizationalUnitErrorProtectedFromAccidentalDeletion,
		"set protected_from_accidental_deletion = false and apply first", errors.New("cause-detail"),
		map[string]string{"step": "delete_protected"})
	addADOrganizationalUnitDiag(&diags, "Delete windows_ad_organizational_unit failed", err)
	if !diags.HasError() {
		t.Fatal("typed error must produce a diagnostic")
	}
	joined := strings.Join(luDiagDetails(diags), "\n")
	for _, want := range []string{"protected_from_accidental_deletion", "cause-detail", "delete_protected"} {
		if !strings.Contains(joined, want) {
			t.Errorf("diagnostic missing %q in %q", want, joined)
		}
	}

	var diags2 diag.Diagnostics
	addADOrganizationalUnitDiag(&diags2, "Oops", errors.New("plain boom"))
	if !diags2.HasError() || !strings.Contains(luDiagDetails(diags2)[0], "plain boom") {
		t.Errorf("plain error mapping wrong: %v", luDiagDetails(diags2))
	}
}

// ---------------------------------------------------------------------------
// ModifyPlan
// ---------------------------------------------------------------------------

func adOrgUnitModifyPlanReq(t *testing.T, planRaw, stateRaw, configRaw tftypes.Value) (resource.ModifyPlanRequest, *resource.ModifyPlanResponse) {
	t.Helper()
	s := adOrgUnitTestSchema(t)
	req := resource.ModifyPlanRequest{
		Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
		State:  tfsdk.State{Schema: s, Raw: stateRaw},
		Config: tfsdk.Config{Schema: s, Raw: configRaw},
	}
	resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: planRaw}}
	return req, resp
}

func TestADOrganizationalUnitModifyPlan(t *testing.T) {
	ctx := context.Background()
	objType := adOrgUnitTestObjectType(t)
	nullRaw := tftypes.NewValue(objType, nil)
	unkStr := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	const oldPath = "OU=People,DC=lab,DC=priv"
	const oldDN = "OU=Sales,OU=People,DC=lab,DC=priv"

	stateRaw := adOrgUnitObj(t, map[string]tftypes.Value{
		"id":                 adStrV(adOrgUnitTestGUID),
		"path":               adStrV(oldPath),
		"distinguished_name": adStrV(oldDN),
	})
	run := func(t *testing.T, planRaw tftypes.Value) windowsADOrganizationalUnitModel {
		t.Helper()
		req, resp := adOrgUnitModifyPlanReq(t, planRaw, stateRaw, planRaw)
		(&windowsADOrganizationalUnitResource{}).ModifyPlan(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("ModifyPlan diagnostics: %v", resp.Diagnostics)
		}
		var m windowsADOrganizationalUnitModel
		if diags := resp.Plan.Get(ctx, &m); diags.HasError() {
			t.Fatalf("plan Get after ModifyPlan: %v", diags)
		}
		return m
	}
	planWith := func(overrides map[string]tftypes.Value) tftypes.Value {
		base := map[string]tftypes.Value{
			"id":                 adStrV(adOrgUnitTestGUID),
			"path":               adStrV(oldPath),
			"distinguished_name": adStrV(oldDN),
		}
		for k, v := range overrides {
			base[k] = v
		}
		return adOrgUnitObj(t, base)
	}

	t.Run("create is a no-op", func(t *testing.T) {
		planRaw := adOrgUnitObj(t, nil)
		req, resp := adOrgUnitModifyPlanReq(t, planRaw, nullRaw, planRaw)
		(&windowsADOrganizationalUnitResource{}).ModifyPlan(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("create ModifyPlan must be a no-op: %v", resp.Diagnostics)
		}
	})
	t.Run("destroy is a no-op", func(t *testing.T) {
		req, resp := adOrgUnitModifyPlanReq(t, nullRaw, stateRaw, nullRaw)
		(&windowsADOrganizationalUnitResource{}).ModifyPlan(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("destroy ModifyPlan must be a no-op: %v", resp.Diagnostics)
		}
	})
	t.Run("path change marks DN unknown, keeps planned path", func(t *testing.T) {
		m := run(t, planWith(map[string]tftypes.Value{"path": adStrV("OU=Other,DC=lab,DC=priv")}))
		if !m.DistinguishedName.IsUnknown() {
			t.Errorf("distinguished_name = %v, want unknown after a planned move", m.DistinguishedName)
		}
		if m.Path.ValueString() != "OU=Other,DC=lab,DC=priv" {
			t.Errorf("path = %q, want the planned new path preserved", m.Path.ValueString())
		}
	})
	t.Run("name change marks DN unknown", func(t *testing.T) {
		m := run(t, planWith(map[string]tftypes.Value{"name": adStrV("Sales EMEA")}))
		if !m.DistinguishedName.IsUnknown() {
			t.Errorf("distinguished_name = %v, want unknown after a planned rename", m.DistinguishedName)
		}
		if m.Path.ValueString() != oldPath {
			t.Errorf("path = %q, want the unchanged parent DN preserved", m.Path.ValueString())
		}
	})
	t.Run("no change preserves DN from state", func(t *testing.T) {
		m := run(t, planWith(nil))
		if m.DistinguishedName.IsUnknown() || m.DistinguishedName.IsNull() ||
			m.DistinguishedName.ValueString() != oldDN {
			t.Errorf("distinguished_name = %v, want the known prior value %q preserved", m.DistinguishedName, oldDN)
		}
	})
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

// TestADOrganizationalUnitModifyPlan_SpellingFold pins F19 for OU: a
// spelling-only path/managed_by difference folds the plan back to the
// prior spelling WITHOUT marking the DN unknown, in both directions.
func TestADOrganizationalUnitModifyPlan_SpellingFold(t *testing.T) {
	ctx := context.Background()
	const (
		pathEscaped   = `OU=tfacc-OU (A \#B),DC=lab,DC=priv`
		pathUnescaped = `OU=tfacc-OU (A #B),DC=lab,DC=priv`
		mgrEscaped    = `CN=Doe\, John mgr \#Hash,CN=Users,DC=lab,DC=priv`
		mgrUnescaped  = `CN=Doe\, John mgr #Hash,CN=Users,DC=lab,DC=priv`
		dn            = `OU=Sales,OU=tfacc-OU (A \#B),DC=lab,DC=priv`
	)
	modifyPlan := func(t *testing.T, priorPath, priorMgr, planPath, planMgr string) windowsADOrganizationalUnitModel {
		t.Helper()
		stateRaw := adOrgUnitObj(t, map[string]tftypes.Value{
			"id": adStrV(adOrgUnitTestGUID), "path": adStrV(priorPath), "managed_by": adStrV(priorMgr),
			"distinguished_name": adStrV(dn),
		})
		planRaw := adOrgUnitObj(t, map[string]tftypes.Value{
			"id": adStrV(adOrgUnitTestGUID), "path": adStrV(planPath), "managed_by": adStrV(planMgr),
			"distinguished_name": adStrV(dn),
		})
		req, resp := adOrgUnitModifyPlanReq(t, planRaw, stateRaw, planRaw)
		(&windowsADOrganizationalUnitResource{}).ModifyPlan(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("ModifyPlan diags: %v", resp.Diagnostics)
		}
		var m windowsADOrganizationalUnitModel
		if diags := resp.Plan.Get(ctx, &m); diags.HasError() {
			t.Fatalf("plan Get after ModifyPlan: %v", diags)
		}
		return m
	}

	t.Run("escaped state to unescaped config folds, DN stays known", func(t *testing.T) {
		m := modifyPlan(t, pathEscaped, mgrEscaped, pathUnescaped, mgrUnescaped)
		if m.Path.ValueString() != pathEscaped || m.ManagedBy.ValueString() != mgrEscaped {
			t.Errorf("folded plan = %q/%q, want prior spellings %q/%q", m.Path.ValueString(), m.ManagedBy.ValueString(), pathEscaped, mgrEscaped)
		}
		if m.DistinguishedName.IsUnknown() {
			t.Error("distinguished_name must stay known for a spelling-only difference")
		}
	})
	t.Run("unescaped state to escaped config folds, DN stays known", func(t *testing.T) {
		m := modifyPlan(t, pathUnescaped, mgrUnescaped, pathEscaped, mgrEscaped)
		if m.Path.ValueString() != pathUnescaped || m.ManagedBy.ValueString() != mgrUnescaped {
			t.Errorf("folded plan = %q/%q, want prior spellings %q/%q", m.Path.ValueString(), m.ManagedBy.ValueString(), pathUnescaped, mgrUnescaped)
		}
		if m.DistinguishedName.IsUnknown() {
			t.Error("distinguished_name must stay known for a spelling-only difference")
		}
	})
	t.Run("genuinely different path still marks DN unknown", func(t *testing.T) {
		m := modifyPlan(t, pathEscaped, mgrEscaped, `OU=tfacc-OU (A #C),DC=lab,DC=priv`, mgrEscaped)
		if !m.DistinguishedName.IsUnknown() {
			t.Error("distinguished_name must be unknown after a genuine move")
		}
	})
}

// ---------------------------------------------------------------------------
// Create handler
// ---------------------------------------------------------------------------

func TestADOrganizationalUnitCreate_Handler(t *testing.T) {
	s := adOrgUnitTestSchema(t)

	t.Run("happy path", func(t *testing.T) {
		fake := &fakeADOrganizationalUnitClient{createOut: adOrgUnitSampleState()}
		r := &windowsADOrganizationalUnitResource{client: fake}
		planRaw := adOrgUnitObj(t, map[string]tftypes.Value{
			"path":        adStrV("OU=People,DC=lab,DC=priv"),
			"description": adStrV("old desc"),
			"timeouts":    adOrgUnitTimeoutsV(t, "create", "9m"),
		})
		req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: s, Raw: planRaw}, Config: tfsdk.Config{Schema: s, Raw: planRaw}}
		resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
		r.Create(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Create diags: %v", luDiagDetails(resp.Diagnostics))
		}
		if fake.createCalls != 1 {
			t.Fatalf("create calls = %d, want 1", fake.createCalls)
		}
		if fake.createInput.Name != "Sales" || fake.createInput.Description != "old desc" ||
			fake.createInput.Path == nil || *fake.createInput.Path != "OU=People,DC=lab,DC=priv" ||
			!fake.createInput.ProtectedFromAccidentalDeletion {
			t.Errorf("input = %+v", fake.createInput)
		}
		var out windowsADOrganizationalUnitModel
		if diags := resp.State.Get(context.Background(), &out); diags.HasError() {
			t.Fatalf("Get state: %v", diags)
		}
		if out.ID.ValueString() != adOrgUnitTestGUID || out.Name.ValueString() != "Sales" ||
			!out.ProtectedFromAccidentalDeletion.ValueBool() {
			t.Errorf("state = %+v", out)
		}
		// Timeouts come from the plan.
		d, tdiags := out.Timeouts.Create(context.Background(), adOUDefaultTimeout)
		if tdiags.HasError() || d != 9*time.Minute {
			t.Errorf("timeouts.create = %v (diags %v), want 9m from plan", d, tdiags)
		}
	})

	t.Run("already exists error-only", func(t *testing.T) {
		fake := &fakeADOrganizationalUnitClient{createErr: winclient.NewADOrganizationalUnitError(winclient.ADOrganizationalUnitErrorAlreadyExists, "OU already exists", nil, nil)}
		r := &windowsADOrganizationalUnitResource{client: fake}
		planRaw := adOrgUnitObj(t, nil)
		req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: s, Raw: planRaw}, Config: tfsdk.Config{Schema: s, Raw: planRaw}}
		resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
		r.Create(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected already_exists diagnostic")
		}
		if !strings.Contains(luDiagDetails(resp.Diagnostics)[0], "already_exists") {
			t.Errorf("diagnostic must carry the kind: %v", luDiagDetails(resp.Diagnostics))
		}
	})

	t.Run("partial failure persists observed state", func(t *testing.T) {
		fake := &fakeADOrganizationalUnitClient{
			createOut: adOrgUnitSampleState(),
			createErr: winclient.NewADOrganizationalUnitError(winclient.ADOrganizationalUnitErrorPermission, "access denied", nil, nil),
		}
		r := &windowsADOrganizationalUnitResource{client: fake}
		planRaw := adOrgUnitObj(t, nil)
		req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: s, Raw: planRaw}, Config: tfsdk.Config{Schema: s, Raw: planRaw}}
		resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
		r.Create(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected partial-failure diagnostic")
		}
		var out windowsADOrganizationalUnitModel
		if diags := resp.State.Get(context.Background(), &out); diags.HasError() {
			t.Fatalf("partial state must be persisted (Get): %v", diags)
		}
		if out.ID.ValueString() != adOrgUnitTestGUID {
			t.Errorf("persisted state id = %q, want the observed OU", out.ID.ValueString())
		}
	})
}

// ---------------------------------------------------------------------------
// Read handler
// ---------------------------------------------------------------------------

func TestADOrganizationalUnitRead_Handler(t *testing.T) {
	s := adOrgUnitTestSchema(t)

	t.Run("happy path preserves timeouts", func(t *testing.T) {
		fake := &fakeADOrganizationalUnitClient{readOut: adOrgUnitSampleState()}
		r := &windowsADOrganizationalUnitResource{client: fake}
		stateRaw := adOrgUnitObj(t, map[string]tftypes.Value{
			"id":       adStrV(adOrgUnitTestGUID),
			"timeouts": adOrgUnitTimeoutsV(t, "read", "7m"),
		})
		st := tfsdk.State{Schema: s, Raw: stateRaw}
		resp := &resource.ReadResponse{State: st}
		r.Read(context.Background(), resource.ReadRequest{State: st}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Read diags: %v", luDiagDetails(resp.Diagnostics))
		}
		if fake.readID != adOrgUnitTestGUID {
			t.Errorf("read id = %q", fake.readID)
		}
		var out windowsADOrganizationalUnitModel
		if diags := resp.State.Get(context.Background(), &out); diags.HasError() {
			t.Fatalf("Get state: %v", diags)
		}
		if out.Name.ValueString() != "Sales" || !out.ProtectedFromAccidentalDeletion.ValueBool() {
			t.Errorf("refreshed state wrong: %+v", out)
		}
		d, tdiags := out.Timeouts.Read(context.Background(), adOUDefaultTimeout)
		if tdiags.HasError() || d != 7*time.Minute {
			t.Errorf("timeouts.read = %v (diags %v), want 7m preserved from prior state", d, tdiags)
		}
	})

	t.Run("vanished OU removes state", func(t *testing.T) {
		fake := &fakeADOrganizationalUnitClient{readOut: nil, readErr: nil}
		r := &windowsADOrganizationalUnitResource{client: fake}
		stateRaw := adOrgUnitObj(t, map[string]tftypes.Value{"id": adStrV(adOrgUnitTestGUID)})
		st := tfsdk.State{Schema: s, Raw: stateRaw}
		resp := &resource.ReadResponse{State: st}
		r.Read(context.Background(), resource.ReadRequest{State: st}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Read diags: %v", luDiagDetails(resp.Diagnostics))
		}
		if !resp.State.Raw.IsNull() {
			t.Error("state must be removed when the OU vanished")
		}
	})

	t.Run("remote error surfaces", func(t *testing.T) {
		fake := &fakeADOrganizationalUnitClient{readErr: winclient.NewADOrganizationalUnitError(winclient.ADOrganizationalUnitErrorPermission, "denied", nil, nil)}
		r := &windowsADOrganizationalUnitResource{client: fake}
		stateRaw := adOrgUnitObj(t, map[string]tftypes.Value{"id": adStrV(adOrgUnitTestGUID)})
		st := tfsdk.State{Schema: s, Raw: stateRaw}
		resp := &resource.ReadResponse{State: st}
		r.Read(context.Background(), resource.ReadRequest{State: st}, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected read diagnostic")
		}
	})
}

// ---------------------------------------------------------------------------
// Update handler
// ---------------------------------------------------------------------------

func TestADOrganizationalUnitUpdate_Handler(t *testing.T) {
	s := adOrgUnitTestSchema(t)
	priorRaw := func(overrides map[string]tftypes.Value) tftypes.Value {
		base := map[string]tftypes.Value{
			"id":          adStrV(adOrgUnitTestGUID),
			"description": adStrV("old desc"),
			"path":        adStrV("OU=People,DC=lab,DC=priv"),
		}
		for k, v := range overrides {
			base[k] = v
		}
		return adOrgUnitObj(t, base)
	}

	t.Run("in-place update passes prior and input", func(t *testing.T) {
		fake := &fakeADOrganizationalUnitClient{updateOut: adOrgUnitSampleState()}
		r := &windowsADOrganizationalUnitResource{client: fake}
		planRaw := priorRaw(map[string]tftypes.Value{"description": adStrV("new desc")})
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
		if fake.updateCalls != 1 || fake.updateID != adOrgUnitTestGUID {
			t.Errorf("calls=%d id=%q, want 1/%s", fake.updateCalls, fake.updateID, adOrgUnitTestGUID)
		}
		if fake.updatePrior == nil || fake.updatePrior.Description != "old desc" || !fake.updatePrior.Protected {
			t.Errorf("prior passed to client = %+v", fake.updatePrior)
		}
		if fake.updateInput.Description != "new desc" || !fake.updateInput.ProtectedFromAccidentalDeletion {
			t.Errorf("input = %+v", fake.updateInput)
		}
		var out windowsADOrganizationalUnitModel
		if diags := resp.State.Get(context.Background(), &out); diags.HasError() {
			t.Fatalf("Get state: %v", diags)
		}
		if out.ID.ValueString() != adOrgUnitTestGUID {
			t.Errorf("state id = %q", out.ID.ValueString())
		}
	})

	t.Run("partial failure persists observed state", func(t *testing.T) {
		fake := &fakeADOrganizationalUnitClient{
			updateOut: adOrgUnitSampleState(),
			updateErr: winclient.NewADOrganizationalUnitError(winclient.ADOrganizationalUnitErrorPermission, "access denied", nil, nil),
		}
		r := &windowsADOrganizationalUnitResource{client: fake}
		planRaw := priorRaw(map[string]tftypes.Value{"description": adStrV("new desc")})
		req := resource.UpdateRequest{
			Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
			State:  tfsdk.State{Schema: s, Raw: priorRaw(nil)},
			Config: tfsdk.Config{Schema: s, Raw: planRaw},
		}
		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: priorRaw(nil)}}
		r.Update(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected partial-failure diagnostic")
		}
		var out windowsADOrganizationalUnitModel
		if diags := resp.State.Get(context.Background(), &out); diags.HasError() {
			t.Fatalf("partial state must be persisted: %v", diags)
		}
		if out.ID.ValueString() != adOrgUnitTestGUID {
			t.Errorf("persisted state id = %q, want the observed OU", out.ID.ValueString())
		}
	})
}

// ---------------------------------------------------------------------------
// Delete handler
// ---------------------------------------------------------------------------

func TestADOrganizationalUnitDelete_Handler(t *testing.T) {
	s := adOrgUnitTestSchema(t)
	stateRaw := adOrgUnitObj(t, map[string]tftypes.Value{"id": adStrV(adOrgUnitTestGUID)})

	fake := &fakeADOrganizationalUnitClient{}
	r := &windowsADOrganizationalUnitResource{client: fake}
	st := tfsdk.State{Schema: s, Raw: stateRaw}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: st}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete diags: %v", luDiagDetails(resp.Diagnostics))
	}
	if fake.deleteID != adOrgUnitTestGUID || fake.deleteCalls != 1 {
		t.Errorf("delete calls=%d id=%q", fake.deleteCalls, fake.deleteID)
	}

	// not_found from the client is swallowed by the handler too
	// (defense in depth: the winclient already treats it as success).
	fake2 := &fakeADOrganizationalUnitClient{deleteErr: winclient.NewADOrganizationalUnitError(winclient.ADOrganizationalUnitErrorNotFound, "gone", nil, nil)}
	r2 := &windowsADOrganizationalUnitResource{client: fake2}
	resp2 := &resource.DeleteResponse{}
	r2.Delete(context.Background(), resource.DeleteRequest{State: st}, resp2)
	if resp2.Diagnostics.HasError() {
		t.Errorf("typed not_found must be success, got %v", luDiagDetails(resp2.Diagnostics))
	}

	// Protected OU: the typed actionable diagnostic surfaces.
	fake3 := &fakeADOrganizationalUnitClient{deleteErr: winclient.NewADOrganizationalUnitError(
		winclient.ADOrganizationalUnitErrorProtectedFromAccidentalDeletion,
		"set protected_from_accidental_deletion = false and apply first", nil, nil)}
	r3 := &windowsADOrganizationalUnitResource{client: fake3}
	resp3 := &resource.DeleteResponse{}
	r3.Delete(context.Background(), resource.DeleteRequest{State: st}, resp3)
	if !resp3.Diagnostics.HasError() {
		t.Error("protected delete must error")
	} else if joined := strings.Join(luDiagDetails(resp3.Diagnostics), "\n"); !strings.Contains(joined, "protected_from_accidental_deletion") {
		t.Errorf("protected diagnostic must carry the kind/action: %q", joined)
	}

	// Non-empty OU likewise.
	fake4 := &fakeADOrganizationalUnitClient{deleteErr: winclient.NewADOrganizationalUnitError(
		winclient.ADOrganizationalUnitErrorNonEmpty, "still contains child objects", nil, nil)}
	r4 := &windowsADOrganizationalUnitResource{client: fake4}
	resp4 := &resource.DeleteResponse{}
	r4.Delete(context.Background(), resource.DeleteRequest{State: st}, resp4)
	if !resp4.Diagnostics.HasError() || !strings.Contains(strings.Join(luDiagDetails(resp4.Diagnostics), "\n"), "non_empty") {
		t.Errorf("non-empty delete must error with its kind: %v", luDiagDetails(resp4.Diagnostics))
	}

	fake5 := &fakeADOrganizationalUnitClient{deleteErr: winclient.NewADOrganizationalUnitError(winclient.ADOrganizationalUnitErrorPermission, "denied", nil, nil)}
	r5 := &windowsADOrganizationalUnitResource{client: fake5}
	resp5 := &resource.DeleteResponse{}
	r5.Delete(context.Background(), resource.DeleteRequest{State: st}, resp5)
	if !resp5.Diagnostics.HasError() {
		t.Error("permission_denied delete must error")
	}
}

// ---------------------------------------------------------------------------
// Import handler
// ---------------------------------------------------------------------------

func TestADOrganizationalUnitImport_Handler(t *testing.T) {
	s := adOrgUnitTestSchema(t)

	t.Run("happy path trims identity (DN and GUID forms)", func(t *testing.T) {
		for _, identity := range []string{
			"OU=Sales,OU=People,DC=lab,DC=priv",
			"{" + strings.ToUpper(adOrgUnitTestGUID) + "}",
		} {
			fake := &fakeADOrganizationalUnitClient{importOut: adOrgUnitSampleState()}
			r := &windowsADOrganizationalUnitResource{client: fake}
			resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
			r.ImportState(context.Background(), resource.ImportStateRequest{ID: "  " + identity + "  "}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Import %q diags: %v", identity, luDiagDetails(resp.Diagnostics))
			}
			if fake.importIdent != identity {
				t.Errorf("identity = %q, want trimmed %q", fake.importIdent, identity)
			}
			var out windowsADOrganizationalUnitModel
			if diags := resp.State.Get(context.Background(), &out); diags.HasError() {
				t.Fatalf("Get imported state: %v", diags)
			}
			if out.ID.ValueString() != adOrgUnitTestGUID || out.Name.ValueString() != "Sales" {
				t.Errorf("imported identity fields wrong: %+v", out)
			}
		}
	})

	t.Run("empty identity names GUID or DN, no call", func(t *testing.T) {
		fake := &fakeADOrganizationalUnitClient{}
		r := &windowsADOrganizationalUnitResource{client: fake}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: "   "}, resp)
		if !resp.Diagnostics.HasError() || fake.importCalls != 0 {
			t.Errorf("empty identity: diags=%v calls=%d, want error + 0 calls", resp.Diagnostics, fake.importCalls)
		}
		joined := strings.Join(luDiagDetails(resp.Diagnostics), "\n")
		if !strings.Contains(joined, "objectGUID") || !strings.Contains(joined, "distinguished name") {
			t.Errorf("empty-identity message must name GUID or DN, got: %q", joined)
		}
	})

	t.Run("nil client", func(t *testing.T) {
		r := &windowsADOrganizationalUnitResource{}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: adOrgUnitTestGUID}, resp)
		if !resp.Diagnostics.HasError() {
			t.Error("nil client import must error, not panic")
		}
	})

	t.Run("not found and typed error", func(t *testing.T) {
		fake := &fakeADOrganizationalUnitClient{importErr: winclient.NewADOrganizationalUnitError(winclient.ADOrganizationalUnitErrorNotFound, "no such OU", nil, nil)}
		r := &windowsADOrganizationalUnitResource{client: fake}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: "OU=Ghost,DC=lab,DC=priv"}, resp)
		if !resp.Diagnostics.HasError() {
			t.Error("import not_found must error")
		}
		if !strings.Contains(luDiagDetails(resp.Diagnostics)[0], "not_found") {
			t.Errorf("diagnostic must carry the kind: %v", luDiagDetails(resp.Diagnostics))
		}

		fake2 := &fakeADOrganizationalUnitClient{importOut: nil, importErr: nil}
		r2 := &windowsADOrganizationalUnitResource{client: fake2}
		resp2 := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
		r2.ImportState(context.Background(), resource.ImportStateRequest{ID: "OU=Ghost,DC=lab,DC=priv"}, resp2)
		if !resp2.Diagnostics.HasError() {
			t.Error("import returning (nil, nil) must error as not found")
		}
	})
}
