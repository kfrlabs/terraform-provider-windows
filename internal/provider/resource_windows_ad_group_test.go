// Package provider — unit tests for windows_ad_group resource.
//
// These tests exercise the schema, validators, plan/state conversions,
// ModifyPlan and the CRUD/Import handlers without SSH: a
// fakeADGroupClient is injected into windowsADGroupResource.client.
//
// Spec points pinned here (issue #533):
//   - nothing is ForceNew (rename/move/set in place; no RequiresReplace)
//   - scope/category are OneOf-validated; sam_account_name is 1..20
//   - display_name/sam_account_name/path/category are non-clearable
//     (Optional+Computed, pointer conversion); description/home_page/
//     managed_by are clearable plain strings with a static "" default
//   - ModifyPlan marks distinguished_name unknown on rename/move and
//     folds spelling-only DN differences (F19)
//   - ADR-0012: partial Create/Update failures persist observed state;
//     an already_exists create persists no duplicate state and carries
//     a terraform import hint
//   - Read of a vanished group removes state; Delete not_found is success
//   - Import by sAMAccountName/GUID/DN/SID
package provider

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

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

type fakeADGroupClient struct {
	createOut      *winclient.ADGroupState
	createErr      error
	createInput    winclient.ADGroupInput
	createCalls    int
	readOut        *winclient.ADGroupState
	readErr        error
	readID         string
	readCalls      int
	updateOut      *winclient.ADGroupState
	updateErr      error
	updateID       string
	updatePrior    *winclient.ADGroupState
	updateInput    winclient.ADGroupInput
	updateCalls    int
	deleteErr      error
	deleteID       string
	deleteCalls    int
	importOut      *winclient.ADGroupState
	importErr      error
	importIdentity string
	importCalls    int
	resolveOut     string
	resolveErr     error
	resolveValue   string
	resolveCalls   int
}

func (f *fakeADGroupClient) Create(_ context.Context, input winclient.ADGroupInput) (*winclient.ADGroupState, error) {
	f.createCalls++
	f.createInput = input
	return f.createOut, f.createErr
}
func (f *fakeADGroupClient) Read(_ context.Context, id string) (*winclient.ADGroupState, error) {
	f.readCalls++
	f.readID = id
	return f.readOut, f.readErr
}
func (f *fakeADGroupClient) Update(_ context.Context, id string, prior *winclient.ADGroupState, input winclient.ADGroupInput) (*winclient.ADGroupState, error) {
	f.updateCalls++
	f.updateID = id
	f.updatePrior = prior
	f.updateInput = input
	return f.updateOut, f.updateErr
}
func (f *fakeADGroupClient) Delete(_ context.Context, id string) error {
	f.deleteCalls++
	f.deleteID = id
	return f.deleteErr
}
func (f *fakeADGroupClient) Import(_ context.Context, identity string) (*winclient.ADGroupState, error) {
	f.importCalls++
	f.importIdentity = identity
	return f.importOut, f.importErr
}
func (f *fakeADGroupClient) ResolveManagedBy(_ context.Context, value string) (string, error) {
	f.resolveCalls++
	f.resolveValue = value
	return f.resolveOut, f.resolveErr
}

// ---------------------------------------------------------------------------
// Schema / raw tftypes helpers
// ---------------------------------------------------------------------------

const adGroupTestGUID = "b2c3d4e5-1111-2222-3333-444455556677"

func adGroupTestSchema(t *testing.T) rschema.Schema {
	t.Helper()
	r := &windowsADGroupResource{}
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

func adGroupTestObjectType(t *testing.T) tftypes.Object {
	t.Helper()
	typ := adGroupTestSchema(t).Type().TerraformType(context.Background())
	obj, ok := typ.(tftypes.Object)
	if !ok {
		t.Fatalf("TerraformType is %T, want tftypes.Object", typ)
	}
	return obj
}

func adGroupStrV(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
func adGroupNullStrV() tftypes.Value     { return tftypes.NewValue(tftypes.String, nil) }
func adGroupUnkStrV() tftypes.Value {
	return tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
}

// adGroupObj builds a complete raw object: every attribute null except
// the required identity attributes (and any overrides).
func adGroupObj(t *testing.T, overrides map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	objType := adGroupTestObjectType(t)
	base := make(map[string]tftypes.Value, len(objType.AttributeTypes))
	for name, at := range objType.AttributeTypes {
		base[name] = tftypes.NewValue(at, nil)
	}
	base["name"] = adGroupStrV("Developers")
	base["scope"] = adGroupStrV("Global")
	base["sam_account_name"] = adGroupStrV("developers")
	for k, v := range overrides {
		if _, ok := objType.AttributeTypes[k]; !ok {
			t.Fatalf("adGroupObj override %q is not a schema attribute", k)
		}
		base[k] = v
	}
	return tftypes.NewValue(objType, base)
}

func adGroupTimeoutsV(t *testing.T, op, d string) tftypes.Value {
	t.Helper()
	objType := adGroupTestObjectType(t)
	toType, ok := objType.AttributeTypes["timeouts"].(tftypes.Object)
	if !ok {
		t.Fatalf("timeouts type is %T", objType.AttributeTypes["timeouts"])
	}
	vals := map[string]tftypes.Value{
		"create": adGroupNullStrV(),
		"read":   adGroupNullStrV(),
		"update": adGroupNullStrV(),
		"delete": adGroupNullStrV(),
	}
	vals[op] = adGroupStrV(d)
	return tftypes.NewValue(toType, vals)
}

func adGroupSampleADState() *winclient.ADGroupState {
	return &winclient.ADGroupState{
		ID:                adGroupTestGUID,
		DistinguishedName: "CN=Developers,OU=Groups,DC=lab,DC=priv",
		SID:               "S-1-5-21-111-222-333-1109",
		Name:              "Developers",
		SamAccountName:    "developers",
		Scope:             "Global",
		Category:          "Security",
		Path:              "OU=Groups,DC=lab,DC=priv",
		Description:       "old desc",
		DisplayName:       "Developers",
		HomePage:          "https://example.test/devs",
		ManagedBy:         "CN=Boss,OU=People,DC=lab,DC=priv",
	}
}

func adGroupStringValidators(t *testing.T, attr string) []validator.String {
	t.Helper()
	s := adGroupTestSchema(t)
	a, ok := s.Attributes[attr].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("attribute %q is not a StringAttribute (%T)", attr, s.Attributes[attr])
	}
	return a.Validators
}

// adGroupRunStringValidators runs attr's validators against val.
func adGroupRunStringValidators(t *testing.T, attr string, val types.String) diag.Diagnostics {
	t.Helper()
	req := validator.StringRequest{
		Path:           path.Root(attr),
		PathExpression: path.MatchRoot(attr),
		ConfigValue:    val,
	}
	resp := &validator.StringResponse{}
	for _, v := range adGroupStringValidators(t, attr) {
		v.ValidateString(context.Background(), req, resp)
	}
	return resp.Diagnostics
}

func adGroupModifyPlanReq(t *testing.T, planRaw, stateRaw, configRaw tftypes.Value) (resource.ModifyPlanRequest, *resource.ModifyPlanResponse) {
	t.Helper()
	s := adGroupTestSchema(t)
	req := resource.ModifyPlanRequest{
		Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
		State:  tfsdk.State{Schema: s, Raw: stateRaw},
		Config: tfsdk.Config{Schema: s, Raw: configRaw},
	}
	resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: planRaw}}
	return req, resp
}

// ---------------------------------------------------------------------------
// Metadata + schema shape
// ---------------------------------------------------------------------------

func TestADGroupMetadata(t *testing.T) {
	r := &windowsADGroupResource{}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), resource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_ad_group" {
		t.Errorf("TypeName = %q, want windows_ad_group", resp.TypeName)
	}
}

func TestADGroupSchema_HasAllAttributes(t *testing.T) {
	s := adGroupTestSchema(t)
	want := []string{
		"id", "name", "scope", "category", "sam_account_name", "path",
		"description", "display_name", "home_page", "managed_by",
		"distinguished_name", "sid", "timeouts",
	}
	if len(s.Attributes) != len(want) {
		t.Errorf("schema has %d attributes, want exactly %d (%v)", len(s.Attributes), len(want), want)
	}
	for _, k := range want {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
}

func TestADGroupSchema_Shape(t *testing.T) {
	s := adGroupTestSchema(t)
	strAttr := func(name string) rschema.StringAttribute {
		a, ok := s.Attributes[name].(rschema.StringAttribute)
		if !ok {
			t.Fatalf("%s is %T, want StringAttribute", name, s.Attributes[name])
		}
		return a
	}

	// name and scope: Required only.
	for _, n := range []string{"name", "scope"} {
		a := strAttr(n)
		if !a.Required || a.Computed || a.Optional {
			t.Errorf("%s must be Required only", n)
		}
	}

	// id/distinguished_name/sid: Computed only, UseStateForUnknown.
	for _, n := range []string{"id", "distinguished_name", "sid"} {
		a := strAttr(n)
		if !a.Computed || a.Required || a.Optional {
			t.Errorf("%s must be Computed only", n)
		}
		if len(a.PlanModifiers) != 1 || !reflect.DeepEqual(a.PlanModifiers[0], stringplanmodifier.UseStateForUnknown()) {
			t.Errorf("%s must carry exactly UseStateForUnknown, got %v", n, a.PlanModifiers)
		}
	}

	// Non-clearable Optional+Computed: no default, UseStateForUnknown.
	for _, n := range []string{"category", "sam_account_name", "path", "display_name"} {
		a := strAttr(n)
		if !a.Optional || !a.Computed || a.Required {
			t.Errorf("%s must be Optional+Computed", n)
		}
		if a.Default != nil {
			t.Errorf("%s must carry no static default (non-clearable)", n)
		}
		if len(a.PlanModifiers) != 1 || !reflect.DeepEqual(a.PlanModifiers[0], stringplanmodifier.UseStateForUnknown()) {
			t.Errorf("%s must carry exactly UseStateForUnknown, got %v", n, a.PlanModifiers)
		}
	}

	// Clearable plain strings: Optional+Computed with static "" default.
	for _, n := range []string{"description", "home_page", "managed_by"} {
		a := strAttr(n)
		if !a.Optional || !a.Computed || a.Required {
			t.Errorf("%s must be Optional+Computed", n)
		}
		if a.Default == nil {
			t.Errorf("%s must carry the static \"\" default (clearing contract)", n)
		}
	}
}

func TestADGroupSchema_NoForceNewAnywhere(t *testing.T) {
	// Spec: nothing is ForceNew — name renames, path moves, scope sets
	// in place. Pin it: no plan modifier may describe replacement.
	s := adGroupTestSchema(t)
	for name, a := range s.Attributes {
		var mods []struct{ desc, md string }
		switch attr := a.(type) {
		case rschema.StringAttribute:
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

func TestADGroupSchema_ClearLDAPNamesInDescriptions(t *testing.T) {
	s := adGroupTestSchema(t)
	strAttr := func(name string) rschema.StringAttribute {
		a, ok := s.Attributes[name].(rschema.StringAttribute)
		if !ok {
			t.Fatalf("%s is %T, want StringAttribute", name, s.Attributes[name])
		}
		return a
	}
	for attr, want := range map[string]string{
		"description": "-Clear description",
		"home_page":   "-Clear wWWHomePage",
		"managed_by":  "-Clear managedBy",
	} {
		if !strings.Contains(strAttr(attr).Description, want) {
			t.Errorf("%s description %q must mention %q", attr, strAttr(attr).Description, want)
		}
	}
	if !strings.Contains(strAttr("display_name").Description, "Cannot be cleared") {
		t.Error("display_name description must state it cannot be cleared")
	}
}

func TestADGroupSchema_Validators(t *testing.T) {
	// scope OneOf.
	if d := adGroupRunStringValidators(t, "scope", types.StringValue("Global")); d.HasError() {
		t.Errorf("scope Global must pass: %v", d)
	}
	if d := adGroupRunStringValidators(t, "scope", types.StringValue("DomainLocal")); d.HasError() {
		t.Errorf("scope DomainLocal must pass: %v", d)
	}
	if d := adGroupRunStringValidators(t, "scope", types.StringValue("Universal")); d.HasError() {
		t.Errorf("scope Universal must pass: %v", d)
	}
	if d := adGroupRunStringValidators(t, "scope", types.StringValue("Private")); !d.HasError() {
		t.Error("scope Private must fail OneOf")
	}
	// category OneOf.
	if d := adGroupRunStringValidators(t, "category", types.StringValue("Security")); d.HasError() {
		t.Errorf("category Security must pass: %v", d)
	}
	if d := adGroupRunStringValidators(t, "category", types.StringValue("Distribution")); d.HasError() {
		t.Errorf("category Distribution must pass: %v", d)
	}
	if d := adGroupRunStringValidators(t, "category", types.StringValue("Other")); !d.HasError() {
		t.Error("category Other must fail OneOf")
	}
	// sam_account_name: hard LengthBetween(1,20) + forbidden chars.
	if d := adGroupRunStringValidators(t, "sam_account_name", types.StringValue(strings.Repeat("a", 21))); !d.HasError() {
		t.Error("sam_account_name of 21 chars must fail LengthBetween(1,20)")
	}
	if d := adGroupRunStringValidators(t, "sam_account_name", types.StringValue(strings.Repeat("a", 20))); d.HasError() {
		t.Errorf("sam_account_name of 20 chars must pass: %v", d)
	}
	if d := adGroupRunStringValidators(t, "sam_account_name", types.StringValue("bad/name")); !d.HasError() {
		t.Error("sam_account_name with forbidden '/' must fail")
	}
	if d := adGroupRunStringValidators(t, "sam_account_name", types.StringValue(" developers")); !d.HasError() {
		t.Error("sam_account_name with leading space must fail the whitespace validator")
	}
	// name: LengthBetween(1,64) + forbidden chars.
	if d := adGroupRunStringValidators(t, "name", types.StringValue(strings.Repeat("a", 65))); !d.HasError() {
		t.Error("name of 65 chars must fail LengthBetween(1,64)")
	}
	if d := adGroupRunStringValidators(t, "name", types.StringValue("bad,name")); !d.HasError() {
		t.Error("name with forbidden ',' must fail")
	}
	if d := adGroupRunStringValidators(t, "name", types.StringValue("Developers")); d.HasError() {
		t.Errorf("plain name must pass: %v", d)
	}
	// path / display_name: LengthAtLeast(1) when set.
	if d := adGroupRunStringValidators(t, "path", types.StringValue("")); !d.HasError() {
		t.Error("empty path must fail LengthAtLeast(1)")
	}
	if d := adGroupRunStringValidators(t, "display_name", types.StringValue("")); !d.HasError() {
		t.Error("empty display_name must fail LengthAtLeast(1) (non-clearable)")
	}
}

func TestADGroupSchema_TimeoutsOpts(t *testing.T) {
	if adGroupDefaultTimeout != 10*time.Minute {
		t.Errorf("default timeout = %v, want 10m (mirrors ad_user)", adGroupDefaultTimeout)
	}
	if !adGroupTimeoutsOpts.Create || !adGroupTimeoutsOpts.Read || !adGroupTimeoutsOpts.Update || !adGroupTimeoutsOpts.Delete {
		t.Errorf("timeouts opts must expose Create/Read/Update/Delete: %+v", adGroupTimeoutsOpts)
	}
	s := adGroupTestSchema(t)
	if _, ok := s.Attributes["timeouts"]; !ok {
		t.Error("schema must carry the timeouts attribute")
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func TestADGroupConfigure(t *testing.T) {
	r := &windowsADGroupResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() || r.client != nil {
		t.Error("nil ProviderData must be a silent no-op")
	}

	r2 := &windowsADGroupResource{}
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
	r3 := &windowsADGroupResource{}
	resp3 := &resource.ConfigureResponse{}
	r3.Configure(context.Background(), resource.ConfigureRequest{ProviderData: c}, resp3)
	if resp3.Diagnostics.HasError() {
		t.Fatalf("Configure with client: %v", resp3.Diagnostics)
	}
	if _, ok := r3.client.(*winclient.ADGroupClientImpl); !ok {
		t.Errorf("client is %T, want *winclient.ADGroupClientImpl", r3.client)
	}
}

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

func TestADGroupPlanToInput(t *testing.T) {
	m := windowsADGroupModel{
		Name:           types.StringValue("Developers"),
		Scope:          types.StringValue("Global"),
		Category:       types.StringValue("Security"),
		SamAccountName: types.StringValue("developers"),
		Path:           types.StringValue("OU=Groups,DC=lab,DC=priv"),
		Description:    types.StringValue("desc"),
		DisplayName:    types.StringValue("Developers"),
		HomePage:       types.StringValue("https://example.test"),
		ManagedBy:      types.StringValue("CN=Boss,DC=lab,DC=priv"),
	}
	in := planToADGroupInput(m)
	if in.Name != "Developers" || in.Scope != "Global" || in.Description != "desc" ||
		in.HomePage != "https://example.test" || in.ManagedBy != "CN=Boss,DC=lab,DC=priv" {
		t.Errorf("plain fields wrong: %+v", in)
	}
	if in.Category == nil || *in.Category != "Security" ||
		in.SamAccountName == nil || *in.SamAccountName != "developers" ||
		in.Path == nil || *in.Path != "OU=Groups,DC=lab,DC=priv" ||
		in.DisplayName == nil || *in.DisplayName != "Developers" {
		t.Errorf("pointer fields wrong: %+v", in)
	}

	// Null/unknown pointer attributes stay nil (not configured).
	m2 := windowsADGroupModel{
		Name:           types.StringValue("G"),
		Scope:          types.StringValue("DomainLocal"),
		Category:       types.StringNull(),
		SamAccountName: types.StringUnknown(),
		Path:           types.StringNull(),
		DisplayName:    types.StringNull(),
		Description:    types.StringValue(""),
		ManagedBy:      types.StringValue(""),
	}
	in2 := planToADGroupInput(m2)
	if in2.Category != nil || in2.SamAccountName != nil || in2.Path != nil || in2.DisplayName != nil {
		t.Errorf("null/unknown pointers must stay nil: %+v", in2)
	}
}

func TestADGroupModelFromStateAndBack(t *testing.T) {
	st := adGroupSampleADState()
	m := adGroupModelFromState(st)
	if m.ID.ValueString() != adGroupTestGUID || m.Scope.ValueString() != "Global" ||
		m.Category.ValueString() != "Security" || m.ManagedBy.ValueString() != "CN=Boss,OU=People,DC=lab,DC=priv" ||
		m.DistinguishedName.ValueString() != st.DistinguishedName || m.SID.ValueString() != st.SID {
		t.Errorf("model from state wrong: %+v", m)
	}
	back := adGroupStateFromModel(m)
	if back.ID != st.ID || back.Name != st.Name || back.Scope != st.Scope ||
		back.Category != st.Category || back.SamAccountName != st.SamAccountName ||
		back.Path != st.Path || back.Description != st.Description ||
		back.DisplayName != st.DisplayName || back.HomePage != st.HomePage ||
		back.ManagedBy != st.ManagedBy {
		t.Errorf("round-trip mismatch:\n got %+v\nwant %+v", back, st)
	}
}

func TestADGroupAddDiag(t *testing.T) {
	var diags diag.Diagnostics
	addADGroupDiag(&diags, "summary", errors.New("plain boom"))
	if !diags.HasError() || !strings.Contains(luDiagDetails(diags)[0], "plain boom") {
		t.Errorf("plain error mapping wrong: %v", luDiagDetails(diags))
	}

	diags = nil
	typed := winclient.NewADGroupError(winclient.ADGroupErrorAlreadyExists, "taken", nil, map[string]string{"step": "preflight_sam"})
	addADGroupDiag(&diags, "summary", typed)
	joined := strings.Join(luDiagDetails(diags), "\n")
	if !strings.Contains(joined, "already_exists") {
		t.Errorf("typed diagnostic must carry the kind: %q", joined)
	}
	if !strings.Contains(joined, "terraform import") {
		t.Errorf("already_exists diagnostic must carry the import hint: %q", joined)
	}

	diags = nil
	perm := winclient.NewADGroupError(winclient.ADGroupErrorPermission, "denied", nil, nil)
	addADGroupDiag(&diags, "summary", perm)
	if strings.Contains(strings.Join(luDiagDetails(diags), "\n"), "terraform import") {
		t.Error("non-already_exists diagnostic must not carry the import hint")
	}
}

// ---------------------------------------------------------------------------
// ModifyPlan
// ---------------------------------------------------------------------------

func TestADGroupModifyPlan_UpdateMarksDNUnknownOnMoveOrRename(t *testing.T) {
	ctx := context.Background()
	const oldPath = "OU=Groups,DC=lab,DC=priv"
	const oldDN = "CN=Developers,OU=Groups,DC=lab,DC=priv"

	stateRaw := adGroupObj(t, map[string]tftypes.Value{
		"id":                 adGroupStrV(adGroupTestGUID),
		"path":               adGroupStrV(oldPath),
		"distinguished_name": adGroupStrV(oldDN),
	})

	run := func(t *testing.T, planRaw tftypes.Value) windowsADGroupModel {
		t.Helper()
		req, resp := adGroupModifyPlanReq(t, planRaw, stateRaw, planRaw)
		(&windowsADGroupResource{}).ModifyPlan(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("ModifyPlan diagnostics: %v", resp.Diagnostics)
		}
		var m windowsADGroupModel
		if diags := resp.Plan.Get(ctx, &m); diags.HasError() {
			t.Fatalf("plan Get after ModifyPlan: %v", diags)
		}
		return m
	}
	planWith := func(overrides map[string]tftypes.Value) tftypes.Value {
		base := map[string]tftypes.Value{
			"id":                 adGroupStrV(adGroupTestGUID),
			"path":               adGroupStrV(oldPath),
			"distinguished_name": adGroupStrV(oldDN),
		}
		for k, v := range overrides {
			base[k] = v
		}
		return adGroupObj(t, base)
	}

	t.Run("path change marks DN unknown", func(t *testing.T) {
		m := run(t, planWith(map[string]tftypes.Value{"path": adGroupStrV("OU=Other,DC=lab,DC=priv")}))
		if !m.DistinguishedName.IsUnknown() {
			t.Errorf("distinguished_name = %v, want unknown after a planned move", m.DistinguishedName)
		}
	})

	t.Run("name change marks DN unknown", func(t *testing.T) {
		m := run(t, planWith(map[string]tftypes.Value{"name": adGroupStrV("Devs Renamed")}))
		if !m.DistinguishedName.IsUnknown() {
			t.Errorf("distinguished_name = %v, want unknown after a planned rename", m.DistinguishedName)
		}
	})

	t.Run("no path or name change preserves DN", func(t *testing.T) {
		m := run(t, planWith(nil))
		if m.DistinguishedName.IsUnknown() || m.DistinguishedName.ValueString() != oldDN {
			t.Errorf("distinguished_name = %v, want known prior %q", m.DistinguishedName, oldDN)
		}
	})

	t.Run("unknown planned path marks DN unknown", func(t *testing.T) {
		m := run(t, planWith(map[string]tftypes.Value{"path": adGroupUnkStrV()}))
		if !m.DistinguishedName.IsUnknown() {
			t.Errorf("distinguished_name = %v, want unknown when planned path is unknown", m.DistinguishedName)
		}
	})

	t.Run("create and destroy are no-ops", func(t *testing.T) {
		objType := adGroupTestObjectType(t)
		nullRaw := tftypes.NewValue(objType, nil)
		planRaw := planWith(nil)
		req, resp := adGroupModifyPlanReq(t, planRaw, nullRaw, planRaw)
		(&windowsADGroupResource{}).ModifyPlan(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("create ModifyPlan must be a no-op: %v", resp.Diagnostics)
		}
		req2, resp2 := adGroupModifyPlanReq(t, nullRaw, stateRaw, nullRaw)
		(&windowsADGroupResource{}).ModifyPlan(ctx, req2, resp2)
		if resp2.Diagnostics.HasError() {
			t.Errorf("destroy ModifyPlan must be a no-op: %v", resp2.Diagnostics)
		}
	})
}

func TestADGroupModifyPlan_F19SpellingFolds(t *testing.T) {
	ctx := context.Background()
	const dnEscaped = `CN=Developers \#Hash,OU=Groups \#B,DC=lab,DC=priv`
	run := func(t *testing.T, priorPath, priorMgr, planPath, planMgr string) windowsADGroupModel {
		t.Helper()
		stateRaw := adGroupObj(t, map[string]tftypes.Value{
			"id": adGroupStrV(adGroupTestGUID), "path": adGroupStrV(priorPath),
			"managed_by": adGroupStrV(priorMgr), "distinguished_name": adGroupStrV(dnEscaped),
		})
		planRaw := adGroupObj(t, map[string]tftypes.Value{
			"id": adGroupStrV(adGroupTestGUID), "path": adGroupStrV(planPath),
			"managed_by": adGroupStrV(planMgr), "distinguished_name": adGroupStrV(dnEscaped),
		})
		req, resp := adGroupModifyPlanReq(t, planRaw, stateRaw, planRaw)
		(&windowsADGroupResource{}).ModifyPlan(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("ModifyPlan diags: %v", resp.Diagnostics)
		}
		var m windowsADGroupModel
		if diags := resp.Plan.Get(ctx, &m); diags.HasError() {
			t.Fatalf("plan Get: %v", diags)
		}
		return m
	}

	// Spaced/case variant of the same DN folds to the prior spelling,
	// for both path and managed_by, and DN stays known.
	m := run(t, `OU=Groups \#B,DC=lab,DC=priv`, `CN=Boss \#Hash,DC=lab,DC=priv`,
		`ou=groups #b, dc=LAB, dc=priv`, `cn=boss #hash,dc=lab,dc=priv`)
	if m.Path.ValueString() != `OU=Groups \#B,DC=lab,DC=priv` {
		t.Errorf("planned path = %q, want folded prior spelling", m.Path.ValueString())
	}
	if m.ManagedBy.ValueString() != `CN=Boss \#Hash,DC=lab,DC=priv` {
		t.Errorf("planned managed_by = %q, want folded prior spelling", m.ManagedBy.ValueString())
	}
	if m.DistinguishedName.IsUnknown() {
		t.Error("distinguished_name must stay known for spelling-only differences")
	}
}

// ---------------------------------------------------------------------------
// Create handler
// ---------------------------------------------------------------------------

func TestADGroupCreate_HandlerHappyPath(t *testing.T) {
	s := adGroupTestSchema(t)
	fake := &fakeADGroupClient{createOut: adGroupSampleADState()}
	r := &windowsADGroupResource{client: fake}
	planRaw := adGroupObj(t, map[string]tftypes.Value{"description": adGroupStrV("old desc")})
	req := resource.CreateRequest{
		Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
		Config: tfsdk.Config{Schema: s, Raw: planRaw},
	}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
	r.Create(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create diags: %v", luDiagDetails(resp.Diagnostics))
	}
	if fake.createCalls != 1 || fake.createInput.Scope != "Global" ||
		fake.createInput.SamAccountName == nil || *fake.createInput.SamAccountName != "developers" {
		t.Errorf("create args wrong: calls=%d input=%+v", fake.createCalls, fake.createInput)
	}
	var out windowsADGroupModel
	if diags := resp.State.Get(context.Background(), &out); diags.HasError() {
		t.Fatalf("Get state: %v", diags)
	}
	if out.ID.ValueString() != adGroupTestGUID || out.SID.ValueString() != "S-1-5-21-111-222-333-1109" ||
		out.Scope.ValueString() != "Global" || out.Category.ValueString() != "Security" {
		t.Errorf("created state wrong: %+v", out)
	}
}

func TestADGroupCreate_HandlerAlreadyExistsNoStateWithHint(t *testing.T) {
	s := adGroupTestSchema(t)
	fake := &fakeADGroupClient{createErr: winclient.NewADGroupError(
		winclient.ADGroupErrorAlreadyExists, "a group with the same sAMAccountName already exists", nil, nil)}
	r := &windowsADGroupResource{client: fake}
	planRaw := adGroupObj(t, nil)
	req := resource.CreateRequest{
		Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
		Config: tfsdk.Config{Schema: s, Raw: planRaw},
	}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
	r.Create(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("already_exists create must error")
	}
	if !strings.Contains(strings.Join(luDiagDetails(resp.Diagnostics), "\n"), "terraform import") {
		t.Errorf("diagnostic must carry the import hint: %v", luDiagDetails(resp.Diagnostics))
	}
	if !resp.State.Raw.IsNull() {
		t.Error("already_exists create must persist no duplicate state")
	}
}

func TestADGroupCreate_HandlerPartialFailurePersistsObserved(t *testing.T) {
	s := adGroupTestSchema(t)
	fake := &fakeADGroupClient{
		createOut: adGroupSampleADState(),
		createErr: winclient.NewADGroupError(winclient.ADGroupErrorPermission, "denied after create", nil, nil),
	}
	r := &windowsADGroupResource{client: fake}
	planRaw := adGroupObj(t, nil)
	req := resource.CreateRequest{
		Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
		Config: tfsdk.Config{Schema: s, Raw: planRaw},
	}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
	r.Create(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("partial failure must error")
	}
	var out windowsADGroupModel
	if diags := resp.State.Get(context.Background(), &out); diags.HasError() {
		t.Fatalf("partial failure must persist observed state: %v", diags)
	}
	if out.ID.ValueString() != adGroupTestGUID {
		t.Errorf("persisted id = %q, want observed GUID", out.ID.ValueString())
	}
}

// ---------------------------------------------------------------------------
// Read handler
// ---------------------------------------------------------------------------

func TestADGroupRead_Handler(t *testing.T) {
	s := adGroupTestSchema(t)

	t.Run("happy path preserves timeouts", func(t *testing.T) {
		fake := &fakeADGroupClient{readOut: adGroupSampleADState()}
		r := &windowsADGroupResource{client: fake}
		stateRaw := adGroupObj(t, map[string]tftypes.Value{
			"id":       adGroupStrV(adGroupTestGUID),
			"timeouts": adGroupTimeoutsV(t, "read", "7m"),
		})
		st := tfsdk.State{Schema: s, Raw: stateRaw}
		req := resource.ReadRequest{State: st}
		resp := &resource.ReadResponse{State: st}
		r.Read(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Read diags: %v", luDiagDetails(resp.Diagnostics))
		}
		if fake.readID != adGroupTestGUID {
			t.Errorf("read id = %q", fake.readID)
		}
		var out windowsADGroupModel
		if diags := resp.State.Get(context.Background(), &out); diags.HasError() {
			t.Fatalf("Get state: %v", diags)
		}
		if out.Scope.ValueString() != "Global" || out.SamAccountName.ValueString() != "developers" {
			t.Errorf("refreshed state wrong: %+v", out)
		}
		if out.Timeouts.IsNull() {
			t.Error("timeouts must be preserved from prior state on Read")
		}
	})

	t.Run("vanished group removes state", func(t *testing.T) {
		fake := &fakeADGroupClient{readOut: nil, readErr: nil}
		r := &windowsADGroupResource{client: fake}
		stateRaw := adGroupObj(t, map[string]tftypes.Value{"id": adGroupStrV(adGroupTestGUID)})
		st := tfsdk.State{Schema: s, Raw: stateRaw}
		resp := &resource.ReadResponse{State: st}
		r.Read(context.Background(), resource.ReadRequest{State: st}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Read diags: %v", luDiagDetails(resp.Diagnostics))
		}
		if !resp.State.Raw.IsNull() {
			t.Error("state must be removed when the group vanished")
		}
	})

	t.Run("remote error surfaces", func(t *testing.T) {
		fake := &fakeADGroupClient{readErr: winclient.NewADGroupError(winclient.ADGroupErrorPermission, "denied", nil, nil)}
		r := &windowsADGroupResource{client: fake}
		stateRaw := adGroupObj(t, map[string]tftypes.Value{"id": adGroupStrV(adGroupTestGUID)})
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

func TestADGroupUpdate_Handler(t *testing.T) {
	s := adGroupTestSchema(t)
	priorRaw := func(overrides map[string]tftypes.Value) tftypes.Value {
		base := map[string]tftypes.Value{
			"id": adGroupStrV(adGroupTestGUID), "description": adGroupStrV("old desc"),
		}
		for k, v := range overrides {
			base[k] = v
		}
		return adGroupObj(t, base)
	}

	t.Run("in-place update", func(t *testing.T) {
		fake := &fakeADGroupClient{updateOut: adGroupSampleADState()}
		r := &windowsADGroupResource{client: fake}
		planRaw := priorRaw(map[string]tftypes.Value{
			"description": adGroupStrV("new desc"), "scope": adGroupStrV("Universal"),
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
		if fake.updateCalls != 1 || fake.updateID != adGroupTestGUID ||
			fake.updateInput.Description != "new desc" || fake.updateInput.Scope != "Universal" {
			t.Errorf("update args wrong: calls=%d id=%q input=%+v", fake.updateCalls, fake.updateID, fake.updateInput)
		}
		if fake.updatePrior == nil || fake.updatePrior.Description != "old desc" || fake.updatePrior.Scope != "Global" {
			t.Errorf("prior passed to client = %+v", fake.updatePrior)
		}
	})

	t.Run("partial failure persists observed state", func(t *testing.T) {
		fake := &fakeADGroupClient{
			updateOut: adGroupSampleADState(),
			updateErr: winclient.NewADGroupError(winclient.ADGroupErrorInvalidInput, "scope conversion refused", nil, nil),
		}
		r := &windowsADGroupResource{client: fake}
		planRaw := priorRaw(map[string]tftypes.Value{"scope": adGroupStrV("DomainLocal")})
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
		var out windowsADGroupModel
		if diags := resp.State.Get(context.Background(), &out); diags.HasError() {
			t.Fatalf("partial state must be persisted: %v", diags)
		}
		if out.ID.ValueString() != adGroupTestGUID {
			t.Errorf("persisted id = %q", out.ID.ValueString())
		}
	})

	t.Run("error without observed state persists nothing new", func(t *testing.T) {
		fake := &fakeADGroupClient{updateErr: winclient.NewADGroupError(winclient.ADGroupErrorPermission, "denied", nil, nil)}
		r := &windowsADGroupResource{client: fake}
		planRaw := priorRaw(map[string]tftypes.Value{"description": adGroupStrV("new")})
		req := resource.UpdateRequest{
			Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
			State:  tfsdk.State{Schema: s, Raw: priorRaw(nil)},
			Config: tfsdk.Config{Schema: s, Raw: planRaw},
		}
		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: priorRaw(nil)}}
		r.Update(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected diagnostic")
		}
		var out windowsADGroupModel
		if diags := resp.State.Get(context.Background(), &out); !diags.HasError() {
			if out.Description.ValueString() == "new" {
				t.Error("state must not claim the unapplied description")
			}
		}
	})
}

// ---------------------------------------------------------------------------
// Delete handler
// ---------------------------------------------------------------------------

func TestADGroupDelete_Handler(t *testing.T) {
	s := adGroupTestSchema(t)
	stateRaw := adGroupObj(t, map[string]tftypes.Value{"id": adGroupStrV(adGroupTestGUID)})

	fake := &fakeADGroupClient{}
	r := &windowsADGroupResource{client: fake}
	st := tfsdk.State{Schema: s, Raw: stateRaw}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: st}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete diags: %v", luDiagDetails(resp.Diagnostics))
	}
	if fake.deleteID != adGroupTestGUID || fake.deleteCalls != 1 {
		t.Errorf("delete calls=%d id=%q", fake.deleteCalls, fake.deleteID)
	}

	fake2 := &fakeADGroupClient{deleteErr: winclient.NewADGroupError(winclient.ADGroupErrorNotFound, "gone", nil, nil)}
	r2 := &windowsADGroupResource{client: fake2}
	resp2 := &resource.DeleteResponse{}
	r2.Delete(context.Background(), resource.DeleteRequest{State: st}, resp2)
	if resp2.Diagnostics.HasError() {
		t.Errorf("typed not_found must be success, got %v", luDiagDetails(resp2.Diagnostics))
	}

	fake3 := &fakeADGroupClient{deleteErr: winclient.NewADGroupError(winclient.ADGroupErrorPermission, "denied", nil, nil)}
	r3 := &windowsADGroupResource{client: fake3}
	resp3 := &resource.DeleteResponse{}
	r3.Delete(context.Background(), resource.DeleteRequest{State: st}, resp3)
	if !resp3.Diagnostics.HasError() {
		t.Error("permission_denied delete must error")
	}
}

// ---------------------------------------------------------------------------
// Import handler
// ---------------------------------------------------------------------------

func TestADGroupImport_Handler(t *testing.T) {
	s := adGroupTestSchema(t)

	t.Run("happy path trims identity, id is the GUID", func(t *testing.T) {
		fake := &fakeADGroupClient{importOut: adGroupSampleADState()}
		r := &windowsADGroupResource{client: fake}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: "  developers  "}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Import diags: %v", luDiagDetails(resp.Diagnostics))
		}
		if fake.importIdentity != "developers" {
			t.Errorf("identity = %q, want trimmed developers", fake.importIdentity)
		}
		var out windowsADGroupModel
		if diags := resp.State.Get(context.Background(), &out); diags.HasError() {
			t.Fatalf("Get imported state: %v", diags)
		}
		if out.ID.ValueString() != adGroupTestGUID || out.SamAccountName.ValueString() != "developers" {
			t.Errorf("imported identity fields wrong: %+v", out)
		}
		if !out.Timeouts.IsNull() {
			t.Errorf("timeouts must be null after import, got %v", out.Timeouts)
		}
	})

	t.Run("empty identity", func(t *testing.T) {
		fake := &fakeADGroupClient{}
		r := &windowsADGroupResource{client: fake}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: "   "}, resp)
		if !resp.Diagnostics.HasError() || fake.importCalls != 0 {
			t.Errorf("empty identity: diags=%v calls=%d, want error + 0 calls", resp.Diagnostics, fake.importCalls)
		}
	})

	t.Run("nil client", func(t *testing.T) {
		r := &windowsADGroupResource{}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: "developers"}, resp)
		if !resp.Diagnostics.HasError() {
			t.Error("nil client import must error, not panic")
		}
	})

	t.Run("not found and nil result", func(t *testing.T) {
		fake := &fakeADGroupClient{importErr: winclient.NewADGroupError(winclient.ADGroupErrorNotFound, "no such group", nil, nil)}
		r := &windowsADGroupResource{client: fake}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: "ghost"}, resp)
		if !resp.Diagnostics.HasError() {
			t.Error("import not_found must error")
		}
		if !strings.Contains(luDiagDetails(resp.Diagnostics)[0], "not_found") {
			t.Errorf("diagnostic must carry the kind: %v", luDiagDetails(resp.Diagnostics))
		}

		fake2 := &fakeADGroupClient{importOut: nil, importErr: nil}
		r2 := &windowsADGroupResource{client: fake2}
		resp2 := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
		r2.ImportState(context.Background(), resource.ImportStateRequest{ID: "ghost"}, resp2)
		if !resp2.Diagnostics.HasError() {
			t.Error("import returning (nil, nil) must error as not found")
		}
	})
}

// ---------------------------------------------------------------------------
// F19 spelling echo (Create/Read)
// ---------------------------------------------------------------------------

func TestADGroupEchoPreferredDNSpelling_F19(t *testing.T) {
	ctx := context.Background()
	const (
		pathEscaped   = `OU=Groups \#B,DC=lab,DC=priv`
		pathUnescaped = `OU=Groups #B,DC=lab,DC=priv`
		mgrEscaped    = `CN=Boss \#Hash,DC=lab,DC=priv`
		mgrUnescaped  = `CN=Boss #Hash,DC=lab,DC=priv`
	)
	s := adGroupTestSchema(t)
	observed := func() *winclient.ADGroupState {
		st := adGroupSampleADState()
		st.Path = pathEscaped
		st.ManagedBy = mgrEscaped
		return st
	}

	t.Run("create echoes planned unescaped spelling", func(t *testing.T) {
		fake := &fakeADGroupClient{createOut: observed()}
		r := &windowsADGroupResource{client: fake}
		planRaw := adGroupObj(t, map[string]tftypes.Value{
			"path": adGroupStrV(pathUnescaped), "managed_by": adGroupStrV(mgrUnescaped),
		})
		req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: s, Raw: planRaw}, Config: tfsdk.Config{Schema: s, Raw: planRaw}}
		resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
		r.Create(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Create diags: %v", luDiagDetails(resp.Diagnostics))
		}
		var out windowsADGroupModel
		if diags := resp.State.Get(ctx, &out); diags.HasError() {
			t.Fatalf("Get state: %v", diags)
		}
		if out.Path.ValueString() != pathUnescaped || out.ManagedBy.ValueString() != mgrUnescaped {
			t.Errorf("state path/managed_by = %q/%q, want planned unescaped spellings", out.Path.ValueString(), out.ManagedBy.ValueString())
		}
	})

	t.Run("read keeps recorded spelling, surfaces genuine drift", func(t *testing.T) {
		fake := &fakeADGroupClient{readOut: observed()}
		r := &windowsADGroupResource{client: fake}
		stateRaw := adGroupObj(t, map[string]tftypes.Value{
			"id": adGroupStrV(adGroupTestGUID), "path": adGroupStrV(pathUnescaped),
			"managed_by": adGroupStrV(mgrUnescaped),
		})
		st := tfsdk.State{Schema: s, Raw: stateRaw}
		req := resource.ReadRequest{State: st}
		resp := &resource.ReadResponse{State: st}
		r.Read(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Read diags: %v", luDiagDetails(resp.Diagnostics))
		}
		var out windowsADGroupModel
		if diags := resp.State.Get(ctx, &out); diags.HasError() {
			t.Fatalf("Get state: %v", diags)
		}
		if out.Path.ValueString() != pathUnescaped || out.ManagedBy.ValueString() != mgrUnescaped {
			t.Errorf("refreshed path/managed_by = %q/%q, want recorded spellings", out.Path.ValueString(), out.ManagedBy.ValueString())
		}

		drifted := observed()
		drifted.Path = "OU=Other,DC=lab,DC=priv"
		fake.readOut = drifted
		resp2 := &resource.ReadResponse{State: st}
		r.Read(ctx, req, resp2)
		if resp2.Diagnostics.HasError() {
			t.Fatalf("Read (drift) diags: %v", luDiagDetails(resp2.Diagnostics))
		}
		var out2 windowsADGroupModel
		if diags := resp2.State.Get(ctx, &out2); diags.HasError() {
			t.Fatalf("Get state (drift): %v", diags)
		}
		if out2.Path.ValueString() != "OU=Other,DC=lab,DC=priv" {
			t.Errorf("drifted path = %q, want observed", out2.Path.ValueString())
		}
	})
}

// ---------------------------------------------------------------------------
// managed_by non-DN form preservation on Read/Create/Update (F1)
// ---------------------------------------------------------------------------

func TestADGroupRead_ManagedByFormPreservation(t *testing.T) {
	s := adGroupTestSchema(t)
	const (
		mgrDN   = "CN=Boss,OU=People,DC=lab,DC=priv"
		mgrSID  = "S-1-5-21-111-222-333-1105"
		mgrGUID = "a1b2c3d4-4444-5555-6666-777788889999"
		mgrSAM  = "boss"
		otherDN = "CN=OtherBoss,OU=People,DC=lab,DC=priv"
	)

	runRead := func(t *testing.T, priorMgr string, fake *fakeADGroupClient) windowsADGroupModel {
		t.Helper()
		r := &windowsADGroupResource{client: fake}
		stateRaw := adGroupObj(t, map[string]tftypes.Value{
			"id": adGroupStrV(adGroupTestGUID), "managed_by": adGroupStrV(priorMgr),
		})
		st := tfsdk.State{Schema: s, Raw: stateRaw}
		resp := &resource.ReadResponse{State: st}
		r.Read(context.Background(), resource.ReadRequest{State: st}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Read diags: %v", luDiagDetails(resp.Diagnostics))
		}
		var out windowsADGroupModel
		if diags := resp.State.Get(context.Background(), &out); diags.HasError() {
			t.Fatalf("Get state: %v", diags)
		}
		return out
	}

	// A recorded SID/GUID/sAM form that still resolves to the
	// observed manager DN is preserved across refresh (AD returns
	// only the DN, so this is what prevents a perpetual diff).
	for _, prior := range []string{mgrSID, mgrGUID, mgrSAM} {
		observed := adGroupSampleADState()
		observed.ManagedBy = mgrDN
		fake := &fakeADGroupClient{readOut: observed, resolveOut: mgrDN}
		out := runRead(t, prior, fake)
		if out.ManagedBy.ValueString() != prior {
			t.Errorf("prior managed_by %q: refreshed state = %q, want the recorded form preserved", prior, out.ManagedBy.ValueString())
		}
		if fake.resolveCalls != 1 || fake.resolveValue != prior {
			t.Errorf("prior managed_by %q: resolve calls=%d value=%q, want one resolution of the recorded form", prior, fake.resolveCalls, fake.resolveValue)
		}
	}

	// Resolution to a different DN: the observed DN wins (drift).
	observed := adGroupSampleADState()
	observed.ManagedBy = mgrDN
	fake := &fakeADGroupClient{readOut: observed, resolveOut: otherDN}
	out := runRead(t, mgrSID, fake)
	if out.ManagedBy.ValueString() != mgrDN {
		t.Errorf("resolve-to-different-DN: state = %q, want observed %q", out.ManagedBy.ValueString(), mgrDN)
	}

	// Resolution error: the observed DN wins and Read does not error.
	fake = &fakeADGroupClient{readOut: observed, resolveErr: winclient.NewADGroupError(winclient.ADGroupErrorNotFound, "Cannot find an object", nil, nil)}
	out = runRead(t, mgrSID, fake)
	if out.ManagedBy.ValueString() != mgrDN {
		t.Errorf("resolve-error: state = %q, want observed %q (resolution must not mask Read)", out.ManagedBy.ValueString(), mgrDN)
	}
	if fake.resolveCalls != 1 {
		t.Errorf("resolve-error: resolveCalls = %d, want 1", fake.resolveCalls)
	}
}

func TestADGroupUpdate_ManagedByFormPreservation(t *testing.T) {
	// When the winclient Update returns the observed manager DN
	// (managed_by unchanged, so its diff never resolved/echoed),
	// the provider preserves the planned SID form in state.
	s := adGroupTestSchema(t)
	const (
		mgrDN  = "CN=Boss,OU=People,DC=lab,DC=priv"
		mgrSID = "S-1-5-21-111-222-333-1105"
	)
	observed := adGroupSampleADState()
	observed.ManagedBy = mgrDN
	fake := &fakeADGroupClient{updateOut: observed, resolveOut: mgrDN}
	r := &windowsADGroupResource{client: fake}
	raw := adGroupObj(t, map[string]tftypes.Value{
		"id":          adGroupStrV(adGroupTestGUID),
		"description": adGroupStrV("old desc"),
		"managed_by":  adGroupStrV(mgrSID),
	})
	req := resource.UpdateRequest{
		Plan:   tfsdk.Plan{Schema: s, Raw: raw},
		State:  tfsdk.State{Schema: s, Raw: raw},
		Config: tfsdk.Config{Schema: s, Raw: raw},
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: raw}}
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Update diags: %v", luDiagDetails(resp.Diagnostics))
	}
	var out windowsADGroupModel
	if diags := resp.State.Get(context.Background(), &out); diags.HasError() {
		t.Fatalf("Get state: %v", diags)
	}
	if out.ManagedBy.ValueString() != mgrSID {
		t.Errorf("updated state managed_by = %q, want planned SID form preserved", out.ManagedBy.ValueString())
	}
	if fake.resolveCalls != 1 || fake.resolveValue != mgrSID {
		t.Errorf("resolve calls=%d value=%q, want one resolution of the planned SID", fake.resolveCalls, fake.resolveValue)
	}
}
