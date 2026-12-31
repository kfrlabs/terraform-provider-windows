// Package provider — unit tests for windows_ad_group_membership.
//
// These tests exercise the schema, validators, ModifyPlan identity-form
// folding, the CRUD/Import handlers and the form-preservation helpers
// without SSH: a fakeADGroupMembershipClient is injected into
// windowsADGroupMembershipResource.client.
//
// Spec points pinned here (issue #535):
//   - group is Required + ForceNew (RequiresReplace); members is a
//     Required set of non-empty strings (empty set allowed); id is
//     Computed with UseStateForUnknown; timeouts defaults to 10m
//   - ModifyPlan folds a planned group denoting the prior GUID (any
//     form: braced/unbraced GUID, DN spelling, sAM case, SID/sAM via
//     resolution) back to prior state so no replacement is forced,
//     and never folds/errors on failure
//   - ADR-0012: partial Create/Update failures persist observed state;
//     group_not_empty on Create persists no state and carries a
//     terraform import hint
//   - Read preserves prior configured group/member forms across refresh
//     (best-effort resolution), surfaces out-of-band drift verbatim,
//     removes state for a gone group and preserves timeouts
//   - Delete treats typed not_found as success; Import resolves the
//     supplied identity form and normalises GUID group fallback
package provider

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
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

type fakeADGroupMembershipClient struct {
	createOut   *winclient.ADGroupMembershipState
	createErr   error
	createInput winclient.ADGroupMembershipInput
	createCalls int

	readOut   *winclient.ADGroupMembershipState
	readErr   error
	readID    string
	readCalls int

	updateOut   *winclient.ADGroupMembershipState
	updateErr   error
	updateID    string
	updatePrior *winclient.ADGroupMembershipState
	updateInput winclient.ADGroupMembershipInput
	updateCalls int

	deleteErr   error
	deleteID    string
	deleteCalls int

	importOut      *winclient.ADGroupMembershipState
	importErr      error
	importIdentity string
	importCalls    int

	resolveOut    map[string]winclient.ADGroupMembershipResolvedIdentity
	resolveErrs   map[string]error
	resolveCalls  int
	resolveValues []string
}

func (f *fakeADGroupMembershipClient) Create(_ context.Context, input winclient.ADGroupMembershipInput) (*winclient.ADGroupMembershipState, error) {
	f.createCalls++
	f.createInput = input
	return f.createOut, f.createErr
}
func (f *fakeADGroupMembershipClient) Read(_ context.Context, id string) (*winclient.ADGroupMembershipState, error) {
	f.readCalls++
	f.readID = id
	return f.readOut, f.readErr
}
func (f *fakeADGroupMembershipClient) Update(_ context.Context, id string, prior *winclient.ADGroupMembershipState, input winclient.ADGroupMembershipInput) (*winclient.ADGroupMembershipState, error) {
	f.updateCalls++
	f.updateID = id
	f.updatePrior = prior
	f.updateInput = input
	return f.updateOut, f.updateErr
}
func (f *fakeADGroupMembershipClient) Delete(_ context.Context, id string) error {
	f.deleteCalls++
	f.deleteID = id
	return f.deleteErr
}
func (f *fakeADGroupMembershipClient) Import(_ context.Context, identity string) (*winclient.ADGroupMembershipState, error) {
	f.importCalls++
	f.importIdentity = identity
	return f.importOut, f.importErr
}
func (f *fakeADGroupMembershipClient) ResolveIdentity(_ context.Context, identity string) (winclient.ADGroupMembershipResolvedIdentity, error) {
	f.resolveCalls++
	f.resolveValues = append(f.resolveValues, identity)
	if f.resolveErrs != nil {
		if err, ok := f.resolveErrs[identity]; ok {
			return winclient.ADGroupMembershipResolvedIdentity{}, err
		}
	}
	if f.resolveOut != nil {
		if out, ok := f.resolveOut[identity]; ok {
			return out, nil
		}
	}
	return winclient.ADGroupMembershipResolvedIdentity{}, winclient.NewADGroupMembershipError(
		winclient.ADGroupMembershipErrorNotFound, "Cannot find an object with identity: "+identity, nil, nil)
}

// ---------------------------------------------------------------------------
// Schema / raw tftypes helpers
// ---------------------------------------------------------------------------

const adGroupMembershipTestGUID = "b2c3d4e5-1111-2222-3333-444455556677"
const adGroupMembershipTestGroupDN = "CN=AppAdmins,OU=Groups,DC=lab,DC=priv"
const adGroupMembershipTestGroupSAM = "appadmins"
const adGroupMembershipTestGroupSID = "S-1-5-21-111-222-333-1109"
const adGroupMembershipTestAliceDN = "CN=Alice,OU=People,DC=lab,DC=priv"
const adGroupMembershipTestAliceGUID = "a1b2c3d4-4444-5555-6666-777788889999"
const adGroupMembershipTestAliceSAM = "alice"
const adGroupMembershipTestBobDN = "CN=Bob,OU=People,DC=lab,DC=priv"
const adGroupMembershipTestBobSAM = "bob"

func adGroupMembershipTestSchema(t *testing.T) rschema.Schema {
	t.Helper()
	r := &windowsADGroupMembershipResource{}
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

func adGroupMembershipTestObjectType(t *testing.T) tftypes.Object {
	t.Helper()
	typ := adGroupMembershipTestSchema(t).Type().TerraformType(context.Background())
	obj, ok := typ.(tftypes.Object)
	if !ok {
		t.Fatalf("TerraformType is %T, want tftypes.Object", typ)
	}
	return obj
}

func agmStrV(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
func agmNullStrV() tftypes.Value     { return tftypes.NewValue(tftypes.String, nil) }
func agmUnkStrV() tftypes.Value {
	return tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
}

func agmMembersV(t *testing.T, vals ...string) tftypes.Value {
	t.Helper()
	setType := adGroupMembershipTestObjectType(t).AttributeTypes["members"]
	elems := make([]tftypes.Value, 0, len(vals))
	for _, v := range vals {
		elems = append(elems, tftypes.NewValue(tftypes.String, v))
	}
	return tftypes.NewValue(setType, elems)
}

// agmObj builds a complete raw object: every attribute null except the
// configured group (defaulting to the test sAM) and any overrides.
func agmObj(t *testing.T, overrides map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	objType := adGroupMembershipTestObjectType(t)
	base := make(map[string]tftypes.Value, len(objType.AttributeTypes))
	for name, at := range objType.AttributeTypes {
		base[name] = tftypes.NewValue(at, nil)
	}
	base["group"] = agmStrV(adGroupMembershipTestGroupSAM)
	base["members"] = agmMembersV(t)
	for k, v := range overrides {
		if _, ok := objType.AttributeTypes[k]; !ok {
			t.Fatalf("agmObj override %q is not a schema attribute", k)
		}
		base[k] = v
	}
	return tftypes.NewValue(objType, base)
}

func agmTimeoutsV(t *testing.T, op, d string) tftypes.Value {
	t.Helper()
	objType := adGroupMembershipTestObjectType(t)
	toType, ok := objType.AttributeTypes["timeouts"].(tftypes.Object)
	if !ok {
		t.Fatalf("timeouts type is %T", objType.AttributeTypes["timeouts"])
	}
	vals := map[string]tftypes.Value{
		"create": agmNullStrV(),
		"read":   agmNullStrV(),
		"update": agmNullStrV(),
		"delete": agmNullStrV(),
	}
	vals[op] = agmStrV(d)
	return tftypes.NewValue(toType, vals)
}

func agmSampleState() *winclient.ADGroupMembershipState {
	return &winclient.ADGroupMembershipState{
		ID:      adGroupMembershipTestGUID,
		Group:   adGroupMembershipTestGroupSAM,
		Members: []string{adGroupMembershipTestAliceSAM, adGroupMembershipTestBobDN},
	}
}

func agmDiagDetails(d diag.Diagnostics) []string {
	out := make([]string, 0, len(d))
	for _, x := range d {
		out = append(out, x.Summary()+" / "+x.Detail())
	}
	return out
}

func agmSortedMembers(t *testing.T, ctx context.Context, m windowsADGroupMembershipModel) []string {
	t.Helper()
	if m.Members.IsNull() {
		return nil
	}
	var out []string
	if diags := m.Members.ElementsAs(ctx, &out, false); diags.HasError() {
		t.Fatalf("ElementsAs members: %v", diags)
	}
	sort.Strings(out)
	return out
}

func agmModelFromRaw(t *testing.T, raw tftypes.Value) windowsADGroupMembershipModel {
	t.Helper()
	s := adGroupMembershipTestSchema(t)
	st := tfsdk.State{Schema: s, Raw: raw}
	var m windowsADGroupMembershipModel
	if diags := st.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("Get model: %v", diags)
	}
	return m
}

// ---------------------------------------------------------------------------
// Metadata + schema shape
// ---------------------------------------------------------------------------

func TestADGroupMembershipMetadataAndConstructor(t *testing.T) {
	r := &windowsADGroupMembershipResource{}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), resource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_ad_group_membership" {
		t.Errorf("TypeName = %q, want windows_ad_group_membership", resp.TypeName)
	}
	if NewWindowsADGroupMembershipResource() == nil {
		t.Fatal("constructor must not return nil")
	}
	// Interface assertions compile-time: ResourceWithModifyPlan etc. are
	// asserted in the implementation file; pin the concrete type here.
	var _ resource.ResourceWithModifyPlan = &windowsADGroupMembershipResource{}
	var _ resource.ResourceWithImportState = &windowsADGroupMembershipResource{}
}

func TestADGroupMembershipSchema_HasAllAttributes(t *testing.T) {
	s := adGroupMembershipTestSchema(t)
	want := []string{"id", "group", "members", "timeouts"}
	if len(s.Attributes) != len(want) {
		t.Errorf("schema has %d attributes, want exactly %d (%v)", len(s.Attributes), len(want), want)
	}
	for _, k := range want {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
	// Spec hazard documentation: privileged-group lockout + primary group
	// invisibility must be documented in the schema descriptions.
	groupAttr := s.Attributes["group"].(rschema.StringAttribute)
	if !strings.Contains(groupAttr.Description, "ForceNew") {
		t.Error("group description must document ForceNew replacement semantics")
	}
	membersAttr := s.Attributes["members"].(rschema.SetAttribute)
	for _, want := range []string{"Domain Admins", "lock out", "Primary-group"} {
		if !strings.Contains(membersAttr.Description, want) {
			t.Errorf("members description must document the hazard %q:\n%s", want, membersAttr.Description)
		}
	}
	if !strings.Contains(s.MarkdownDescription, "Privileged-group lockout hazard") {
		t.Error("schema MarkdownDescription must carry the privileged-group lockout hazard")
	}
}

func TestADGroupMembershipSchema_Shape(t *testing.T) {
	s := adGroupMembershipTestSchema(t)

	groupAttr, ok := s.Attributes["group"].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("group is %T, want StringAttribute", s.Attributes["group"])
	}
	if !groupAttr.Required || groupAttr.Computed || groupAttr.Optional {
		t.Errorf("group must be Required only, got required=%v computed=%v optional=%v",
			groupAttr.Required, groupAttr.Computed, groupAttr.Optional)
	}
	foundReplace := false
	for _, pm := range groupAttr.PlanModifiers {
		desc := strings.ToLower(pm.Description(context.Background()) + pm.MarkdownDescription(context.Background()))
		if strings.Contains(desc, "replace") || strings.Contains(desc, "recreate") {
			foundReplace = true
		}
	}
	if !foundReplace {
		t.Error("group must have RequiresReplace plan modifier (ForceNew)")
	}
	if len(groupAttr.Validators) == 0 {
		t.Error("group must have a length validator (LengthAtLeast(1))")
	}

	membersAttr, ok := s.Attributes["members"].(rschema.SetAttribute)
	if !ok {
		t.Fatalf("members is %T, want SetAttribute", s.Attributes["members"])
	}
	if !membersAttr.Required || membersAttr.Computed || membersAttr.Optional {
		t.Errorf("members must be Required only, got required=%v computed=%v optional=%v",
			membersAttr.Required, membersAttr.Computed, membersAttr.Optional)
	}
	if membersAttr.ElementType != types.StringType {
		t.Errorf("members element type = %v, want StringType", membersAttr.ElementType)
	}
	if len(membersAttr.Validators) == 0 {
		t.Error("members must have the ValueStringsAre length validator")
	}
	// members is an in-place attribute: no RequiresReplace anywhere.
	for _, pm := range membersAttr.PlanModifiers {
		desc := strings.ToLower(pm.Description(context.Background()) + pm.MarkdownDescription(context.Background()))
		if strings.Contains(desc, "replace") || strings.Contains(desc, "recreate") {
			t.Errorf("members must update in place, found replace modifier %q", desc)
		}
	}

	idAttr, ok := s.Attributes["id"].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("id is %T, want StringAttribute", s.Attributes["id"])
	}
	if !idAttr.Computed || idAttr.Required || idAttr.Optional {
		t.Error("id must be Computed only")
	}
	if len(idAttr.PlanModifiers) != 1 || !reflect.DeepEqual(idAttr.PlanModifiers[0], stringplanmodifier.UseStateForUnknown()) {
		t.Errorf("id must carry exactly UseStateForUnknown, got %v", idAttr.PlanModifiers)
	}

	if adGroupMembershipDefaultTimeout != 10*time.Minute {
		t.Errorf("default timeout = %v, want 10m (windows_ad_group precedent)", adGroupMembershipDefaultTimeout)
	}
	if !adGroupMembershipTimeoutsOpts.Create || !adGroupMembershipTimeoutsOpts.Read ||
		!adGroupMembershipTimeoutsOpts.Update || !adGroupMembershipTimeoutsOpts.Delete {
		t.Errorf("timeouts opts must expose Create/Read/Update/Delete: %+v", adGroupMembershipTimeoutsOpts)
	}
}

func TestADGroupMembershipSchema_Validators(t *testing.T) {
	s := adGroupMembershipTestSchema(t)
	groupAttr := s.Attributes["group"].(rschema.StringAttribute)

	runGroup := func(val types.String) diag.Diagnostics {
		req := validator.StringRequest{
			Path:           path.Root("group"),
			PathExpression: path.MatchRoot("group"),
			ConfigValue:    val,
		}
		resp := &validator.StringResponse{}
		for _, v := range groupAttr.Validators {
			v.ValidateString(context.Background(), req, resp)
		}
		return resp.Diagnostics
	}
	if d := runGroup(types.StringValue("")); !d.HasError() {
		t.Error("empty group must fail LengthAtLeast(1)")
	}
	if d := runGroup(types.StringValue(adGroupMembershipTestGroupSAM)); d.HasError() {
		t.Errorf("non-empty group must pass: %v", d)
	}

	membersAttr := s.Attributes["members"].(rschema.SetAttribute)
	runMembers := func(val types.Set) diag.Diagnostics {
		req := validator.SetRequest{
			Path:           path.Root("members"),
			PathExpression: path.MatchRoot("members"),
			ConfigValue:    val,
		}
		resp := &validator.SetResponse{}
		for _, v := range membersAttr.Validators {
			v.ValidateSet(context.Background(), req, resp)
		}
		return resp.Diagnostics
	}
	empty := types.SetValueMust(types.StringType, []attr.Value{})
	if d := runMembers(empty); d.HasError() {
		t.Errorf("empty member SET must be allowed (empties the group): %v", d)
	}
	blankElem := types.SetValueMust(types.StringType, []attr.Value{types.StringValue("")})
	if d := runMembers(blankElem); !d.HasError() {
		t.Error("empty member ELEMENT must fail ValueStringsAre(LengthAtLeast(1))")
	}
	okSet := types.SetValueMust(types.StringType, []attr.Value{
		types.StringValue(adGroupMembershipTestAliceSAM),
		types.StringValue(adGroupMembershipTestBobDN),
	})
	if d := runMembers(okSet); d.HasError() {
		t.Errorf("populated members must pass: %v", d)
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func TestADGroupMembershipConfigure(t *testing.T) {
	r := &windowsADGroupMembershipResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() || r.client != nil {
		t.Error("nil ProviderData must be a silent no-op")
	}

	r2 := &windowsADGroupMembershipResource{}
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
	r3 := &windowsADGroupMembershipResource{}
	resp3 := &resource.ConfigureResponse{}
	r3.Configure(context.Background(), resource.ConfigureRequest{ProviderData: c}, resp3)
	if resp3.Diagnostics.HasError() {
		t.Fatalf("Configure with client: %v", resp3.Diagnostics)
	}
	if _, ok := r3.client.(*winclient.ADGroupMembershipClientImpl); !ok {
		t.Errorf("client is %T, want *winclient.ADGroupMembershipClientImpl", r3.client)
	}
}

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

func TestADGroupMembershipGUIDHelpers(t *testing.T) {
	cases := []struct {
		in     string
		want   string
		wantOK bool
	}{
		{adGroupMembershipTestGUID, adGroupMembershipTestGUID, true},
		{"{" + strings.ToUpper(adGroupMembershipTestGUID) + "}", adGroupMembershipTestGUID, true},
		{strings.ToUpper(adGroupMembershipTestGUID), adGroupMembershipTestGUID, true},
		{" " + adGroupMembershipTestGUID + " ", adGroupMembershipTestGUID, true},
		{"appadmins", "", false},
		{adGroupMembershipTestGroupDN, "", false},
		{"b2c3d4e5-1111-2222-3333-44445555667", "", false},   // 35 chars
		{"b2c3d4e5-1111-2222-3333-4444555566777", "", false}, // 37 chars
		{"z2c3d4e5-1111-2222-3333-444455556677", "", false},  // non-hex
		{"b2c3d4e5x1111-2222-3333-444455556677", "", false},  // bad hyphen slot
		{"", "", false},
		{"{}", "", false},
	}
	for _, tc := range cases {
		got, ok := adGroupMembershipGUIDValue(tc.in)
		if ok != tc.wantOK || (ok && got != tc.want) {
			t.Errorf("GUIDValue(%q) = %q,%v, want %q,%v", tc.in, got, ok, tc.want, tc.wantOK)
		}
	}
	if got := adGroupMembershipNormalizeGUID("{" + strings.ToUpper(adGroupMembershipTestGUID) + "}"); got != adGroupMembershipTestGUID {
		t.Errorf("NormalizeGUID(braced) = %q", got)
	}
	if got := adGroupMembershipNormalizeGUID(" " + adGroupMembershipTestGroupSAM + " "); got != adGroupMembershipTestGroupSAM {
		t.Errorf("NormalizeGUID(sAM) = %q, want trimmed unchanged", got)
	}
}

func TestADGroupMembershipFormHelpers(t *testing.T) {
	if !adGroupMembershipIsDN(adGroupMembershipTestGroupDN) {
		t.Error("group DN must be recognised as DN")
	}
	if adGroupMembershipIsDN(adGroupMembershipTestGroupSAM) || adGroupMembershipIsDN("") {
		t.Error("sAM/empty must not be recognised as DN")
	}
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{adGroupMembershipTestAliceSAM, true},
		{" Alice ", true},
		{adGroupMembershipTestAliceDN, false},
		{adGroupMembershipTestAliceGUID, false},
		{adGroupMembershipTestGroupSID, false},
		{"s-1-5-21-1-2-3-1001", false}, // SID prefix is case-insensitive
		{"", false},
	} {
		if got := adGroupMembershipIsPlainSAM(tc.in); got != tc.want {
			t.Errorf("IsPlainSAM(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestADGroupMembershipGroupFormsEqual(t *testing.T) {
	ctx := context.Background()

	// String-local equality needs no client at all.
	if !adGroupMembershipGroupFormsEqual(ctx, nil, adGroupMembershipTestGUID, "{"+strings.ToUpper(adGroupMembershipTestGUID)+"}", "") {
		t.Error("braced vs bare GUID of prior group must be equal without a client")
	}
	if !adGroupMembershipGroupFormsEqual(ctx, nil, adGroupMembershipTestGUID, adGroupMembershipTestGroupDN, adGroupMembershipTestGUID) {
		t.Error("planned GUID equal to priorID must be equal")
	}
	if !adGroupMembershipGroupFormsEqual(ctx, nil, "cn=appadmins, ou=groups, dc=lab, dc=priv", adGroupMembershipTestGroupDN, "") {
		t.Error("DN spelling variant must be equal canonically")
	}
	if !adGroupMembershipGroupFormsEqual(ctx, nil, "AppAdmins", adGroupMembershipTestGroupSAM, "") {
		t.Error("sAM case variant must be equal")
	}
	if adGroupMembershipGroupFormsEqual(ctx, nil, adGroupMembershipTestAliceGUID, adGroupMembershipTestGroupDN, adGroupMembershipTestGUID) {
		t.Error("a different GUID must not be equal")
	}

	// SID/sAM forms resolve against the prior GUID id.
	fake := &fakeADGroupMembershipClient{
		resolveOut: map[string]winclient.ADGroupMembershipResolvedIdentity{
			adGroupMembershipTestGroupSID: {DistinguishedName: adGroupMembershipTestGroupDN, ObjectGUID: adGroupMembershipTestGUID},
			// Resolves, but to a different object.
			"S-1-5-21-9-9-9-9999": {DistinguishedName: "CN=Other,DC=lab,DC=priv", ObjectGUID: adGroupMembershipTestAliceGUID},
			// DN-form planned value resolving to the prior DN.
			"cn=people,dc=lab,dc=priv": {DistinguishedName: "CN=People,DC=lab,DC=priv", ObjectGUID: adGroupMembershipTestAliceGUID},
		},
	}
	if !adGroupMembershipGroupFormsEqual(ctx, fake, adGroupMembershipTestGroupSID, adGroupMembershipTestGroupDN, adGroupMembershipTestGUID) {
		t.Error("SID resolving to the prior GUID must be equal")
	}
	if adGroupMembershipGroupFormsEqual(ctx, fake, "S-1-5-21-9-9-9-9999", adGroupMembershipTestGroupDN, adGroupMembershipTestGUID) {
		t.Error("SID resolving to a different GUID must not be equal")
	}
	if !adGroupMembershipGroupFormsEqual(ctx, fake, "cn=people,dc=lab,dc=priv", "CN=People,DC=lab,DC=priv", adGroupMembershipTestGUID) {
		t.Error("resolved DN canonically equal to prior DN must be equal")
	}
	// Resolution failure never folds.
	if adGroupMembershipGroupFormsEqual(ctx, fake, "nosuchgroup", adGroupMembershipTestGroupDN, adGroupMembershipTestGUID) {
		t.Error("unresolvable planned identity must not be equal")
	}
}

func TestADGroupMembershipHelpers_ModelConversions(t *testing.T) {
	ctx := context.Background()

	// MembersFromModel: null set reads as empty without diagnostics.
	var diags diag.Diagnostics
	m := windowsADGroupMembershipModel{
		ID:      types.StringValue(adGroupMembershipTestGUID),
		Group:   types.StringValue(adGroupMembershipTestGroupSAM),
		Members: types.SetNull(types.StringType),
	}
	got, mdiags := adGroupMembershipMembersFromModel(ctx, m)
	diags.Append(mdiags...)
	if diags.HasError() || len(got) != 0 {
		t.Errorf("null members: got=%v diags=%v, want empty no-error", got, diags)
	}

	// Populated set round-trips (order-insensitive compare).
	m.Members = types.SetValueMust(types.StringType, []attr.Value{
		types.StringValue(adGroupMembershipTestBobDN),
		types.StringValue(adGroupMembershipTestAliceSAM),
	})
	got, _ = adGroupMembershipMembersFromModel(ctx, m)
	sort.Strings(got)
	if !reflect.DeepEqual(got, []string{adGroupMembershipTestBobDN, adGroupMembershipTestAliceSAM}) {
		t.Errorf("populated members = %v", got)
	}

	// ModelFromState: nil Members becomes a known empty set (never null),
	// empty Group falls back to the ID.
	var sdiags diag.Diagnostics
	out := adGroupMembershipModelFromState(ctx, &winclient.ADGroupMembershipState{
		ID: adGroupMembershipTestGUID,
	}, &sdiags)
	if sdiags.HasError() {
		t.Fatalf("ModelFromState diags: %v", sdiags)
	}
	if out.Members.IsNull() || out.Members.IsUnknown() {
		t.Error("nil Members must become a known (empty) set, never null")
	}
	if len(agmSortedMembers(t, ctx, out)) != 0 {
		t.Error("nil Members must become an empty set")
	}
	if out.Group.ValueString() != adGroupMembershipTestGUID {
		t.Errorf("empty Group must fall back to ID, got %q", out.Group.ValueString())
	}

	// NullTimeouts carries the four schema attribute types and is null.
	nt := adGroupMembershipNullTimeouts()
	if !nt.IsNull() {
		t.Error("import timeouts must be null-valued")
	}
}

func TestADGroupMembershipAddDiag(t *testing.T) {
	var diags diag.Diagnostics
	addADGroupMembershipDiag(&diags, "summary", errors.New("plain boom"))
	if !diags.HasError() || !strings.Contains(agmDiagDetails(diags)[0], "plain boom") {
		t.Errorf("plain mapping wrong: %v", agmDiagDetails(diags))
	}

	diags = nil
	typed := winclient.NewADGroupMembershipError(winclient.ADGroupMembershipErrorGroupNotEmpty,
		"the target group already has 2 direct member(s)", nil,
		map[string]string{"phase": "preflight", "group": "appadmins"})
	addADGroupMembershipDiag(&diags, "summary", typed)
	joined := strings.Join(agmDiagDetails(diags), "\n")
	if !strings.Contains(joined, "group_not_empty") {
		t.Errorf("diagnostic must carry the kind: %q", joined)
	}
	if !strings.Contains(joined, "terraform import") {
		t.Errorf("group_not_empty diagnostic must carry the import hint: %q", joined)
	}
	if !strings.Contains(joined, "preflight") {
		t.Errorf("diagnostic must carry context: %q", joined)
	}

	diags = nil
	cause := errors.New("dial refused")
	perm := winclient.NewADGroupMembershipError(winclient.ADGroupMembershipErrorPermission, "denied", cause, nil)
	addADGroupMembershipDiag(&diags, "summary", perm)
	joined = strings.Join(agmDiagDetails(diags), "\n")
	if strings.Contains(joined, "terraform import") {
		t.Error("non-group_not_empty diagnostic must not carry the import hint")
	}
	if !strings.Contains(joined, "dial refused") || !strings.Contains(joined, "permission_denied") {
		t.Errorf("diagnostic must carry cause + kind: %q", joined)
	}
}

func TestADGroupMembershipPreserveGroupForm(t *testing.T) {
	ctx := context.Background()
	fake := &fakeADGroupMembershipClient{
		resolveOut: map[string]winclient.ADGroupMembershipResolvedIdentity{
			adGroupMembershipTestGroupSAM: {DistinguishedName: adGroupMembershipTestGroupDN, ObjectGUID: adGroupMembershipTestGUID},
		},
	}
	// Observed bare read carries the GUID; the recorded sAM form still
	// denotes the group and must survive refresh (no perpetual diff).
	m := windowsADGroupMembershipModel{
		ID:    types.StringValue(adGroupMembershipTestGUID),
		Group: types.StringValue(adGroupMembershipTestGUID),
	}
	adGroupMembershipPreserveGroupForm(ctx, fake, types.StringValue(adGroupMembershipTestGroupSAM), &m)
	if m.Group.ValueString() != adGroupMembershipTestGroupSAM {
		t.Errorf("group = %q, want recorded sAM form preserved", m.Group.ValueString())
	}

	// A recorded form resolving to a different object loses to observed.
	m2 := windowsADGroupMembershipModel{
		ID:    types.StringValue(adGroupMembershipTestGUID),
		Group: types.StringValue(adGroupMembershipTestGUID),
	}
	adGroupMembershipPreserveGroupForm(ctx, fake, types.StringValue("othergroup"), &m2)
	if m2.Group.ValueString() != adGroupMembershipTestGUID {
		t.Errorf("group = %q, want observed GUID kept on resolution failure", m2.Group.ValueString())
	}

	// Nil client / null prior are no-ops (must not panic).
	m3 := windowsADGroupMembershipModel{Group: types.StringValue(adGroupMembershipTestGUID)}
	adGroupMembershipPreserveGroupForm(ctx, nil, types.StringValue(adGroupMembershipTestGroupSAM), &m3)
	adGroupMembershipPreserveGroupForm(ctx, fake, types.StringNull(), &m3)
	if m3.Group.ValueString() != adGroupMembershipTestGUID {
		t.Errorf("group = %q, want unchanged", m3.Group.ValueString())
	}
}

// ---------------------------------------------------------------------------
// ModifyPlan
// ---------------------------------------------------------------------------

func agmModifyPlanReq(t *testing.T, planRaw, stateRaw tftypes.Value) (resource.ModifyPlanRequest, *resource.ModifyPlanResponse) {
	t.Helper()
	s := adGroupMembershipTestSchema(t)
	req := resource.ModifyPlanRequest{
		Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
		State:  tfsdk.State{Schema: s, Raw: stateRaw},
		Config: tfsdk.Config{Schema: s, Raw: planRaw},
	}
	resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: planRaw}}
	return req, resp
}

func TestADGroupMembershipModifyPlan_GroupFormFolding(t *testing.T) {
	ctx := context.Background()
	priorRaw := func(group string) tftypes.Value {
		return agmObj(t, map[string]tftypes.Value{
			"id":    agmStrV(adGroupMembershipTestGUID),
			"group": agmStrV(group),
		})
	}
	run := func(t *testing.T, r *windowsADGroupMembershipResource, planRaw, stateRaw tftypes.Value) windowsADGroupMembershipModel {
		t.Helper()
		req, resp := agmModifyPlanReq(t, planRaw, stateRaw)
		r.ModifyPlan(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("ModifyPlan diags: %v", resp.Diagnostics)
		}
		var m windowsADGroupMembershipModel
		if diags := resp.Plan.Get(ctx, &m); diags.HasError() {
			t.Fatalf("plan Get after ModifyPlan: %v", diags)
		}
		return m
	}
	planWithGroup := func(group tftypes.Value) tftypes.Value {
		return agmObj(t, map[string]tftypes.Value{
			"id":    agmStrV(adGroupMembershipTestGUID),
			"group": group,
		})
	}

	t.Run("identical group is a no-op without resolution", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{}
		m := run(t, &windowsADGroupMembershipResource{client: fake},
			planWithGroup(agmStrV(adGroupMembershipTestGroupSAM)),
			priorRaw(adGroupMembershipTestGroupSAM))
		if m.Group.ValueString() != adGroupMembershipTestGroupSAM || fake.resolveCalls != 0 {
			t.Errorf("group=%q resolveCalls=%d, want unchanged + 0 resolutions", m.Group.ValueString(), fake.resolveCalls)
		}
	})

	t.Run("braced to bare GUID folds to prior spelling", func(t *testing.T) {
		prior := "{" + strings.ToUpper(adGroupMembershipTestGUID) + "}"
		m := run(t, &windowsADGroupMembershipResource{},
			planWithGroup(agmStrV(adGroupMembershipTestGUID)),
			priorRaw(prior))
		if m.Group.ValueString() != prior {
			t.Errorf("planned group = %q, want folded prior %q (no replacement)", m.Group.ValueString(), prior)
		}
	})

	t.Run("planned GUID equal to priorID folds to prior DN form", func(t *testing.T) {
		m := run(t, &windowsADGroupMembershipResource{},
			planWithGroup(agmStrV(adGroupMembershipTestGUID)),
			priorRaw(adGroupMembershipTestGroupDN))
		if m.Group.ValueString() != adGroupMembershipTestGroupDN {
			t.Errorf("planned group = %q, want prior DN form", m.Group.ValueString())
		}
	})

	t.Run("DN spelling variant folds to prior spelling", func(t *testing.T) {
		m := run(t, &windowsADGroupMembershipResource{},
			planWithGroup(agmStrV("cn=appadmins, ou=groups, dc=lab, dc=priv")),
			priorRaw(adGroupMembershipTestGroupDN))
		if m.Group.ValueString() != adGroupMembershipTestGroupDN {
			t.Errorf("planned group = %q, want prior DN spelling", m.Group.ValueString())
		}
	})

	t.Run("sAM case variant folds without resolution", func(t *testing.T) {
		m := run(t, &windowsADGroupMembershipResource{},
			planWithGroup(agmStrV("AppAdmins")),
			priorRaw(adGroupMembershipTestGroupSAM))
		if m.Group.ValueString() != adGroupMembershipTestGroupSAM {
			t.Errorf("planned group = %q, want prior sAM spelling", m.Group.ValueString())
		}
	})

	t.Run("SID form folds via resolution to prior GUID", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{
			resolveOut: map[string]winclient.ADGroupMembershipResolvedIdentity{
				adGroupMembershipTestGroupSID: {DistinguishedName: adGroupMembershipTestGroupDN, ObjectGUID: adGroupMembershipTestGUID},
			},
		}
		m := run(t, &windowsADGroupMembershipResource{client: fake},
			planWithGroup(agmStrV(adGroupMembershipTestGroupSID)),
			priorRaw(adGroupMembershipTestGroupDN))
		if m.Group.ValueString() != adGroupMembershipTestGroupDN {
			t.Errorf("planned SID group = %q, want folded prior DN (no replacement)", m.Group.ValueString())
		}
		if fake.resolveCalls != 1 || fake.resolveValues[0] != adGroupMembershipTestGroupSID {
			t.Errorf("resolve calls=%d values=%v, want one resolution of the planned SID", fake.resolveCalls, fake.resolveValues)
		}
	})

	t.Run("different group is NOT folded (replacement proceeds)", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{
			resolveOut: map[string]winclient.ADGroupMembershipResolvedIdentity{
				"S-1-5-21-9-9-9-9999": {DistinguishedName: "CN=Other,DC=lab,DC=priv", ObjectGUID: adGroupMembershipTestAliceGUID},
			},
		}
		m := run(t, &windowsADGroupMembershipResource{client: fake},
			planWithGroup(agmStrV("S-1-5-21-9-9-9-9999")),
			priorRaw(adGroupMembershipTestGroupDN))
		if m.Group.ValueString() != "S-1-5-21-9-9-9-9999" {
			t.Errorf("planned group = %q, want untouched planned value", m.Group.ValueString())
		}
	})

	t.Run("resolution failure never folds and never errors the plan", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{} // every resolve is not_found
		m := run(t, &windowsADGroupMembershipResource{client: fake},
			planWithGroup(agmStrV("nosuchgroup")),
			priorRaw(adGroupMembershipTestGroupDN))
		if m.Group.ValueString() != "nosuchgroup" {
			t.Errorf("planned group = %q, want untouched", m.Group.ValueString())
		}
	})

	t.Run("unknown planned group is a no-op", func(t *testing.T) {
		m := run(t, &windowsADGroupMembershipResource{},
			planWithGroup(agmUnkStrV()),
			priorRaw(adGroupMembershipTestGroupDN))
		if !m.Group.IsUnknown() {
			t.Errorf("planned group = %v, want still unknown", m.Group)
		}
	})

	t.Run("create and destroy are no-ops", func(t *testing.T) {
		objType := adGroupMembershipTestObjectType(t)
		nullRaw := tftypes.NewValue(objType, nil)
		planRaw := planWithGroup(agmStrV(adGroupMembershipTestGroupDN))
		req, resp := agmModifyPlanReq(t, planRaw, nullRaw)
		(&windowsADGroupMembershipResource{}).ModifyPlan(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("create ModifyPlan must be a no-op: %v", resp.Diagnostics)
		}
		req2, resp2 := agmModifyPlanReq(t, nullRaw, priorRaw(adGroupMembershipTestGroupDN))
		(&windowsADGroupMembershipResource{}).ModifyPlan(ctx, req2, resp2)
		if resp2.Diagnostics.HasError() {
			t.Errorf("destroy ModifyPlan must be a no-op: %v", resp2.Diagnostics)
		}
	})
}

// ---------------------------------------------------------------------------
// Create handler
// ---------------------------------------------------------------------------

func TestADGroupMembershipCreate_Handler(t *testing.T) {
	ctx := context.Background()
	s := adGroupMembershipTestSchema(t)
	planRaw := func(overrides map[string]tftypes.Value) tftypes.Value {
		base := map[string]tftypes.Value{
			"group":   agmStrV(adGroupMembershipTestGroupSAM),
			"members": agmMembersV(t, adGroupMembershipTestAliceSAM, adGroupMembershipTestBobDN),
		}
		for k, v := range overrides {
			base[k] = v
		}
		return agmObj(t, base)
	}

	t.Run("happy path persists configured forms and plan timeouts", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{createOut: agmSampleState()}
		r := &windowsADGroupMembershipResource{client: fake}
		raw := planRaw(map[string]tftypes.Value{"timeouts": agmTimeoutsV(t, "create", "5m")})
		req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: s, Raw: raw}, Config: tfsdk.Config{Schema: s, Raw: raw}}
		resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
		r.Create(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Create diags: %v", agmDiagDetails(resp.Diagnostics))
		}
		if fake.createCalls != 1 || fake.createInput.Group != adGroupMembershipTestGroupSAM {
			t.Errorf("create args wrong: calls=%d input=%+v", fake.createCalls, fake.createInput)
		}
		sorted := append([]string{}, fake.createInput.Members...)
		sort.Strings(sorted)
		if !reflect.DeepEqual(sorted, []string{adGroupMembershipTestBobDN, adGroupMembershipTestAliceSAM}) {
			t.Errorf("create members = %v", fake.createInput.Members)
		}
		var out windowsADGroupMembershipModel
		if diags := resp.State.Get(ctx, &out); diags.HasError() {
			t.Fatalf("Get state: %v", diags)
		}
		if out.ID.ValueString() != adGroupMembershipTestGUID ||
			out.Group.ValueString() != adGroupMembershipTestGroupSAM ||
			!reflect.DeepEqual(agmSortedMembers(t, ctx, out), []string{adGroupMembershipTestBobDN, adGroupMembershipTestAliceSAM}) {
			t.Errorf("created state wrong: id=%q group=%q members=%v", out.ID.ValueString(), out.Group.ValueString(), agmSortedMembers(t, ctx, out))
		}
		if out.Timeouts.IsNull() {
			t.Error("plan timeouts must be carried into state")
		}
		d, tdiags := out.Timeouts.Create(ctx, adGroupMembershipDefaultTimeout)
		if tdiags.HasError() || d != 5*time.Minute {
			t.Errorf("state create timeout = %v (%v), want 5m from plan", d, tdiags)
		}
	})

	t.Run("group_not_empty persists no state and carries import hint", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{createErr: winclient.NewADGroupMembershipError(
			winclient.ADGroupMembershipErrorGroupNotEmpty,
			"the target group already has 2 direct member(s); refusing to adopt or destroy pre-existing members without a reviewed plan — import the existing membership instead (terraform import)",
			nil, map[string]string{"phase": "preflight", "existing_member_count": "2"})}
		r := &windowsADGroupMembershipResource{client: fake}
		raw := planRaw(nil)
		req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: s, Raw: raw}, Config: tfsdk.Config{Schema: s, Raw: raw}}
		resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
		r.Create(ctx, req, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("group_not_empty create must error")
		}
		joined := strings.Join(agmDiagDetails(resp.Diagnostics), "\n")
		if !strings.Contains(joined, "group_not_empty") || !strings.Contains(joined, "terraform import") {
			t.Errorf("diagnostic must carry kind + import hint: %q", joined)
		}
		if !resp.State.Raw.IsNull() {
			t.Error("group_not_empty create must persist no state")
		}
	})

	t.Run("partial failure persists observed state (ADR-0012)", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{
			createOut: agmSampleState(),
			createErr: winclient.NewADGroupMembershipError(winclient.ADGroupMembershipErrorPermission, "denied during add", nil, nil),
		}
		r := &windowsADGroupMembershipResource{client: fake}
		raw := planRaw(nil)
		req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: s, Raw: raw}, Config: tfsdk.Config{Schema: s, Raw: raw}}
		resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
		r.Create(ctx, req, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("partial failure must error")
		}
		var out windowsADGroupMembershipModel
		if diags := resp.State.Get(ctx, &out); diags.HasError() {
			t.Fatalf("partial failure must persist observed state: %v", diags)
		}
		if out.ID.ValueString() != adGroupMembershipTestGUID {
			t.Errorf("persisted id = %q, want observed GUID", out.ID.ValueString())
		}
	})

	t.Run("preflight error-only persists nothing", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{createErr: winclient.NewADGroupMembershipError(
			winclient.ADGroupMembershipErrorNotFound, "Cannot find an object with identity: nosuchgroup", nil, nil)}
		r := &windowsADGroupMembershipResource{client: fake}
		raw := planRaw(map[string]tftypes.Value{"group": agmStrV("nosuchgroup")})
		req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: s, Raw: raw}, Config: tfsdk.Config{Schema: s, Raw: raw}}
		resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
		r.Create(ctx, req, resp)
		if !resp.Diagnostics.HasError() || !resp.State.Raw.IsNull() {
			t.Errorf("preflight failure: diags=%v stateNull=%v, want error + no state", resp.Diagnostics, resp.State.Raw.IsNull())
		}
		if !strings.Contains(strings.Join(agmDiagDetails(resp.Diagnostics), "\n"), "not_found") {
			t.Errorf("diagnostic must carry not_found: %v", agmDiagDetails(resp.Diagnostics))
		}
	})
}

// ---------------------------------------------------------------------------
// Read handler
// ---------------------------------------------------------------------------

func TestADGroupMembershipRead_Handler(t *testing.T) {
	ctx := context.Background()
	s := adGroupMembershipTestSchema(t)
	stateRaw := func(overrides map[string]tftypes.Value) tftypes.Value {
		base := map[string]tftypes.Value{
			"id":      agmStrV(adGroupMembershipTestGUID),
			"group":   agmStrV(adGroupMembershipTestGroupSAM),
			"members": agmMembersV(t, adGroupMembershipTestAliceSAM, adGroupMembershipTestBobDN),
		}
		for k, v := range overrides {
			base[k] = v
		}
		return agmObj(t, base)
	}

	t.Run("refresh preserves configured group and member forms, keeps timeouts", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{
			// Bare winclient read: group is the GUID, members are DNs.
			readOut: &winclient.ADGroupMembershipState{
				ID:      adGroupMembershipTestGUID,
				Group:   adGroupMembershipTestGUID,
				Members: []string{adGroupMembershipTestAliceDN, adGroupMembershipTestBobDN},
			},
			resolveOut: map[string]winclient.ADGroupMembershipResolvedIdentity{
				adGroupMembershipTestGroupSAM: {DistinguishedName: adGroupMembershipTestGroupDN, ObjectGUID: adGroupMembershipTestGUID},
				adGroupMembershipTestAliceSAM: {DistinguishedName: adGroupMembershipTestAliceDN, ObjectGUID: adGroupMembershipTestAliceGUID},
			},
		}
		r := &windowsADGroupMembershipResource{client: fake}
		raw := stateRaw(map[string]tftypes.Value{"timeouts": agmTimeoutsV(t, "read", "7m")})
		st := tfsdk.State{Schema: s, Raw: raw}
		resp := &resource.ReadResponse{State: st}
		r.Read(ctx, resource.ReadRequest{State: st}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Read diags: %v", agmDiagDetails(resp.Diagnostics))
		}
		if fake.readID != adGroupMembershipTestGUID {
			t.Errorf("read id = %q", fake.readID)
		}
		var out windowsADGroupMembershipModel
		if diags := resp.State.Get(ctx, &out); diags.HasError() {
			t.Fatalf("Get state: %v", diags)
		}
		if out.Group.ValueString() != adGroupMembershipTestGroupSAM {
			t.Errorf("group = %q, want recorded sAM form preserved across refresh", out.Group.ValueString())
		}
		// Alice (by SAM, resolved) and Bob (by DN, canonical match) both
		// survive refresh verbatim: a second plan must be empty.
		if !reflect.DeepEqual(agmSortedMembers(t, ctx, out), []string{adGroupMembershipTestBobDN, adGroupMembershipTestAliceSAM}) {
			t.Errorf("members = %v, want prior configured forms preserved", agmSortedMembers(t, ctx, out))
		}
		if out.Timeouts.IsNull() {
			t.Error("timeouts must be preserved from prior state on Read")
		}
		d, _ := out.Timeouts.Read(ctx, adGroupMembershipDefaultTimeout)
		if d != 7*time.Minute {
			t.Errorf("state read timeout = %v, want 7m preserved", d)
		}
	})

	t.Run("out-of-band member surfaces as drift verbatim", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{
			readOut: &winclient.ADGroupMembershipState{
				ID:      adGroupMembershipTestGUID,
				Group:   adGroupMembershipTestGUID,
				Members: []string{adGroupMembershipTestAliceDN, adGroupMembershipTestBobDN, "CN=Carol,OU=People,DC=lab,DC=priv"},
			},
			resolveOut: map[string]winclient.ADGroupMembershipResolvedIdentity{
				adGroupMembershipTestGroupSAM: {DistinguishedName: adGroupMembershipTestGroupDN, ObjectGUID: adGroupMembershipTestGUID},
				adGroupMembershipTestAliceSAM: {DistinguishedName: adGroupMembershipTestAliceDN, ObjectGUID: adGroupMembershipTestAliceGUID},
			},
		}
		r := &windowsADGroupMembershipResource{client: fake}
		st := tfsdk.State{Schema: s, Raw: stateRaw(nil)}
		resp := &resource.ReadResponse{State: st}
		r.Read(ctx, resource.ReadRequest{State: st}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Read diags: %v", agmDiagDetails(resp.Diagnostics))
		}
		var out windowsADGroupMembershipModel
		if diags := resp.State.Get(ctx, &out); diags.HasError() {
			t.Fatalf("Get state: %v", diags)
		}
		members := agmSortedMembers(t, ctx, out)
		found := false
		for _, m := range members {
			if m == "CN=Carol,OU=People,DC=lab,DC=priv" {
				found = true
			}
		}
		if !found || len(members) != 3 {
			t.Errorf("drift members = %v, want the out-of-band DN included verbatim", members)
		}
	})

	t.Run("resolution failure is best-effort: observed DN wins, no error", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{
			readOut: &winclient.ADGroupMembershipState{
				ID:      adGroupMembershipTestGUID,
				Group:   adGroupMembershipTestGUID,
				Members: []string{adGroupMembershipTestAliceDN},
			},
			// Default fake behaviour: every resolution is not_found.
		}
		r := &windowsADGroupMembershipResource{client: fake}
		// Prior group already equals the observed GUID so only the member
		// form needs (failing) resolution.
		raw := stateRaw(map[string]tftypes.Value{
			"group":   agmStrV(adGroupMembershipTestGUID),
			"members": agmMembersV(t, adGroupMembershipTestAliceSAM),
		})
		st := tfsdk.State{Schema: s, Raw: raw}
		resp := &resource.ReadResponse{State: st}
		r.Read(ctx, resource.ReadRequest{State: st}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("best-effort resolution failure must not error Read: %v", agmDiagDetails(resp.Diagnostics))
		}
		var out windowsADGroupMembershipModel
		if diags := resp.State.Get(ctx, &out); diags.HasError() {
			t.Fatalf("Get state: %v", diags)
		}
		if !reflect.DeepEqual(agmSortedMembers(t, ctx, out), []string{adGroupMembershipTestAliceDN}) {
			t.Errorf("members = %v, want observed DN when resolution fails", agmSortedMembers(t, ctx, out))
		}
	})

	t.Run("vanished group removes state", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{readOut: nil, readErr: nil}
		r := &windowsADGroupMembershipResource{client: fake}
		st := tfsdk.State{Schema: s, Raw: stateRaw(nil)}
		resp := &resource.ReadResponse{State: st}
		r.Read(ctx, resource.ReadRequest{State: st}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Read diags: %v", agmDiagDetails(resp.Diagnostics))
		}
		if !resp.State.Raw.IsNull() {
			t.Error("state must be removed when the group vanished")
		}
	})

	t.Run("remote error surfaces and keeps prior state", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{readErr: winclient.NewADGroupMembershipError(
			winclient.ADGroupMembershipErrorPermission, "denied", nil, nil)}
		r := &windowsADGroupMembershipResource{client: fake}
		st := tfsdk.State{Schema: s, Raw: stateRaw(nil)}
		resp := &resource.ReadResponse{State: st}
		r.Read(ctx, resource.ReadRequest{State: st}, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected read diagnostic")
		}
		if resp.State.Raw.IsNull() {
			t.Error("a failed Read must not remove state")
		}
	})
}

// ---------------------------------------------------------------------------
// Update handler
// ---------------------------------------------------------------------------

func TestADGroupMembershipUpdate_Handler(t *testing.T) {
	ctx := context.Background()
	s := adGroupMembershipTestSchema(t)
	raw := func(members ...string) tftypes.Value {
		return agmObj(t, map[string]tftypes.Value{
			"id":      agmStrV(adGroupMembershipTestGUID),
			"group":   agmStrV(adGroupMembershipTestGroupSAM),
			"members": agmMembersV(t, members...),
		})
	}

	t.Run("in-place update passes prior state and planned members", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{updateOut: agmSampleState()}
		r := &windowsADGroupMembershipResource{client: fake}
		planRaw := raw(adGroupMembershipTestAliceSAM, adGroupMembershipTestBobDN)
		priorRaw := raw(adGroupMembershipTestAliceSAM)
		req := resource.UpdateRequest{
			Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
			State:  tfsdk.State{Schema: s, Raw: priorRaw},
			Config: tfsdk.Config{Schema: s, Raw: planRaw},
		}
		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: priorRaw}}
		r.Update(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Update diags: %v", agmDiagDetails(resp.Diagnostics))
		}
		if fake.updateCalls != 1 || fake.updateID != adGroupMembershipTestGUID ||
			fake.updateInput.Group != adGroupMembershipTestGroupSAM {
			t.Errorf("update args wrong: calls=%d id=%q input=%+v", fake.updateCalls, fake.updateID, fake.updateInput)
		}
		if fake.updatePrior == nil || fake.updatePrior.ID != adGroupMembershipTestGUID ||
			fake.updatePrior.Group != adGroupMembershipTestGroupSAM ||
			!reflect.DeepEqual(fake.updatePrior.Members, []string{adGroupMembershipTestAliceSAM}) {
			t.Errorf("prior passed to client = %+v", fake.updatePrior)
		}
		sorted := append([]string{}, fake.updateInput.Members...)
		sort.Strings(sorted)
		if !reflect.DeepEqual(sorted, []string{adGroupMembershipTestBobDN, adGroupMembershipTestAliceSAM}) {
			t.Errorf("update members = %v", fake.updateInput.Members)
		}
		var out windowsADGroupMembershipModel
		if diags := resp.State.Get(ctx, &out); diags.HasError() {
			t.Fatalf("Get state: %v", diags)
		}
		if out.ID.ValueString() != adGroupMembershipTestGUID {
			t.Errorf("updated id = %q (in-place update must keep the group GUID)", out.ID.ValueString())
		}
	})

	t.Run("empty planned set is passed through (empties the group)", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{updateOut: &winclient.ADGroupMembershipState{
			ID: adGroupMembershipTestGUID, Group: adGroupMembershipTestGroupSAM, Members: []string{},
		}}
		r := &windowsADGroupMembershipResource{client: fake}
		planRaw := raw()
		priorRaw := raw(adGroupMembershipTestAliceSAM)
		req := resource.UpdateRequest{
			Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
			State:  tfsdk.State{Schema: s, Raw: priorRaw},
			Config: tfsdk.Config{Schema: s, Raw: planRaw},
		}
		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: priorRaw}}
		r.Update(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Update diags: %v", agmDiagDetails(resp.Diagnostics))
		}
		if len(fake.updateInput.Members) != 0 {
			t.Errorf("update members = %v, want the empty authoritative set", fake.updateInput.Members)
		}
	})

	t.Run("partial failure persists observed state (ADR-0012)", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{
			updateOut: agmSampleState(),
			updateErr: winclient.NewADGroupMembershipError(winclient.ADGroupMembershipErrorPermission, "denied during remove", nil, nil),
		}
		r := &windowsADGroupMembershipResource{client: fake}
		planRaw := raw(adGroupMembershipTestAliceSAM)
		priorRaw := raw(adGroupMembershipTestAliceSAM, adGroupMembershipTestBobDN)
		req := resource.UpdateRequest{
			Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
			State:  tfsdk.State{Schema: s, Raw: priorRaw},
			Config: tfsdk.Config{Schema: s, Raw: planRaw},
		}
		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: priorRaw}}
		r.Update(ctx, req, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected partial-failure diagnostic")
		}
		var out windowsADGroupMembershipModel
		if diags := resp.State.Get(ctx, &out); diags.HasError() {
			t.Fatalf("partial state must be persisted: %v", diags)
		}
		if out.ID.ValueString() != adGroupMembershipTestGUID {
			t.Errorf("persisted id = %q", out.ID.ValueString())
		}
	})

	t.Run("pre-mutation error keeps prior state untouched", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{updateErr: winclient.NewADGroupMembershipError(
			winclient.ADGroupMembershipErrorNotFound, "Cannot find an object with identity: nosuchuser", nil, nil)}
		r := &windowsADGroupMembershipResource{client: fake}
		planRaw := raw("nosuchuser")
		priorRaw := raw(adGroupMembershipTestAliceSAM)
		req := resource.UpdateRequest{
			Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
			State:  tfsdk.State{Schema: s, Raw: priorRaw},
			Config: tfsdk.Config{Schema: s, Raw: planRaw},
		}
		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: priorRaw}}
		r.Update(ctx, req, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected diagnostic")
		}
		var out windowsADGroupMembershipModel
		if diags := resp.State.Get(ctx, &out); diags.HasError() {
			t.Fatalf("prior state must survive a pre-mutation failure: %v", diags)
		}
		if !reflect.DeepEqual(agmSortedMembers(t, ctx, out), []string{adGroupMembershipTestAliceSAM}) {
			t.Errorf("state members = %v, want prior [alice] (planned nosuchuser must not be claimed)", agmSortedMembers(t, ctx, out))
		}
	})
}

// ---------------------------------------------------------------------------
// Delete handler
// ---------------------------------------------------------------------------

func TestADGroupMembershipDelete_Handler(t *testing.T) {
	ctx := context.Background()
	s := adGroupMembershipTestSchema(t)
	st := tfsdk.State{Schema: s, Raw: agmObj(t, map[string]tftypes.Value{
		"id":      agmStrV(adGroupMembershipTestGUID),
		"group":   agmStrV(adGroupMembershipTestGroupSAM),
		"members": agmMembersV(t, adGroupMembershipTestAliceSAM),
	})}

	fake := &fakeADGroupMembershipClient{}
	r := &windowsADGroupMembershipResource{client: fake}
	resp := &resource.DeleteResponse{}
	r.Delete(ctx, resource.DeleteRequest{State: st}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete diags: %v", agmDiagDetails(resp.Diagnostics))
	}
	if fake.deleteID != adGroupMembershipTestGUID || fake.deleteCalls != 1 {
		t.Errorf("delete calls=%d id=%q", fake.deleteCalls, fake.deleteID)
	}

	fake2 := &fakeADGroupMembershipClient{deleteErr: winclient.NewADGroupMembershipError(
		winclient.ADGroupMembershipErrorNotFound, "gone", nil, nil)}
	r2 := &windowsADGroupMembershipResource{client: fake2}
	resp2 := &resource.DeleteResponse{}
	r2.Delete(ctx, resource.DeleteRequest{State: st}, resp2)
	if resp2.Diagnostics.HasError() {
		t.Errorf("typed not_found must be success, got %v", agmDiagDetails(resp2.Diagnostics))
	}

	fake3 := &fakeADGroupMembershipClient{deleteErr: winclient.NewADGroupMembershipError(
		winclient.ADGroupMembershipErrorPermission, "denied", nil, nil)}
	r3 := &windowsADGroupMembershipResource{client: fake3}
	resp3 := &resource.DeleteResponse{}
	r3.Delete(ctx, resource.DeleteRequest{State: st}, resp3)
	if !resp3.Diagnostics.HasError() {
		t.Error("permission_denied delete must error")
	}
}

// hangADGroupMembershipClient simulates a stalled transport: Delete blocks
// until the handler's context expires, then returns the context error.
type hangADGroupMembershipClient struct {
	fakeADGroupMembershipClient
}

func (f *hangADGroupMembershipClient) Delete(ctx context.Context, id string) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestADGroupMembershipDelete_StalledTransportIsBounded(t *testing.T) {
	r := &windowsADGroupMembershipResource{client: &hangADGroupMembershipClient{}}
	s := adGroupMembershipTestSchema(t)
	prior := tfsdk.State{Schema: s, Raw: agmObj(t, map[string]tftypes.Value{
		"id":       agmStrV(adGroupMembershipTestGUID),
		"group":    agmStrV(adGroupMembershipTestGroupSAM),
		"members":  agmMembersV(t, adGroupMembershipTestAliceSAM),
		"timeouts": agmTimeoutsV(t, "delete", "200ms"),
	})}
	resp := &resource.DeleteResponse{State: prior}

	start := time.Now()
	r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
	elapsed := time.Since(start)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag when the transport stalls past the delete timeout")
	}
	if elapsed > 30*time.Second {
		t.Errorf("Delete blocked for %v with a 200ms timeout; the stalled-transport hang is back", elapsed)
	}
}

// ---------------------------------------------------------------------------
// Import handler
// ---------------------------------------------------------------------------

func TestADGroupMembershipImport_Handler(t *testing.T) {
	ctx := context.Background()
	s := adGroupMembershipTestSchema(t)

	t.Run("happy path trims identity, id is the GUID, timeouts null", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{importOut: agmSampleState()}
		r := &windowsADGroupMembershipResource{client: fake}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
		r.ImportState(ctx, resource.ImportStateRequest{ID: "  appadmins  "}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Import diags: %v", agmDiagDetails(resp.Diagnostics))
		}
		if fake.importIdentity != adGroupMembershipTestGroupSAM {
			t.Errorf("identity = %q, want trimmed %q", fake.importIdentity, adGroupMembershipTestGroupSAM)
		}
		var out windowsADGroupMembershipModel
		if diags := resp.State.Get(ctx, &out); diags.HasError() {
			t.Fatalf("Get imported state: %v", diags)
		}
		if out.ID.ValueString() != adGroupMembershipTestGUID || out.Group.ValueString() != adGroupMembershipTestGroupSAM {
			t.Errorf("imported identity fields wrong: id=%q group=%q", out.ID.ValueString(), out.Group.ValueString())
		}
		if !reflect.DeepEqual(agmSortedMembers(t, ctx, out), []string{adGroupMembershipTestBobDN, adGroupMembershipTestAliceSAM}) {
			t.Errorf("imported members = %v", agmSortedMembers(t, ctx, out))
		}
		if !out.Timeouts.IsNull() {
			t.Errorf("timeouts must be null after import, got %v", out.Timeouts)
		}
	})

	t.Run("GUID identity fallback normalises the group when state carries none", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{importOut: &winclient.ADGroupMembershipState{
			ID: adGroupMembershipTestGUID, Group: "", Members: []string{},
		}}
		r := &windowsADGroupMembershipResource{client: fake}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
		identity := "{" + strings.ToUpper(adGroupMembershipTestGUID) + "}"
		r.ImportState(ctx, resource.ImportStateRequest{ID: identity}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Import diags: %v", agmDiagDetails(resp.Diagnostics))
		}
		var out windowsADGroupMembershipModel
		if diags := resp.State.Get(ctx, &out); diags.HasError() {
			t.Fatalf("Get imported state: %v", diags)
		}
		if out.Group.ValueString() != adGroupMembershipTestGUID {
			t.Errorf("group = %q, want unbraced lowercase GUID fallback", out.Group.ValueString())
		}
	})

	t.Run("empty identity errors without calling the client", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{}
		r := &windowsADGroupMembershipResource{client: fake}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
		r.ImportState(ctx, resource.ImportStateRequest{ID: "   "}, resp)
		if !resp.Diagnostics.HasError() || fake.importCalls != 0 {
			t.Errorf("empty identity: diags=%v calls=%d, want error + 0 calls", resp.Diagnostics, fake.importCalls)
		}
	})

	t.Run("nil client errors without panicking", func(t *testing.T) {
		r := &windowsADGroupMembershipResource{}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
		r.ImportState(ctx, resource.ImportStateRequest{ID: adGroupMembershipTestGroupSAM}, resp)
		if !resp.Diagnostics.HasError() {
			t.Error("nil client import must error, not panic")
		}
	})

	t.Run("not found and nil result are import errors", func(t *testing.T) {
		fake := &fakeADGroupMembershipClient{importErr: winclient.NewADGroupMembershipError(
			winclient.ADGroupMembershipErrorNotFound, "no such group", nil, nil)}
		r := &windowsADGroupMembershipResource{client: fake}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
		r.ImportState(ctx, resource.ImportStateRequest{ID: "ghost"}, resp)
		if !resp.Diagnostics.HasError() {
			t.Error("import not_found must error (never silent success)")
		}
		if !strings.Contains(agmDiagDetails(resp.Diagnostics)[0], "not_found") {
			t.Errorf("diagnostic must carry the kind: %v", agmDiagDetails(resp.Diagnostics))
		}

		fake2 := &fakeADGroupMembershipClient{importOut: nil, importErr: nil}
		r2 := &windowsADGroupMembershipResource{client: fake2}
		resp2 := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
		r2.ImportState(ctx, resource.ImportStateRequest{ID: "ghost"}, resp2)
		if !resp2.Diagnostics.HasError() {
			t.Error("import returning (nil, nil) must error as not found")
		}
	})
}
