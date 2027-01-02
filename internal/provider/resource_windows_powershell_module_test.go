// Package provider — unit tests for windows_powershell_module.
//
// These tests exercise schema, validators, CRUD handlers, ModifyPlan,
// ImportState and helpers without SSH. A fakePowershellModuleClient is
// injected into windowsPowershellModuleResource.pm.
//
// Edge cases covered:
//
//	Metadata / Schema            — 8 attributes, ForceNew on name/repository,
//	                               in-place version, computed observability
//	Validators                   — name/version/repository regex+length,
//	                               null/unknown skipped, injection shapes
//	Configure                    — nil (no-op) / wrong type / valid
//	InputFromModel / value casts — nulls and unknowns degrade to zero values
//	modelFromState               — canonical host casing wins for id only;
//	                               name preserves the prior spelling on
//	                               EqualFold, version/repository/allow_prerelease are
//	                               config-echoed (prior wins, observed and
//	                               PSGallery fallbacks), empty-name error
//	addPowershellModuleDiag      — structured (cause/context sorted) / plain
//	ModifyPlan                   — pinned divergence marks installed_version
//	                               unknown; satisfied, numeric-equal, unpinned
//	                               and null plan/state stay untouched;
//	                               pin-cleared (and allow_prerelease or
//	                               timeouts changes while unpinned) mark
//	                               installed_version + description unknown
//	                               (F02), steady unpinned stays drift-blind
//	Create                       — happy (pinned/unpinned), typed errors,
//	                               empty/nil client state, nil client,
//	                               timeouts-bounded deadline
//	Read                         — happy, drift (nil + empty-name removes),
//	                               name falls back to id, errors, deadline
//	Update                       — happy in-place, name falls back to prior,
//	                               errors, nil client
//	Delete                       — happy, name falls back to id, not_found
//	                               swallowed (direct + wrapped), other errors
//	ImportState                  — bare <name> only, padded trimmed, empty
//	                               and malformed IDs rejected
package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	schemavalidator "github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

const psmUnitModule = "Pester"

// -----------------------------------------------------------------------------
// Fake PowershellModuleClient (records last input + observed ctx deadline)
// -----------------------------------------------------------------------------

type fakePowershellModuleClient struct {
	createOut *winclient.PowershellModuleState
	createErr error
	readOut   *winclient.PowershellModuleState
	readErr   error
	updateOut *winclient.PowershellModuleState
	updateErr error
	deleteErr error

	lastCreateInput winclient.PowershellModuleInput
	lastUpdateInput winclient.PowershellModuleInput
	lastDeleteInput winclient.PowershellModuleInput
	lastReadName    string
	lastReadVersion string
	createCalls     int
	updateCalls     int
	deleteCalls     int

	deadline   time.Time
	deadlineOK bool
}

func (f *fakePowershellModuleClient) noteDeadline(ctx context.Context) {
	f.deadline, f.deadlineOK = ctx.Deadline()
}

func (f *fakePowershellModuleClient) Create(ctx context.Context, in winclient.PowershellModuleInput) (*winclient.PowershellModuleState, error) {
	f.noteDeadline(ctx)
	f.lastCreateInput = in
	f.createCalls++
	return f.createOut, f.createErr
}

func (f *fakePowershellModuleClient) Read(ctx context.Context, name, version string) (*winclient.PowershellModuleState, error) {
	f.noteDeadline(ctx)
	f.lastReadName = name
	f.lastReadVersion = version
	return f.readOut, f.readErr
}

func (f *fakePowershellModuleClient) Update(ctx context.Context, in winclient.PowershellModuleInput) (*winclient.PowershellModuleState, error) {
	f.noteDeadline(ctx)
	f.lastUpdateInput = in
	f.updateCalls++
	return f.updateOut, f.updateErr
}

func (f *fakePowershellModuleClient) Delete(ctx context.Context, in winclient.PowershellModuleInput) error {
	f.noteDeadline(ctx)
	f.lastDeleteInput = in
	f.deleteCalls++
	return f.deleteErr
}

func psmUnitOKState() *winclient.PowershellModuleState {
	return &winclient.PowershellModuleState{
		Name:             psmUnitModule,
		Repository:       "PSGallery",
		InstalledVersion: "5.5.0",
		Description:      "Pester testing framework",
	}
}

// -----------------------------------------------------------------------------
// Schema-shaped helpers (built from the live schema type)
// -----------------------------------------------------------------------------

func psmUnitSchema(t *testing.T) rschema.Schema {
	t.Helper()
	r := &windowsPowershellModuleResource{}
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Schema diags: %v", resp.Diagnostics)
	}
	return resp.Schema
}

func psmUnitObjType(t *testing.T) tftypes.Object {
	t.Helper()
	typ := psmUnitSchema(t).Type().TerraformType(context.Background())
	objTyp, ok := typ.(tftypes.Object)
	if !ok {
		t.Fatalf("schema terraform type = %T, want tftypes.Object", typ)
	}
	return objTyp
}

func psmUnitObj(t *testing.T, overrides map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	objTyp := psmUnitObjType(t)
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

func psmUnitState(t *testing.T, overrides map[string]tftypes.Value) tfsdk.State {
	t.Helper()
	return tfsdk.State{Schema: psmUnitSchema(t), Raw: psmUnitObj(t, overrides)}
}

func psmUnitPlan(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Plan {
	t.Helper()
	return tfsdk.Plan{Schema: psmUnitSchema(t), Raw: psmUnitObj(t, overrides)}
}

func psmUnitStr(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
func psmUnitBool(b bool) tftypes.Value  { return tftypes.NewValue(tftypes.Bool, b) }
func psmUnitUnknownStr() tftypes.Value {
	return tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
}

func psmUnitTimeoutsNull(t *testing.T) tftypes.Value {
	t.Helper()
	objTyp := psmUnitObjType(t)
	return tftypes.NewValue(objTyp.AttributeTypes["timeouts"], nil)
}

// psmUnitTimeouts builds a timeouts {} value carrying one operation duration.
func psmUnitTimeouts(t *testing.T, op, d string) tftypes.Value {
	t.Helper()
	objTyp := psmUnitObjType(t)
	toTyp, ok := objTyp.AttributeTypes["timeouts"].(tftypes.Object)
	if !ok {
		t.Fatalf("timeouts type = %T, want tftypes.Object", objTyp.AttributeTypes["timeouts"])
	}
	vals := make(map[string]tftypes.Value, len(toTyp.AttributeTypes))
	for name, typ := range toTyp.AttributeTypes {
		vals[name] = tftypes.NewValue(typ, nil)
	}
	if _, ok := vals[op]; !ok {
		t.Fatalf("timeouts attributes %v missing %q", vals, op)
	}
	vals[op] = tftypes.NewValue(tftypes.String, d)
	return tftypes.NewValue(toTyp, vals)
}

func psmUnitModel(t *testing.T, st tfsdk.State) windowsPowershellModuleModel {
	t.Helper()
	var m windowsPowershellModuleModel
	if d := st.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	return m
}

func psmUnitJoinedDiags(d diag.Diagnostics) string {
	parts := make([]string, 0, len(d))
	for _, x := range d {
		parts = append(parts, x.Summary()+": "+x.Detail())
	}
	return strings.Join(parts, "\n")
}

// -----------------------------------------------------------------------------
// Metadata, constructor, schema
// -----------------------------------------------------------------------------

func TestPowershellModuleMetadata(t *testing.T) {
	r := &windowsPowershellModuleResource{}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), resource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_powershell_module" {
		t.Errorf("TypeName = %q, want windows_powershell_module", resp.TypeName)
	}
}

func TestPowershellModuleConstructor(t *testing.T) {
	got := NewWindowsPowershellModuleResource()
	if got == nil {
		t.Fatal("constructor must not return nil")
	}
	r, ok := got.(*windowsPowershellModuleResource)
	if !ok {
		t.Fatalf("constructor type = %T", got)
	}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), resource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_powershell_module" {
		t.Errorf("TypeName = %q", resp.TypeName)
	}
}

func TestPowershellModuleSchema_AllAttributes(t *testing.T) {
	s := psmUnitSchema(t)
	for _, k := range []string{
		"id", "name", "version", "repository", "allow_prerelease",
		"installed_version", "description", "timeouts",
	} {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
	if len(s.Attributes) != 8 {
		t.Errorf("expected 8 attributes, got %d", len(s.Attributes))
	}
	if s.MarkdownDescription == "" {
		t.Error("MarkdownDescription should be non-empty")
	}
}

func TestPowershellModuleSchema_AttributeShapes(t *testing.T) {
	s := psmUnitSchema(t)

	strAttr := func(name string) rschema.StringAttribute {
		t.Helper()
		a, ok := s.Attributes[name].(rschema.StringAttribute)
		if !ok {
			t.Fatalf("%s attr type = %T", name, s.Attributes[name])
		}
		return a
	}

	if a := strAttr("id"); !a.Computed || a.Required || a.Optional {
		t.Error("id must be computed only")
	}
	if a := strAttr("name"); !a.Required || a.Computed || a.Optional {
		t.Error("name must be required only")
	}
	if a := strAttr("version"); !a.Optional || a.Computed || a.Required {
		t.Error("version must be optional only (in-place, not computed)")
	}
	if a := strAttr("repository"); !a.Optional || !a.Computed || a.Required {
		t.Error("repository must be Optional+Computed (defaults to PSGallery)")
	}
	if a := strAttr("installed_version"); !a.Computed || a.Optional || a.Required {
		t.Error("installed_version must be computed only")
	}
	if a := strAttr("description"); !a.Computed || a.Optional || a.Required {
		t.Error("description must be computed only")
	}

	boolAttr, ok := s.Attributes["allow_prerelease"].(rschema.BoolAttribute)
	if !ok {
		t.Fatalf("allow_prerelease attr type = %T", s.Attributes["allow_prerelease"])
	}
	if !boolAttr.Optional || !boolAttr.Computed || boolAttr.Required {
		t.Error("allow_prerelease must be Optional+Computed")
	}
}

// name and repository are ForceNew (RequiresReplace); version must not be.
func TestPowershellModuleSchema_ForceNewModifiers(t *testing.T) {
	s := psmUnitSchema(t)
	replaceIn := func(descs ...string) bool {
		for _, d := range descs {
			l := strings.ToLower(d)
			if strings.Contains(l, "replace") || strings.Contains(l, "recreate") || strings.Contains(l, "forcenew") {
				return true
			}
		}
		return false
	}
	ctx := context.Background()
	for _, tc := range []struct {
		attr string
		want bool
	}{
		{"name", true},
		{"repository", true},
		{"version", false},
	} {
		a, ok := s.Attributes[tc.attr].(rschema.StringAttribute)
		if !ok {
			t.Fatalf("%s attr type = %T, want rschema.StringAttribute", tc.attr, s.Attributes[tc.attr])
		}
		found := false
		for _, m := range a.PlanModifiers {
			if replaceIn(m.Description(ctx), m.MarkdownDescription(ctx)) {
				found = true
			}
		}
		if found != tc.want {
			t.Errorf("%s RequiresReplace = %v, want %v", tc.attr, found, tc.want)
		}
	}
}

// Schema descriptions are the operator-facing contract for the review-fix
// semantics: unpinned adopt (not "latest at Create"), strict repository
// preflight even for adoptable modules, pinned-vs-unpinned destroy, and
// name-casing preservation (canonical casing lives only in id). Pin the
// key phrases so a description edit cannot silently reintroduce the
// misleading pre-fix promises.
func TestPowershellModuleSchema_DescriptionsAlignWithSemantics(t *testing.T) {
	s := psmUnitSchema(t)
	desc := func(name string) string {
		t.Helper()
		a, ok := s.Attributes[name].(rschema.StringAttribute)
		if !ok {
			t.Fatalf("%s attr type = %T, want rschema.StringAttribute", name, s.Attributes[name])
		}
		return a.Description
	}
	for _, tc := range []struct{ attr, want string }{
		{"id", "host casing wins"},
		{"name", "preserves the configured/state spelling"},
		{"name", "case-only spelling never"},
		{"version", "any already-present AllUsers version is adopted as-is with no install"},
		{"version", "only when none is present is the latest installed at Create"},
		{"version", "Destroy semantics: when pinned, destroy removes only the pinned version"},
		{"version", "when unpinned, destroy removes all AllUsers versions"},
		{"repository", "preflight is strict: it runs before any install attempt on Create/Update"},
		{"repository", "already-present (adoptable) module fails with `repository_not_found`"},
	} {
		if got := desc(tc.attr); !strings.Contains(got, tc.want) {
			t.Errorf("%s description missing %q:\n%s", tc.attr, tc.want, got)
		}
	}
	if strings.Contains(desc("version"), "latest at Create and drift-blind") {
		t.Error("version description must not promise unpinned latest-at-Create (finding 4: adopt semantics)")
	}
	if !strings.Contains(s.MarkdownDescription, "strict preflight before any install attempt on Create/Update, even when the module is already present") {
		t.Errorf("resource description must document the strict preflight:\n%s", s.MarkdownDescription)
	}
}

// -----------------------------------------------------------------------------
// Validators
// -----------------------------------------------------------------------------

func psmUnitAttrValid(t *testing.T, attrName string, val types.String) bool {
	t.Helper()
	s := psmUnitSchema(t)
	a, ok := s.Attributes[attrName].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("%s attr type = %T", attrName, s.Attributes[attrName])
	}
	if len(a.Validators) == 0 {
		t.Fatalf("%s must carry validators", attrName)
	}
	resp := &schemavalidator.StringResponse{}
	for _, v := range a.Validators {
		v.ValidateString(context.Background(), schemavalidator.StringRequest{
			Path: path.Root(attrName), ConfigValue: val,
		}, resp)
	}
	return !resp.Diagnostics.HasError()
}

func TestPowershellModuleValidators_Name(t *testing.T) {
	for _, okVal := range []string{"Pester", "A", "My.Module-1_2", strings.Repeat("a", 256)} {
		if !psmUnitAttrValid(t, "name", types.StringValue(okVal)) {
			t.Errorf("name %q must be valid", okVal)
		}
	}
	for _, bad := range []string{
		"", "-Pester", ".Pester", "Pes ter", "Pes*ter", "Pes$ter", "Pes'ter",
		"Pes;ter", "Pes/ter", `Pes\ter`, "Pes$(evil)", "Pes`ter",
		strings.Repeat("a", 257),
	} {
		if psmUnitAttrValid(t, "name", types.StringValue(bad)) {
			t.Errorf("name %q must be invalid", bad)
		}
	}
	for _, skip := range []types.String{types.StringNull(), types.StringUnknown()} {
		if !psmUnitAttrValid(t, "name", skip) {
			t.Errorf("name %v (null/unknown) must be skipped by validators", skip)
		}
	}
}

func TestPowershellModuleValidators_Version(t *testing.T) {
	for _, okVal := range []string{"5.5.0", "1.0.0-beta1", "1.0.0+build", strings.Repeat("1", 128)} {
		if !psmUnitAttrValid(t, "version", types.StringValue(okVal)) {
			t.Errorf("version %q must be valid", okVal)
		}
	}
	for _, bad := range []string{
		"", "[1.0,2.0)", "5.*", "*", "5.5 beta", "-1.0", "5.5.0,5.6.0",
		"v1.2.3", "v2", "abc",
		strings.Repeat("1", 129),
	} {
		if psmUnitAttrValid(t, "version", types.StringValue(bad)) {
			t.Errorf("version %q must be invalid (ranges/wildcards rejected)", bad)
		}
	}
	// Version is optional: null (unpinned) and unknown are skipped.
	if !psmUnitAttrValid(t, "version", types.StringNull()) {
		t.Error("null version (unpinned) must be valid")
	}
	if !psmUnitAttrValid(t, "version", types.StringUnknown()) {
		t.Error("unknown version must be skipped")
	}
}

func TestPowershellModuleValidators_Repository(t *testing.T) {
	for _, okVal := range []string{"PSGallery", "My_Repo-1.x", strings.Repeat("r", 128)} {
		if !psmUnitAttrValid(t, "repository", types.StringValue(okVal)) {
			t.Errorf("repository %q must be valid", okVal)
		}
	}
	for _, bad := range []string{"", "My Repo", "a/b", "-bad", `a\b`, strings.Repeat("r", 129)} {
		if psmUnitAttrValid(t, "repository", types.StringValue(bad)) {
			t.Errorf("repository %q must be invalid", bad)
		}
	}
	if !psmUnitAttrValid(t, "repository", types.StringNull()) {
		t.Error("null repository must be skipped (default applies)")
	}
	if !psmUnitAttrValid(t, "repository", types.StringUnknown()) {
		t.Error("unknown repository must be skipped")
	}
}

// -----------------------------------------------------------------------------
// Configure
// -----------------------------------------------------------------------------

func TestPowershellModuleConfigure_NilProviderData(t *testing.T) {
	r := &windowsPowershellModuleResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData must be a no-op, got %v", resp.Diagnostics)
	}
	if r.pm != nil {
		t.Error("nil ProviderData must leave pm unset")
	}
}

func TestPowershellModuleConfigure_WrongType(t *testing.T) {
	r := &windowsPowershellModuleResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: "not-a-client"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("wrong-type ProviderData must error")
	}
}

func TestPowershellModuleConfigure_Valid(t *testing.T) {
	c, err := winclient.New(winclient.Config{Host: "h", Username: "u", Password: "p", InsecureIgnoreHostKey: winclient.BoolPtr(true)})
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	r := &windowsPowershellModuleResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: c}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if r.pm == nil {
		t.Error("Configure must populate pm")
	}
}

// -----------------------------------------------------------------------------
// Small helpers: value casts, input projection
// -----------------------------------------------------------------------------

func TestPowershellModuleStringAndBoolHelpers(t *testing.T) {
	if got := powershellModuleStringValue(types.StringValue("x")); got != "x" {
		t.Errorf("string value = %q", got)
	}
	if got := powershellModuleStringValue(types.StringNull()); got != "" {
		t.Errorf("null string must degrade to empty, got %q", got)
	}
	if got := powershellModuleStringValue(types.StringUnknown()); got != "" {
		t.Errorf("unknown string must degrade to empty, got %q", got)
	}
	if !powershellModuleBoolValue(types.BoolValue(true)) {
		t.Error("true bool must pass through")
	}
	if powershellModuleBoolValue(types.BoolValue(false)) ||
		powershellModuleBoolValue(types.BoolNull()) ||
		powershellModuleBoolValue(types.BoolUnknown()) {
		t.Error("false/null/unknown bool must degrade to false")
	}
}

func TestPowershellModuleInputFromModel(t *testing.T) {
	m := windowsPowershellModuleModel{
		Name:            types.StringValue("Pester"),
		Version:         types.StringValue("5.5.0"),
		Repository:      types.StringValue("MyRepo"),
		AllowPrerelease: types.BoolValue(true),
	}
	in := powershellModuleInputFromModel(m)
	if in.Name != "Pester" || in.Version != "5.5.0" || in.Repository != "MyRepo" || !in.AllowPrerelease {
		t.Errorf("input = %+v", in)
	}

	zero := windowsPowershellModuleModel{
		Name:            types.StringNull(),
		Version:         types.StringNull(),
		Repository:      types.StringUnknown(),
		AllowPrerelease: types.BoolNull(),
	}
	in = powershellModuleInputFromModel(zero)
	if in.Name != "" || in.Version != "" || in.Repository != "" || in.AllowPrerelease {
		t.Errorf("nulls/unknowns must degrade to zero values: %+v", in)
	}
}

func TestPowershellModuleImportNameRegex(t *testing.T) {
	for _, okVal := range []string{"Pester", "A", "My.Module-1_2"} {
		if !powershellModuleImportNameRegex.MatchString(okVal) {
			t.Errorf("%q must match the import regex", okVal)
		}
	}
	for _, bad := range []string{"", "-x", ".x", "a b", "a/b", "a:b", "a*", "a$", "a;b"} {
		if powershellModuleImportNameRegex.MatchString(bad) {
			t.Errorf("%q must not match the import regex", bad)
		}
	}
}

// -----------------------------------------------------------------------------
// modelFromPowershellModuleState
// -----------------------------------------------------------------------------

func TestModelFromPowershellModuleState_HappyPath(t *testing.T) {
	prior := windowsPowershellModuleModel{
		Name:            types.StringValue("pester"),
		Version:         types.StringValue("5.5.0"),
		Repository:      types.StringValue("PSGallery"),
		AllowPrerelease: types.BoolValue(true),
	}
	st := &winclient.PowershellModuleState{
		Name:             "Pester", // canonical host casing
		Repository:       "IgnoredRepo",
		InstalledVersion: "5.5.0",
		Description:      "desc",
	}
	got, diags := modelFromPowershellModuleState(st, prior)
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if got.ID.ValueString() != "Pester" || got.Name.ValueString() != "pester" {
		t.Errorf("canonical host casing must win for id only; name preserves prior spelling on EqualFold: %+v", got)
	}
	if got.InstalledVersion.ValueString() != "5.5.0" || got.Description.ValueString() != "desc" {
		t.Errorf("computed = %+v", got)
	}
	if got.Version.ValueString() != "5.5.0" {
		t.Errorf("pinned version must be preserved from prior, got %q", got.Version.ValueString())
	}
	if got.Repository.ValueString() != "PSGallery" {
		t.Errorf("prior repository must win over observed, got %q", got.Repository.ValueString())
	}
	if !got.AllowPrerelease.ValueBool() {
		t.Error("prior allow_prerelease must be preserved")
	}
}

func TestModelFromPowershellModuleState_RepositoryFallbacks(t *testing.T) {
	for _, tc := range []struct {
		name         string
		priorRepo    types.String
		observedRepo string
		want         string
	}{
		{"prior wins", types.StringValue("PSGallery"), "Other", "PSGallery"},
		{"prior null uses observed", types.StringNull(), "MyRepo", "MyRepo"},
		{"prior unknown uses observed", types.StringUnknown(), "MyRepo", "MyRepo"},
		{"prior empty uses observed", types.StringValue(""), "MyRepo", "MyRepo"},
		{"both empty defaults PSGallery", types.StringNull(), "", "PSGallery"},
		{"both blank defaults PSGallery", types.StringNull(), "  ", "PSGallery"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prior := windowsPowershellModuleModel{
				Name:            types.StringValue("Pester"),
				Version:         types.StringNull(),
				Repository:      tc.priorRepo,
				AllowPrerelease: types.BoolNull(),
			}
			st := &winclient.PowershellModuleState{Name: "Pester", Repository: tc.observedRepo, InstalledVersion: "1.0"}
			got, diags := modelFromPowershellModuleState(st, prior)
			if diags.HasError() {
				t.Fatalf("diags: %v", diags)
			}
			if got.Repository.ValueString() != tc.want {
				t.Errorf("repository = %q, want %q", got.Repository.ValueString(), tc.want)
			}
			if got.Version.IsNull() != true {
				t.Errorf("null prior version must stay null, got %v", got.Version)
			}
			// allow_prerelease null prior normalizes to false (never null).
			if got.AllowPrerelease.IsNull() || got.AllowPrerelease.ValueBool() {
				t.Errorf("allow_prerelease must normalize to false, got %v", got.AllowPrerelease)
			}
		})
	}
}

func TestModelFromPowershellModuleState_UnknownsNormalize(t *testing.T) {
	prior := windowsPowershellModuleModel{
		Name:            types.StringValue("Pester"),
		Version:         types.StringUnknown(),
		Repository:      types.StringUnknown(),
		AllowPrerelease: types.BoolUnknown(),
	}
	st := &winclient.PowershellModuleState{Name: "Pester", InstalledVersion: "1.0", Description: ""}
	got, diags := modelFromPowershellModuleState(st, prior)
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if !got.Version.IsNull() {
		t.Errorf("unknown version must normalize to null, got %v", got.Version)
	}
	if got.Repository.ValueString() != "PSGallery" {
		t.Errorf("unknown repository with no observed value must default, got %q", got.Repository.ValueString())
	}
	if got.AllowPrerelease.IsNull() || got.AllowPrerelease.ValueBool() {
		t.Errorf("unknown allow_prerelease must normalize to false, got %v", got.AllowPrerelease)
	}
	// Empty description is a real empty string, never fabricated/null.
	if got.Description.IsNull() || got.Description.ValueString() != "" {
		t.Errorf("description = %v, want known empty string", got.Description)
	}
}

func TestModelFromPowershellModuleState_Errors(t *testing.T) {
	prior := windowsPowershellModuleModel{Name: types.StringValue("Pester")}

	if _, diags := modelFromPowershellModuleState(nil, prior); !diags.HasError() {
		t.Error("nil state must error")
	}
	for _, st := range []*winclient.PowershellModuleState{
		{Name: ""},
		{Name: "   "},
	} {
		_, diags := modelFromPowershellModuleState(st, prior)
		if !diags.HasError() {
			t.Errorf("empty host name must error (absent/inbox/CurrentUser-only), state %+v", st)
			continue
		}
		joined := psmUnitJoinedDiags(diags)
		if !strings.Contains(joined, "Pester") || !strings.Contains(joined, "-Scope AllUsers") {
			t.Errorf("error should name the module and the AllUsers lookup, got:\n%s", joined)
		}
	}
}

// Name casing: canonical host casing lives only in id; name preserves the
// prior (config/state) spelling when it matches the host name
// case-insensitively, so a lowercase config never triggers RequiresReplace
// on the next plan. A missing/different prior spelling falls back to the
// canonical host spelling (import with no usable prior name).
func TestModelFromPowershellModuleState_NameCasingPreserved(t *testing.T) {
	for _, tc := range []struct {
		name      string
		priorName types.String
		wantName  string
	}{
		{"lowercase prior preserved", types.StringValue("pester"), "pester"},
		{"uppercase prior preserved", types.StringValue("PESTER"), "PESTER"},
		{"canonical prior preserved", types.StringValue("Pester"), "Pester"},
		{"null prior falls back to host", types.StringNull(), "Pester"},
		{"unknown prior falls back to host", types.StringUnknown(), "Pester"},
		{"empty prior falls back to host", types.StringValue(""), "Pester"},
		{"different prior falls back to host", types.StringValue("OtherModule"), "Pester"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prior := windowsPowershellModuleModel{Name: tc.priorName}
			st := &winclient.PowershellModuleState{Name: "Pester", InstalledVersion: "5.5.0"}
			got, diags := modelFromPowershellModuleState(st, prior)
			if diags.HasError() {
				t.Fatalf("diags: %v", diags)
			}
			if got.Name.ValueString() != tc.wantName {
				t.Errorf("name = %q, want %q", got.Name.ValueString(), tc.wantName)
			}
			if got.ID.ValueString() != "Pester" {
				t.Errorf("id must carry canonical host casing, got %q", got.ID.ValueString())
			}
		})
	}
}

// -----------------------------------------------------------------------------
// addPowershellModuleDiag
// -----------------------------------------------------------------------------

func TestAddPowershellModuleDiag_Structured(t *testing.T) {
	var diags diag.Diagnostics
	pe := winclient.NewPowershellModuleError(
		winclient.PowershellModuleErrorRepositoryNotFound,
		"repo missing", errors.New("inner cause"),
		map[string]string{"repository": "Nope", "name": "Pester", "host": "win01"},
	)
	addPowershellModuleDiag(&diags, pe, "Create")
	if !diags.HasError() {
		t.Fatal("expected error diag")
	}
	d := diags[0]
	if !strings.Contains(d.Summary(), "Create windows_powershell_module failed [repository_not_found]") {
		t.Errorf("summary = %q", d.Summary())
	}
	for _, want := range []string{"repo missing", "inner cause", "Pester", "Nope", "win01"} {
		if !strings.Contains(d.Detail(), want) {
			t.Errorf("detail missing %q: %s", want, d.Detail())
		}
	}
	// Context keys are emitted in sorted order: host, name, repository.
	detail := d.Detail()
	if strings.Index(detail, "host=") > strings.Index(detail, "name=") ||
		strings.Index(detail, "name=") > strings.Index(detail, "repository=") {
		t.Errorf("context keys must be sorted: %s", detail)
	}
}

func TestAddPowershellModuleDiag_AllKindsAndPlain(t *testing.T) {
	kinds := []winclient.PowershellModuleErrorKind{
		winclient.PowershellModuleErrorNotFound,
		winclient.PowershellModuleErrorVersionNotAvailable,
		winclient.PowershellModuleErrorVersionNotConverged,
		winclient.PowershellModuleErrorRepositoryNotFound,
		winclient.PowershellModuleErrorPermissionDenied,
		winclient.PowershellModuleErrorModuleMissing,
		winclient.PowershellModuleErrorInstallFailed,
		winclient.PowershellModuleErrorRemoveFailed,
		winclient.PowershellModuleErrorInvalidParameter,
		winclient.PowershellModuleErrorTimeout,
		winclient.PowershellModuleErrorUnknown,
	}
	for _, kind := range kinds {
		var diags diag.Diagnostics
		addPowershellModuleDiag(&diags, winclient.NewPowershellModuleError(kind, "msg", nil, nil), "Update")
		if !diags.HasError() || !strings.Contains(diags[0].Summary(), string(kind)) {
			t.Errorf("kind %s must surface in the summary: %v", kind, diags)
		}
	}

	var diags diag.Diagnostics
	addPowershellModuleDiag(&diags, errors.New("plain boom"), "Delete")
	if !diags.HasError() || !strings.Contains(diags[0].Summary(), "Delete windows_powershell_module failed") ||
		!strings.Contains(diags[0].Detail(), "plain boom") {
		t.Errorf("plain error mapping wrong: %v", diags)
	}
}

// -----------------------------------------------------------------------------
// ModifyPlan
// -----------------------------------------------------------------------------

func TestPowershellModuleModifyPlan(t *testing.T) {
	schema := psmUnitSchema(t)
	ctx := context.Background()

	mkRaw := func(pin, installed string) tftypes.Value {
		vals := map[string]tftypes.Value{
			"id":                psmUnitStr("Pester"),
			"name":              psmUnitStr("Pester"),
			"repository":        psmUnitStr("PSGallery"),
			"allow_prerelease":  psmUnitBool(false),
			"installed_version": psmUnitStr(installed),
			"description":       psmUnitStr(""),
			"timeouts":          psmUnitTimeoutsNull(t),
		}
		if pin == "" {
			vals["version"] = tftypes.NewValue(tftypes.String, nil)
		} else {
			vals["version"] = psmUnitStr(pin)
		}
		if installed == "" {
			vals["installed_version"] = tftypes.NewValue(tftypes.String, nil)
		}
		return psmUnitObj(t, vals)
	}
	run := func(planRaw, stateRaw tftypes.Value) (types.String, diag.Diagnostics) {
		resp := &resource.ModifyPlanResponse{
			Plan: tfsdk.Plan{Schema: schema, Raw: planRaw.Copy()},
		}
		r := &windowsPowershellModuleResource{}
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{
			Plan:  tfsdk.Plan{Schema: schema, Raw: planRaw.Copy()},
			State: tfsdk.State{Schema: schema, Raw: stateRaw.Copy()},
		}, resp)
		if resp.Diagnostics.HasError() {
			return types.StringNull(), resp.Diagnostics
		}
		var m windowsPowershellModuleModel
		if d := resp.Plan.Get(ctx, &m); d.HasError() {
			t.Fatalf("plan Get: %v", d)
		}
		return m.InstalledVersion, resp.Diagnostics
	}

	// Pinned divergence forces an update (installed_version unknown).
	if got, d := run(mkRaw("5.6.0", "5.5.0"), mkRaw("5.6.0", "5.5.0")); d.HasError() || !got.IsUnknown() {
		t.Errorf("pin mismatch must mark installed_version unknown, got %v (diags %v)", got, d)
	}
	// Satisfied pin stays untouched.
	if got, d := run(mkRaw("5.6.0", "5.6.0"), mkRaw("5.6.0", "5.6.0")); d.HasError() || got.IsUnknown() || got.ValueString() != "5.6.0" {
		t.Errorf("satisfied pin must stay known 5.6.0, got %v %v", got, d)
	}
	// Numerically equal pin (5.6 vs 5.6.0) stays untouched.
	if got, _ := run(mkRaw("5.6", "5.6.0"), mkRaw("5.6", "5.6.0")); got.IsUnknown() {
		t.Error("numerically equal pin must not force an update")
	}
	// Unpinned is drift-blind by design.
	if got, _ := run(mkRaw("", "5.5.0"), mkRaw("", "5.5.0")); got.IsUnknown() || got.ValueString() != "5.5.0" {
		t.Errorf("unpinned config must stay drift-blind, got %v", got)
	}
	// Nothing observed in state yet: untouched.
	if got, _ := run(mkRaw("5.6.0", "5.5.0"), mkRaw("5.6.0", "")); got.IsUnknown() {
		t.Error("null state installed_version must not force an update")
	}
	// Unknown pinned version in plan: untouched.
	unknownPin := psmUnitObj(t, map[string]tftypes.Value{
		"id":                psmUnitStr("Pester"),
		"name":              psmUnitStr("Pester"),
		"version":           psmUnitUnknownStr(),
		"repository":        psmUnitStr("PSGallery"),
		"allow_prerelease":  psmUnitBool(false),
		"installed_version": psmUnitStr("5.5.0"),
		"description":       psmUnitStr(""),
		"timeouts":          psmUnitTimeoutsNull(t),
	})
	if got, _ := run(unknownPin, mkRaw("5.6.0", "5.5.0")); got.IsUnknown() {
		t.Error("unknown plan version must not force an update")
	}
}

// F02: clearing the pin (state pin known, plan pin null) triggers Update's
// unpinned branch, which reinstalls the gallery latest — so the planned
// installed_version/description must be unknown or Terraform core rejects
// the new latest as an inconsistent result. The same applies to an
// allow_prerelease-only change while unpinned and to a timeouts-only
// change while unpinned. A steady-state unpinned resource (both
// unpinned, allow_prerelease and timeouts unchanged) has no pending
// update and must stay drift-blind (known values, no forced update).
func TestPowershellModuleModifyPlan_PinClearedAndUnpinnedUpdate(t *testing.T) {
	schema := psmUnitSchema(t)
	ctx := context.Background()

	mkWithTimeouts := func(pin string, allowPre bool, installed, desc string, timeoutsVal tftypes.Value) tftypes.Value {
		version := tftypes.NewValue(tftypes.String, nil)
		if pin != "" {
			version = psmUnitStr(pin)
		}
		return psmUnitObj(t, map[string]tftypes.Value{
			"id":                psmUnitStr("Pester"),
			"name":              psmUnitStr("Pester"),
			"version":           version,
			"repository":        psmUnitStr("PSGallery"),
			"allow_prerelease":  psmUnitBool(allowPre),
			"installed_version": psmUnitStr(installed),
			"description":       psmUnitStr(desc),
			"timeouts":          timeoutsVal,
		})
	}
	mk := func(pin string, allowPre bool, installed, desc string) tftypes.Value {
		return mkWithTimeouts(pin, allowPre, installed, desc, psmUnitTimeoutsNull(t))
	}
	run := func(planRaw, stateRaw tftypes.Value) windowsPowershellModuleModel {
		resp := &resource.ModifyPlanResponse{
			Plan: tfsdk.Plan{Schema: schema, Raw: planRaw.Copy()},
		}
		r := &windowsPowershellModuleResource{}
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{
			Plan:  tfsdk.Plan{Schema: schema, Raw: planRaw.Copy()},
			State: tfsdk.State{Schema: schema, Raw: stateRaw.Copy()},
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("ModifyPlan diags: %v", resp.Diagnostics)
		}
		var m windowsPowershellModuleModel
		if d := resp.Plan.Get(ctx, &m); d.HasError() {
			t.Fatalf("plan Get: %v", d)
		}
		return m
	}

	// Pin cleared: state pin 5.4.0 / installed 5.4.0, plan unpinned.
	got := run(mk("", false, "5.4.0", "old desc"), mk("5.4.0", false, "5.4.0", "old desc"))
	if !got.InstalledVersion.IsUnknown() {
		t.Errorf("pin-cleared plan must mark installed_version unknown, got %v", got.InstalledVersion)
	}
	if !got.Description.IsUnknown() {
		t.Errorf("pin-cleared plan must mark description unknown, got %v", got.Description)
	}

	// Steady unpinned: both unpinned, allow_prerelease unchanged.
	got = run(mk("", false, "5.5.0", "desc"), mk("", false, "5.5.0", "desc"))
	if got.InstalledVersion.IsUnknown() || got.InstalledVersion.ValueString() != "5.5.0" {
		t.Errorf("steady unpinned must stay drift-blind (known 5.5.0), got %v", got.InstalledVersion)
	}
	if got.Description.IsUnknown() || got.Description.ValueString() != "desc" {
		t.Errorf("steady unpinned must keep known description, got %v", got.Description)
	}

	// allow_prerelease-only change while unpinned: the pending update
	// reinstalls latest with the new -Prerelease flag.
	got = run(mk("", true, "5.5.0", "desc"), mk("", false, "5.5.0", "desc"))
	if !got.InstalledVersion.IsUnknown() || !got.Description.IsUnknown() {
		t.Errorf("allow_prerelease change while unpinned must mark installed_version+description unknown, got installed=%v description=%v", got.InstalledVersion, got.Description)
	}

	// Timeouts-only change while unpinned (both unpinned, timeouts
	// differ): a pending update in its own right, and Update's
	// unpinned branch reinstalls gallery latest — same F02 marking.
	got = run(mkWithTimeouts("", false, "5.5.0", "desc", psmUnitTimeouts(t, "update", "10m")), mk("", false, "5.5.0", "desc"))
	if !got.InstalledVersion.IsUnknown() || !got.Description.IsUnknown() {
		t.Errorf("timeouts-only change while unpinned must mark installed_version+description unknown, got installed=%v description=%v", got.InstalledVersion, got.Description)
	}

	// Pinned divergence also marks description unknown (the new pin's
	// metadata may differ), alongside installed_version.
	got = run(mk("5.6.0", false, "5.5.0", "old desc"), mk("5.5.0", false, "5.5.0", "old desc"))
	if !got.InstalledVersion.IsUnknown() || !got.Description.IsUnknown() {
		t.Errorf("pin mismatch must mark installed_version+description unknown, got installed=%v description=%v", got.InstalledVersion, got.Description)
	}

	// Satisfied pin with unchanged allow_prerelease stays known.
	got = run(mk("5.5.0", false, "5.5.0", "desc"), mk("5.5.0", false, "5.5.0", "desc"))
	if got.InstalledVersion.IsUnknown() || got.Description.IsUnknown() {
		t.Errorf("satisfied pin must stay known, got installed=%v description=%v", got.InstalledVersion, got.Description)
	}
}

func TestPowershellModuleModifyPlan_NullPlanOrState(t *testing.T) {
	schema := psmUnitSchema(t)
	ctx := context.Background()
	nullRaw := tftypes.NewValue(psmUnitObjType(t), nil)
	validRaw := psmUnitObj(t, map[string]tftypes.Value{
		"name":              psmUnitStr("Pester"),
		"version":           psmUnitStr("5.6.0"),
		"installed_version": psmUnitStr("5.5.0"),
		"timeouts":          psmUnitTimeoutsNull(t),
	})
	r := &windowsPowershellModuleResource{}

	resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: schema, Raw: nullRaw.Copy()}}
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{
		Plan:  tfsdk.Plan{Schema: schema, Raw: nullRaw.Copy()},
		State: tfsdk.State{Schema: schema, Raw: validRaw.Copy()},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("null plan must be a no-op, got %v", resp.Diagnostics)
	}

	resp2 := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: schema, Raw: validRaw.Copy()}}
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{
		Plan:  tfsdk.Plan{Schema: schema, Raw: validRaw.Copy()},
		State: tfsdk.State{Schema: schema, Raw: nullRaw.Copy()},
	}, resp2)
	if resp2.Diagnostics.HasError() {
		t.Errorf("null state must be a no-op, got %v", resp2.Diagnostics)
	}
	var m windowsPowershellModuleModel
	if d := resp2.Plan.Get(ctx, &m); d.HasError() {
		t.Fatalf("plan Get: %v", d)
	}
	if m.InstalledVersion.IsUnknown() {
		t.Error("null state must leave the plan untouched")
	}
}

// Second-plan lowercase test (finding 2): a Create with name="pester"
// against a host reporting canonical "Pester" must persist
// name="pester" (id="Pester"), so the next plan with the same lowercase
// config sees planned == state and RequiresReplace does not fire. A
// state still carrying the canonical spelling (pre-fix state) is healed
// by ModifyPlan folding a case-only planned name back to the state
// spelling, again with no replacement.
func TestPowershellModuleSecondPlan_LowercaseNameNoReplace(t *testing.T) {
	schema := psmUnitSchema(t)
	ctx := context.Background()

	// Create with lowercase config.
	fake := &fakePowershellModuleClient{createOut: psmUnitOKState()}
	r := &windowsPowershellModuleResource{pm: fake}
	createPlan := psmUnitPlan(t, map[string]tftypes.Value{
		"name":             psmUnitStr("pester"),
		"version":          psmUnitStr("5.5.0"),
		"repository":       psmUnitStr("PSGallery"),
		"allow_prerelease": psmUnitBool(true),
	})
	createResp := &resource.CreateResponse{State: psmUnitState(t, nil)}
	r.Create(ctx, resource.CreateRequest{Plan: createPlan}, createResp)
	if createResp.Diagnostics.HasError() {
		t.Fatalf("Create diags: %v", psmUnitJoinedDiags(createResp.Diagnostics))
	}
	created := psmUnitModel(t, createResp.State)
	if created.Name.ValueString() != "pester" || created.ID.ValueString() != "Pester" {
		t.Fatalf("created state must preserve config spelling in name, canonical in id: name=%q id=%q", created.Name.ValueString(), created.ID.ValueString())
	}
	createdRaw := createResp.State.Raw.Copy()

	secondPlanRaw := psmUnitObj(t, map[string]tftypes.Value{
		"id":                psmUnitUnknownStr(),
		"name":              psmUnitStr("pester"),
		"version":           psmUnitStr("5.5.0"),
		"repository":        psmUnitStr("PSGallery"),
		"allow_prerelease":  psmUnitBool(true),
		"installed_version": psmUnitStr("5.5.0"),
		"description":       psmUnitStr("Pester testing framework"),
		"timeouts":          psmUnitTimeoutsNull(t),
	})
	resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: schema, Raw: secondPlanRaw.Copy()}}
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{
		Plan:  tfsdk.Plan{Schema: schema, Raw: secondPlanRaw.Copy()},
		State: tfsdk.State{Schema: schema, Raw: createdRaw.Copy()},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("second-plan ModifyPlan diags: %v", resp.Diagnostics)
	}
	var planned windowsPowershellModuleModel
	if d := resp.Plan.Get(ctx, &planned); d.HasError() {
		t.Fatalf("second-plan Get: %v", d)
	}
	if planned.Name.ValueString() != created.Name.ValueString() {
		t.Errorf("second plan name %q must equal state name %q exactly (otherwise RequiresReplace fires on every apply)", planned.Name.ValueString(), created.Name.ValueString())
	}
	if planned.InstalledVersion.IsUnknown() {
		t.Error("second plan with satisfied pin must not force an update")
	}

	// Legacy/canonical state spelling: case-only config change folds
	// back to the state spelling in ModifyPlan (no replacement).
	legacyStateRaw := psmUnitObj(t, map[string]tftypes.Value{
		"id":                psmUnitStr("Pester"),
		"name":              psmUnitStr("Pester"),
		"version":           psmUnitStr("5.5.0"),
		"repository":        psmUnitStr("PSGallery"),
		"allow_prerelease":  psmUnitBool(true),
		"installed_version": psmUnitStr("5.5.0"),
		"description":       psmUnitStr("Pester testing framework"),
		"timeouts":          psmUnitTimeoutsNull(t),
	})
	resp2 := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: schema, Raw: secondPlanRaw.Copy()}}
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{
		Plan:  tfsdk.Plan{Schema: schema, Raw: secondPlanRaw.Copy()},
		State: tfsdk.State{Schema: schema, Raw: legacyStateRaw.Copy()},
	}, resp2)
	if resp2.Diagnostics.HasError() {
		t.Fatalf("fold ModifyPlan diags: %v", resp2.Diagnostics)
	}
	var folded windowsPowershellModuleModel
	if d := resp2.Plan.Get(ctx, &folded); d.HasError() {
		t.Fatalf("fold Get: %v", d)
	}
	if folded.Name.ValueString() != "Pester" {
		t.Errorf("case-only planned name must fold to state spelling Pester, got %q", folded.Name.ValueString())
	}
	if folded.InstalledVersion.IsUnknown() {
		t.Error("case-only name fold must not force an update when the pin is satisfied")
	}
}

// -----------------------------------------------------------------------------
// Create
// -----------------------------------------------------------------------------

func TestPowershellModuleCreate_HappyPath(t *testing.T) {
	fake := &fakePowershellModuleClient{createOut: psmUnitOKState()}
	r := &windowsPowershellModuleResource{pm: fake}
	plan := psmUnitPlan(t, map[string]tftypes.Value{
		"name":             psmUnitStr("pester"),
		"version":          psmUnitStr("5.5.0"),
		"repository":       psmUnitStr("PSGallery"),
		"allow_prerelease": psmUnitBool(true),
	})
	resp := &resource.CreateResponse{State: psmUnitState(t, nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", psmUnitJoinedDiags(resp.Diagnostics))
	}
	if fake.createCalls != 1 {
		t.Fatalf("Create calls = %d, want 1", fake.createCalls)
	}
	in := fake.lastCreateInput
	if in.Name != "pester" || in.Version != "5.5.0" || in.Repository != "PSGallery" || !in.AllowPrerelease {
		t.Errorf("plan input not propagated: %+v", in)
	}
	m := psmUnitModel(t, resp.State)
	if m.ID.ValueString() != "Pester" || m.Name.ValueString() != "pester" {
		t.Errorf("canonical host casing in id, config spelling preserved in name: id=%q name=%q", m.ID.ValueString(), m.Name.ValueString())
	}
	if m.InstalledVersion.ValueString() != "5.5.0" || m.Description.ValueString() != "Pester testing framework" {
		t.Errorf("computed not populated: %+v", m)
	}
	if m.Version.ValueString() != "5.5.0" || !m.AllowPrerelease.ValueBool() {
		t.Errorf("config-echoed attrs not preserved: %+v", m)
	}
}

func TestPowershellModuleCreate_Unpinned(t *testing.T) {
	fake := &fakePowershellModuleClient{createOut: psmUnitOKState()}
	r := &windowsPowershellModuleResource{pm: fake}
	plan := psmUnitPlan(t, map[string]tftypes.Value{
		"name":       psmUnitStr("Pester"),
		"repository": psmUnitStr("PSGallery"),
	})
	resp := &resource.CreateResponse{State: psmUnitState(t, nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", psmUnitJoinedDiags(resp.Diagnostics))
	}
	if fake.lastCreateInput.Version != "" {
		t.Errorf("unpinned input version must be empty, got %q", fake.lastCreateInput.Version)
	}
	m := psmUnitModel(t, resp.State)
	if !m.Version.IsNull() {
		t.Errorf("unpinned state version must stay null, got %v", m.Version)
	}
}

func TestPowershellModuleCreate_ErrorKinds(t *testing.T) {
	for _, kind := range []winclient.PowershellModuleErrorKind{
		winclient.PowershellModuleErrorRepositoryNotFound,
		winclient.PowershellModuleErrorModuleMissing,
		winclient.PowershellModuleErrorVersionNotAvailable,
		winclient.PowershellModuleErrorVersionNotConverged,
		winclient.PowershellModuleErrorPermissionDenied,
		winclient.PowershellModuleErrorInstallFailed,
		winclient.PowershellModuleErrorTimeout,
	} {
		t.Run(string(kind), func(t *testing.T) {
			fake := &fakePowershellModuleClient{
				createErr: winclient.NewPowershellModuleError(kind, "remote failure", nil,
					map[string]string{"name": "Pester"}),
			}
			r := &windowsPowershellModuleResource{pm: fake}
			plan := psmUnitPlan(t, map[string]tftypes.Value{"name": psmUnitStr("Pester")})
			resp := &resource.CreateResponse{State: psmUnitState(t, nil)}
			r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatal("expected error diag")
			}
			if !strings.Contains(psmUnitJoinedDiags(resp.Diagnostics), string(kind)) {
				t.Errorf("expected kind %s in diag:\n%s", kind, psmUnitJoinedDiags(resp.Diagnostics))
			}
		})
	}
}

func TestPowershellModuleCreate_PlainErrorAndBadStates(t *testing.T) {
	// Plain (unstructured) client error -> canonical failed-title diag.
	fake := &fakePowershellModuleClient{createErr: errors.New("socket exploded")}
	r := &windowsPowershellModuleResource{pm: fake}
	plan := psmUnitPlan(t, map[string]tftypes.Value{"name": psmUnitStr("Pester")})
	resp := &resource.CreateResponse{State: psmUnitState(t, nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if !resp.Diagnostics.HasError() || !strings.Contains(psmUnitJoinedDiags(resp.Diagnostics), "Create windows_powershell_module failed") {
		t.Errorf("plain error mapping wrong: %v", resp.Diagnostics)
	}

	// Client returns (nil, nil): no state may be fabricated.
	fake = &fakePowershellModuleClient{createOut: nil}
	r = &windowsPowershellModuleResource{pm: fake}
	resp = &resource.CreateResponse{State: psmUnitState(t, nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("nil client state must error on Create")
	}

	// Client returns an empty-name state: projection must error.
	fake = &fakePowershellModuleClient{createOut: &winclient.PowershellModuleState{InstalledVersion: "1.0"}}
	r = &windowsPowershellModuleResource{pm: fake}
	resp = &resource.CreateResponse{State: psmUnitState(t, nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("empty-name client state must error on Create")
	}
}

func TestPowershellModuleCreate_NilClient(t *testing.T) {
	r := &windowsPowershellModuleResource{}
	plan := psmUnitPlan(t, map[string]tftypes.Value{"name": psmUnitStr("Pester")})
	resp := &resource.CreateResponse{State: psmUnitState(t, nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if !resp.Diagnostics.HasError() || !strings.Contains(psmUnitJoinedDiags(resp.Diagnostics), "not configured") {
		t.Errorf("nil client must error as not configured: %v", resp.Diagnostics)
	}
}

func TestPowershellModuleCreate_BoundedByTimeouts(t *testing.T) {
	for _, tc := range []struct {
		name     string
		timeouts tftypes.Value
		want     time.Duration
	}{
		{"default", psmUnitTimeoutsNull(t), powershellModuleDefaultTimeout},
		{"custom", psmUnitTimeouts(t, "create", "5s"), 5 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePowershellModuleClient{createOut: psmUnitOKState()}
			r := &windowsPowershellModuleResource{pm: fake}
			plan := psmUnitPlan(t, map[string]tftypes.Value{
				"name":     psmUnitStr("Pester"),
				"timeouts": tc.timeouts,
			})
			resp := &resource.CreateResponse{State: psmUnitState(t, nil)}
			r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("diags: %v", psmUnitJoinedDiags(resp.Diagnostics))
			}
			if !fake.deadlineOK {
				t.Fatal("Create ran without a context deadline; timeouts.create is not bound")
			}
			if remaining := time.Until(fake.deadline); remaining <= 0 || remaining > tc.want {
				t.Errorf("Create deadline in %v, want (0, %v]", remaining, tc.want)
			}
		})
	}
}

// -----------------------------------------------------------------------------
// Read
// -----------------------------------------------------------------------------

func TestPowershellModuleRead_HappyPath(t *testing.T) {
	fake := &fakePowershellModuleClient{readOut: &winclient.PowershellModuleState{
		Name:             "Pester",
		Repository:       "OtherRepo", // config-echoed: prior must win
		InstalledVersion: "5.5.0",
		Description:      "fresh desc",
	}}
	r := &windowsPowershellModuleResource{pm: fake}
	prior := psmUnitState(t, map[string]tftypes.Value{
		"id":                psmUnitStr("Pester"),
		"name":              psmUnitStr("Pester"),
		"version":           psmUnitStr("5.5.0"),
		"repository":        psmUnitStr("PSGallery"),
		"allow_prerelease":  psmUnitBool(true),
		"installed_version": psmUnitStr("5.4.0"),
		"description":       psmUnitStr("stale"),
	})
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: psmUnitSchema(t), Raw: prior.Raw.Copy()}}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", psmUnitJoinedDiags(resp.Diagnostics))
	}
	if fake.lastReadName != "Pester" || fake.lastReadVersion != "5.5.0" {
		t.Errorf("Read called with (%q,%q), want pin from state", fake.lastReadName, fake.lastReadVersion)
	}
	if resp.State.Raw.IsNull() {
		t.Fatal("state must not be removed on happy read")
	}
	m := psmUnitModel(t, resp.State)
	if m.Description.ValueString() != "fresh desc" || m.InstalledVersion.ValueString() != "5.5.0" {
		t.Errorf("computed not refreshed: %+v", m)
	}
	if m.Repository.ValueString() != "PSGallery" || m.Version.ValueString() != "5.5.0" || !m.AllowPrerelease.ValueBool() {
		t.Errorf("config-echoed attrs must survive Read: %+v", m)
	}
}

func TestPowershellModuleRead_DriftRemovesResource(t *testing.T) {
	for _, tc := range []struct {
		name string
		out  *winclient.PowershellModuleState
	}{
		{"nil state", nil},
		{"empty name", &winclient.PowershellModuleState{InstalledVersion: "5.5.0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePowershellModuleClient{readOut: tc.out}
			r := &windowsPowershellModuleResource{pm: fake}
			prior := psmUnitState(t, map[string]tftypes.Value{
				"id":   psmUnitStr("Pester"),
				"name": psmUnitStr("Pester"),
			})
			resp := &resource.ReadResponse{State: tfsdk.State{Schema: psmUnitSchema(t), Raw: prior.Raw.Copy()}}
			r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("diags: %v", psmUnitJoinedDiags(resp.Diagnostics))
			}
			if !resp.State.Raw.IsNull() {
				t.Error("absent module must remove the resource from state (drift)")
			}
		})
	}
}

func TestPowershellModuleRead_NameFallsBackToID(t *testing.T) {
	fake := &fakePowershellModuleClient{readOut: psmUnitOKState()}
	r := &windowsPowershellModuleResource{pm: fake}
	prior := psmUnitState(t, map[string]tftypes.Value{
		"id": psmUnitStr("Pester"),
		// name intentionally null (post-import refresh shape).
	})
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: psmUnitSchema(t), Raw: prior.Raw.Copy()}}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", psmUnitJoinedDiags(resp.Diagnostics))
	}
	if fake.lastReadName != "Pester" {
		t.Errorf("Read must fall back to id, got %q", fake.lastReadName)
	}
}

func TestPowershellModuleRead_ErrorsAndNilClient(t *testing.T) {
	fake := &fakePowershellModuleClient{
		readErr: winclient.NewPowershellModuleError(winclient.PowershellModuleErrorModuleMissing, "no engine", nil, nil),
	}
	r := &windowsPowershellModuleResource{pm: fake}
	prior := psmUnitState(t, map[string]tftypes.Value{
		"id":   psmUnitStr("Pester"),
		"name": psmUnitStr("Pester"),
	})
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: psmUnitSchema(t), Raw: prior.Raw.Copy()}}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if !resp.Diagnostics.HasError() || !strings.Contains(psmUnitJoinedDiags(resp.Diagnostics), "module_missing") {
		t.Errorf("expected module_missing diag: %v", resp.Diagnostics)
	}

	r2 := &windowsPowershellModuleResource{}
	resp2 := &resource.ReadResponse{State: tfsdk.State{Schema: psmUnitSchema(t), Raw: prior.Raw.Copy()}}
	r2.Read(context.Background(), resource.ReadRequest{State: prior}, resp2)
	if !resp2.Diagnostics.HasError() || !strings.Contains(psmUnitJoinedDiags(resp2.Diagnostics), "not configured") {
		t.Errorf("nil client must error as not configured: %v", resp2.Diagnostics)
	}
}

func TestPowershellModuleRead_BoundedByTimeouts(t *testing.T) {
	for _, tc := range []struct {
		name     string
		timeouts tftypes.Value
		want     time.Duration
	}{
		{"default", psmUnitTimeoutsNull(t), powershellModuleDefaultTimeout},
		{"custom", psmUnitTimeouts(t, "read", "5s"), 5 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePowershellModuleClient{readOut: psmUnitOKState()}
			r := &windowsPowershellModuleResource{pm: fake}
			prior := psmUnitState(t, map[string]tftypes.Value{
				"id":       psmUnitStr("Pester"),
				"name":     psmUnitStr("Pester"),
				"timeouts": tc.timeouts,
			})
			resp := &resource.ReadResponse{State: tfsdk.State{Schema: psmUnitSchema(t), Raw: prior.Raw.Copy()}}
			r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("diags: %v", psmUnitJoinedDiags(resp.Diagnostics))
			}
			if !fake.deadlineOK {
				t.Fatal("Read ran without a context deadline; timeouts.read is not bound")
			}
			if remaining := time.Until(fake.deadline); remaining <= 0 || remaining > tc.want {
				t.Errorf("Read deadline in %v, want (0, %v]", remaining, tc.want)
			}
		})
	}
}

// -----------------------------------------------------------------------------
// Update
// -----------------------------------------------------------------------------

func TestPowershellModuleUpdate_HappyPathInPlace(t *testing.T) {
	fake := &fakePowershellModuleClient{updateOut: &winclient.PowershellModuleState{
		Name:             "Pester",
		Repository:       "PSGallery",
		InstalledVersion: "5.6.0",
		Description:      "desc",
	}}
	r := &windowsPowershellModuleResource{pm: fake}
	plan := psmUnitPlan(t, map[string]tftypes.Value{
		"name":              psmUnitStr("Pester"),
		"version":           psmUnitStr("5.6.0"),
		"repository":        psmUnitStr("PSGallery"),
		"allow_prerelease":  psmUnitBool(false),
		"installed_version": psmUnitUnknownStr(),
	})
	prior := psmUnitState(t, map[string]tftypes.Value{
		"id":                psmUnitStr("Pester"),
		"name":              psmUnitStr("Pester"),
		"version":           psmUnitStr("5.5.0"),
		"repository":        psmUnitStr("PSGallery"),
		"installed_version": psmUnitStr("5.5.0"),
	})
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: psmUnitSchema(t), Raw: prior.Raw.Copy()}}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", psmUnitJoinedDiags(resp.Diagnostics))
	}
	if fake.updateCalls != 1 {
		t.Fatalf("Update calls = %d, want 1", fake.updateCalls)
	}
	in := fake.lastUpdateInput
	if in.Name != "Pester" || in.Version != "5.6.0" || in.Repository != "PSGallery" {
		t.Errorf("update input not propagated: %+v", in)
	}
	m := psmUnitModel(t, resp.State)
	if m.InstalledVersion.ValueString() != "5.6.0" || m.Version.ValueString() != "5.6.0" || m.ID.ValueString() != "Pester" {
		t.Errorf("state after in-place update wrong: %+v", m)
	}
}

func TestPowershellModuleUpdate_ClearingPin(t *testing.T) {
	fake := &fakePowershellModuleClient{updateOut: psmUnitOKState()}
	r := &windowsPowershellModuleResource{pm: fake}
	plan := psmUnitPlan(t, map[string]tftypes.Value{
		"name":       psmUnitStr("Pester"),
		"repository": psmUnitStr("PSGallery"),
		// version null: pin cleared -> unpinned update.
	})
	prior := psmUnitState(t, map[string]tftypes.Value{
		"id":      psmUnitStr("Pester"),
		"name":    psmUnitStr("Pester"),
		"version": psmUnitStr("5.5.0"),
	})
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: psmUnitSchema(t), Raw: prior.Raw.Copy()}}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", psmUnitJoinedDiags(resp.Diagnostics))
	}
	if fake.lastUpdateInput.Version != "" {
		t.Errorf("cleared pin must reach the client as empty, got %q", fake.lastUpdateInput.Version)
	}
	m := psmUnitModel(t, resp.State)
	if !m.Version.IsNull() {
		t.Errorf("cleared pin must stay null in state, got %v", m.Version)
	}
}

func TestPowershellModuleUpdate_NameFallsBackToPrior(t *testing.T) {
	fake := &fakePowershellModuleClient{updateOut: psmUnitOKState()}
	r := &windowsPowershellModuleResource{pm: fake}
	plan := psmUnitPlan(t, nil) // name null in plan
	prior := psmUnitState(t, map[string]tftypes.Value{
		"id":   psmUnitStr("Pester"),
		"name": psmUnitStr("Pester"),
	})
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: psmUnitSchema(t), Raw: prior.Raw.Copy()}}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", psmUnitJoinedDiags(resp.Diagnostics))
	}
	if fake.lastUpdateInput.Name != "Pester" {
		t.Errorf("Update must fall back to the prior name, got %q", fake.lastUpdateInput.Name)
	}
}

func TestPowershellModuleUpdate_ErrorsAndNilClient(t *testing.T) {
	prior := psmUnitState(t, map[string]tftypes.Value{
		"id":   psmUnitStr("Pester"),
		"name": psmUnitStr("Pester"),
	})
	plan := psmUnitPlan(t, map[string]tftypes.Value{
		"name":    psmUnitStr("Pester"),
		"version": psmUnitStr("9.9.9"),
	})

	fake := &fakePowershellModuleClient{
		updateErr: winclient.NewPowershellModuleError(winclient.PowershellModuleErrorVersionNotConverged, "pin unmet", nil, nil),
	}
	r := &windowsPowershellModuleResource{pm: fake}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: psmUnitSchema(t), Raw: prior.Raw.Copy()}}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if !resp.Diagnostics.HasError() || !strings.Contains(psmUnitJoinedDiags(resp.Diagnostics), "version_not_converged") {
		t.Errorf("expected version_not_converged diag: %v", resp.Diagnostics)
	}

	r2 := &windowsPowershellModuleResource{}
	resp2 := &resource.UpdateResponse{State: tfsdk.State{Schema: psmUnitSchema(t), Raw: prior.Raw.Copy()}}
	r2.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp2)
	if !resp2.Diagnostics.HasError() || !strings.Contains(psmUnitJoinedDiags(resp2.Diagnostics), "not configured") {
		t.Errorf("nil client must error as not configured: %v", resp2.Diagnostics)
	}
}

// -----------------------------------------------------------------------------
// Delete
// -----------------------------------------------------------------------------

func TestPowershellModuleDelete_HappyPath(t *testing.T) {
	fake := &fakePowershellModuleClient{}
	r := &windowsPowershellModuleResource{pm: fake}
	prior := psmUnitState(t, map[string]tftypes.Value{
		"id":         psmUnitStr("Pester"),
		"name":       psmUnitStr("Pester"),
		"version":    psmUnitStr("5.5.0"),
		"repository": psmUnitStr("PSGallery"),
	})
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", psmUnitJoinedDiags(resp.Diagnostics))
	}
	if fake.deleteCalls != 1 {
		t.Fatalf("Delete calls = %d, want 1", fake.deleteCalls)
	}
	in := fake.lastDeleteInput
	if in.Name != "Pester" || in.Version != "5.5.0" || in.Repository != "PSGallery" {
		t.Errorf("delete input not propagated: %+v", in)
	}
}

func TestPowershellModuleDelete_NameFallsBackToID(t *testing.T) {
	fake := &fakePowershellModuleClient{}
	r := &windowsPowershellModuleResource{pm: fake}
	prior := psmUnitState(t, map[string]tftypes.Value{
		"id": psmUnitStr("Pester"),
		// name null.
	})
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", psmUnitJoinedDiags(resp.Diagnostics))
	}
	if fake.lastDeleteInput.Name != "Pester" {
		t.Errorf("Delete must fall back to id, got %q", fake.lastDeleteInput.Name)
	}
}

func TestPowershellModuleDelete_NotFoundSwallowed(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"structured", winclient.NewPowershellModuleError(winclient.PowershellModuleErrorNotFound, "gone", nil, nil)},
		{"sentinel", winclient.ErrPowershellModuleNotFound},
		{"wrapped sentinel", fmt.Errorf("delete: %w", winclient.ErrPowershellModuleNotFound)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakePowershellModuleClient{deleteErr: tc.err}
			r := &windowsPowershellModuleResource{pm: fake}
			prior := psmUnitState(t, map[string]tftypes.Value{
				"id":   psmUnitStr("Pester"),
				"name": psmUnitStr("Pester"),
			})
			resp := &resource.DeleteResponse{}
			r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Delete not_found must be swallowed (idempotent), got %v", resp.Diagnostics)
			}
		})
	}
}

func TestPowershellModuleDelete_ErrorsAndNilClient(t *testing.T) {
	prior := psmUnitState(t, map[string]tftypes.Value{
		"id":   psmUnitStr("Pester"),
		"name": psmUnitStr("Pester"),
	})

	fake := &fakePowershellModuleClient{
		deleteErr: winclient.NewPowershellModuleError(winclient.PowershellModuleErrorRemoveFailed, "cannot remove", nil, nil),
	}
	r := &windowsPowershellModuleResource{pm: fake}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
	if !resp.Diagnostics.HasError() || !strings.Contains(psmUnitJoinedDiags(resp.Diagnostics), "remove_failed") {
		t.Errorf("expected remove_failed diag: %v", resp.Diagnostics)
	}

	fake2 := &fakePowershellModuleClient{deleteErr: errors.New("plain")}
	r2 := &windowsPowershellModuleResource{pm: fake2}
	resp2 := &resource.DeleteResponse{}
	r2.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp2)
	if !resp2.Diagnostics.HasError() || !strings.Contains(psmUnitJoinedDiags(resp2.Diagnostics), "Delete windows_powershell_module failed") {
		t.Errorf("plain delete error must surface as unexpected: %v", resp2.Diagnostics)
	}

	r3 := &windowsPowershellModuleResource{}
	resp3 := &resource.DeleteResponse{}
	r3.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp3)
	if !resp3.Diagnostics.HasError() || !strings.Contains(psmUnitJoinedDiags(resp3.Diagnostics), "not configured") {
		t.Errorf("nil client must error as not configured: %v", resp3.Diagnostics)
	}
}

// -----------------------------------------------------------------------------
// ImportState
// -----------------------------------------------------------------------------

func psmUnitImportResponse(t *testing.T) *resource.ImportStateResponse {
	t.Helper()
	return &resource.ImportStateResponse{
		State: tfsdk.State{Schema: psmUnitSchema(t), Raw: psmUnitObj(t, nil)},
	}
}

func TestPowershellModuleImportState_Valid(t *testing.T) {
	r := &windowsPowershellModuleResource{}
	resp := psmUnitImportResponse(t)
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "Pester"}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("valid import must not error: %v", resp.Diagnostics)
	}
	ctx := context.Background()
	var id, name, installed, version types.String
	resp.Diagnostics.Append(resp.State.GetAttribute(ctx, path.Root("id"), &id)...)
	resp.Diagnostics.Append(resp.State.GetAttribute(ctx, path.Root("name"), &name)...)
	resp.Diagnostics.Append(resp.State.GetAttribute(ctx, path.Root("installed_version"), &installed)...)
	resp.Diagnostics.Append(resp.State.GetAttribute(ctx, path.Root("version"), &version)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("GetAttribute: %v", resp.Diagnostics)
	}
	if id.ValueString() != "Pester" || name.ValueString() != "Pester" {
		t.Errorf("import must seed id+name, got id=%q name=%q", id.ValueString(), name.ValueString())
	}
	if !installed.IsNull() || !version.IsNull() {
		t.Errorf("computed/pin attrs must stay null until Read, got installed=%q version=%q", installed.ValueString(), version.ValueString())
	}
}

func TestPowershellModuleImportState_PaddedIDTrimmed(t *testing.T) {
	r := &windowsPowershellModuleResource{}
	resp := psmUnitImportResponse(t)
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "  Pester  "}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("padded import ID must be trimmed, got %v", resp.Diagnostics)
	}
	var id types.String
	resp.Diagnostics.Append(resp.State.GetAttribute(context.Background(), path.Root("id"), &id)...)
	if id.ValueString() != "Pester" {
		t.Errorf("id = %q, want canonical trimmed Pester", id.ValueString())
	}
}

func TestPowershellModuleImportState_InvalidIDs(t *testing.T) {
	r := &windowsPowershellModuleResource{}
	for _, tc := range []struct {
		id      string
		summary string
	}{
		{"", "Invalid import ID"},
		{"   ", "Invalid import ID"},
		{"PSGallery/Pester", "Invalid import ID format"},
		{"Pester:5.5.0", "Invalid import ID format"},
		{"Pester 5.5.0", "Invalid import ID format"},
		{"*", "Invalid import ID format"},
		{"-Pester", "Invalid import ID format"},
		{".Pester", "Invalid import ID format"},
		{"Pester;evil", "Invalid import ID format"},
		{"Pester$(evil)", "Invalid import ID format"},
		{strings.Repeat("a", 257), "Invalid import ID format"},
	} {
		t.Run(fmt.Sprintf("id=%q", tc.id), func(t *testing.T) {
			resp := psmUnitImportResponse(t)
			r.ImportState(context.Background(), resource.ImportStateRequest{ID: tc.id}, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatalf("import ID %q must be rejected", tc.id)
			}
			found := false
			for _, d := range resp.Diagnostics.Errors() {
				if strings.Contains(d.Summary(), tc.summary) {
					found = true
				}
			}
			if !found {
				t.Errorf("expected summary containing %q, got %v", tc.summary, resp.Diagnostics)
			}
		})
	}
}
