// Package provider — unit tests for windows_capability.
//
// These tests exercise schema, ConfigValidators, CRUD handlers, ImportState
// and helpers without SSH. A fakeCapabilityClient is injected into
// windowsCapabilityResource.client.
//
// Edge cases covered:
//
//	Metadata / Schema          — attributes, ForceNew on name, computed-only attrs
//	Name regex                 — exact names only, no wildcards/whitespace
//	Configure                  — nil (no-op) / wrong type (error) / valid
//	ConfigValidators           — limit_access requires source; unknowns defer
//	capabilityInputFromModel   — defaults + passthrough
//	modelFromCapability        — canonical id, config name spelling kept,
//	                             prior source/limit_access preserved, bad state
//	addCapabilityDiag          — structured / plain errors
//	addCapabilityRestartWarning — reboot warning only when pending
//	Create                     — happy, restart warning, Staged+restart
//	                             accepted (#622 C2), typed errors, nil client
//	ModifyPlan (#622)          — capabilityNeedsConvergence matrix: prior
//	                             non-Installed + restart_pending=false forces
//	                             a non-empty update plan (status unknown);
//	                             restart_pending=true / Installed / null or
//	                             unknown status force nothing; composes with
//	                             the case-only name fold; convergence also
//	                             composes with a genuine rename and with real
//	                             source/limit_access changes (planned values
//	                             preserved verbatim, fold ineligible);
//	                             imported Staged state forces via the same
//	                             path; destroy (null plan) is a no-op
//	Read                       — happy, drift (nil + NotPresent), transitional
//	                             states kept, unknown state, timeouts deadline
//	Update                     — happy in-place, name fallback, error, warning,
//	                             Staged+restart accepted (#622 C2)
//	Delete                     — happy, restart warning, not_found swallowed,
//	                             still-installed guard (both flag/state halves),
//	                             other errors, ID fallback, nil client
//	ImportState                — id + name only
package provider

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

const capTestName = "OpenSSH.Server~~~~0.0.1.0"

// -----------------------------------------------------------------------------
// Fake CapabilityClient
// -----------------------------------------------------------------------------

type fakeCapabilityClient struct {
	createOut *winclient.CapabilityState
	createErr error
	readOut   *winclient.CapabilityState
	readErr   error
	updateOut *winclient.CapabilityState
	updateErr error
	deleteOut *winclient.CapabilityState
	deleteErr error

	lastCreateInput winclient.CapabilityInput
	lastUpdateInput winclient.CapabilityInput
	lastRead        string
	lastDelete      string
	createCalls     int
	updateCalls     int
	deleteCalls     int
}

func (f *fakeCapabilityClient) Create(_ context.Context, in winclient.CapabilityInput) (*winclient.CapabilityState, error) {
	f.lastCreateInput = in
	f.createCalls++
	return f.createOut, f.createErr
}

func (f *fakeCapabilityClient) Read(_ context.Context, name string) (*winclient.CapabilityState, error) {
	f.lastRead = name
	return f.readOut, f.readErr
}

func (f *fakeCapabilityClient) Update(_ context.Context, in winclient.CapabilityInput) (*winclient.CapabilityState, error) {
	f.lastUpdateInput = in
	f.updateCalls++
	return f.updateOut, f.updateErr
}

func (f *fakeCapabilityClient) Delete(_ context.Context, name string) (*winclient.CapabilityState, error) {
	f.lastDelete = name
	f.deleteCalls++
	return f.deleteOut, f.deleteErr
}

func okCapabilityState() *winclient.CapabilityState {
	return &winclient.CapabilityState{
		Name:           capTestName,
		DisplayName:    "OpenSSH Server",
		Installed:      true,
		InstallState:   winclient.CapabilityInstallStateInstalled,
		RestartPending: false,
	}
}

// -----------------------------------------------------------------------------
// Schema-shaped helpers (built from the live schema type)
// -----------------------------------------------------------------------------

func capabilityTestSchema(t *testing.T) rschema.Schema {
	t.Helper()
	r := &windowsCapabilityResource{}
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Schema diags: %v", resp.Diagnostics)
	}
	return resp.Schema
}

func capabilityObjType(t *testing.T) tftypes.Object {
	t.Helper()
	s := capabilityTestSchema(t)
	typ := s.Type().TerraformType(context.Background())
	objTyp, ok := typ.(tftypes.Object)
	if !ok {
		t.Fatalf("schema terraform type = %T, want tftypes.Object", typ)
	}
	return objTyp
}

// capabilityObj builds a full-schema tftypes object: every attribute null
// unless overridden.
func capabilityObj(t *testing.T, overrides map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	objTyp := capabilityObjType(t)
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

func capabilityState(t *testing.T, overrides map[string]tftypes.Value) tfsdk.State {
	t.Helper()
	return tfsdk.State{Schema: capabilityTestSchema(t), Raw: capabilityObj(t, overrides)}
}

func capabilityPlan(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Plan {
	t.Helper()
	return tfsdk.Plan{Schema: capabilityTestSchema(t), Raw: capabilityObj(t, overrides)}
}

func capabilityConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	return tfsdk.Config{Schema: capabilityTestSchema(t), Raw: capabilityObj(t, overrides)}
}

func capStrVal(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
func capBoolVal(b bool) tftypes.Value  { return tftypes.NewValue(tftypes.Bool, b) }

func capDiagStrings(d diag.Diagnostics) []string {
	out := make([]string, 0, len(d))
	for _, x := range d {
		out = append(out, x.Summary()+": "+x.Detail())
	}
	return out
}

func capJoinedDiags(d diag.Diagnostics) string {
	return strings.Join(capDiagStrings(d), "\n")
}

// capabilityTimeoutsVal builds a timeouts {} value with only read set.
func capabilityTimeoutsVal(t *testing.T, read string) tftypes.Value {
	t.Helper()
	objTyp := capabilityObjType(t)
	toTyp, ok := objTyp.AttributeTypes["timeouts"].(tftypes.Object)
	if !ok {
		t.Fatalf("timeouts type = %T, want tftypes.Object", objTyp.AttributeTypes["timeouts"])
	}
	vals := make(map[string]tftypes.Value, len(toTyp.AttributeTypes))
	for name, typ := range toTyp.AttributeTypes {
		vals[name] = tftypes.NewValue(typ, nil)
	}
	if _, ok := vals["read"]; !ok {
		t.Fatalf("timeouts attributes = %v, want a read key", vals)
	}
	vals["read"] = tftypes.NewValue(tftypes.String, read)
	return tftypes.NewValue(toTyp, vals)
}

func capabilityModelFromState(t *testing.T, st tfsdk.State) windowsCapabilityModel {
	t.Helper()
	var m windowsCapabilityModel
	if d := st.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v capDiagStrings=%v", d, capDiagStrings(d))
	}
	return m
}

// -----------------------------------------------------------------------------
// Metadata + Schema
// -----------------------------------------------------------------------------

func TestCapabilityMetadata(t *testing.T) {
	r := &windowsCapabilityResource{}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), resource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_capability" {
		t.Errorf("TypeName = %q, want windows_capability", resp.TypeName)
	}
}

func TestCapabilitySchema_HasRequiredAttributes(t *testing.T) {
	s := capabilityTestSchema(t)
	for _, k := range []string{
		"id", "name", "source", "limit_access", "display_name",
		"installed", "install_state", "restart_pending", "timeouts",
	} {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
}

func TestCapabilitySchema_ResourceLevelCall(t *testing.T) {
	r := &windowsCapabilityResource{}
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	if len(resp.Schema.Attributes) == 0 {
		t.Error("Schema() produced empty schema")
	}
}

// name is the only ForceNew attribute: changing it replaces the capability.
func TestCapabilitySchema_ForceNewName(t *testing.T) {
	s := capabilityTestSchema(t)
	matchesReplace := func(desc string) bool {
		l := strings.ToLower(desc)
		return strings.Contains(l, "replace") || strings.Contains(l, "recreate") ||
			strings.Contains(l, "forcenew") || strings.Contains(l, "force")
	}
	nameAttr, ok := s.Attributes["name"].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("name attr type = %T", s.Attributes["name"])
	}
	found := false
	for _, m := range nameAttr.PlanModifiers {
		if matchesReplace(m.Description(context.Background())) ||
			matchesReplace(m.MarkdownDescription(context.Background())) {
			found = true
		}
	}
	if !found {
		t.Error("name must have RequiresReplace plan modifier")
	}
}

func TestCapabilitySchema_ComputedAndOptional(t *testing.T) {
	s := capabilityTestSchema(t)

	idAttr, ok := s.Attributes["id"].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("id attr type = %T", s.Attributes["id"])
	}
	if !idAttr.Computed || idAttr.Required || idAttr.Optional {
		t.Error("id must be computed only")
	}

	nameAttr, ok := s.Attributes["name"].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("name attr type = %T", s.Attributes["name"])
	}
	if !nameAttr.Required || nameAttr.Computed || nameAttr.Optional {
		t.Error("name must be required only")
	}

	srcAttr, ok := s.Attributes["source"].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("source attr type = %T", s.Attributes["source"])
	}
	if !srcAttr.Optional || srcAttr.Computed || srcAttr.Required {
		t.Error("source must be optional only")
	}

	limitAttr, ok := s.Attributes["limit_access"].(rschema.BoolAttribute)
	if !ok {
		t.Fatalf("limit_access attr type = %T", s.Attributes["limit_access"])
	}
	if !limitAttr.Optional || !limitAttr.Computed {
		t.Error("limit_access must be Optional+Computed")
	}

	for _, k := range []string{"display_name", "install_state"} {
		attr, ok := s.Attributes[k].(rschema.StringAttribute)
		if !ok {
			t.Fatalf("%s attr type = %T", k, s.Attributes[k])
		}
		if !attr.Computed || attr.Optional || attr.Required {
			t.Errorf("%s must be computed only", k)
		}
		// install_state is pure-Computed with no validators: a bad host
		// spelling must surface at Read time, never plan time.
		if k == "install_state" && len(attr.Validators) != 0 {
			t.Error("install_state must have no schema validators")
		}
	}
	for _, k := range []string{"installed", "restart_pending"} {
		attr, ok := s.Attributes[k].(rschema.BoolAttribute)
		if !ok {
			t.Fatalf("%s attr type = %T", k, s.Attributes[k])
		}
		if !attr.Computed || attr.Optional || attr.Required {
			t.Errorf("%s must be computed only", k)
		}
	}
}

func TestCapabilityNameRegex(t *testing.T) {
	ok := []string{
		"OpenSSH.Server~~~~0.0.1.0",
		"Rsat.Dns.Tools~~~~0.0.1.0",
		"Language.Basic~~~fr-FR~0.0.1.0",
		"a",
		"A1",
		"Some-Capability_2~x",
		strings.Repeat("a", 512),
	}
	for _, s := range ok {
		if !capabilityNameRegex.MatchString(s) {
			t.Errorf("expected %q to match", s)
		}
	}
	ko := []string{
		"",
		"-Web",
		".dot",
		"~tilde",
		"with space",
		"with/slash",
		"wild*card",
		"with$dollar",
		strings.Repeat("a", 513),
	}
	for _, s := range ko {
		if capabilityNameRegex.MatchString(s) {
			t.Errorf("expected %q NOT to match", s)
		}
	}
}

// -----------------------------------------------------------------------------
// Configure
// -----------------------------------------------------------------------------

func TestCapabilityConfigure_NilProviderData(t *testing.T) {
	r := &windowsCapabilityResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData should be a no-op, got %v", resp.Diagnostics)
	}
	if r.client != nil {
		t.Error("nil ProviderData must leave client unset")
	}
}

func TestCapabilityConfigure_WrongType(t *testing.T) {
	r := &windowsCapabilityResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: "not-a-client"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("wrong-type ProviderData should error")
	}
}

func TestCapabilityConfigure_Valid(t *testing.T) {
	c, err := winclient.New(winclient.Config{Host: "h", Username: "u", Password: "p", InsecureIgnoreHostKey: winclient.BoolPtr(true)})
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	r := &windowsCapabilityResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: c}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if r.client == nil {
		t.Error("Configure must populate client")
	}
}

func TestNewWindowsCapabilityResource_NotNil(t *testing.T) {
	if NewWindowsCapabilityResource() == nil {
		t.Fatal("constructor must not return nil")
	}
}

// -----------------------------------------------------------------------------
// ConfigValidators: limit_access requires source
// -----------------------------------------------------------------------------

func TestCapabilityConfigValidator(t *testing.T) {
	v := capabilityConfigValidator{}
	run := func(overrides map[string]tftypes.Value) diag.Diagnostics {
		resp := &resource.ValidateConfigResponse{}
		v.ValidateResource(context.Background(), resource.ValidateConfigRequest{
			Config: capabilityConfig(t, overrides),
		}, resp)
		return resp.Diagnostics
	}

	// limit_access omitted (null) + no source: fine.
	if d := run(nil); d.HasError() {
		t.Errorf("empty config must pass, got %v", capDiagStrings(d))
	}
	// limit_access=false + no source: fine.
	if d := run(map[string]tftypes.Value{"limit_access": capBoolVal(false)}); d.HasError() {
		t.Errorf("limit_access=false without source must pass, got %v", capDiagStrings(d))
	}
	// limit_access=true + source set: fine.
	if d := run(map[string]tftypes.Value{
		"limit_access": capBoolVal(true),
		"source":       capStrVal(`C:\FoD`),
	}); d.HasError() {
		t.Errorf("limit_access=true with source must pass, got %v", capDiagStrings(d))
	}
}

func TestCapabilityConfigValidator_LimitAccessWithoutSource(t *testing.T) {
	v := capabilityConfigValidator{}
	for _, tc := range []struct {
		name      string
		overrides map[string]tftypes.Value
	}{
		{"null source", map[string]tftypes.Value{"limit_access": capBoolVal(true)}},
		{"empty source", map[string]tftypes.Value{
			"limit_access": capBoolVal(true),
			"source":       capStrVal(""),
		}},
		{"whitespace source", map[string]tftypes.Value{
			"limit_access": capBoolVal(true),
			"source":       capStrVal("   "),
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := &resource.ValidateConfigResponse{}
			v.ValidateResource(context.Background(), resource.ValidateConfigRequest{
				Config: capabilityConfig(t, tc.overrides),
			}, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatal("limit_access=true without source must fail plan-time validation")
			}
			joined := capJoinedDiags(resp.Diagnostics)
			if !strings.Contains(joined, "limit_access requires source") {
				t.Errorf("diagnostic should name the rule, got:\n%s", joined)
			}
		})
	}
}

func TestCapabilityConfigValidator_UnknownsDefer(t *testing.T) {
	v := capabilityConfigValidator{}
	for _, tc := range []struct {
		name      string
		overrides map[string]tftypes.Value
	}{
		{"unknown limit_access", map[string]tftypes.Value{
			"limit_access": tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
		}},
		{"unknown source", map[string]tftypes.Value{
			"limit_access": capBoolVal(true),
			"source":       tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := &resource.ValidateConfigResponse{}
			v.ValidateResource(context.Background(), resource.ValidateConfigRequest{
				Config: capabilityConfig(t, tc.overrides),
			}, resp)
			if resp.Diagnostics.HasError() {
				t.Errorf("unknown values must defer validation, got %v", capDiagStrings(resp.Diagnostics))
			}
		})
	}
}

func TestCapabilityResource_ConfigValidators(t *testing.T) {
	r := &windowsCapabilityResource{}
	got := r.ConfigValidators(context.Background())
	if len(got) != 1 {
		t.Fatalf("ConfigValidators = %d validators, want 1", len(got))
	}
	if got[0].Description(context.Background()) == "" {
		t.Error("validator description must not be empty")
	}
	if md := got[0].MarkdownDescription(context.Background()); md != got[0].Description(context.Background()) {
		t.Errorf("MarkdownDescription = %q, want it to mirror Description", md)
	}
	// path import guard (attribute path used by the validator).
	if p := path.Root("limit_access"); p.String() == "" {
		t.Error("path.Root(limit_access) must be usable")
	}
}

// -----------------------------------------------------------------------------
// capabilityInputFromModel
// -----------------------------------------------------------------------------

func TestCapabilityInputFromModel_Defaults(t *testing.T) {
	m := windowsCapabilityModel{
		Name:        types.StringValue(capTestName),
		Source:      types.StringNull(),
		LimitAccess: types.BoolNull(),
	}
	in := capabilityInputFromModel(m)
	if in.Name != capTestName || in.Source != "" || in.LimitAccess {
		t.Errorf("nulls must degrade to zero values: %+v", in)
	}

	m.Source = types.StringUnknown()
	m.LimitAccess = types.BoolUnknown()
	in = capabilityInputFromModel(m)
	if in.Source != "" || in.LimitAccess {
		t.Errorf("unknowns must defer to zero values: %+v", in)
	}
}

func TestCapabilityInputFromModel_Passthrough(t *testing.T) {
	m := windowsCapabilityModel{
		Name:        types.StringValue(capTestName),
		Source:      types.StringValue(`\\srv\share\fod`),
		LimitAccess: types.BoolValue(true),
	}
	in := capabilityInputFromModel(m)
	if in.Source != `\\srv\share\fod` || !in.LimitAccess {
		t.Errorf("configured values not forwarded: %+v", in)
	}
}

// -----------------------------------------------------------------------------
// modelFromCapability
// -----------------------------------------------------------------------------

func TestModelFromCapability_AllFields(t *testing.T) {
	st := okCapabilityState()
	// Payload disagrees on Installed: projection derives it from state.
	st.Installed = false
	prior := windowsCapabilityModel{
		Name:        types.StringValue("openssh.server~~~~0.0.1.0"),
		Source:      types.StringValue(`C:\FoD`),
		LimitAccess: types.BoolValue(true),
	}
	got, md := modelFromCapability(st, prior)
	if md.HasError() {
		t.Fatalf("modelFromCapability diags: %v", md)
	}
	// #549: canonical host casing wins for id only; name preserves the
	// prior (lowercase) config spelling.
	if got.ID.ValueString() != capTestName {
		t.Errorf("id must carry canonical host casing: %+v", got)
	}
	if got.Name.ValueString() != "openssh.server~~~~0.0.1.0" {
		t.Errorf("name must preserve prior spelling: %+v", got)
	}
	if !got.Installed.ValueBool() || got.InstallState.ValueString() != "Installed" {
		t.Errorf("installed/install_state mismatch: %+v", got)
	}
	if got.DisplayName.ValueString() != "OpenSSH Server" {
		t.Errorf("display_name = %q", got.DisplayName.ValueString())
	}
	if got.Source.ValueString() != `C:\FoD` || !got.LimitAccess.ValueBool() {
		t.Errorf("configured source/limit_access must be preserved: %+v", got)
	}
	if got.RestartPending.ValueBool() {
		t.Error("restart_pending must be false")
	}
}

// Name casing (#549): canonical host casing lives only in id; name
// preserves the prior (config/state) spelling when it matches the host name
// case-insensitively, so a lowercase config never triggers RequiresReplace
// on the next plan. A missing/different prior spelling falls back to the
// canonical host spelling. The empty-host-name guard still runs first
// (see TestModelFromCapability_EmptyHostNameErrors).
func TestModelFromCapability_NameCasingPreserved(t *testing.T) {
	for _, tc := range []struct {
		name      string
		priorName types.String
		wantName  string
	}{
		{"lowercase prior preserved", types.StringValue("openssh.server~~~~0.0.1.0"), "openssh.server~~~~0.0.1.0"},
		{"uppercase prior preserved", types.StringValue("OPENSSH.SERVER~~~~0.0.1.0"), "OPENSSH.SERVER~~~~0.0.1.0"},
		{"canonical prior preserved", types.StringValue(capTestName), capTestName},
		{"null prior falls back to host", types.StringNull(), capTestName},
		{"unknown prior falls back to host", types.StringUnknown(), capTestName},
		{"empty prior falls back to host", types.StringValue(""), capTestName},
		{"different prior falls back to host", types.StringValue("Rsat.Dns.Tools~~~~0.0.1.0"), capTestName},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prior := windowsCapabilityModel{Name: tc.priorName}
			got, md := modelFromCapability(okCapabilityState(), prior)
			if md.HasError() {
				t.Fatalf("diags: %v", md)
			}
			if got.Name.ValueString() != tc.wantName {
				t.Errorf("name = %q, want %q", got.Name.ValueString(), tc.wantName)
			}
			if got.ID.ValueString() != capTestName {
				t.Errorf("id must carry canonical host casing, got %q", got.ID.ValueString())
			}
		})
	}
}

// ModifyPlan (#549): a case-only planned name folds back to the state
// spelling (no replacement) — a FULL fold that also restores the
// pure-Computed attributes core blanks to (known after apply) on the
// RequiresReplace trigger (windows_hostname attempt-2 residual; live CI
// regression: name-only fold left a non-empty update plan). The fold fires
// ONLY when no other configured attribute changes (unknown counts as
// changing); otherwise, and for a genuinely different name, the plan flows
// through untouched so RequiresReplace/Update persist the config spelling.
// Null plan/state (create/destroy) is a no-op.
func TestCapabilityModifyPlan_CaseOnlyName(t *testing.T) {
	schemaDef := capabilityTestSchema(t)
	ctx := context.Background()
	r := &windowsCapabilityResource{}

	run := func(planRaw, stateRaw tftypes.Value) windowsCapabilityModel {
		resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: schemaDef, Raw: planRaw.Copy()}}
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{
			Plan:  tfsdk.Plan{Schema: schemaDef, Raw: planRaw.Copy()},
			State: tfsdk.State{Schema: schemaDef, Raw: stateRaw.Copy()},
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("ModifyPlan diags: %v", capDiagStrings(resp.Diagnostics))
		}
		if planRaw.IsNull() {
			return windowsCapabilityModel{} // null plan: nothing to decode
		}
		var m windowsCapabilityModel
		if d := resp.Plan.Get(ctx, &m); d.HasError() {
			t.Fatalf("plan Get: %v", d)
		}
		return m
	}
	nameObj := func(name string) tftypes.Value {
		return capabilityObj(t, map[string]tftypes.Value{
			"id":           capStrVal(capTestName),
			"name":         capStrVal(name),
			"limit_access": capBoolVal(false), // realistic schema default
		})
	}

	// Case-only difference folds to the state spelling.
	if got := run(nameObj("openssh.server~~~~0.0.1.0"), nameObj(capTestName)); got.Name.ValueString() != capTestName {
		t.Errorf("case-only planned name must fold to state spelling, got %q", got.Name.ValueString())
	}

	// Full-fold regression (live CI): core blanks the pure-Computed attrs
	// to unknown on the RequiresReplace trigger; the fold must restore them
	// from state so the folded plan equals prior state (empty plan).
	unkStr := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	unkBool := tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue)
	fullObj := func(name string, computedUnknown bool, extra map[string]tftypes.Value) tftypes.Value {
		vals := map[string]tftypes.Value{
			"id":              capStrVal(capTestName),
			"name":            capStrVal(name),
			"limit_access":    capBoolVal(false), // realistic schema default
			"display_name":    capStrVal("OpenSSH Server"),
			"installed":       capBoolVal(true),
			"install_state":   capStrVal("Installed"),
			"restart_pending": capBoolVal(false),
		}
		if computedUnknown {
			vals["display_name"] = unkStr
			vals["installed"] = unkBool
			vals["install_state"] = unkStr
			vals["restart_pending"] = unkBool
		}
		for k, v := range extra {
			vals[k] = v
		}
		return capabilityObj(t, vals)
	}
	got := run(fullObj("openssh.server~~~~0.0.1.0", true, nil), fullObj(capTestName, false, nil))
	if got.Name.ValueString() != capTestName {
		t.Errorf("full fold: name = %q, want state spelling %s", got.Name.ValueString(), capTestName)
	}
	if got.DisplayName.IsUnknown() || got.DisplayName.ValueString() != "OpenSSH Server" ||
		got.Installed.IsUnknown() || !got.Installed.ValueBool() ||
		got.InstallState.IsUnknown() || got.InstallState.ValueString() != "Installed" ||
		got.RestartPending.IsUnknown() || got.RestartPending.ValueBool() {
		t.Errorf("full fold must restore pure-Computed attrs from state, got %+v", got)
	}

	// Case-only name + another configured attr changed: NOT folded (the
	// pending change must persist the config spelling via Update).
	got = run(
		fullObj("openssh.server~~~~0.0.1.0", true, map[string]tftypes.Value{"source": capStrVal(`C:\FoD`)}),
		fullObj(capTestName, false, nil),
	)
	if got.Name.ValueString() != "openssh.server~~~~0.0.1.0" {
		t.Errorf("case+change must not fold: name = %q, want config spelling openssh.server~~~~0.0.1.0", got.Name.ValueString())
	}
	if !got.DisplayName.IsUnknown() {
		t.Errorf("case+change must leave computed attrs untouched (still unknown), got display_name=%q", got.DisplayName.ValueString())
	}
	if got.Source.ValueString() != `C:\FoD` {
		t.Errorf("case+change: planned source must be preserved, got %q", got.Source.ValueString())
	}

	// Case-only name + another configured attr unknown: NOT folded.
	got = run(
		fullObj("openssh.server~~~~0.0.1.0", true, map[string]tftypes.Value{"limit_access": unkBool}),
		fullObj(capTestName, false, nil),
	)
	if got.Name.ValueString() != "openssh.server~~~~0.0.1.0" || !got.DisplayName.IsUnknown() {
		t.Errorf("case+unknown must not fold: name=%q display_name_unknown=%v", got.Name.ValueString(), got.DisplayName.IsUnknown())
	}
	// A genuinely different name must NOT fold (real rename still replaces).
	if got := run(nameObj("Rsat.Dns.Tools~~~~0.0.1.0"), nameObj(capTestName)); got.Name.ValueString() != "Rsat.Dns.Tools~~~~0.0.1.0" {
		t.Errorf("different planned name must be left untouched, got %q", got.Name.ValueString())
	}
	// Null plan (destroy) and null state (create) are no-ops.
	nullRaw := tftypes.NewValue(capabilityObjType(t), nil)
	if got := run(nullRaw, nameObj(capTestName)); !got.Name.IsNull() && got.Name.ValueString() != "" {
		t.Errorf("null plan must be a no-op, got name %q", got.Name.ValueString())
	}
	if got := run(nameObj("openssh.server~~~~0.0.1.0"), nullRaw); got.Name.ValueString() != "openssh.server~~~~0.0.1.0" {
		t.Errorf("null state must leave the plan untouched, got %q", got.Name.ValueString())
	}
}

// -----------------------------------------------------------------------------
// #622: ModifyPlan convergence forcing for a persisted non-Installed state
// -----------------------------------------------------------------------------

// capabilityNeedsConvergence (#622): the helper is true iff the prior
// install_state is a known enumerated non-Installed value AND
// restart_pending is known false. Installed, restart_pending=true, and
// null/unknown/unenumerated status on either axis never force — an
// unobserved status carries no evidence of non-convergence, and forcing
// there would manufacture a perpetual diff (Update would re-run, return
// the same unobserved/transitional state, and force again forever).
func TestCapabilityNeedsConvergence_622Matrix(t *testing.T) {
	st := func(is types.String, rp types.Bool) windowsCapabilityModel {
		return windowsCapabilityModel{InstallState: is, RestartPending: rp}
	}
	cases := []struct {
		name  string
		state windowsCapabilityModel
		want  bool
	}{
		{"Staged/false forces", st(types.StringValue("Staged"), types.BoolValue(false)), true},
		{"InstallPending/false forces", st(types.StringValue("InstallPending"), types.BoolValue(false)), true},
		{"UninstallPending/false forces", st(types.StringValue("UninstallPending"), types.BoolValue(false)), true},
		// NotPresent should not persist (Read removes the resource), but
		// under -refresh=false it could be prior state; forcing an update
		// (which reinstalls) is correct there, never a trap (C4).
		{"NotPresent/false forces", st(types.StringValue("NotPresent"), types.BoolValue(false)), true},
		{"Staged/true does not force", st(types.StringValue("Staged"), types.BoolValue(true)), false},
		{"InstallPending/true does not force", st(types.StringValue("InstallPending"), types.BoolValue(true)), false},
		{"UninstallPending/true does not force", st(types.StringValue("UninstallPending"), types.BoolValue(true)), false},
		{"NotPresent/true does not force", st(types.StringValue("NotPresent"), types.BoolValue(true)), false},
		{"Installed/false does not force", st(types.StringValue("Installed"), types.BoolValue(false)), false},
		{"Installed/true does not force", st(types.StringValue("Installed"), types.BoolValue(true)), false},
		{"null install_state does not force", st(types.StringNull(), types.BoolValue(false)), false},
		{"unknown install_state does not force", st(types.StringUnknown(), types.BoolValue(false)), false},
		{"Staged/null restart_pending does not force", st(types.StringValue("Staged"), types.BoolNull()), false},
		{"Staged/unknown restart_pending does not force", st(types.StringValue("Staged"), types.BoolUnknown()), false},
		{"unenumerated install_state does not force", st(types.StringValue("Bogus"), types.BoolValue(false)), false},
		{"empty install_state does not force", st(types.StringValue(""), types.BoolValue(false)), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := capabilityNeedsConvergence(tc.state); got != tc.want {
				t.Errorf("capabilityNeedsConvergence(install_state=%v restart_pending=%v) = %v, want %v",
					tc.state.InstallState, tc.state.RestartPending, got, tc.want)
			}
		})
	}
}

// ModifyPlan (#622 C1/C2/C4): through the handler, with the planned object
// initially equal to prior state (unchanged config — nothing else can
// differ). A converging prior state (enumerated non-Installed,
// restart_pending=false) must yield a non-empty plan: the four
// host-observed computed attributes unknown ("known after apply"), which
// is exactly what makes Terraform plan an in-place Update whose Update
// re-runs the idempotent install. The planned name is untouched and equal
// to the state name, so the forced plan is an update, not a
// destroy/replacement. Installed, restart-still-pending, and
// null/unknown-status priors must leave the known planned values
// untouched (empty plan). This is a handler-level behavioural pin on the
// framework plan object, not a script-text pin; the real-host outcome
// (whether the re-attempted install converges) is C3/lab-phase.
func TestCapabilityModifyPlan_622ConvergenceMatrix(t *testing.T) {
	schemaDef := capabilityTestSchema(t)
	ctx := context.Background()
	r := &windowsCapabilityResource{}

	unkStr := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	unkBool := tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue)
	nullStr := tftypes.NewValue(tftypes.String, nil)
	nullBool := tftypes.NewValue(tftypes.Bool, nil)

	// obj builds a full plan/state object; defaults are the converged
	// Staged/false shape with an unchanged config (source null,
	// limit_access false).
	obj := func(overrides map[string]tftypes.Value) tftypes.Value {
		vals := map[string]tftypes.Value{
			"id":              capStrVal(capTestName),
			"name":            capStrVal(capTestName),
			"limit_access":    capBoolVal(false),
			"display_name":    capStrVal("OpenSSH Server"),
			"installed":       capBoolVal(false),
			"install_state":   capStrVal("Staged"),
			"restart_pending": capBoolVal(false),
		}
		for k, v := range overrides {
			vals[k] = v
		}
		return capabilityObj(t, vals)
	}

	runMP := func(planRaw, stateRaw tftypes.Value) windowsCapabilityModel {
		resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: schemaDef, Raw: planRaw.Copy()}}
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{
			Plan:  tfsdk.Plan{Schema: schemaDef, Raw: planRaw.Copy()},
			State: tfsdk.State{Schema: schemaDef, Raw: stateRaw.Copy()},
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("ModifyPlan diags: %v", capDiagStrings(resp.Diagnostics))
		}
		var m windowsCapabilityModel
		if d := resp.Plan.Get(ctx, &m); d.HasError() {
			t.Fatalf("plan Get: %v", d)
		}
		return m
	}

	// statusUnknown reports whether all four recomputed status
	// attributes were blanked to unknown by the convergence forcing.
	statusUnknown := func(m windowsCapabilityModel) bool {
		return m.DisplayName.IsUnknown() && m.Installed.IsUnknown() &&
			m.InstallState.IsUnknown() && m.RestartPending.IsUnknown()
	}

	cases := []struct {
		name         string
		overrides    map[string]tftypes.Value
		wantForced   bool
		wantInstStat string // checked only when !wantForced and non-empty
	}{
		{"Staged/false forces update", map[string]tftypes.Value{
			"install_state": capStrVal("Staged"), "restart_pending": capBoolVal(false),
		}, true, ""},
		{"InstallPending/false forces update", map[string]tftypes.Value{
			"install_state": capStrVal("InstallPending"), "restart_pending": capBoolVal(false),
		}, true, ""},
		{"UninstallPending/false forces update", map[string]tftypes.Value{
			"install_state": capStrVal("UninstallPending"), "restart_pending": capBoolVal(false),
		}, true, ""},
		// C4 defensive pin: a persisted NotPresent (only reachable with
		// -refresh=false, since Read removes it) forces convergence
		// instead of trapping an empty plan.
		{"NotPresent/false forces update", map[string]tftypes.Value{
			"install_state": capStrVal("NotPresent"), "restart_pending": capBoolVal(false),
		}, true, ""},
		{"Staged/true does not force", map[string]tftypes.Value{
			"install_state": capStrVal("Staged"), "restart_pending": capBoolVal(true),
		}, false, "Staged"},
		{"InstallPending/true does not force", map[string]tftypes.Value{
			"install_state": capStrVal("InstallPending"), "restart_pending": capBoolVal(true),
		}, false, "InstallPending"},
		{"Installed/false does not force", map[string]tftypes.Value{
			"installed": capBoolVal(true), "install_state": capStrVal("Installed"), "restart_pending": capBoolVal(false),
		}, false, "Installed"},
		{"Installed/true does not force", map[string]tftypes.Value{
			"installed": capBoolVal(true), "install_state": capStrVal("Installed"), "restart_pending": capBoolVal(true),
		}, false, "Installed"},
		{"null install_state does not force", map[string]tftypes.Value{
			"install_state": nullStr, "restart_pending": capBoolVal(false),
		}, false, ""},
		{"unknown install_state does not force", map[string]tftypes.Value{
			"install_state": unkStr, "restart_pending": capBoolVal(false),
		}, false, ""},
		{"Staged/null restart_pending does not force", map[string]tftypes.Value{
			"install_state": capStrVal("Staged"), "restart_pending": nullBool,
		}, false, "Staged"},
		{"Staged/unknown restart_pending does not force", map[string]tftypes.Value{
			"install_state": capStrVal("Staged"), "restart_pending": unkBool,
		}, false, "Staged"},
		{"unenumerated install_state does not force", map[string]tftypes.Value{
			"install_state": capStrVal("Bogus"), "restart_pending": capBoolVal(false),
		}, false, "Bogus"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Plan equals prior state (unchanged config).
			got := runMP(obj(tc.overrides), obj(tc.overrides))
			if tc.wantForced {
				if !statusUnknown(got) {
					t.Errorf("converging prior state must blank status attrs to unknown (non-empty update plan), got %+v", got)
				}
				// Update, not destroy/replace: the planned name stays
				// the known state name, so RequiresReplace cannot fire
				// on the ModifyPlan output.
				if got.Name.IsUnknown() || got.Name.ValueString() != capTestName {
					t.Errorf("forced plan must keep planned name == state name %q, got %v", capTestName, got.Name)
				}
				if got.ID.ValueString() != capTestName {
					t.Errorf("forced plan must preserve id %q, got %q", capTestName, got.ID.ValueString())
				}
				return
			}
			// No forcing: known planned status values survive untouched
			// (display_name/installed are known in every case above, so
			// blanking either would prove a spurious force).
			if got.DisplayName.IsUnknown() || got.DisplayName.ValueString() != "OpenSSH Server" ||
				got.Installed.IsUnknown() {
				t.Errorf("non-converging prior state must not blank status attrs, got %+v", got)
			}
			if tc.wantInstStat != "" && got.InstallState.ValueString() != tc.wantInstStat {
				t.Errorf("install_state = %q, want untouched %q", got.InstallState.ValueString(), tc.wantInstStat)
			}
		})
	}

	// Case-only name + Staged/false (#622 composes with #549): the name
	// folds to the state spelling AND the convergence forcing applies, so
	// the result is a non-replacing update — name known and equal to
	// state, status attrs unknown. The planned computed attrs start
	// unknown, simulating core blanking on the RequiresReplace trigger.
	got := runMP(
		obj(map[string]tftypes.Value{
			"name":            capStrVal("openssh.server~~~~0.0.1.0"),
			"display_name":    unkStr,
			"installed":       unkBool,
			"install_state":   unkStr,
			"restart_pending": unkBool,
		}),
		obj(map[string]tftypes.Value{
			"install_state": capStrVal("Staged"), "restart_pending": capBoolVal(false),
		}),
	)
	if got.Name.IsUnknown() || got.Name.ValueString() != capTestName {
		t.Errorf("case-only+Staged/false: name must fold to state spelling %q (update, not replacement), got %v", capTestName, got.Name)
	}
	if !statusUnknown(got) {
		t.Errorf("case-only+Staged/false: status attrs must be forced unknown, got %+v", got)
	}
	if got.ID.ValueString() != capTestName {
		t.Errorf("case-only+Staged/false: id must stay %q, got %q", capTestName, got.ID.ValueString())
	}

	// Case-only name + Staged/true: folds, and the full fold restores the
	// known Staged/restart_pending status from state — empty plan, no
	// forcing while the reboot is still pending (C2 modulo the fold).
	got = runMP(
		obj(map[string]tftypes.Value{
			"name":            capStrVal("openssh.server~~~~0.0.1.0"),
			"display_name":    unkStr,
			"installed":       unkBool,
			"install_state":   unkStr,
			"restart_pending": unkBool,
		}),
		obj(map[string]tftypes.Value{
			"install_state": capStrVal("Staged"), "restart_pending": capBoolVal(true),
		}),
	)
	if got.Name.ValueString() != capTestName {
		t.Errorf("case-only+Staged/true: name must fold to %q, got %q", capTestName, got.Name.ValueString())
	}
	if got.DisplayName.IsUnknown() || got.DisplayName.ValueString() != "OpenSSH Server" ||
		got.Installed.IsUnknown() || got.Installed.ValueBool() ||
		got.InstallState.IsUnknown() || got.InstallState.ValueString() != "Staged" ||
		got.RestartPending.IsUnknown() || !got.RestartPending.ValueBool() {
		t.Errorf("case-only+Staged/true: folded plan must restore known status from state (no forcing), got %+v", got)
	}

	// Unknown planned name must not suppress forcing: the convergence
	// check keys off prior state only. The planned (known) status values
	// are blanked to unknown; the unknown name itself is preserved.
	got = runMP(
		obj(map[string]tftypes.Value{
			"name":          tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
			"install_state": capStrVal("Staged"), "restart_pending": capBoolVal(false),
		}),
		obj(map[string]tftypes.Value{
			"install_state": capStrVal("Staged"), "restart_pending": capBoolVal(false),
		}),
	)
	if !got.Name.IsUnknown() {
		t.Errorf("unknown planned name must be preserved, got %v", got.Name)
	}
	if !statusUnknown(got) {
		t.Errorf("unknown planned name must not suppress convergence forcing, got %+v", got)
	}

	// Control for the above: unknown planned name + Installed prior
	// forces nothing (known planned status survives).
	got = runMP(
		obj(map[string]tftypes.Value{
			"name":          tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
			"installed":     capBoolVal(true),
			"install_state": capStrVal("Installed"), "restart_pending": capBoolVal(false),
		}),
		obj(map[string]tftypes.Value{
			"installed": capBoolVal(true), "install_state": capStrVal("Installed"), "restart_pending": capBoolVal(false),
		}),
	)
	if got.DisplayName.IsUnknown() || got.InstallState.ValueString() != "Installed" {
		t.Errorf("unknown planned name + Installed must not force, got %+v", got)
	}

	// Destroy (null plan) early-returns even for a converging prior
	// state: there is no plan to make non-empty, and forcing must never
	// resurrect a destroy into an update.
	nullRaw := tftypes.NewValue(capabilityObjType(t), nil)
	stagedState := obj(map[string]tftypes.Value{
		"install_state": capStrVal("Staged"), "restart_pending": capBoolVal(false),
	})
	resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: schemaDef, Raw: nullRaw.Copy()}}
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{
		Plan:  tfsdk.Plan{Schema: schemaDef, Raw: nullRaw.Copy()},
		State: tfsdk.State{Schema: schemaDef, Raw: stagedState.Copy()},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("null-plan ModifyPlan diags: %v", capDiagStrings(resp.Diagnostics))
	}
	if !resp.Plan.Raw.IsNull() {
		t.Error("null plan (destroy) must stay null after ModifyPlan, even for a converging prior state")
	}

	// Create (null state) early-returns too: a known planned status is
	// left untouched (no prior state exists to converge from).
	got = runMP(obj(map[string]tftypes.Value{
		"install_state": capStrVal("Staged"), "restart_pending": capBoolVal(false),
	}), nullRaw)
	if got.DisplayName.IsUnknown() || got.InstallState.ValueString() != "Staged" {
		t.Errorf("null state must leave the plan untouched, got %+v", got)
	}
}

// ModifyPlan (#622, convergence x genuine-config-change): the convergence
// forcing must compose correctly with real config changes, not just with
// an unchanged config and a case-only name spelling.
//
//   - Genuine rename (planned name differs from the state name beyond
//     case) + Staged/restart_pending=false: the planned name survives
//     verbatim, so the RequiresReplace classification stays intact --
//     the case fold must not downgrade a real rename to an in-place
//     update -- while the four status attributes are still marked
//     unknown.
//   - Real source (resp. limit_access) change combined with a case-only
//     planned name and a Staged/restart_pending=false prior state: the
//     case fold is ineligible (its "no other configured attribute
//     changes" guard fails on the source resp. limit_access conjunct),
//     so the planned name keeps the config spelling and
//     source/limit_access keep their planned values verbatim, while the
//     status attributes are still marked unknown.
//
// The planned name/source/limit_access values are asserted explicitly,
// not only the unknown-ness of the status attributes, so a regression
// that restored state values over the planned config values fails here
// even if the status blanking still happens. runMP fails the subtest on
// any error diagnostic, pinning "no error" for every case.
func TestCapabilityModifyPlan_622ConvergenceWithConfigChanges(t *testing.T) {
	schemaDef := capabilityTestSchema(t)
	ctx := context.Background()
	r := &windowsCapabilityResource{}

	// obj mirrors the matrix helper above: defaults are the converging
	// Staged/false shape; per-case overrides set the planned/state
	// config values under test. Planned status attributes start known
	// (equal to the prior state), so blanking them to unknown is an
	// observable effect of ModifyPlan, not of the input fixture.
	obj := func(overrides map[string]tftypes.Value) tftypes.Value {
		vals := map[string]tftypes.Value{
			"id":              capStrVal(capTestName),
			"name":            capStrVal(capTestName),
			"limit_access":    capBoolVal(false),
			"display_name":    capStrVal("OpenSSH Server"),
			"installed":       capBoolVal(false),
			"install_state":   capStrVal("Staged"),
			"restart_pending": capBoolVal(false),
		}
		for k, v := range overrides {
			vals[k] = v
		}
		return capabilityObj(t, vals)
	}

	runMP := func(planRaw, stateRaw tftypes.Value) windowsCapabilityModel {
		resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: schemaDef, Raw: planRaw.Copy()}}
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{
			Plan:  tfsdk.Plan{Schema: schemaDef, Raw: planRaw.Copy()},
			State: tfsdk.State{Schema: schemaDef, Raw: stateRaw.Copy()},
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("ModifyPlan diags: %v", capDiagStrings(resp.Diagnostics))
		}
		var m windowsCapabilityModel
		if d := resp.Plan.Get(ctx, &m); d.HasError() {
			t.Fatalf("plan Get: %v", d)
		}
		return m
	}

	statusUnknown := func(m windowsCapabilityModel) bool {
		return m.DisplayName.IsUnknown() && m.Installed.IsUnknown() &&
			m.InstallState.IsUnknown() && m.RestartPending.IsUnknown()
	}

	cases := []struct {
		name       string
		plan       map[string]tftypes.Value
		state      map[string]tftypes.Value
		wantName   string
		wantSource string
		wantLimit  bool
	}{
		{
			name: "genuine rename + Staged/false preserves planned name (replacement intact)",
			plan: map[string]tftypes.Value{
				"name":            capStrVal("Rsat.Dns.Tools~~~~0.0.1.0"),
				"source":          capStrVal(`C:\FoD`),
				"limit_access":    capBoolVal(true),
				"install_state":   capStrVal("Staged"),
				"restart_pending": capBoolVal(false),
			},
			state: map[string]tftypes.Value{
				"source":          capStrVal(`C:\FoD`),
				"limit_access":    capBoolVal(true),
				"install_state":   capStrVal("Staged"),
				"restart_pending": capBoolVal(false),
			},
			wantName:   "Rsat.Dns.Tools~~~~0.0.1.0",
			wantSource: `C:\FoD`,
			wantLimit:  true,
		},
		{
			name: "source change + case-only name + Staged/false is fold-ineligible",
			plan: map[string]tftypes.Value{
				"name":            capStrVal("openssh.server~~~~0.0.1.0"),
				"source":          capStrVal(`C:\FoD-new`),
				"limit_access":    capBoolVal(false),
				"install_state":   capStrVal("Staged"),
				"restart_pending": capBoolVal(false),
			},
			state: map[string]tftypes.Value{
				"source":          capStrVal(`C:\FoD-old`),
				"limit_access":    capBoolVal(false),
				"install_state":   capStrVal("Staged"),
				"restart_pending": capBoolVal(false),
			},
			wantName:   "openssh.server~~~~0.0.1.0",
			wantSource: `C:\FoD-new`,
			wantLimit:  false,
		},
		{
			name: "limit_access change + case-only name + Staged/false is fold-ineligible",
			plan: map[string]tftypes.Value{
				"name":            capStrVal("openssh.server~~~~0.0.1.0"),
				"source":          capStrVal(`C:\FoD`),
				"limit_access":    capBoolVal(true),
				"install_state":   capStrVal("Staged"),
				"restart_pending": capBoolVal(false),
			},
			state: map[string]tftypes.Value{
				"source":          capStrVal(`C:\FoD`),
				"limit_access":    capBoolVal(false),
				"install_state":   capStrVal("Staged"),
				"restart_pending": capBoolVal(false),
			},
			wantName:   "openssh.server~~~~0.0.1.0",
			wantSource: `C:\FoD`,
			wantLimit:  true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := runMP(obj(tc.plan), obj(tc.state))
			if got.Name.IsNull() || got.Name.IsUnknown() || got.Name.ValueString() != tc.wantName {
				t.Errorf("planned name must be preserved verbatim as %q (not folded/restored to state %q), got %v", tc.wantName, capTestName, got.Name)
			}
			if got.Source.IsNull() || got.Source.IsUnknown() || got.Source.ValueString() != tc.wantSource {
				t.Errorf("planned source must be preserved verbatim as %q, got %v", tc.wantSource, got.Source)
			}
			if got.LimitAccess.IsNull() || got.LimitAccess.IsUnknown() || got.LimitAccess.ValueBool() != tc.wantLimit {
				t.Errorf("planned limit_access must be preserved verbatim as %v, got %v", tc.wantLimit, got.LimitAccess)
			}
			if !statusUnknown(got) {
				t.Errorf("converging prior state must blank status attrs to unknown, got %+v", got)
			}
		})
	}
}

// Imported-state shape (#622): ModifyPlan keys off the prior state however
// it was obtained, so a state produced by ImportState + first Read that
// reports Staged/restart_pending=false forces via the same path. The
// prior state here is built by actually chaining ImportState and Read
// (fake client), not hand-assembled, so the pin covers the real imported
// shape (id/name only at import; source null, limit_access observed
// fallback, status from the first Read).
func TestCapabilityModifyPlan_622ImportedStagedStateForces(t *testing.T) {
	schemaDef := capabilityTestSchema(t)
	ctx := context.Background()
	r := &windowsCapabilityResource{client: &fakeCapabilityClient{readOut: &winclient.CapabilityState{
		Name: capTestName, DisplayName: "OpenSSH Server",
		InstallState: winclient.CapabilityInstallStateStaged, RestartPending: false,
	}}}

	importResp := &resource.ImportStateResponse{State: capabilityState(t, nil)}
	r.ImportState(ctx, resource.ImportStateRequest{ID: "openssh.server~~~~0.0.1.0"}, importResp)
	if importResp.Diagnostics.HasError() {
		t.Fatalf("ImportState diags: %v", capDiagStrings(importResp.Diagnostics))
	}
	readResp := &resource.ReadResponse{State: tfsdk.State{Schema: schemaDef, Raw: importResp.State.Raw.Copy()}}
	r.Read(ctx, resource.ReadRequest{State: importResp.State}, readResp)
	if readResp.Diagnostics.HasError() {
		t.Fatalf("Read diags: %v", capDiagStrings(readResp.Diagnostics))
	}
	imported := capabilityModelFromState(t, readResp.State)
	if imported.Name.ValueString() != "openssh.server~~~~0.0.1.0" || imported.ID.ValueString() != capTestName ||
		imported.InstallState.ValueString() != "Staged" || imported.Installed.ValueBool() ||
		imported.RestartPending.ValueBool() || !imported.Source.IsNull() {
		t.Fatalf("import+Read prior state shape unexpected: %+v", imported)
	}

	// Unchanged-config plan == the refreshed imported state.
	mpResp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: schemaDef, Raw: readResp.State.Raw.Copy()}}
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{
		Plan:  tfsdk.Plan{Schema: schemaDef, Raw: readResp.State.Raw.Copy()},
		State: tfsdk.State{Schema: schemaDef, Raw: readResp.State.Raw.Copy()},
	}, mpResp)
	if mpResp.Diagnostics.HasError() {
		t.Fatalf("ModifyPlan diags: %v", capDiagStrings(mpResp.Diagnostics))
	}
	var planned windowsCapabilityModel
	if d := mpResp.Plan.Get(ctx, &planned); d.HasError() {
		t.Fatalf("plan Get: %v", d)
	}
	if !planned.DisplayName.IsUnknown() || !planned.Installed.IsUnknown() ||
		!planned.InstallState.IsUnknown() || !planned.RestartPending.IsUnknown() {
		t.Errorf("imported Staged/false prior state must force a non-empty update plan (status unknown), got %+v", planned)
	}
	if planned.Name.ValueString() != imported.Name.ValueString() || planned.ID.ValueString() != capTestName {
		t.Errorf("forced imported plan must keep name/id (update, not replacement): name=%q id=%q", planned.Name.ValueString(), planned.ID.ValueString())
	}
}

// Second-plan lowercase test (#549): a Create with a lowercase name against
// a host reporting canonical casing must persist the config spelling in
// name (canonical in id), so the next plan with the same lowercase config
// sees planned == state and RequiresReplace does not fire.
func TestCapabilitySecondPlan_LowercaseNameNoReplace(t *testing.T) {
	ctx := context.Background()
	fake := &fakeCapabilityClient{createOut: okCapabilityState()}
	r := &windowsCapabilityResource{client: fake}
	plan := capabilityPlan(t, map[string]tftypes.Value{
		"name": capStrVal("openssh.server~~~~0.0.1.0"),
	})
	resp := &resource.CreateResponse{State: capabilityState(t, nil)}
	r.Create(ctx, resource.CreateRequest{Plan: plan}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create diags: %v", capDiagStrings(resp.Diagnostics))
	}
	created := capabilityModelFromState(t, resp.State)
	if created.Name.ValueString() != "openssh.server~~~~0.0.1.0" || created.ID.ValueString() != capTestName {
		t.Fatalf("created state must preserve config spelling in name, canonical in id: name=%q id=%q", created.Name.ValueString(), created.ID.ValueString())
	}

	schemaDef := capabilityTestSchema(t)
	secondPlanRaw := capabilityObj(t, map[string]tftypes.Value{
		"name": capStrVal("openssh.server~~~~0.0.1.0"),
	})
	mpResp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: schemaDef, Raw: secondPlanRaw.Copy()}}
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{
		Plan:  tfsdk.Plan{Schema: schemaDef, Raw: secondPlanRaw.Copy()},
		State: tfsdk.State{Schema: schemaDef, Raw: resp.State.Raw.Copy()},
	}, mpResp)
	if mpResp.Diagnostics.HasError() {
		t.Fatalf("second-plan ModifyPlan diags: %v", capDiagStrings(mpResp.Diagnostics))
	}
	var planned windowsCapabilityModel
	if d := mpResp.Plan.Get(ctx, &planned); d.HasError() {
		t.Fatalf("second-plan Get: %v", d)
	}
	if planned.Name.ValueString() != created.Name.ValueString() {
		t.Errorf("second plan name %q must equal state name %q exactly (otherwise RequiresReplace fires on every apply)", planned.Name.ValueString(), created.Name.ValueString())
	}
}

// Import with a lowercase ID (#549): ImportState seeds name=id with the
// lowercase spelling and the first Read must preserve it in name
// (canonical casing only in id), so the imported resource converges with
// a lowercase config.
func TestCapabilityImport_LowercaseIDReadPreservesSpelling(t *testing.T) {
	schemaDef := capabilityTestSchema(t)
	ctx := context.Background()
	r := &windowsCapabilityResource{client: &fakeCapabilityClient{readOut: okCapabilityState()}}

	importResp := &resource.ImportStateResponse{State: capabilityState(t, nil)}
	r.ImportState(ctx, resource.ImportStateRequest{ID: "openssh.server~~~~0.0.1.0"}, importResp)
	if importResp.Diagnostics.HasError() {
		t.Fatalf("ImportState diags: %v", capDiagStrings(importResp.Diagnostics))
	}
	readResp := &resource.ReadResponse{State: tfsdk.State{Schema: schemaDef, Raw: importResp.State.Raw.Copy()}}
	r.Read(ctx, resource.ReadRequest{State: importResp.State}, readResp)
	if readResp.Diagnostics.HasError() {
		t.Fatalf("Read diags: %v", capDiagStrings(readResp.Diagnostics))
	}
	m := capabilityModelFromState(t, readResp.State)
	if m.Name.ValueString() != "openssh.server~~~~0.0.1.0" || m.ID.ValueString() != capTestName {
		t.Errorf("after import+Read: name=%q id=%q, want name=openssh.server~~~~0.0.1.0 (import spelling) id=%s (canonical)", m.Name.ValueString(), m.ID.ValueString(), capTestName)
	}
}

func TestModelFromCapability_StagedInstalledFalse(t *testing.T) {
	st := &winclient.CapabilityState{
		Name: capTestName, Installed: true, // payload disagrees
		InstallState: winclient.CapabilityInstallStateStaged,
	}
	got, md := modelFromCapability(st, windowsCapabilityModel{})
	if md.HasError() {
		t.Fatalf("diags: %v", md)
	}
	if got.Installed.ValueBool() {
		t.Error("installed must be derived false for Staged")
	}
}

// An empty host Name is the catalog-absent signal (see the data source
// twin): the projection must error instead of falling back to the prior
// name and persisting a fabricated capability. A catalog-known
// capability always carries its real host Name.
func TestModelFromCapability_EmptyHostNameErrors(t *testing.T) {
	st := &winclient.CapabilityState{
		InstallState: winclient.CapabilityInstallStateInstalled,
	}
	prior := windowsCapabilityModel{Name: types.StringValue(capTestName)}
	_, md := modelFromCapability(st, prior)
	if !md.HasError() {
		t.Fatal("empty host name must error as catalog-absent, not fall back to the prior name")
	}
	joined := capJoinedDiags(md)
	if !strings.Contains(joined, "empty") || !strings.Contains(joined, "not found in the host capability catalog") {
		t.Errorf("diagnostic should explain the empty-Name catalog absence, got:\n%s", joined)
	}
}

func TestModelFromCapability_InvalidInstallState(t *testing.T) {
	st := &winclient.CapabilityState{Name: capTestName, InstallState: "Bogus"}
	_, md := modelFromCapability(st, windowsCapabilityModel{})
	if !md.HasError() {
		t.Fatal("expected error diagnostic for unknown host install_state")
	}
	joined := capJoinedDiags(md)
	if !strings.Contains(joined, "Bogus") || !strings.Contains(joined, "Installed") {
		t.Errorf("diagnostic should name the bad value and expected values, got:\n%s", joined)
	}
}

func TestModelFromCapability_NilState(t *testing.T) {
	_, md := modelFromCapability(nil, windowsCapabilityModel{})
	if !md.HasError() {
		t.Fatal("expected error for nil state")
	}
}

func TestModelFromCapability_UnknownSourceBecomesNull(t *testing.T) {
	st := okCapabilityState()
	st.LimitAccess = true
	prior := windowsCapabilityModel{
		Source:      types.StringUnknown(),
		LimitAccess: types.BoolNull(), // falls back to observed state
	}
	got, md := modelFromCapability(st, prior)
	if md.HasError() {
		t.Fatalf("diags: %v", md)
	}
	if !got.Source.IsNull() {
		t.Errorf("unknown source must become null, got %v", got.Source)
	}
	if !got.LimitAccess.ValueBool() {
		t.Error("null prior limit_access must fall back to observed state")
	}
}

// -----------------------------------------------------------------------------
// addCapabilityDiag + addCapabilityRestartWarning
// -----------------------------------------------------------------------------

func TestAddCapabilityDiag_StructuredError(t *testing.T) {
	var diags diag.Diagnostics
	ce := winclient.NewCapabilityError(
		winclient.CapabilityErrorPermissionDenied,
		"access denied", errors.New("0x80070005"),
		map[string]string{"name": capTestName, "host": "WIN01"},
	)
	addCapabilityDiag(&diags, "Read failed", ce)
	if !diags.HasError() {
		t.Fatal("expected error diag")
	}
	detail := diags[0].Detail()
	for _, want := range []string{"permission_denied", "access denied", capTestName, "WIN01", "0x80070005"} {
		if !strings.Contains(detail, want) {
			t.Errorf("detail missing %q: %s", want, detail)
		}
	}
}

func TestAddCapabilityDiag_PlainError(t *testing.T) {
	var diags diag.Diagnostics
	addCapabilityDiag(&diags, "Generic", errors.New("boom"))
	if !diags.HasError() {
		t.Fatal("expected error diag")
	}
	if !strings.Contains(diags[0].Detail(), "boom") {
		t.Errorf("missing plain error text: %s", diags[0].Detail())
	}
}

func TestAddCapabilityRestartWarning(t *testing.T) {
	var diags diag.Diagnostics
	addCapabilityRestartWarning(&diags, nil, "install")
	addCapabilityRestartWarning(&diags, &winclient.CapabilityState{Name: capTestName}, "install")
	if diags.WarningsCount() != 0 || diags.HasError() {
		t.Fatalf("nil/no-pending state must not warn, got %v", diags)
	}

	addCapabilityRestartWarning(&diags, &winclient.CapabilityState{
		Name: capTestName, RestartPending: true,
	}, "install")
	if diags.WarningsCount() != 1 {
		t.Fatalf("pending restart must warn once, got %v", diags)
	}
	joined := capDiagStrings(diags)[0]
	if !strings.Contains(joined, "Reboot required") || !strings.Contains(joined, capTestName) ||
		!strings.Contains(joined, "never reboots") {
		t.Errorf("warning text unexpected: %s", joined)
	}
}

// -----------------------------------------------------------------------------
// Create
// -----------------------------------------------------------------------------

func TestCapabilityCreate_Handler_HappyPath(t *testing.T) {
	fake := &fakeCapabilityClient{createOut: okCapabilityState()}
	r := &windowsCapabilityResource{client: fake}
	plan := capabilityPlan(t, map[string]tftypes.Value{
		"name":         capStrVal(capTestName),
		"source":       capStrVal(`C:\FoD`),
		"limit_access": capBoolVal(true),
	})
	resp := &resource.CreateResponse{State: capabilityState(t, nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", capDiagStrings(resp.Diagnostics))
	}
	if fake.createCalls != 1 {
		t.Fatalf("Create calls = %d, want 1", fake.createCalls)
	}
	in := fake.lastCreateInput
	if in.Name != capTestName || in.Source != `C:\FoD` || !in.LimitAccess {
		t.Errorf("input not propagated: %+v", in)
	}
	m := capabilityModelFromState(t, resp.State)
	if m.ID.ValueString() != capTestName || m.Name.ValueString() != capTestName {
		t.Errorf("state id/name = %q/%q", m.ID.ValueString(), m.Name.ValueString())
	}
	if !m.Installed.ValueBool() || m.InstallState.ValueString() != "Installed" {
		t.Errorf("state installed/install_state = %v/%q", m.Installed.ValueBool(), m.InstallState.ValueString())
	}
	if m.Source.ValueString() != `C:\FoD` || !m.LimitAccess.ValueBool() {
		t.Errorf("state source/limit_access not preserved: %+v", m)
	}
}

func TestCapabilityCreate_Handler_RestartWarning(t *testing.T) {
	st := okCapabilityState()
	st.RestartPending = true
	fake := &fakeCapabilityClient{createOut: st}
	r := &windowsCapabilityResource{client: fake}
	plan := capabilityPlan(t, map[string]tftypes.Value{"name": capStrVal(capTestName)})
	resp := &resource.CreateResponse{State: capabilityState(t, nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error diags: %v", capDiagStrings(resp.Diagnostics))
	}
	if resp.Diagnostics.WarningsCount() == 0 {
		t.Error("expected a reboot warning when RestartPending is true")
	}
	m := capabilityModelFromState(t, resp.State)
	if !m.RestartPending.ValueBool() {
		t.Error("state restart_pending must be true")
	}
}

// Create with Staged+restart_pending (#622 C2, provider layer): the
// winclient accepts this transitional result (pinned behaviourally with a
// fake runner in capability_client_impl_test.go); the handler must persist
// it as a success with the reboot warning, installed=false — the state
// ModifyPlan then correctly leaves unforced until the restart clears.
// (The Installed+RestartPending shape is pinned separately in
// TestCapabilityCreate_Handler_RestartWarning.)
func TestCapabilityCreate_Handler_StagedWithRestartPendingSucceedsWithWarning(t *testing.T) {
	fake := &fakeCapabilityClient{createOut: &winclient.CapabilityState{
		Name: capTestName, DisplayName: "OpenSSH Server",
		Installed: false, InstallState: winclient.CapabilityInstallStateStaged,
		RestartPending: true,
	}}
	r := &windowsCapabilityResource{client: fake}
	plan := capabilityPlan(t, map[string]tftypes.Value{"name": capStrVal(capTestName)})
	resp := &resource.CreateResponse{State: capabilityState(t, nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Staged+restart_pending Create must succeed (reboot pending), got %v", capDiagStrings(resp.Diagnostics))
	}
	if resp.Diagnostics.WarningsCount() != 1 {
		t.Fatalf("expected exactly the reboot warning, got %v", capDiagStrings(resp.Diagnostics))
	}
	joined := capJoinedDiags(resp.Diagnostics)
	if !strings.Contains(joined, "Reboot required") || !strings.Contains(joined, capTestName) {
		t.Errorf("warning should name the reboot requirement and capability:\n%s", joined)
	}
	m := capabilityModelFromState(t, resp.State)
	if m.InstallState.ValueString() != "Staged" || m.Installed.ValueBool() || !m.RestartPending.ValueBool() {
		t.Errorf("state must persist Staged/installed=false/restart_pending=true, got %+v", m)
	}
}

func TestCapabilityCreate_Handler_ErrorKinds(t *testing.T) {
	cases := []struct {
		name string
		kind winclient.CapabilityErrorKind
	}{
		{"not_found", winclient.CapabilityErrorNotFound},
		{"source_missing", winclient.CapabilityErrorSourceMissing},
		{"install_failed", winclient.CapabilityErrorInstallFailed},
		{"download_failed", winclient.CapabilityErrorDownloadFailed},
		{"transitional_state", winclient.CapabilityErrorTransitionalState},
		{"permission_denied", winclient.CapabilityErrorPermissionDenied},
		{"timeout", winclient.CapabilityErrorTimeout},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeCapabilityClient{
				createErr: winclient.NewCapabilityError(tc.kind, "remote failure", nil,
					map[string]string{"name": capTestName}),
			}
			r := &windowsCapabilityResource{client: fake}
			plan := capabilityPlan(t, map[string]tftypes.Value{"name": capStrVal(capTestName)})
			resp := &resource.CreateResponse{State: capabilityState(t, nil)}
			r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatal("expected error diag")
			}
			if !strings.Contains(capJoinedDiags(resp.Diagnostics), string(tc.kind)) {
				t.Errorf("expected kind %s in detail, got:\n%s", tc.kind, capJoinedDiags(resp.Diagnostics))
			}
		})
	}
}

func TestCapabilityCreate_Handler_InvalidInstallState(t *testing.T) {
	st := okCapabilityState()
	st.InstallState = "Bogus"
	fake := &fakeCapabilityClient{createOut: st}
	r := &windowsCapabilityResource{client: fake}
	plan := capabilityPlan(t, map[string]tftypes.Value{"name": capStrVal(capTestName)})
	resp := &resource.CreateResponse{State: capabilityState(t, nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("unknown host install_state must error on Create")
	}
}

func TestCapabilityCreate_Handler_NilClient(t *testing.T) {
	r := &windowsCapabilityResource{}
	plan := capabilityPlan(t, map[string]tftypes.Value{"name": capStrVal(capTestName)})
	resp := &resource.CreateResponse{State: capabilityState(t, nil)}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag for unconfigured client")
	}
	if !strings.Contains(capJoinedDiags(resp.Diagnostics), "not configured") {
		t.Errorf("unexpected diag: %s", capJoinedDiags(resp.Diagnostics))
	}
}

// deadlineCapabilityClient captures the ctx deadline seen by Read.
type deadlineCapabilityClient struct {
	fakeCapabilityClient
	deadline time.Time
	ok       bool
}

func (f *deadlineCapabilityClient) Read(ctx context.Context, _ string) (*winclient.CapabilityState, error) {
	f.deadline, f.ok = ctx.Deadline()
	return okCapabilityState(), nil
}

// TestCapabilityRead_BoundedByTimeouts verifies Read runs under a deadline
// derived from timeouts.read: capabilityDefaultTimeout when absent, the
// configured value when set.
func TestCapabilityRead_BoundedByTimeouts(t *testing.T) {
	cases := []struct {
		name     string
		timeouts tftypes.Value
		want     time.Duration
	}{
		{"default", capabilityObjTimeoutsNull(t), capabilityDefaultTimeout},
		{"custom", capabilityTimeoutsVal(t, "5s"), 5 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &deadlineCapabilityClient{}
			fake.readOut = okCapabilityState()
			r := &windowsCapabilityResource{client: fake}
			prior := capabilityState(t, map[string]tftypes.Value{
				"id":       capStrVal(capTestName),
				"name":     capStrVal(capTestName),
				"timeouts": tc.timeouts,
			})
			resp := &resource.ReadResponse{
				State: tfsdk.State{Schema: capabilityTestSchema(t), Raw: prior.Raw.Copy()},
			}
			r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Read diags: %v", capDiagStrings(resp.Diagnostics))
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

func capabilityObjTimeoutsNull(t *testing.T) tftypes.Value {
	t.Helper()
	objTyp := capabilityObjType(t)
	return tftypes.NewValue(objTyp.AttributeTypes["timeouts"], nil)
}

// -----------------------------------------------------------------------------
// Read
// -----------------------------------------------------------------------------

func TestCapabilityRead_Handler_HappyPath(t *testing.T) {
	fake := &fakeCapabilityClient{readOut: okCapabilityState()}
	r := &windowsCapabilityResource{client: fake}
	prior := capabilityState(t, map[string]tftypes.Value{
		"id":           capStrVal(capTestName),
		"name":         capStrVal(capTestName),
		"source":       capStrVal(`C:\FoD`),
		"limit_access": capBoolVal(true),
	})
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: capabilityTestSchema(t), Raw: prior.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", capDiagStrings(resp.Diagnostics))
	}
	if fake.lastRead != capTestName {
		t.Errorf("Read called with %q", fake.lastRead)
	}
	if resp.State.Raw.IsNull() {
		t.Fatal("state should NOT be removed on happy read")
	}
	m := capabilityModelFromState(t, resp.State)
	if !m.Installed.ValueBool() || m.DisplayName.ValueString() != "OpenSSH Server" {
		t.Errorf("computed not refreshed: %+v", m)
	}
	if m.Source.ValueString() != `C:\FoD` || !m.LimitAccess.ValueBool() {
		t.Errorf("configured source/limit_access must survive Read: %+v", m)
	}
}

func TestCapabilityRead_Handler_DriftNilRemovesResource(t *testing.T) {
	fake := &fakeCapabilityClient{readOut: nil, readErr: nil}
	r := &windowsCapabilityResource{client: fake}
	prior := capabilityState(t, map[string]tftypes.Value{
		"id":   capStrVal(capTestName),
		"name": capStrVal(capTestName),
	})
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: capabilityTestSchema(t), Raw: prior.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", capDiagStrings(resp.Diagnostics))
	}
	if !resp.State.Raw.IsNull() {
		t.Error("state should be removed when the capability is gone (nil read)")
	}
}

func TestCapabilityRead_Handler_DriftNotPresentRemovesResource(t *testing.T) {
	fake := &fakeCapabilityClient{readOut: &winclient.CapabilityState{
		Name: capTestName, InstallState: winclient.CapabilityInstallStateNotPresent,
	}}
	r := &windowsCapabilityResource{client: fake}
	prior := capabilityState(t, map[string]tftypes.Value{
		"id":   capStrVal(capTestName),
		"name": capStrVal(capTestName),
	})
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: capabilityTestSchema(t), Raw: prior.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", capDiagStrings(resp.Diagnostics))
	}
	if !resp.State.Raw.IsNull() {
		t.Error("state should be removed on NotPresent drift so the next plan reinstalls")
	}
}

// Catalog-absent refresh (empty host Name) is distinct from the
// real-Name NotPresent drift above: the capability is in no host catalog,
// so refresh removes the resource without persisting anything under the
// configured name (the winclient normally maps this to (nil, nil); this
// pins the provider-layer guard for a non-nil empty-Name state). The
// next apply surfaces the typed not_found pre-check from Create.
func TestCapabilityRead_Handler_EmptyHostNameRemovesResource(t *testing.T) {
	fake := &fakeCapabilityClient{readOut: &winclient.CapabilityState{
		InstallState: winclient.CapabilityInstallStateNotPresent,
	}}
	r := &windowsCapabilityResource{client: fake}
	prior := capabilityState(t, map[string]tftypes.Value{
		"id":   capStrVal(capTestName),
		"name": capStrVal(capTestName),
	})
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: capabilityTestSchema(t), Raw: prior.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", capDiagStrings(resp.Diagnostics))
	}
	if !resp.State.Raw.IsNull() {
		t.Error("state should be removed on an empty host Name (catalog-absent), never kept under the configured name")
	}
}

func TestCapabilityRead_Handler_TransitionalStatesKept(t *testing.T) {
	for _, state := range []winclient.CapabilityInstallState{
		winclient.CapabilityInstallStateStaged,
		winclient.CapabilityInstallStateInstallPending,
		winclient.CapabilityInstallStateUninstallPending,
	} {
		t.Run(string(state), func(t *testing.T) {
			fake := &fakeCapabilityClient{readOut: &winclient.CapabilityState{
				Name: capTestName, InstallState: state,
			}}
			r := &windowsCapabilityResource{client: fake}
			prior := capabilityState(t, map[string]tftypes.Value{
				"id":   capStrVal(capTestName),
				"name": capStrVal(capTestName),
			})
			resp := &resource.ReadResponse{
				State: tfsdk.State{Schema: capabilityTestSchema(t), Raw: prior.Raw.Copy()},
			}
			r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("diags: %v", capDiagStrings(resp.Diagnostics))
			}
			if resp.State.Raw.IsNull() {
				t.Fatal("transitional states must keep the resource")
			}
			m := capabilityModelFromState(t, resp.State)
			if m.Installed.ValueBool() || m.InstallState.ValueString() != string(state) {
				t.Errorf("installed/install_state = %v/%q, want false/%q",
					m.Installed.ValueBool(), m.InstallState.ValueString(), state)
			}
		})
	}
}

func TestCapabilityRead_Handler_InvalidInstallState(t *testing.T) {
	fake := &fakeCapabilityClient{readOut: &winclient.CapabilityState{
		Name: capTestName, InstallState: "Bogus",
	}}
	r := &windowsCapabilityResource{client: fake}
	prior := capabilityState(t, map[string]tftypes.Value{
		"id":   capStrVal(capTestName),
		"name": capStrVal(capTestName),
	})
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: capabilityTestSchema(t), Raw: prior.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("unknown host install_state must error on Read")
	}
}

func TestCapabilityRead_Handler_ClientError(t *testing.T) {
	fake := &fakeCapabilityClient{
		readErr: winclient.NewCapabilityError(winclient.CapabilityErrorPermissionDenied, "denied", nil, nil),
	}
	r := &windowsCapabilityResource{client: fake}
	prior := capabilityState(t, map[string]tftypes.Value{
		"id":   capStrVal(capTestName),
		"name": capStrVal(capTestName),
	})
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: capabilityTestSchema(t), Raw: prior.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected permission_denied error diag")
	}
}

func TestCapabilityRead_Handler_NameFallsBackToID(t *testing.T) {
	fake := &fakeCapabilityClient{readOut: okCapabilityState()}
	r := &windowsCapabilityResource{client: fake}
	prior := capabilityState(t, map[string]tftypes.Value{
		"id": capStrVal(capTestName),
		// name intentionally null
	})
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: capabilityTestSchema(t), Raw: prior.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", capDiagStrings(resp.Diagnostics))
	}
	if fake.lastRead != capTestName {
		t.Errorf("Read should fall back to id, got %q", fake.lastRead)
	}
}

func TestCapabilityRead_Handler_NilClient(t *testing.T) {
	r := &windowsCapabilityResource{}
	prior := capabilityState(t, map[string]tftypes.Value{
		"id":   capStrVal(capTestName),
		"name": capStrVal(capTestName),
	})
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: capabilityTestSchema(t), Raw: prior.Raw.Copy()},
	}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag for unconfigured client")
	}
}

// -----------------------------------------------------------------------------
// Update
// -----------------------------------------------------------------------------

func TestCapabilityUpdate_Handler_HappyPath(t *testing.T) {
	fake := &fakeCapabilityClient{updateOut: okCapabilityState()}
	r := &windowsCapabilityResource{client: fake}
	plan := capabilityPlan(t, map[string]tftypes.Value{
		"name":         capStrVal(capTestName),
		"source":       capStrVal(`C:\Windows\Logs`),
		"limit_access": capBoolVal(false),
	})
	prior := capabilityState(t, map[string]tftypes.Value{
		"id":   capStrVal(capTestName),
		"name": capStrVal(capTestName),
	})
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: capabilityTestSchema(t), Raw: prior.Raw.Copy()},
	}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", capDiagStrings(resp.Diagnostics))
	}
	if fake.updateCalls != 1 {
		t.Fatalf("Update calls = %d, want 1", fake.updateCalls)
	}
	in := fake.lastUpdateInput
	if in.Name != capTestName || in.Source != `C:\Windows\Logs` || in.LimitAccess {
		t.Errorf("update input not propagated: %+v", in)
	}
	m := capabilityModelFromState(t, resp.State)
	if m.Source.ValueString() != `C:\Windows\Logs` {
		t.Errorf("state source = %q", m.Source.ValueString())
	}
	if !m.Installed.ValueBool() {
		t.Error("state installed must be true")
	}
}

func TestCapabilityUpdate_Handler_RestartWarning(t *testing.T) {
	st := okCapabilityState()
	st.RestartPending = true
	fake := &fakeCapabilityClient{updateOut: st}
	r := &windowsCapabilityResource{client: fake}
	plan := capabilityPlan(t, map[string]tftypes.Value{"name": capStrVal(capTestName)})
	prior := capabilityState(t, map[string]tftypes.Value{
		"id":   capStrVal(capTestName),
		"name": capStrVal(capTestName),
	})
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: capabilityTestSchema(t), Raw: prior.Raw.Copy()},
	}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", capDiagStrings(resp.Diagnostics))
	}
	if resp.Diagnostics.WarningsCount() == 0 {
		t.Error("expected reboot warning on update with RestartPending")
	}
}

// Update returning Staged+restart_pending (#622 C2, provider layer — the
// twin of the Create pin above; the winclient acceptance is pinned
// behaviourally in capability_client_impl_test.go): a convergence-forced
// Update whose re-attempt still awaits a reboot succeeds with the reboot
// warning and persists installed=false, never a silent success.
func TestCapabilityUpdate_Handler_StagedWithRestartPendingSucceedsWithWarning(t *testing.T) {
	fake := &fakeCapabilityClient{updateOut: &winclient.CapabilityState{
		Name: capTestName, DisplayName: "OpenSSH Server",
		Installed: false, InstallState: winclient.CapabilityInstallStateStaged,
		RestartPending: true,
	}}
	r := &windowsCapabilityResource{client: fake}
	plan := capabilityPlan(t, map[string]tftypes.Value{"name": capStrVal(capTestName)})
	prior := capabilityState(t, map[string]tftypes.Value{
		"id":   capStrVal(capTestName),
		"name": capStrVal(capTestName),
	})
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: capabilityTestSchema(t), Raw: prior.Raw.Copy()},
	}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Staged+restart_pending Update must succeed (reboot pending), got %v", capDiagStrings(resp.Diagnostics))
	}
	if fake.updateCalls != 1 {
		t.Fatalf("Update calls = %d, want 1", fake.updateCalls)
	}
	if resp.Diagnostics.WarningsCount() != 1 {
		t.Fatalf("expected exactly the reboot warning, got %v", capDiagStrings(resp.Diagnostics))
	}
	if !strings.Contains(capJoinedDiags(resp.Diagnostics), "Reboot required") {
		t.Errorf("warning should name the reboot requirement:\n%s", capJoinedDiags(resp.Diagnostics))
	}
	m := capabilityModelFromState(t, resp.State)
	if m.InstallState.ValueString() != "Staged" || m.Installed.ValueBool() || !m.RestartPending.ValueBool() {
		t.Errorf("state must persist Staged/installed=false/restart_pending=true, got %+v", m)
	}
}

func TestCapabilityUpdate_Handler_NameFallsBackToPrior(t *testing.T) {
	fake := &fakeCapabilityClient{updateOut: okCapabilityState()}
	r := &windowsCapabilityResource{client: fake}
	// Plan name null (unknown at apply in real runs): handler must reuse prior.
	plan := capabilityPlan(t, nil)
	prior := capabilityState(t, map[string]tftypes.Value{
		"id":   capStrVal(capTestName),
		"name": capStrVal(capTestName),
	})
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: capabilityTestSchema(t), Raw: prior.Raw.Copy()},
	}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", capDiagStrings(resp.Diagnostics))
	}
	if fake.lastUpdateInput.Name != capTestName {
		t.Errorf("Update should fall back to prior name, got %q", fake.lastUpdateInput.Name)
	}
}

func TestCapabilityUpdate_Handler_ClientError(t *testing.T) {
	fake := &fakeCapabilityClient{
		updateErr: winclient.NewCapabilityError(winclient.CapabilityErrorTransitionalState, "busy", nil, nil),
	}
	r := &windowsCapabilityResource{client: fake}
	plan := capabilityPlan(t, map[string]tftypes.Value{"name": capStrVal(capTestName)})
	prior := capabilityState(t, map[string]tftypes.Value{
		"id":   capStrVal(capTestName),
		"name": capStrVal(capTestName),
	})
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: capabilityTestSchema(t), Raw: prior.Raw.Copy()},
	}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag from client Update error")
	}
	if !strings.Contains(capJoinedDiags(resp.Diagnostics), "transitional_state") {
		t.Errorf("expected transitional_state kind, got:\n%s", capJoinedDiags(resp.Diagnostics))
	}
}

func TestCapabilityUpdate_Handler_NilClient(t *testing.T) {
	r := &windowsCapabilityResource{}
	plan := capabilityPlan(t, map[string]tftypes.Value{"name": capStrVal(capTestName)})
	prior := capabilityState(t, map[string]tftypes.Value{
		"id":   capStrVal(capTestName),
		"name": capStrVal(capTestName),
	})
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: capabilityTestSchema(t), Raw: prior.Raw.Copy()},
	}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag for unconfigured client")
	}
}

// -----------------------------------------------------------------------------
// Delete
// -----------------------------------------------------------------------------

func TestCapabilityDelete_Handler_HappyPath(t *testing.T) {
	fake := &fakeCapabilityClient{deleteOut: &winclient.CapabilityState{
		Name: capTestName, InstallState: winclient.CapabilityInstallStateNotPresent,
	}}
	r := &windowsCapabilityResource{client: fake}
	prior := capabilityState(t, map[string]tftypes.Value{
		"id":   capStrVal(capTestName),
		"name": capStrVal(capTestName),
	})
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", capDiagStrings(resp.Diagnostics))
	}
	if fake.deleteCalls != 1 || fake.lastDelete != capTestName {
		t.Errorf("Delete calls=%d name=%q", fake.deleteCalls, fake.lastDelete)
	}
}

func TestCapabilityDelete_Handler_StillInstalledError(t *testing.T) {
	fake := &fakeCapabilityClient{deleteOut: &winclient.CapabilityState{
		Name: capTestName, Installed: true, InstallState: winclient.CapabilityInstallStateInstalled,
	}}
	r := &windowsCapabilityResource{client: fake}
	prior := capabilityState(t, map[string]tftypes.Value{
		"id":   capStrVal(capTestName),
		"name": capStrVal(capTestName),
	})
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("a still-installed capability after Delete must fail the destroy, not succeed silently")
	}
	if !strings.Contains(capJoinedDiags(resp.Diagnostics), "still installed") {
		t.Errorf("error should explain the capability is still installed:\n%s", capJoinedDiags(resp.Diagnostics))
	}
}

// The provider guard is defense in depth behind the winclient's own
// remove_failed check: either inconsistent half of a still-installed
// returned state (Installed flag alone, or InstallState=Installed
// alone) must fail the destroy rather than silently orphaning it.
func TestCapabilityDelete_Handler_StillInstalledVariants(t *testing.T) {
	cases := []struct {
		name  string
		state *winclient.CapabilityState
	}{
		{"InstalledFlagOnly", &winclient.CapabilityState{
			Name: capTestName, Installed: true, InstallState: winclient.CapabilityInstallStateNotPresent,
		}},
		{"InstallStateOnly", &winclient.CapabilityState{
			Name: capTestName, Installed: false, InstallState: winclient.CapabilityInstallStateInstalled,
		}},
	}
	for _, tc := range cases {
		fake := &fakeCapabilityClient{deleteOut: tc.state}
		r := &windowsCapabilityResource{client: fake}
		prior := capabilityState(t, map[string]tftypes.Value{
			"id":   capStrVal(capTestName),
			"name": capStrVal(capTestName),
		})
		resp := &resource.DeleteResponse{}
		r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("%s: a still-installed capability after Delete must fail the destroy", tc.name)
			continue
		}
		if !strings.Contains(capJoinedDiags(resp.Diagnostics), "still installed") {
			t.Errorf("%s: error should explain the capability is still installed:\n%s", tc.name, capJoinedDiags(resp.Diagnostics))
		}
	}
}

func TestCapabilityDelete_Handler_RestartWarning(t *testing.T) {
	fake := &fakeCapabilityClient{deleteOut: &winclient.CapabilityState{
		Name: capTestName, InstallState: winclient.CapabilityInstallStateNotPresent,
		RestartPending: true,
	}}
	r := &windowsCapabilityResource{client: fake}
	prior := capabilityState(t, map[string]tftypes.Value{
		"id":   capStrVal(capTestName),
		"name": capStrVal(capTestName),
	})
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", capDiagStrings(resp.Diagnostics))
	}
	if resp.Diagnostics.WarningsCount() == 0 {
		t.Error("expected reboot warning on removal with RestartPending")
	}
	if !strings.Contains(capJoinedDiags(resp.Diagnostics), "removal") {
		t.Errorf("warning should name the removal op:\n%s", capJoinedDiags(resp.Diagnostics))
	}
}

// A returned UninstallPending state is a successful removal: the
// winclient accepts it only after a successful Remove initiated the
// uninstall (CBS settling asynchronously), so the destroy succeeds and
// the resource leaves state — it must not trip the still-installed
// guard above. The reboot-required warning rides the RestartPending
// side-channel on the returned state (which the winclient forces true
// for this state); with the flag set the handler warns, without it the
// destroy still succeeds silently.
func TestCapabilityDelete_Handler_UninstallPendingAccepted(t *testing.T) {
	cases := []struct {
		name        string
		restartFlag bool
		wantWarning bool
	}{
		{"UninstallPendingRestartPendingWarns", true, true},
		{"UninstallPendingNoRestartFlagStillSucceeds", false, false},
	}
	for _, tc := range cases {
		fake := &fakeCapabilityClient{deleteOut: &winclient.CapabilityState{
			Name:           capTestName,
			InstallState:   winclient.CapabilityInstallStateUninstallPending,
			RestartPending: tc.restartFlag,
		}}
		r := &windowsCapabilityResource{client: fake}
		prior := capabilityState(t, map[string]tftypes.Value{
			"id":   capStrVal(capTestName),
			"name": capStrVal(capTestName),
		})
		resp := &resource.DeleteResponse{}
		r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("%s: UninstallPending after Delete must be a success, got %v", tc.name, capDiagStrings(resp.Diagnostics))
			continue
		}
		if fake.deleteCalls != 1 || fake.lastDelete != capTestName {
			t.Errorf("%s: Delete calls=%d name=%q", tc.name, fake.deleteCalls, fake.lastDelete)
		}
		if tc.wantWarning && resp.Diagnostics.WarningsCount() == 0 {
			t.Errorf("%s: expected reboot warning for UninstallPending with RestartPending set", tc.name)
		}
		if tc.wantWarning && !strings.Contains(capJoinedDiags(resp.Diagnostics), "removal") {
			t.Errorf("%s: warning should name the removal op:\n%s", tc.name, capJoinedDiags(resp.Diagnostics))
		}
		if !tc.wantWarning && resp.Diagnostics.WarningsCount() != 0 {
			t.Errorf("%s: no warning expected without the RestartPending side-channel, got:\n%s", tc.name, capJoinedDiags(resp.Diagnostics))
		}
	}
}

func TestCapabilityDelete_Handler_NotFoundSwallowed(t *testing.T) {
	fake := &fakeCapabilityClient{
		deleteErr: winclient.NewCapabilityError(winclient.CapabilityErrorNotFound, "gone", nil, nil),
	}
	r := &windowsCapabilityResource{client: fake}
	prior := capabilityState(t, map[string]tftypes.Value{
		"id":   capStrVal(capTestName),
		"name": capStrVal(capTestName),
	})
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete not_found must be swallowed, got %v", capDiagStrings(resp.Diagnostics))
	}
}

func TestCapabilityDelete_Handler_ClientError(t *testing.T) {
	fake := &fakeCapabilityClient{
		deleteErr: winclient.NewCapabilityError(winclient.CapabilityErrorRemoveFailed, "cannot remove", nil, nil),
	}
	r := &windowsCapabilityResource{client: fake}
	prior := capabilityState(t, map[string]tftypes.Value{
		"id":   capStrVal(capTestName),
		"name": capStrVal(capTestName),
	})
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("remove_failed during Delete must surface as error")
	}
}

func TestCapabilityDelete_Handler_NameFallsBackToID(t *testing.T) {
	fake := &fakeCapabilityClient{deleteOut: &winclient.CapabilityState{
		Name: capTestName, InstallState: winclient.CapabilityInstallStateNotPresent,
	}}
	r := &windowsCapabilityResource{client: fake}
	prior := capabilityState(t, map[string]tftypes.Value{
		"id": capStrVal(capTestName),
		// name intentionally null
	})
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", capDiagStrings(resp.Diagnostics))
	}
	if fake.lastDelete != capTestName {
		t.Errorf("Delete should fall back to id, got %q", fake.lastDelete)
	}
}

func TestCapabilityDelete_Handler_NilClient(t *testing.T) {
	r := &windowsCapabilityResource{}
	prior := capabilityState(t, map[string]tftypes.Value{
		"id":   capStrVal(capTestName),
		"name": capStrVal(capTestName),
	})
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag for unconfigured client")
	}
}

// -----------------------------------------------------------------------------
// ImportState
// -----------------------------------------------------------------------------

func TestCapabilityImportState_Handler(t *testing.T) {
	r := &windowsCapabilityResource{}
	resp := &resource.ImportStateResponse{State: capabilityState(t, nil)}
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: capTestName}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("diags: %v", capDiagStrings(resp.Diagnostics))
	}
	m := capabilityModelFromState(t, resp.State)
	if m.ID.ValueString() != capTestName || m.Name.ValueString() != capTestName {
		t.Errorf("import state = id=%q name=%q", m.ID.ValueString(), m.Name.ValueString())
	}
	// Import installs nothing and reads nothing: computed attrs stay null
	// until the first Read.
	if !m.DisplayName.IsNull() || !m.InstallState.IsNull() || !m.Installed.IsNull() {
		t.Errorf("import must set id/name only, got %+v", m)
	}
}
