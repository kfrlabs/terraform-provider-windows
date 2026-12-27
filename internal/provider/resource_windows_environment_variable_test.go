// Package provider — unit tests for windows_environment_variable resource.
//
// These tests exercise validators, helpers, and CRUD handlers without SSH.
// A fakeEnvVarClient is injected into windowsEnvVarResource.client.
//
// Edge cases covered (aligned with spec EC-* identifiers):
//
//	envVarNameValidator  — empty / valid / contains '=' / null / unknown
//	envVarID             — composite "<scope>:<name>" format
//	addEnvVarDiag        — permission / invalid_input / unknown / plain error
//	Metadata             — returns "windows_environment_variable"
//	Schema               — 5 required attributes present, expand defaults false
//	ConfigValidators     — returns empty slice
//	Create (happy path)  — machine scope REG_SZ
//	Create (error)       — client error produces diagnostic
//	Create (broadcast)   — BroadcastWarning is logged but does not error
//	Read (happy path)    — state refreshed from client
//	Read (not found)     — EC-4 RemoveResource
//	Read (error)         — client error produces diagnostic
//	Read (malformed ID)  — EC-7 diagnostic error
//	Read (bad scope)     — unknown scope diagnostic error
//	Update (happy path)  — value + expand updated in-place
//	Update (error)       — client error produces diagnostic
//	Delete (happy path)  — Delete called
//	Delete (error)       — client error produces diagnostic
//	ImportState (happy)  — model populated from client; observed value NOT stored (#664)
//	ImportState (bad ID) — EC-10 / EC-13 diagnostic errors
//	ImportState (not found) — EC-10 error not RemoveResource
//	ImportState (scope)  — unknown scope diagnostic
//	ImportState (equal)  — '=' in name diagnostic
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
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// fakeEnvVarClient
// ---------------------------------------------------------------------------

type fakeEnvVarClient struct {
	setOut    *winclient.EnvVarState
	setErr    error
	readOut   *winclient.EnvVarState
	readErr   error
	deleteErr error

	lastSetInput    winclient.EnvVarInput
	setCalls        int
	lastReadScope   winclient.EnvVarScope
	lastReadName    string
	lastDeleteScope winclient.EnvVarScope
	lastDeleteName  string
	deleteCalled    bool
}

func (f *fakeEnvVarClient) Set(_ context.Context, input winclient.EnvVarInput) (*winclient.EnvVarState, error) {
	f.setCalls++
	f.lastSetInput = input
	return f.setOut, f.setErr
}

func (f *fakeEnvVarClient) Read(_ context.Context, scope winclient.EnvVarScope, name string) (*winclient.EnvVarState, error) {
	f.lastReadScope = scope
	f.lastReadName = name
	return f.readOut, f.readErr
}

func (f *fakeEnvVarClient) Delete(_ context.Context, scope winclient.EnvVarScope, name string) error {
	f.deleteCalled = true
	f.lastDeleteScope = scope
	f.lastDeleteName = name
	return f.deleteErr
}

// ---------------------------------------------------------------------------
// tftypes helpers for environment variable schema
// ---------------------------------------------------------------------------

func envVarObjectType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":               tftypes.String,
		"name":             tftypes.String,
		"value":            tftypes.String,
		"value_wo":         tftypes.String,
		"value_wo_version": tftypes.Number,
		"scope":            tftypes.String,
		"expand":           tftypes.Bool,
		"timeouts": tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": tftypes.String,
			"read":   tftypes.String,
			"update": tftypes.String,
			"delete": tftypes.String,
		}},
	}}
}

// evNullTimeoutsValue is the absent value for the `timeouts {}` block.
func evNullTimeoutsValue() tftypes.Value {
	return tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, nil)
}

// evTimeoutsValue builds a `timeouts {}` value carrying a duration for one
// named operation (create/read/update/delete), the rest null.
func evTimeoutsValue(op, d string) tftypes.Value {
	vals := map[string]tftypes.Value{
		"create": tftypes.NewValue(tftypes.String, nil),
		"read":   tftypes.NewValue(tftypes.String, nil),
		"update": tftypes.NewValue(tftypes.String, nil),
		"delete": tftypes.NewValue(tftypes.String, nil),
	}
	vals[op] = tftypes.NewValue(tftypes.String, d)
	return tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, vals)
}

// evObjBase returns a base tftypes.Value map for the envVar schema.
func evObjBase() map[string]tftypes.Value {
	return map[string]tftypes.Value{
		"id":               tftypes.NewValue(tftypes.String, nil),
		"name":             tftypes.NewValue(tftypes.String, "JAVA_HOME"),
		"value":            tftypes.NewValue(tftypes.String, "/usr/lib/jvm"),
		"value_wo":         tftypes.NewValue(tftypes.String, nil),
		"value_wo_version": tftypes.NewValue(tftypes.Number, nil),
		"scope":            tftypes.NewValue(tftypes.String, "machine"),
		"expand":           tftypes.NewValue(tftypes.Bool, false),
		"timeouts":         evNullTimeoutsValue(),
	}
}

// evObj builds a tftypes.Value with overrides applied.
func evObj(overrides map[string]tftypes.Value) tftypes.Value {
	base := evObjBase()
	for k, v := range overrides {
		base[k] = v
	}
	return tftypes.NewValue(envVarObjectType(), base)
}

// evState builds a tfsdk.State for the environment variable schema.
func evState(t *testing.T, overrides map[string]tftypes.Value) tfsdk.State {
	t.Helper()
	s := windowsEnvVarSchemaDefinition(context.Background())
	return tfsdk.State{Raw: evObj(overrides), Schema: s}
}

// evPlan builds a tfsdk.Plan for the environment variable schema.
func evPlan(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Plan {
	t.Helper()
	s := windowsEnvVarSchemaDefinition(context.Background())
	return tfsdk.Plan{Raw: evObj(overrides), Schema: s}
}

// okEvState returns a minimal EnvVarState for mocking Set/Read returns.
func okEvState() *winclient.EnvVarState {
	return &winclient.EnvVarState{
		Scope:  winclient.EnvVarScopeMachine,
		Name:   "JAVA_HOME",
		Value:  "/usr/lib/jvm",
		Expand: false,
	}
}

// evDiagSummaries returns diagnostic summaries for assertions.
func evDiagSummaries(d diag.Diagnostics) []string {
	out := make([]string, 0, len(d))
	for _, x := range d {
		out = append(out, x.Summary()+": "+x.Detail())
	}
	return out
}

// ---------------------------------------------------------------------------
// envVarNameValidator
// ---------------------------------------------------------------------------

func TestEnvVarNameValidator_ValidNames(t *testing.T) {
	v := envVarNameValidator{}
	for _, name := range []string{"JAVA_HOME", "MY_VAR", "path123", "_UNDERSCORE", "X"} {
		req := validator.StringRequest{
			Path:        path.Root("name"),
			ConfigValue: types.StringValue(name),
		}
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("name %q should be valid, got diag: %v", name, resp.Diagnostics)
		}
	}
}

func TestEnvVarNameValidator_EmptyName(t *testing.T) {
	v := envVarNameValidator{}
	req := validator.StringRequest{
		Path:        path.Root("name"),
		ConfigValue: types.StringValue(""),
	}
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("empty name should fail validation")
	}
	if !strings.Contains(resp.Diagnostics[0].Detail(), "must not be empty") {
		t.Errorf("unexpected error detail: %s", resp.Diagnostics[0].Detail())
	}
}

func TestEnvVarNameValidator_ContainsEquals(t *testing.T) {
	v := envVarNameValidator{}
	for _, name := range []string{"FOO=BAR", "=X", "KEY="} {
		req := validator.StringRequest{
			Path:        path.Root("name"),
			ConfigValue: types.StringValue(name),
		}
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("name %q containing '=' should fail validation", name)
		}
		if !strings.Contains(resp.Diagnostics[0].Detail(), "'='") {
			t.Errorf("error detail should mention '=': %s", resp.Diagnostics[0].Detail())
		}
	}
}

func TestEnvVarNameValidator_NullUnknown(t *testing.T) {
	v := envVarNameValidator{}
	// Null — no error
	req := validator.StringRequest{Path: path.Root("name"), ConfigValue: types.StringNull()}
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Error("null name should not produce error")
	}
	// Unknown — no error
	req2 := validator.StringRequest{Path: path.Root("name"), ConfigValue: types.StringUnknown()}
	resp2 := &validator.StringResponse{}
	v.ValidateString(context.Background(), req2, resp2)
	if resp2.Diagnostics.HasError() {
		t.Error("unknown name should not produce error")
	}
}

func TestEnvVarNameValidator_Descriptions(t *testing.T) {
	v := envVarNameValidator{}
	if v.Description(context.Background()) == "" {
		t.Error("Description is empty")
	}
	if v.MarkdownDescription(context.Background()) == "" {
		t.Error("MarkdownDescription is empty")
	}
}

// ---------------------------------------------------------------------------
// envVarID helper
// ---------------------------------------------------------------------------

func TestEnvVarID(t *testing.T) {
	tests := []struct {
		scope winclient.EnvVarScope
		name  string
		want  string
	}{
		{winclient.EnvVarScopeMachine, "JAVA_HOME", "machine:JAVA_HOME"},
		{winclient.EnvVarScopeUser, "MY_VAR", "user:MY_VAR"},
		{winclient.EnvVarScopeMachine, "PATH", "machine:PATH"},
	}
	for _, tc := range tests {
		got := envVarID(tc.scope, tc.name)
		if got != tc.want {
			t.Errorf("envVarID(%q, %q) = %q, want %q", tc.scope, tc.name, got, tc.want)
		}
	}
}

// ---------------------------------------------------------------------------
// addEnvVarDiag
// ---------------------------------------------------------------------------

func TestAddEnvVarDiag_Permission(t *testing.T) {
	var d diag.Diagnostics
	err := winclient.NewEnvVarError(winclient.EnvVarErrorPermission, "access denied", nil, nil)
	addEnvVarDiag(&d, "Create", err)
	if !d.HasError() {
		t.Fatal("expected error diagnostic")
	}
	if !strings.Contains(d[0].Summary(), "Permission denied") {
		t.Errorf("unexpected summary: %s", d[0].Summary())
	}
}

func TestAddEnvVarDiag_InvalidInput(t *testing.T) {
	var d diag.Diagnostics
	err := winclient.NewEnvVarError(winclient.EnvVarErrorInvalidInput, "bad scope", nil, nil)
	addEnvVarDiag(&d, "Create", err)
	if !d.HasError() {
		t.Fatal("expected error diagnostic")
	}
	if !strings.Contains(d[0].Summary(), "Invalid input") {
		t.Errorf("unexpected summary: %s", d[0].Summary())
	}
}

func TestAddEnvVarDiag_Unknown(t *testing.T) {
	var d diag.Diagnostics
	err := winclient.NewEnvVarError(winclient.EnvVarErrorUnknown, "transport failed", nil, nil)
	addEnvVarDiag(&d, "Read", err)
	if !d.HasError() {
		t.Fatal("expected error diagnostic")
	}
	if !strings.Contains(d[0].Summary(), "windows_environment_variable") {
		t.Errorf("unexpected summary: %s", d[0].Summary())
	}
}

func TestAddEnvVarDiag_PlainError(t *testing.T) {
	var d diag.Diagnostics
	addEnvVarDiag(&d, "Delete", errors.New("some plain error"))
	if !d.HasError() {
		t.Fatal("expected error diagnostic")
	}
	if !strings.Contains(d[0].Detail(), "some plain error") {
		t.Errorf("unexpected detail: %s", d[0].Detail())
	}
}

func TestAddEnvVarDiag_NotFound(t *testing.T) {
	var d diag.Diagnostics
	err := winclient.NewEnvVarError(winclient.EnvVarErrorNotFound, "var not found", nil, nil)
	addEnvVarDiag(&d, "ImportState", err)
	if !d.HasError() {
		t.Fatal("expected error diagnostic")
	}
}

// ---------------------------------------------------------------------------
// Metadata + Schema + ConfigValidators
// ---------------------------------------------------------------------------

func TestEnvVarMetadata(t *testing.T) {
	r := &windowsEnvVarResource{}
	req := resource.MetadataRequest{ProviderTypeName: "windows"}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), req, resp)
	if resp.TypeName != "windows_environment_variable" {
		t.Errorf("TypeName = %q, want windows_environment_variable", resp.TypeName)
	}
}

func TestEnvVarSchema_HasRequiredAttributes(t *testing.T) {
	s := windowsEnvVarSchemaDefinition(context.Background())
	for _, k := range []string{"id", "name", "value", "value_wo", "value_wo_version", "scope", "expand", "timeouts"} {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
	if len(s.Attributes) != 8 {
		t.Errorf("schema has %d attributes, want 8", len(s.Attributes))
	}
}

// #574: value is Sensitive (and Optional — value_wo is the alternative),
// value_wo is Sensitive + WriteOnly.
func TestEnvVarSchema_ValueSensitivityAndWriteOnly(t *testing.T) {
	s := windowsEnvVarSchemaDefinition(context.Background())
	valAttr, ok := s.Attributes["value"].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("value is %T, want StringAttribute", s.Attributes["value"])
	}
	if !valAttr.Sensitive {
		t.Error("value must be Sensitive (#574)")
	}
	if valAttr.Required || !valAttr.Optional {
		t.Error("value must be Optional (value_wo is the alternative source)")
	}
	woAttr, ok := s.Attributes["value_wo"].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("value_wo is %T, want StringAttribute", s.Attributes["value_wo"])
	}
	if !woAttr.Sensitive || !woAttr.WriteOnly || !woAttr.Optional {
		t.Errorf("value_wo must be Sensitive+WriteOnly+Optional, got sensitive=%v writeOnly=%v optional=%v",
			woAttr.Sensitive, woAttr.WriteOnly, woAttr.Optional)
	}
	if _, ok := s.Attributes["value_wo_version"]; !ok {
		t.Error("schema missing value_wo_version")
	}
}

// #664: write-only rotation is in-place via Update — neither value_wo nor
// value_wo_version may carry RequiresReplace (that forced a
// destroy/recreate, leaving a window with the variable deleted/blanked).
// name and scope keep RequiresReplace (ForceNew).
func TestEnvVarSchema_RequiresReplaceOnlyNameAndScope(t *testing.T) {
	s := windowsEnvVarSchemaDefinition(context.Background())
	attrRequiresReplace := func(name string) bool {
		t.Helper()
		attr, ok := s.Attributes[name]
		if !ok {
			t.Fatalf("schema missing attribute %q", name)
		}
		var descs []string
		switch v := attr.(type) {
		case rschema.StringAttribute:
			for _, m := range v.PlanModifiers {
				descs = append(descs, m.Description(context.Background()), m.MarkdownDescription(context.Background()))
			}
		case rschema.Int64Attribute:
			for _, m := range v.PlanModifiers {
				descs = append(descs, m.Description(context.Background()), m.MarkdownDescription(context.Background()))
			}
		default:
			t.Fatalf("attribute %q is %T, want String/Int64 attribute", name, attr)
		}
		for _, d := range descs {
			// RequiresReplace() describes itself as destroy-and-recreate.
			l := strings.ToLower(d)
			if strings.Contains(l, "recreate") || strings.Contains(l, "replace") {
				return true
			}
		}
		return false
	}
	for _, name := range []string{"name", "scope"} {
		if !attrRequiresReplace(name) {
			t.Errorf("%s must keep RequiresReplace (ForceNew)", name)
		}
	}
	for _, name := range []string{"value_wo", "value_wo_version"} {
		if attrRequiresReplace(name) {
			t.Errorf("%s must NOT have RequiresReplace (#664: rotation is in-place via Update)", name)
		}
	}
}

func TestEnvVarSchema_ResourceLevelCall(t *testing.T) {
	r := &windowsEnvVarResource{}
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	if len(resp.Schema.Attributes) == 0 {
		t.Error("Schema() produced empty schema")
	}
}

func TestEnvVarConfigValidators_ReturnsSlice(t *testing.T) {
	r := &windowsEnvVarResource{}
	vs := r.ConfigValidators(context.Background())
	// ExactlyOneOf(value, value_wo) (#574) is the sole cross-attribute rule.
	if len(vs) != 1 {
		t.Errorf("ConfigValidators len = %d, want 1 (ExactlyOneOf value/value_wo)", len(vs))
	}
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

func TestEnvVarCreate_HappyPath(t *testing.T) {
	fake := &fakeEnvVarClient{setOut: okEvState()}
	r := &windowsEnvVarResource{client: fake}

	req := resource.CreateRequest{
		Plan: evPlan(t, nil),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{
			Schema: windowsEnvVarSchemaDefinition(context.Background()),
		},
	}
	r.Create(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", evDiagSummaries(resp.Diagnostics))
	}
	if fake.lastSetInput.Scope != winclient.EnvVarScopeMachine {
		t.Errorf("Set scope = %q, want machine", fake.lastSetInput.Scope)
	}
	if fake.lastSetInput.Name != "JAVA_HOME" {
		t.Errorf("Set name = %q, want JAVA_HOME", fake.lastSetInput.Name)
	}
}

func TestEnvVarCreate_ClientError(t *testing.T) {
	fake := &fakeEnvVarClient{
		setErr: winclient.NewEnvVarError(winclient.EnvVarErrorPermission, "no access", nil, nil),
	}
	r := &windowsEnvVarResource{client: fake}

	req := resource.CreateRequest{Plan: evPlan(t, nil)}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: windowsEnvVarSchemaDefinition(context.Background())},
	}
	r.Create(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error diagnostic from client Set error")
	}
}

func TestEnvVarCreate_BroadcastWarning(t *testing.T) {
	state := okEvState()
	state.BroadcastWarning = "SendMessageTimeout returned 0"
	fake := &fakeEnvVarClient{setOut: state}
	r := &windowsEnvVarResource{client: fake}

	req := resource.CreateRequest{Plan: evPlan(t, nil)}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: windowsEnvVarSchemaDefinition(context.Background())},
	}
	r.Create(context.Background(), req, resp)
	// Broadcast warning should NOT produce a diagnostic error
	if resp.Diagnostics.HasError() {
		t.Errorf("broadcast warning should not error: %v", evDiagSummaries(resp.Diagnostics))
	}
}

func TestEnvVarCreate_UserScope(t *testing.T) {
	state := &winclient.EnvVarState{
		Scope:  winclient.EnvVarScopeUser,
		Name:   "MY_VAR",
		Value:  "hello",
		Expand: false,
	}
	fake := &fakeEnvVarClient{setOut: state}
	r := &windowsEnvVarResource{client: fake}

	req := resource.CreateRequest{
		Plan: evPlan(t, map[string]tftypes.Value{
			"name":  tftypes.NewValue(tftypes.String, "MY_VAR"),
			"value": tftypes.NewValue(tftypes.String, "hello"),
			"scope": tftypes.NewValue(tftypes.String, "user"),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: windowsEnvVarSchemaDefinition(context.Background())},
	}
	r.Create(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", evDiagSummaries(resp.Diagnostics))
	}
	if fake.lastSetInput.Scope != winclient.EnvVarScopeUser {
		t.Errorf("Set scope = %q, want user", fake.lastSetInput.Scope)
	}
}

func TestEnvVarCreate_ExpandTrue(t *testing.T) {
	state := &winclient.EnvVarState{
		Scope:  winclient.EnvVarScopeMachine,
		Name:   "PATH_EXT",
		Value:  "%SystemRoot%\\system32",
		Expand: true,
	}
	fake := &fakeEnvVarClient{setOut: state}
	r := &windowsEnvVarResource{client: fake}

	req := resource.CreateRequest{
		Plan: evPlan(t, map[string]tftypes.Value{
			"name":   tftypes.NewValue(tftypes.String, "PATH_EXT"),
			"value":  tftypes.NewValue(tftypes.String, "%SystemRoot%\\system32"),
			"scope":  tftypes.NewValue(tftypes.String, "machine"),
			"expand": tftypes.NewValue(tftypes.Bool, true),
		}),
	}
	resp := &resource.CreateResponse{
		State: tfsdk.State{Schema: windowsEnvVarSchemaDefinition(context.Background())},
	}
	r.Create(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", evDiagSummaries(resp.Diagnostics))
	}
	if !fake.lastSetInput.Expand {
		t.Error("Set expand should be true")
	}
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

func TestEnvVarRead_HappyPath(t *testing.T) {
	fake := &fakeEnvVarClient{readOut: okEvState()}
	r := &windowsEnvVarResource{client: fake}

	req := resource.ReadRequest{
		State: evState(t, map[string]tftypes.Value{
			"id": tftypes.NewValue(tftypes.String, "machine:JAVA_HOME"),
		}),
	}
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: windowsEnvVarSchemaDefinition(context.Background())},
	}
	r.Read(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", evDiagSummaries(resp.Diagnostics))
	}
	if fake.lastReadScope != winclient.EnvVarScopeMachine {
		t.Errorf("Read scope = %q, want machine", fake.lastReadScope)
	}
	if fake.lastReadName != "JAVA_HOME" {
		t.Errorf("Read name = %q, want JAVA_HOME", fake.lastReadName)
	}
}

func TestEnvVarRead_NotFound_RemovesResource(t *testing.T) {
	fake := &fakeEnvVarClient{readOut: nil, readErr: nil}
	r := &windowsEnvVarResource{client: fake}

	req := resource.ReadRequest{
		State: evState(t, map[string]tftypes.Value{
			"id": tftypes.NewValue(tftypes.String, "machine:JAVA_HOME"),
		}),
	}
	// State must be properly initialised to detect RemoveResource
	resp := &resource.ReadResponse{
		State: tfsdk.State{
			Schema: windowsEnvVarSchemaDefinition(context.Background()),
			Raw:    evObj(map[string]tftypes.Value{"id": tftypes.NewValue(tftypes.String, "machine:JAVA_HOME")}),
		},
	}
	r.Read(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error on not-found: %v", evDiagSummaries(resp.Diagnostics))
	}
	// After RemoveResource the raw state should be null
	if !resp.State.Raw.IsNull() {
		t.Error("state should be null (RemoveResource) when variable not found")
	}
}

func TestEnvVarRead_ClientError(t *testing.T) {
	fake := &fakeEnvVarClient{
		readErr: winclient.NewEnvVarError(winclient.EnvVarErrorUnknown, "transport failed", nil, nil),
	}
	r := &windowsEnvVarResource{client: fake}

	req := resource.ReadRequest{
		State: evState(t, map[string]tftypes.Value{
			"id": tftypes.NewValue(tftypes.String, "machine:JAVA_HOME"),
		}),
	}
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: windowsEnvVarSchemaDefinition(context.Background())},
	}
	r.Read(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error diagnostic from client Read error")
	}
}

func TestEnvVarRead_MalformedID(t *testing.T) {
	fake := &fakeEnvVarClient{}
	r := &windowsEnvVarResource{client: fake}

	for _, badID := range []string{"nocolon", ":noname", "noscope:", ""} {
		req := resource.ReadRequest{
			State: evState(t, map[string]tftypes.Value{
				"id": tftypes.NewValue(tftypes.String, badID),
			}),
		}
		resp := &resource.ReadResponse{
			State: tfsdk.State{Schema: windowsEnvVarSchemaDefinition(context.Background())},
		}
		r.Read(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("expected error for malformed ID %q", badID)
		}
	}
}

func TestEnvVarRead_BadScope(t *testing.T) {
	fake := &fakeEnvVarClient{}
	r := &windowsEnvVarResource{client: fake}

	req := resource.ReadRequest{
		State: evState(t, map[string]tftypes.Value{
			"id": tftypes.NewValue(tftypes.String, "badscope:JAVA_HOME"),
		}),
	}
	resp := &resource.ReadResponse{
		State: tfsdk.State{Schema: windowsEnvVarSchemaDefinition(context.Background())},
	}
	r.Read(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error for unknown scope in ID")
	}
	if !strings.Contains(resp.Diagnostics[0].Summary(), "unknown scope") {
		t.Errorf("unexpected summary: %s", resp.Diagnostics[0].Summary())
	}
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

func TestEnvVarUpdate_HappyPath(t *testing.T) {
	newState := &winclient.EnvVarState{
		Scope:  winclient.EnvVarScopeMachine,
		Name:   "JAVA_HOME",
		Value:  "/new/path",
		Expand: true,
	}
	fake := &fakeEnvVarClient{setOut: newState}
	r := &windowsEnvVarResource{client: fake}

	req := resource.UpdateRequest{
		Plan: evPlan(t, map[string]tftypes.Value{
			"id":     tftypes.NewValue(tftypes.String, "machine:JAVA_HOME"),
			"value":  tftypes.NewValue(tftypes.String, "/new/path"),
			"expand": tftypes.NewValue(tftypes.Bool, true),
		}),
		State: evState(t, map[string]tftypes.Value{
			"id": tftypes.NewValue(tftypes.String, "machine:JAVA_HOME"),
		}),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: windowsEnvVarSchemaDefinition(context.Background())},
	}
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", evDiagSummaries(resp.Diagnostics))
	}
	if !fake.lastSetInput.Expand {
		t.Error("Update should pass expand=true to client")
	}
}

func TestEnvVarUpdate_ClientError(t *testing.T) {
	fake := &fakeEnvVarClient{
		setErr: winclient.NewEnvVarError(winclient.EnvVarErrorInvalidInput, "bad value", nil, nil),
	}
	r := &windowsEnvVarResource{client: fake}

	req := resource.UpdateRequest{
		Plan:  evPlan(t, nil),
		State: evState(t, map[string]tftypes.Value{"id": tftypes.NewValue(tftypes.String, "machine:JAVA_HOME")}),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: windowsEnvVarSchemaDefinition(context.Background())},
	}
	r.Update(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error diagnostic from client Set error")
	}
}

func TestEnvVarUpdate_BroadcastWarning(t *testing.T) {
	state := okEvState()
	state.BroadcastWarning = "timeout"
	fake := &fakeEnvVarClient{setOut: state}
	r := &windowsEnvVarResource{client: fake}

	req := resource.UpdateRequest{
		Plan:  evPlan(t, nil),
		State: evState(t, map[string]tftypes.Value{"id": tftypes.NewValue(tftypes.String, "machine:JAVA_HOME")}),
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: windowsEnvVarSchemaDefinition(context.Background())},
	}
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("broadcast warning should not error: %v", evDiagSummaries(resp.Diagnostics))
	}
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

func TestEnvVarDelete_HappyPath(t *testing.T) {
	fake := &fakeEnvVarClient{}
	r := &windowsEnvVarResource{client: fake}

	req := resource.DeleteRequest{
		State: evState(t, map[string]tftypes.Value{
			"id": tftypes.NewValue(tftypes.String, "machine:JAVA_HOME"),
		}),
	}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", evDiagSummaries(resp.Diagnostics))
	}
	if !fake.deleteCalled {
		t.Error("Delete should have called client.Delete")
	}
	if fake.lastDeleteScope != winclient.EnvVarScopeMachine {
		t.Errorf("Delete scope = %q, want machine", fake.lastDeleteScope)
	}
	if fake.lastDeleteName != "JAVA_HOME" {
		t.Errorf("Delete name = %q, want JAVA_HOME", fake.lastDeleteName)
	}
}

func TestEnvVarDelete_ClientError(t *testing.T) {
	fake := &fakeEnvVarClient{
		deleteErr: winclient.NewEnvVarError(winclient.EnvVarErrorPermission, "no access", nil, nil),
	}
	r := &windowsEnvVarResource{client: fake}

	req := resource.DeleteRequest{
		State: evState(t, map[string]tftypes.Value{
			"id": tftypes.NewValue(tftypes.String, "machine:JAVA_HOME"),
		}),
	}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error diagnostic from client Delete error")
	}
}

func TestEnvVarDelete_MalformedID_NoError(t *testing.T) {
	// Malformed state ID during Delete: nothing to delete, no error.
	fake := &fakeEnvVarClient{}
	r := &windowsEnvVarResource{client: fake}

	req := resource.DeleteRequest{
		State: evState(t, map[string]tftypes.Value{
			"id": tftypes.NewValue(tftypes.String, "nocolon"),
		}),
	}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Error("malformed ID during Delete should not error (nothing to delete)")
	}
	if fake.deleteCalled {
		t.Error("Delete should not be called for malformed ID")
	}
}

func TestEnvVarDelete_UserScope(t *testing.T) {
	fake := &fakeEnvVarClient{}
	r := &windowsEnvVarResource{client: fake}

	req := resource.DeleteRequest{
		State: evState(t, map[string]tftypes.Value{
			"id":    tftypes.NewValue(tftypes.String, "user:MY_VAR"),
			"scope": tftypes.NewValue(tftypes.String, "user"),
			"name":  tftypes.NewValue(tftypes.String, "MY_VAR"),
		}),
	}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", evDiagSummaries(resp.Diagnostics))
	}
	if fake.lastDeleteScope != winclient.EnvVarScopeUser {
		t.Errorf("Delete scope = %q, want user", fake.lastDeleteScope)
	}
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

func TestEnvVarImportState_HappyPath_Machine(t *testing.T) {
	fake := &fakeEnvVarClient{readOut: okEvState()}
	r := &windowsEnvVarResource{client: fake}

	req := resource.ImportStateRequest{ID: "machine:JAVA_HOME"}
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: windowsEnvVarSchemaDefinition(context.Background())},
	}
	r.ImportState(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", evDiagSummaries(resp.Diagnostics))
	}
}

// #664: import must not persist the observed (possibly secret) value in
// state. It stores value=null plus the state-only sentinel
// value_wo_version=0 (below the configured AtLeast(1) floor so the first
// apply always diffs), keeps the observed non-secret fields, and warns.
func TestEnvVarImportState_DoesNotPersistObservedValue(t *testing.T) {
	const canary = "canary-observed-secret-664"
	fake := &fakeEnvVarClient{readOut: &winclient.EnvVarState{
		Scope:  winclient.EnvVarScopeMachine,
		Name:   "JAVA_HOME",
		Value:  canary,
		Expand: true,
	}}
	r := &windowsEnvVarResource{client: fake}

	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: windowsEnvVarSchemaDefinition(context.Background())},
	}
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "machine:JAVA_HOME"}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", evDiagSummaries(resp.Diagnostics))
	}
	foundWarning := false
	for _, d := range resp.Diagnostics {
		if d.Severity() == diag.SeverityWarning && strings.Contains(d.Summary(), "not stored in state") {
			foundWarning = true
		}
	}
	if !foundWarning {
		t.Errorf("import must warn that the observed value was not stored, got: %v", evDiagSummaries(resp.Diagnostics))
	}
	var m windowsEnvVarModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("State.Get: %v", diags)
	}
	if !m.Value.IsNull() {
		t.Errorf("imported state value must be null (observed secret %q not persisted), got %q", canary, m.Value.ValueString())
	}
	if m.ValueWOVersion.IsNull() || m.ValueWOVersion.ValueInt64() != 0 {
		t.Errorf("imported state value_wo_version must be the 0 sentinel, got %v", m.ValueWOVersion)
	}
	if m.ID.ValueString() != "machine:JAVA_HOME" || m.Name.ValueString() != "JAVA_HOME" || m.Scope.ValueString() != "machine" {
		t.Errorf("imported identity fields wrong: %+v", m)
	}
	if !m.Expand.ValueBool() {
		t.Error("imported expand must carry the observed kind (true)")
	}
}

func TestEnvVarImportState_HappyPath_User(t *testing.T) {
	state := &winclient.EnvVarState{
		Scope:  winclient.EnvVarScopeUser,
		Name:   "MY_VAR",
		Value:  "hello",
		Expand: false,
	}
	fake := &fakeEnvVarClient{readOut: state}
	r := &windowsEnvVarResource{client: fake}

	req := resource.ImportStateRequest{ID: "user:MY_VAR"}
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: windowsEnvVarSchemaDefinition(context.Background())},
	}
	r.ImportState(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", evDiagSummaries(resp.Diagnostics))
	}
	if fake.lastReadScope != winclient.EnvVarScopeUser {
		t.Errorf("ImportState Read scope = %q, want user", fake.lastReadScope)
	}
}

func TestEnvVarImportState_MalformedID(t *testing.T) {
	fake := &fakeEnvVarClient{}
	r := &windowsEnvVarResource{client: fake}

	for _, badID := range []string{"nocolon", ":noname", "noscope:", ""} {
		req := resource.ImportStateRequest{ID: badID}
		resp := &resource.ImportStateResponse{
			State: tfsdk.State{Schema: windowsEnvVarSchemaDefinition(context.Background())},
		}
		r.ImportState(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("expected error for malformed import ID %q", badID)
		}
		if !strings.Contains(resp.Diagnostics[0].Summary(), "Invalid import ID") {
			t.Errorf("unexpected summary for %q: %s", badID, resp.Diagnostics[0].Summary())
		}
	}
}

func TestEnvVarImportState_UnknownScope(t *testing.T) {
	fake := &fakeEnvVarClient{}
	r := &windowsEnvVarResource{client: fake}

	req := resource.ImportStateRequest{ID: "badscope:JAVA_HOME"}
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: windowsEnvVarSchemaDefinition(context.Background())},
	}
	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error for unknown scope in import ID")
	}
}

func TestEnvVarImportState_NameContainsEquals(t *testing.T) {
	fake := &fakeEnvVarClient{}
	r := &windowsEnvVarResource{client: fake}

	req := resource.ImportStateRequest{ID: "machine:FOO=BAR"}
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: windowsEnvVarSchemaDefinition(context.Background())},
	}
	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error for '=' in variable name")
	}
	if !strings.Contains(resp.Diagnostics[0].Summary(), "illegal character") {
		t.Errorf("unexpected summary: %s", resp.Diagnostics[0].Summary())
	}
}

func TestEnvVarImportState_NotFound(t *testing.T) {
	// EC-10: import for non-existent variable returns error, not RemoveResource
	fake := &fakeEnvVarClient{readOut: nil, readErr: nil}
	r := &windowsEnvVarResource{client: fake}

	req := resource.ImportStateRequest{ID: "machine:NONEXISTENT"}
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: windowsEnvVarSchemaDefinition(context.Background())},
	}
	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error when importing non-existent variable")
	}
	if !strings.Contains(resp.Diagnostics[0].Summary(), "not found") {
		t.Errorf("unexpected summary: %s", resp.Diagnostics[0].Summary())
	}
}

func TestEnvVarImportState_ClientError(t *testing.T) {
	fake := &fakeEnvVarClient{
		readErr: winclient.NewEnvVarError(winclient.EnvVarErrorUnknown, "transport failure", nil, nil),
	}
	r := &windowsEnvVarResource{client: fake}

	req := resource.ImportStateRequest{ID: "machine:JAVA_HOME"}
	resp := &resource.ImportStateResponse{
		State: tfsdk.State{Schema: windowsEnvVarSchemaDefinition(context.Background())},
	}
	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error from client Read failure")
	}
}

// ---------------------------------------------------------------------------
// windowsEnvVarModel round-trip: verify tfsdk tags marshal correctly
// ---------------------------------------------------------------------------

func TestEnvVarModel_RoundTrip(t *testing.T) {
	s := windowsEnvVarSchemaDefinition(context.Background())
	cfg := tfsdk.Config{
		Schema: s,
		Raw:    evObj(nil),
	}

	var m windowsEnvVarModel
	diags := cfg.Get(context.Background(), &m)
	if diags.HasError() {
		t.Fatalf("Config.Get failed: %v", diags)
	}
	if m.Name.ValueString() != "JAVA_HOME" {
		t.Errorf("Name = %q, want JAVA_HOME", m.Name.ValueString())
	}
	if m.Scope.ValueString() != "machine" {
		t.Errorf("Scope = %q, want machine", m.Scope.ValueString())
	}
	if m.Value.ValueString() != "/usr/lib/jvm" {
		t.Errorf("Value = %q, want /usr/lib/jvm", m.Value.ValueString())
	}
	if m.Expand.ValueBool() != false {
		t.Errorf("Expand = %v, want false", m.Expand.ValueBool())
	}
}

func TestEnvVarModel_RoundTrip_ExpandTrue(t *testing.T) {
	s := windowsEnvVarSchemaDefinition(context.Background())
	cfg := tfsdk.Config{
		Schema: s,
		Raw: evObj(map[string]tftypes.Value{
			"expand": tftypes.NewValue(tftypes.Bool, true),
			"name":   tftypes.NewValue(tftypes.String, "MY_EXP"),
		}),
	}

	var m windowsEnvVarModel
	diags := cfg.Get(context.Background(), &m)
	if diags.HasError() {
		t.Fatalf("Config.Get failed: %v", diags)
	}
	if !m.Expand.ValueBool() {
		t.Error("Expand should be true")
	}
	if m.Name.ValueString() != "MY_EXP" {
		t.Errorf("Name = %q, want MY_EXP", m.Name.ValueString())
	}
}

// ---------------------------------------------------------------------------
// EnvVarError — Error() / Unwrap() / Is()
// ---------------------------------------------------------------------------

func TestEnvVarError_ErrorString(t *testing.T) {
	cause := errors.New("root cause")
	e := winclient.NewEnvVarError(winclient.EnvVarErrorUnknown, "something went wrong", cause, nil)
	if !strings.Contains(e.Error(), "root cause") {
		t.Errorf("Error() = %q, should contain root cause", e.Error())
	}
	if !strings.Contains(e.Error(), "windows_environment_variable") {
		t.Errorf("Error() = %q, should contain prefix", e.Error())
	}
}

func TestEnvVarError_ErrorStringNoCause(t *testing.T) {
	e := winclient.NewEnvVarError(winclient.EnvVarErrorPermission, "no cause", nil, nil)
	if strings.Contains(e.Error(), "nil") {
		t.Errorf("Error() should not include 'nil' when cause is nil: %q", e.Error())
	}
}

func TestEnvVarError_Is(t *testing.T) {
	e := winclient.NewEnvVarError(winclient.EnvVarErrorPermission, "msg", nil, nil)
	if !errors.Is(e, winclient.ErrEnvVarPermission) {
		t.Error("errors.Is should match by Kind")
	}
	if errors.Is(e, winclient.ErrEnvVarNotFound) {
		t.Error("errors.Is should not match different Kind")
	}
}

func TestEnvVarError_Unwrap(t *testing.T) {
	cause := errors.New("inner")
	e := winclient.NewEnvVarError(winclient.EnvVarErrorUnknown, "msg", cause, nil)
	if !errors.Is(e, cause) {
		t.Error("Unwrap should expose inner cause")
	}
}

func TestIsEnvVarError(t *testing.T) {
	e := winclient.NewEnvVarError(winclient.EnvVarErrorInvalidInput, "bad", nil, nil)
	if !winclient.IsEnvVarError(e, winclient.EnvVarErrorInvalidInput) {
		t.Error("IsEnvVarError should return true for matching kind")
	}
	if winclient.IsEnvVarError(e, winclient.EnvVarErrorPermission) {
		t.Error("IsEnvVarError should return false for different kind")
	}
	if winclient.IsEnvVarError(errors.New("plain"), winclient.EnvVarErrorUnknown) {
		t.Error("IsEnvVarError should return false for non-EnvVarError")
	}
}

// ---------------------------------------------------------------------------
// Sentinels
// ---------------------------------------------------------------------------

func TestEnvVarSentinels(t *testing.T) {
	sentinels := []*winclient.EnvVarError{
		winclient.ErrEnvVarNotFound,
		winclient.ErrEnvVarPermission,
		winclient.ErrEnvVarInvalidInput,
		winclient.ErrEnvVarUnknown,
	}
	for _, s := range sentinels {
		if s == nil {
			t.Error("sentinel should not be nil")
			continue
		}
		if s.Kind == "" {
			t.Error("sentinel Kind should not be empty")
		}
	}
}

// ---------------------------------------------------------------------------
// Configure error path
// ---------------------------------------------------------------------------

func TestEnvVarResource_Configure_WrongType(t *testing.T) {
	r := &windowsEnvVarResource{}
	req := resource.ConfigureRequest{ProviderData: "not-a-client"}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error for wrong ProviderData type")
	}
}

func TestEnvVarResource_Configure_Nil(t *testing.T) {
	r := &windowsEnvVarResource{}
	req := resource.ConfigureRequest{ProviderData: nil}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData should not produce error: %v", resp.Diagnostics)
	}
}

// ---------------------------------------------------------------------------
// Timeouts (issue #150): a stalled variable operation must surface a bounded
// diagnostic instead of blocking Terraform indefinitely.
// ---------------------------------------------------------------------------

func TestEnvVarSchema_HasTimeoutsBlock(t *testing.T) {
	s := windowsEnvVarSchemaDefinition(context.Background())
	if _, ok := s.Attributes["timeouts"]; !ok {
		t.Fatal("schema missing timeouts block (issue #150: CRUD must be time-bounded)")
	}
}

// hangEnvVarClient simulates the stalled transport from issue #150: Delete
// blocks until the passed context is done, then returns the context error —
// mirroring a variable operation that never answers.
type hangEnvVarClient struct {
	fakeEnvVarClient
}

func (f *hangEnvVarClient) Delete(ctx context.Context, _ winclient.EnvVarScope, _ string) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestEnvVarDelete_StalledTransportIsBounded(t *testing.T) {
	r := &windowsEnvVarResource{client: &hangEnvVarClient{}}

	prior := evState(t, map[string]tftypes.Value{
		"id":       tftypes.NewValue(tftypes.String, "machine:JAVA_HOME"),
		"timeouts": evTimeoutsValue("delete", "200ms"),
	})
	resp := &resource.DeleteResponse{State: prior}

	start := time.Now()
	r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
	elapsed := time.Since(start)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag when the transport stalls past the delete timeout")
	}
	if elapsed > 30*time.Second {
		t.Errorf("Delete blocked for %v with a 200ms timeout; the stalled-transport hang from issue #150 is back", elapsed)
	}
}

func TestEnvVarCreate_PreservesTimeouts(t *testing.T) {
	fake := &fakeEnvVarClient{
		setOut: &winclient.EnvVarState{
			Scope: winclient.EnvVarScopeMachine,
			Name:  "JAVA_HOME",
			Value: "/usr/lib/jvm",
		},
	}
	r := &windowsEnvVarResource{client: fake}

	plan := evPlan(t, map[string]tftypes.Value{
		"timeouts": evTimeoutsValue("create", "5m"),
	})
	resp := &resource.CreateResponse{State: evState(t, nil)}

	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create() unexpected errors: %v", resp.Diagnostics)
	}
	var m windowsEnvVarModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("State.Get: %v", diags)
	}
	got, diags := m.Timeouts.Create(context.Background(), envVarDefaultTimeout)
	if diags.HasError() {
		t.Fatalf("Timeouts.Create: %v", diags)
	}
	if got != 5*time.Minute {
		t.Errorf("Timeouts not preserved through Create state projection: create = %v, want 5m", got)
	}
}

func TestEnvVarImportState_SetsTypedNullTimeouts(t *testing.T) {
	// Exercises the real ImportState handler through a fake client. The
	// handler full-Sets a model with no prior timeouts, so a zero
	// timeouts.Value would be rejected by the framework — this fails with
	// error diagnostics unless evNullTimeouts() carries the schema's types.
	fake := &fakeEnvVarClient{
		readOut: &winclient.EnvVarState{
			Scope: winclient.EnvVarScopeMachine,
			Name:  "JAVA_HOME",
			Value: "/usr/lib/jvm",
		},
	}
	r := &windowsEnvVarResource{client: fake}

	resp := &resource.ImportStateResponse{State: evState(t, nil)}
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "machine:JAVA_HOME"}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ImportState: unexpected diags: %v", resp.Diagnostics)
	}
	var m windowsEnvVarModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("State.Get: %v", diags)
	}
	if m.Name.ValueString() != "JAVA_HOME" {
		t.Errorf("imported name = %q", m.Name.ValueString())
	}
	if !m.Timeouts.IsNull() {
		t.Errorf("imported timeouts should be null, got %v", m.Timeouts)
	}
}

// #574: write-only creation — the secret comes from config's
// value_wo, reaches the client, and is NOT persisted in state.
func TestEnvVarCreate_WriteOnlyValue(t *testing.T) {
	fake := &fakeEnvVarClient{setOut: okEvState()}
	r := &windowsEnvVarResource{client: fake}
	s := windowsEnvVarSchemaDefinition(context.Background())

	plan := evPlan(t, map[string]tftypes.Value{
		"value":            tftypes.NewValue(tftypes.String, nil),
		"value_wo":         tftypes.NewValue(tftypes.String, nil),
		"value_wo_version": tftypes.NewValue(tftypes.Number, 1),
	})
	config := tfsdk.Config{Schema: s, Raw: evObj(map[string]tftypes.Value{
		"value":            tftypes.NewValue(tftypes.String, nil),
		"value_wo":         tftypes.NewValue(tftypes.String, "s3cr3t-ref"),
		"value_wo_version": tftypes.NewValue(tftypes.Number, 1),
	})}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan, Config: config}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", evDiagSummaries(resp.Diagnostics))
	}
	if fake.lastSetInput.Value != "s3cr3t-ref" {
		t.Errorf("client input value = %q, want the write-only secret", fake.lastSetInput.Value)
	}
	var m windowsEnvVarModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if !m.Value.IsNull() {
		t.Errorf("write-only mode must keep state value null, got %q", m.Value.ValueString())
	}
	if m.ValueWOVersion.IsNull() || m.ValueWOVersion.ValueInt64() != 1 {
		t.Errorf("state must carry value_wo_version=1, got %v", m.ValueWOVersion)
	}
}

// #574: Read in write-only mode (version recorded) must not write the
// observed secret back into state.
func TestEnvVarRead_WriteOnlyKeepsValueNull(t *testing.T) {
	fake := &fakeEnvVarClient{readOut: okEvState()}
	r := &windowsEnvVarResource{client: fake}
	prior := evState(t, map[string]tftypes.Value{
		"id":               tftypes.NewValue(tftypes.String, "machine:JAVA_HOME"),
		"value":            tftypes.NewValue(tftypes.String, nil),
		"value_wo_version": tftypes.NewValue(tftypes.Number, 1),
	})
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: prior.Schema, Raw: prior.Raw.Copy()}}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", evDiagSummaries(resp.Diagnostics))
	}
	var m windowsEnvVarModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if !m.Value.IsNull() {
		t.Errorf("write-only Read must keep value null, got %q", m.Value.ValueString())
	}
}

// #664: Read after import (state-only sentinel version 0, value null) must
// keep value null — the gate checks IsNull/IsUnknown only, so the known 0
// sentinel takes the write-only branch. The observed secret is not written
// back into state and no drift is reported via a refreshed plain value.
func TestEnvVarRead_AfterImportSentinelKeepsValueNull(t *testing.T) {
	fake := &fakeEnvVarClient{readOut: &winclient.EnvVarState{
		Scope:  winclient.EnvVarScopeMachine,
		Name:   "JAVA_HOME",
		Value:  "canary-observed-secret-664",
		Expand: false,
	}}
	r := &windowsEnvVarResource{client: fake}
	prior := evState(t, map[string]tftypes.Value{
		"id":               tftypes.NewValue(tftypes.String, "machine:JAVA_HOME"),
		"value":            tftypes.NewValue(tftypes.String, nil),
		"value_wo_version": tftypes.NewValue(tftypes.Number, 0),
	})
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: prior.Schema, Raw: prior.Raw.Copy()}}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", evDiagSummaries(resp.Diagnostics))
	}
	var m windowsEnvVarModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if !m.Value.IsNull() {
		t.Errorf("Read after import must keep value null, got %q", m.Value.ValueString())
	}
	if m.ValueWOVersion.IsNull() || m.ValueWOVersion.ValueInt64() != 0 {
		t.Errorf("state must preserve the 0 sentinel version, got %v", m.ValueWOVersion)
	}
}

// #574: plain-value mode still round-trips the observed value.
func TestEnvVarRead_PlainValueRefreshes(t *testing.T) {
	fake := &fakeEnvVarClient{readOut: okEvState()}
	r := &windowsEnvVarResource{client: fake}
	prior := evState(t, map[string]tftypes.Value{
		"id": tftypes.NewValue(tftypes.String, "machine:JAVA_HOME"),
	})
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: prior.Schema, Raw: prior.Raw.Copy()}}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", evDiagSummaries(resp.Diagnostics))
	}
	var m windowsEnvVarModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.Value.ValueString() != "/usr/lib/jvm" {
		t.Errorf("plain Read must refresh value, got %q", m.Value.ValueString())
	}
}

// #574 review: an expand-only Update in write-only mode must forward
// the config secret to the client and keep state value null.
func TestEnvVarUpdate_WriteOnlyKeepsValueNull(t *testing.T) {
	fake := &fakeEnvVarClient{setOut: okEvState()}
	r := &windowsEnvVarResource{client: fake}
	s := windowsEnvVarSchemaDefinition(context.Background())

	plan := evPlan(t, map[string]tftypes.Value{
		"value":            tftypes.NewValue(tftypes.String, nil),
		"value_wo":         tftypes.NewValue(tftypes.String, nil),
		"value_wo_version": tftypes.NewValue(tftypes.Number, 1),
		"expand":           tftypes.NewValue(tftypes.Bool, true),
	})
	config := tfsdk.Config{Schema: s, Raw: evObj(map[string]tftypes.Value{
		"value":            tftypes.NewValue(tftypes.String, nil),
		"value_wo":         tftypes.NewValue(tftypes.String, "s3cr3t-ref"),
		"value_wo_version": tftypes.NewValue(tftypes.Number, 1),
		"expand":           tftypes.NewValue(tftypes.Bool, true),
	})}
	req := resource.UpdateRequest{Plan: plan, Config: config, State: evState(t, map[string]tftypes.Value{
		"value":            tftypes.NewValue(tftypes.String, nil),
		"value_wo_version": tftypes.NewValue(tftypes.Number, 1),
	})}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s}}
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", evDiagSummaries(resp.Diagnostics))
	}
	if fake.lastSetInput.Value != "s3cr3t-ref" {
		t.Errorf("Update must forward the write-only secret, got %q", fake.lastSetInput.Value)
	}
	var m windowsEnvVarModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if !m.Value.IsNull() {
		t.Errorf("write-only Update must keep state value null, got %q", m.Value.ValueString())
	}
	if m.ValueWOVersion.ValueInt64() != 1 {
		t.Errorf("state must carry value_wo_version=1, got %v", m.ValueWOVersion)
	}
}

// #664: bumping value_wo_version (1 -> 2) rotates the write-only value in
// place via Update: exactly one Set with the new configured secret, zero
// Delete (no destroy/recreate window), and state keeps value null at v2.
func TestEnvVarUpdate_WriteOnlyVersionBumpInPlace(t *testing.T) {
	fake := &fakeEnvVarClient{setOut: okEvState()}
	r := &windowsEnvVarResource{client: fake}
	s := windowsEnvVarSchemaDefinition(context.Background())

	plan := evPlan(t, map[string]tftypes.Value{
		"value":            tftypes.NewValue(tftypes.String, nil),
		"value_wo":         tftypes.NewValue(tftypes.String, nil),
		"value_wo_version": tftypes.NewValue(tftypes.Number, 2),
	})
	config := tfsdk.Config{Schema: s, Raw: evObj(map[string]tftypes.Value{
		"value":            tftypes.NewValue(tftypes.String, nil),
		"value_wo":         tftypes.NewValue(tftypes.String, "rotated-secret"),
		"value_wo_version": tftypes.NewValue(tftypes.Number, 2),
	})}
	req := resource.UpdateRequest{Plan: plan, Config: config, State: evState(t, map[string]tftypes.Value{
		"id":               tftypes.NewValue(tftypes.String, "machine:JAVA_HOME"),
		"value":            tftypes.NewValue(tftypes.String, nil),
		"value_wo_version": tftypes.NewValue(tftypes.Number, 1),
	})}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s}}
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", evDiagSummaries(resp.Diagnostics))
	}
	if fake.setCalls != 1 {
		t.Errorf("version bump must call Set exactly once (in-place Update), got %d calls", fake.setCalls)
	}
	if fake.lastSetInput.Value != "rotated-secret" {
		t.Errorf("Update must forward the new configured write-only secret, got %q", fake.lastSetInput.Value)
	}
	if fake.deleteCalled {
		t.Error("in-place rotation must never call Delete (no absent/blank window)")
	}
	var m windowsEnvVarModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if !m.Value.IsNull() {
		t.Errorf("write-only rotation must keep state value null, got %q", m.Value.ValueString())
	}
	if m.ValueWOVersion.IsNull() || m.ValueWOVersion.ValueInt64() != 2 {
		t.Errorf("state must carry value_wo_version=2, got %v", m.ValueWOVersion)
	}
}

// #664: import -> WO adoption. State carries the sentinel version 0 with
// value null; a config of value_wo + version 1 diffs against it (the
// sentinel is below every valid configured version) and the first apply
// reconciles in place via Update: one Set with the configured secret, no
// Delete.
func TestEnvVarUpdate_ImportSentinelWOAdoptionInPlace(t *testing.T) {
	fake := &fakeEnvVarClient{setOut: okEvState()}
	r := &windowsEnvVarResource{client: fake}
	s := windowsEnvVarSchemaDefinition(context.Background())

	plan := evPlan(t, map[string]tftypes.Value{
		"id":               tftypes.NewValue(tftypes.String, "machine:JAVA_HOME"),
		"value":            tftypes.NewValue(tftypes.String, nil),
		"value_wo":         tftypes.NewValue(tftypes.String, nil),
		"value_wo_version": tftypes.NewValue(tftypes.Number, 1),
	})
	config := tfsdk.Config{Schema: s, Raw: evObj(map[string]tftypes.Value{
		"id":               tftypes.NewValue(tftypes.String, "machine:JAVA_HOME"),
		"value":            tftypes.NewValue(tftypes.String, nil),
		"value_wo":         tftypes.NewValue(tftypes.String, "adopted-secret"),
		"value_wo_version": tftypes.NewValue(tftypes.Number, 1),
	})}
	req := resource.UpdateRequest{Plan: plan, Config: config, State: evState(t, map[string]tftypes.Value{
		"id":               tftypes.NewValue(tftypes.String, "machine:JAVA_HOME"),
		"value":            tftypes.NewValue(tftypes.String, nil),
		"value_wo_version": tftypes.NewValue(tftypes.Number, 0),
	})}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s}}
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", evDiagSummaries(resp.Diagnostics))
	}
	if fake.setCalls != 1 {
		t.Errorf("first WO apply after import must call Set exactly once, got %d calls", fake.setCalls)
	}
	if fake.lastSetInput.Value != "adopted-secret" {
		t.Errorf("Update must forward the configured write-only secret, got %q", fake.lastSetInput.Value)
	}
	if fake.deleteCalled {
		t.Error("import adoption must reconcile in place, never call Delete")
	}
	var m windowsEnvVarModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if !m.Value.IsNull() {
		t.Errorf("adopted write-only state must keep value null, got %q", m.Value.ValueString())
	}
	if m.ValueWOVersion.IsNull() || m.ValueWOVersion.ValueInt64() != 1 {
		t.Errorf("state must carry value_wo_version=1 after adoption, got %v", m.ValueWOVersion)
	}
}

// #664: import -> plain adoption (reviewer-requested counterpart to the WO
// adoption above). State carries the sentinel version 0 with value null; a
// config with a plain `value` (and no WO attributes) diffs against it and
// the first apply reconciles in place via Update: one Set with the plain
// value, no Delete, and the sentinel is cleared (version back to null) in
// the resulting state. A follow-up Read with the adopted state must then
// take the plain branch of the Read gate (version null) and refresh the
// observed value, instead of keeping value null as the WO gate would.
func TestEnvVarUpdate_ImportSentinelPlainAdoptionInPlace(t *testing.T) {
	const canaryPlain = "adopted-plain-value-664"
	fake := &fakeEnvVarClient{setOut: &winclient.EnvVarState{
		Scope:  winclient.EnvVarScopeMachine,
		Name:   "JAVA_HOME",
		Value:  canaryPlain,
		Expand: false,
	}}
	r := &windowsEnvVarResource{client: fake}
	s := windowsEnvVarSchemaDefinition(context.Background())

	plan := evPlan(t, map[string]tftypes.Value{
		"id":               tftypes.NewValue(tftypes.String, "machine:JAVA_HOME"),
		"value":            tftypes.NewValue(tftypes.String, canaryPlain),
		"value_wo":         tftypes.NewValue(tftypes.String, nil),
		"value_wo_version": tftypes.NewValue(tftypes.Number, nil),
	})
	config := tfsdk.Config{Schema: s, Raw: evObj(map[string]tftypes.Value{
		"id":               tftypes.NewValue(tftypes.String, "machine:JAVA_HOME"),
		"value":            tftypes.NewValue(tftypes.String, canaryPlain),
		"value_wo":         tftypes.NewValue(tftypes.String, nil),
		"value_wo_version": tftypes.NewValue(tftypes.Number, nil),
	})}
	req := resource.UpdateRequest{Plan: plan, Config: config, State: evState(t, map[string]tftypes.Value{
		"id":               tftypes.NewValue(tftypes.String, "machine:JAVA_HOME"),
		"value":            tftypes.NewValue(tftypes.String, nil),
		"value_wo_version": tftypes.NewValue(tftypes.Number, 0),
	})}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s}}
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", evDiagSummaries(resp.Diagnostics))
	}
	if fake.setCalls != 1 {
		t.Errorf("first plain apply after import must call Set exactly once, got %d calls", fake.setCalls)
	}
	if fake.lastSetInput.Value != canaryPlain {
		t.Errorf("Update must forward the configured plain value, got %q", fake.lastSetInput.Value)
	}
	if fake.deleteCalled {
		t.Error("plain import adoption must reconcile in place, never call Delete")
	}
	var m windowsEnvVarModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.Value.IsNull() || m.Value.ValueString() != canaryPlain {
		t.Errorf("adopted plain state must carry value=%q, got %v", canaryPlain, m.Value)
	}
	if !m.ValueWOVersion.IsNull() {
		t.Errorf("plain adoption must clear the 0 sentinel (value_wo_version null), got %v", m.ValueWOVersion)
	}

	// Follow-up Read on the adopted state (sentinel cleared, version null):
	// the plain branch of the Read gate must refresh the observed value.
	const refreshedPlain = "refreshed-plain-value-664"
	fake.readOut = &winclient.EnvVarState{
		Scope:  winclient.EnvVarScopeMachine,
		Name:   "JAVA_HOME",
		Value:  refreshedPlain,
		Expand: false,
	}
	readPrior := resp.State
	readResp := &resource.ReadResponse{State: tfsdk.State{Schema: readPrior.Schema, Raw: readPrior.Raw.Copy()}}
	r.Read(context.Background(), resource.ReadRequest{State: readPrior}, readResp)
	if readResp.Diagnostics.HasError() {
		t.Fatalf("Read after plain adoption: unexpected error: %v", evDiagSummaries(readResp.Diagnostics))
	}
	var rm windowsEnvVarModel
	if d := readResp.State.Get(context.Background(), &rm); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if rm.Value.IsNull() || rm.Value.ValueString() != refreshedPlain {
		t.Errorf("Read after plain adoption must refresh value to %q (plain gate branch), got %v", refreshedPlain, rm.Value)
	}
	if !rm.ValueWOVersion.IsNull() {
		t.Errorf("Read after plain adoption must keep value_wo_version null, got %v", rm.ValueWOVersion)
	}
}

// #574 review: neither value source configured fails closed instead
// of silently writing "".
func TestEnvVarCreate_MissingValueFailsClosed(t *testing.T) {
	fake := &fakeEnvVarClient{setOut: okEvState()}
	r := &windowsEnvVarResource{client: fake}
	plan := evPlan(t, map[string]tftypes.Value{
		"value":    tftypes.NewValue(tftypes.String, nil),
		"value_wo": tftypes.NewValue(tftypes.String, nil),
	})
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsEnvVarSchemaDefinition(context.Background())}}
	r.Create(context.Background(), resource.CreateRequest{Plan: plan}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("Create with neither value nor value_wo must error")
	}
	if fake.lastSetInput.Name != "" || fake.lastSetInput.Value != "" {
		t.Errorf("client must not be called on missing value, got %+v", fake.lastSetInput)
	}
}
