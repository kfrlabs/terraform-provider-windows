// Package provider — unit tests for windows_registry_value resource.
//
// These tests exercise validators, helpers, and CRUD handlers without SSH.
// A fakeRegistryValueClient is injected into windowsRegistryValueResource.client.
//
// Edge cases covered (aligned with spec EC-* identifiers):
//
//	CV-1  REG_SZ/REG_EXPAND_SZ: value_string required + no conflict attrs
//	CV-2  REG_DWORD: value_string required, uint32 range
//	CV-3  REG_QWORD: value_string required, uint64 range
//	CV-4  REG_MULTI_SZ: value_strings required (empty [] valid)
//	CV-5  REG_BINARY: value_binary required
//	CV-6  REG_NONE: no value attrs allowed
//	CV-7  expand_environment_variables=true requires REG_EXPAND_SZ
//	EC-3  Create: type_conflict → diagnostic error
//	EC-4  Read: value not found → RemoveResource
//	EC-12 Delete: idempotent (transparent to provider)
//	EC-13 ImportState: malformed ID → diagnostic error
//	hiveEnumValidator: uppercase-only valid hive / lowercase rejected (contract B+)
//	registryPathValidator: valid path / hive prefix / regex fail
//	hexEvenLengthValidator: odd/even lengths
//	(no normalising plan modifier on hive: Terraform core rejects plan-time
//	rewrite of a known Required-only config value)
//	addRVDiag: type_conflict / permission / invalid_input / unknown / plain error
//	rvID: composite ID format
//	rvModelToInput: model → input conversion for all types
//	applyRVState: state update for all 7 value kinds
package provider

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// fakeRegistryValueClient
// ---------------------------------------------------------------------------

type fakeRegistryValueClient struct {
	setOut    *winclient.RegistryValueState
	setErr    error
	readOut   *winclient.RegistryValueState
	readErr   error
	deleteErr error

	lastSetInput   winclient.RegistryValueInput
	lastReadHive   string
	lastReadPath   string
	lastReadName   string
	lastReadExpand bool
	deleteCalled   bool
}

func (f *fakeRegistryValueClient) Set(_ context.Context, input winclient.RegistryValueInput) (*winclient.RegistryValueState, error) {
	f.lastSetInput = input
	return f.setOut, f.setErr
}
func (f *fakeRegistryValueClient) Read(_ context.Context, hive, path, name string, expand bool) (*winclient.RegistryValueState, error) {
	f.lastReadHive = hive
	f.lastReadPath = path
	f.lastReadName = name
	f.lastReadExpand = expand
	return f.readOut, f.readErr
}
func (f *fakeRegistryValueClient) Delete(_ context.Context, _, _, _ string) error {
	f.deleteCalled = true
	return f.deleteErr
}

// ---------------------------------------------------------------------------
// tftypes helpers for registry value schema
// ---------------------------------------------------------------------------

func registryValueObjectType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                           tftypes.String,
		"hive":                         tftypes.String,
		"path":                         tftypes.String,
		"name":                         tftypes.String,
		"type":                         tftypes.String,
		"value_string":                 tftypes.String,
		"value_string_expanded":        tftypes.String,
		"value_strings":                tftypes.List{ElementType: tftypes.String},
		"value_binary":                 tftypes.String,
		"value_string_wo":              tftypes.String,
		"value_strings_wo":             tftypes.List{ElementType: tftypes.String},
		"value_binary_wo":              tftypes.String,
		"value_wo_version":             tftypes.Number,
		"expand_environment_variables": tftypes.Bool,
		"timeouts": tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": tftypes.String,
			"read":   tftypes.String,
			"update": tftypes.String,
			"delete": tftypes.String,
		}},
	}}
}

// rvObjBase returns the base tftypes.Value map with sensible REG_SZ defaults.
func rvObjBase() map[string]tftypes.Value {
	return map[string]tftypes.Value{
		"id":                           tftypes.NewValue(tftypes.String, nil),
		"hive":                         tftypes.NewValue(tftypes.String, "HKLM"),
		"path":                         tftypes.NewValue(tftypes.String, `SOFTWARE\MyApp`),
		"name":                         tftypes.NewValue(tftypes.String, "Version"),
		"type":                         tftypes.NewValue(tftypes.String, "REG_SZ"),
		"value_string":                 tftypes.NewValue(tftypes.String, "1.0.0"),
		"value_string_expanded":        tftypes.NewValue(tftypes.String, nil),
		"value_strings":                tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, nil),
		"value_binary":                 tftypes.NewValue(tftypes.String, nil),
		"value_string_wo":              tftypes.NewValue(tftypes.String, nil),
		"value_strings_wo":             tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, nil),
		"value_binary_wo":              tftypes.NewValue(tftypes.String, nil),
		"value_wo_version":             tftypes.NewValue(tftypes.Number, nil),
		"expand_environment_variables": tftypes.NewValue(tftypes.Bool, false),
		"timeouts": tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": tftypes.String,
			"read":   tftypes.String,
			"update": tftypes.String,
			"delete": tftypes.String,
		}}, nil),
	}
}

// rvObj builds a tftypes.Value with defaults overridden by the given map.
func rvObj(overrides map[string]tftypes.Value) tftypes.Value {
	base := rvObjBase()
	for k, v := range overrides {
		base[k] = v
	}
	return tftypes.NewValue(registryValueObjectType(), base)
}

// rvConfig builds a tfsdk.Config for the registry value schema.
func rvConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	s := windowsRegistryValueSchemaDefinition(context.Background())
	return tfsdk.Config{Raw: rvObj(overrides), Schema: s}
}

// okRVState returns a minimal REG_SZ RegistryValueState for mocking Set/Read returns.
func okRVState() *winclient.RegistryValueState {
	v := "1.0.0"
	return &winclient.RegistryValueState{
		Hive:        "HKLM",
		Path:        `SOFTWARE\MyApp`,
		Name:        "Version",
		Kind:        winclient.RegistryValueKindString,
		ValueString: &v,
	}
}

// rvDiagSummaries extracts diagnostic summaries for assertion helpers.
func rvDiagSummaries(d diag.Diagnostics) []string {
	out := make([]string, 0, len(d))
	for _, x := range d {
		out = append(out, x.Summary()+": "+x.Detail())
	}
	return out
}

// ---------------------------------------------------------------------------
// Metadata + Schema
// ---------------------------------------------------------------------------

func TestRegistryValueMetadata(t *testing.T) {
	r := &windowsRegistryValueResource{}
	req := resource.MetadataRequest{ProviderTypeName: "windows"}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), req, resp)
	if resp.TypeName != "windows_registry_value" {
		t.Errorf("TypeName = %q, want windows_registry_value", resp.TypeName)
	}
}

func TestRegistryValueSchema_HasRequiredAttributes(t *testing.T) {
	s := windowsRegistryValueSchemaDefinition(context.Background())
	for _, k := range []string{
		"id", "hive", "path", "name", "type",
		"value_string", "value_string_expanded", "value_strings", "value_binary",
		"value_string_wo", "value_strings_wo", "value_binary_wo", "value_wo_version",
		"expand_environment_variables", "timeouts",
	} {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
}

func TestRegistryValueSchema_ResourceLevelCall(t *testing.T) {
	r := &windowsRegistryValueResource{}
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	if len(resp.Schema.Attributes) == 0 {
		t.Error("Schema() produced empty schema")
	}
}

// TestRegistryValueSchema_SecretValuesSensitive (issue #323): registry value
// payloads may carry secrets (passwords, tokens, keys), so value_string and
// value_binary are Sensitive and Terraform masks them in plans and state
// displays. There is no WriteOnly variant: the value is read back on refresh.
func TestRegistryValueSchema_SecretValuesSensitive(t *testing.T) {
	r := &windowsRegistryValueResource{}
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Schema diagnostics: %v", resp.Diagnostics)
	}
	for _, name := range []string{"value_string", "value_binary"} {
		attr, ok := resp.Schema.Attributes[name]
		if !ok {
			t.Fatalf("schema missing attribute %q", name)
		}
		strAttr, ok := attr.(schema.StringAttribute)
		if !ok {
			t.Fatalf("attribute %q must be a StringAttribute, got %T", name, attr)
		}
		if !strAttr.Sensitive {
			t.Errorf("attribute %q must be Sensitive (issue #323)", name)
		}
		if !strAttr.Optional {
			t.Errorf("attribute %q must stay Optional", name)
		}
	}
}

// #560: value_string_expanded is Computed + Sensitive (never configured),
// mirroring value_string's sensitivity because it carries the same payload.
func TestRegistryValueSchema_ValueStringExpandedComputedSensitive(t *testing.T) {
	s := windowsRegistryValueSchemaDefinition(context.Background())
	attr, ok := s.Attributes["value_string_expanded"]
	if !ok {
		t.Fatal("schema missing attribute value_string_expanded (#560)")
	}
	strAttr, ok := attr.(schema.StringAttribute)
	if !ok {
		t.Fatalf("value_string_expanded must be a StringAttribute, got %T", attr)
	}
	if !strAttr.Computed {
		t.Error("value_string_expanded must be Computed")
	}
	if strAttr.Optional || strAttr.Required {
		t.Error("value_string_expanded must be neither Optional nor Required")
	}
	if !strAttr.Sensitive {
		t.Error("value_string_expanded must be Sensitive (#560)")
	}
}

func TestRegistryValueConfigValidators_NotEmpty(t *testing.T) {
	r := &windowsRegistryValueResource{}
	vs := r.ConfigValidators(context.Background())
	if len(vs) == 0 {
		t.Error("ConfigValidators must return at least one validator")
	}
}

// ---------------------------------------------------------------------------
// hiveEnumValidator
// ---------------------------------------------------------------------------

func TestHiveEnumValidator_ValidHives(t *testing.T) {
	v := hiveEnumValidator{}
	for _, hive := range []string{"HKLM", "HKCU", "HKCR", "HKU", "HKCC"} {
		req := validator.StringRequest{
			Path:        path.Root("hive"),
			ConfigValue: types.StringValue(hive),
		}
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("hive %q should be valid, got diag: %v", hive, resp.Diagnostics)
		}
	}
}

func TestHiveEnumValidator_InvalidHive(t *testing.T) {
	v := hiveEnumValidator{}
	for _, hive := range []string{"HKEY_LOCAL_MACHINE", "invalid", "", "HKXX", "hklm", "hkcu", "hkcr", "hku", "hkcc", "Hklm"} {
		req := validator.StringRequest{
			Path:        path.Root("hive"),
			ConfigValue: types.StringValue(hive),
		}
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("hive %q should be invalid", hive)
		}
	}
}

func TestHiveEnumValidator_LowercaseDiagnosticMentionsUppercase(t *testing.T) {
	v := hiveEnumValidator{}
	req := validator.StringRequest{
		Path:        path.Root("hive"),
		ConfigValue: types.StringValue("hkcu"),
	}
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("lowercase hive should be invalid")
	}
	if !strings.Contains(resp.Diagnostics[0].Detail(), "uppercase") {
		t.Errorf("diagnostic should tell the user to use uppercase, got: %v", resp.Diagnostics)
	}
}

// #637 C3 (config leg): lowercase and mixed-case hives are rejected with
// the EC-6a wording that ImportState now mirrors, so config, import and
// the data source behave identically.
func TestHiveEnumValidator_LowercaseMixedCase_637(t *testing.T) {
	v := hiveEnumValidator{}
	for _, hive := range []string{"hklm", "HkLm"} {
		req := validator.StringRequest{
			Path:        path.Root("hive"),
			ConfigValue: types.StringValue(hive),
		}
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("config hive %q should be rejected (#637 C3)", hive)
			continue
		}
		detail := resp.Diagnostics[0].Detail()
		for _, want := range []string{"hive must be uppercase", "(EC-6a)", `got "` + hive + `"`} {
			if !strings.Contains(detail, want) {
				t.Errorf("config hive %q: expected diagnostic to contain %q, got: %q", hive, want, detail)
			}
		}
	}
}

func TestHiveEnumValidator_NullUnknown(t *testing.T) {
	v := hiveEnumValidator{}
	// Null — no error
	req := validator.StringRequest{Path: path.Root("hive"), ConfigValue: types.StringNull()}
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Error("null hive should not produce error")
	}
	// Unknown — no error
	req2 := validator.StringRequest{Path: path.Root("hive"), ConfigValue: types.StringUnknown()}
	resp2 := &validator.StringResponse{}
	v.ValidateString(context.Background(), req2, resp2)
	if resp2.Diagnostics.HasError() {
		t.Error("unknown hive should not produce error")
	}
}

func TestHiveEnumValidator_Descriptions(t *testing.T) {
	v := hiveEnumValidator{}
	if v.Description(context.Background()) == "" {
		t.Error("Description is empty")
	}
	if v.MarkdownDescription(context.Background()) == "" {
		t.Error("MarkdownDescription is empty")
	}
}

// ---------------------------------------------------------------------------
// registryPathValidator
// ---------------------------------------------------------------------------

func TestRegistryPathValidator_ValidPaths(t *testing.T) {
	v := registryPathValidator{}
	for _, p := range []string{
		`SOFTWARE\MyApp`,
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Run`,
		`SOFTWARE\My App`,
		`MyKey`,
		`A\B\C`,
	} {
		req := validator.StringRequest{Path: path.Root("path"), ConfigValue: types.StringValue(p)}
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("path %q should be valid", p)
		}
	}
}

func TestRegistryPathValidator_HivePrefix(t *testing.T) {
	v := registryPathValidator{}
	for _, p := range []string{
		`HKLM\SOFTWARE\MyApp`,
		`hklm\SOFTWARE`,
		`HKEY_LOCAL_MACHINE\SOFTWARE`,
		`HKCU\SOFTWARE`,
	} {
		req := validator.StringRequest{Path: path.Root("path"), ConfigValue: types.StringValue(p)}
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("path with hive prefix %q should be invalid (EC-6b)", p)
		}
	}
}

func TestRegistryPathValidator_InvalidPaths(t *testing.T) {
	v := registryPathValidator{}
	// Leading backslash, trailing backslash, empty, double backslash,
	// whitespace-only path, whitespace-only segment, dot segment (padded)
	for _, p := range []string{`\SOFTWARE`, `SOFTWARE\`, ``, `SOFTWARE\\MyApp`, `   `, `SOFTWARE\   \Foo`, ` . `, `SOFTWARE\ . \Foo`} {
		req := validator.StringRequest{Path: path.Root("path"), ConfigValue: types.StringValue(p)}
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("path %q should be invalid", p)
		}
	}
}

func TestRegistryPathValidator_NullUnknown(t *testing.T) {
	v := registryPathValidator{}
	req := validator.StringRequest{Path: path.Root("path"), ConfigValue: types.StringNull()}
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Error("null path should not produce error")
	}
}

func TestRegistryPathValidator_Descriptions(t *testing.T) {
	v := registryPathValidator{}
	if v.Description(context.Background()) == "" {
		t.Error("Description is empty")
	}
	if v.MarkdownDescription(context.Background()) == "" {
		t.Error("MarkdownDescription is empty")
	}
}

// ---------------------------------------------------------------------------
// hexEvenLengthValidator
// ---------------------------------------------------------------------------

func TestHexEvenLengthValidator_EvenLength(t *testing.T) {
	v := hexEvenLengthValidator{}
	for _, hex := range []string{"", "ab", "deadbeef", "0102030405060708"} {
		req := validator.StringRequest{Path: path.Root("value_binary"), ConfigValue: types.StringValue(hex)}
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("hex %q (len=%d) should be valid", hex, len(hex))
		}
	}
}

func TestHexEvenLengthValidator_OddLength(t *testing.T) {
	v := hexEvenLengthValidator{}
	for _, hex := range []string{"a", "abc", "deadbee"} {
		req := validator.StringRequest{Path: path.Root("value_binary"), ConfigValue: types.StringValue(hex)}
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("hex %q (len=%d) should be invalid (EC-8)", hex, len(hex))
		}
	}
}

func TestHexEvenLengthValidator_NullValue(t *testing.T) {
	v := hexEvenLengthValidator{}
	req := validator.StringRequest{Path: path.Root("value_binary"), ConfigValue: types.StringNull()}
	resp := &validator.StringResponse{}
	v.ValidateString(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Error("null value_binary should not produce error")
	}
}

func TestHexEvenLengthValidator_Descriptions(t *testing.T) {
	v := hexEvenLengthValidator{}
	if v.Description(context.Background()) == "" {
		t.Error("Description is empty")
	}
	if v.MarkdownDescription(context.Background()) == "" {
		t.Error("MarkdownDescription is empty")
	}
}

// ---------------------------------------------------------------------------
// hive schema: no normalising plan modifier (contract B+)
// ---------------------------------------------------------------------------

func TestHiveSchema_NoNormalizeModifier(t *testing.T) {
	s := windowsRegistryValueSchemaDefinition(context.Background())
	hiveAttr, ok := s.Attributes["hive"]
	if !ok {
		t.Fatal("schema missing hive attribute")
	}
	type describer interface{ GetDescription() string }
	d, ok := hiveAttr.(describer)
	if !ok {
		t.Fatal("hive attribute does not expose a description")
	}
	if strings.Contains(d.GetDescription(), "case-insensitive") {
		t.Errorf("hive description must not promise case-insensitive normalisation, got: %q", d.GetDescription())
	}
	if !strings.Contains(d.GetDescription(), "uppercase") {
		t.Errorf("hive description must document the uppercase-only contract, got: %q", d.GetDescription())
	}
}

// (Contract B+: lowercase hive is rejected by hiveEnumValidator with an
// explicit "must be uppercase" diagnostic; see
// TestHiveEnumValidator_LowercaseDiagnosticMentionsUppercase.)

// (Contract B+: no plan-time normalisation; null/unknown pass through
// validation untouched — see TestHiveEnumValidator_NullUnknown.)

// ---------------------------------------------------------------------------
// ConfigValidators — CV-1..CV-7
// ---------------------------------------------------------------------------

// buildRVValidateReq builds a resource.ValidateConfigRequest for the CV tests.
func buildRVValidateReq(t *testing.T, overrides map[string]tftypes.Value) resource.ValidateConfigRequest {
	t.Helper()
	return resource.ValidateConfigRequest{Config: rvConfig(t, overrides)}
}

// CV-1: REG_SZ — value_string required (empty string is valid state, R2-01)
func TestCV1_REG_SZ_Valid(t *testing.T) {
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, nil) // defaults: type=REG_SZ, value_string="1.0.0"
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("REG_SZ with value_string should be valid: %v", rvDiagSummaries(resp.Diagnostics))
	}
}

func TestCV1_REG_SZ_MissingValueString(t *testing.T) {
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"value_string": tftypes.NewValue(tftypes.String, nil),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("REG_SZ without value_string should fail CV-1")
	}
}

func TestCV1_REG_SZ_EmptyValueString(t *testing.T) {
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"value_string": tftypes.NewValue(tftypes.String, ""),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Error("REG_SZ with empty value_string should pass CV-1 (empty string is valid Windows state, R2-01)")
	}
}

func TestCV1_REG_SZ_ForbiddenValueStrings(t *testing.T) {
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"value_strings": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{
			tftypes.NewValue(tftypes.String, "x"),
		}),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("REG_SZ with value_strings set should fail CV-1")
	}
}

func TestCV1_REG_SZ_ForbiddenValueBinary(t *testing.T) {
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"value_binary": tftypes.NewValue(tftypes.String, "deadbeef"),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("REG_SZ with value_binary set should fail CV-1")
	}
}

func TestCV1_REG_EXPAND_SZ_Valid(t *testing.T) {
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type":         tftypes.NewValue(tftypes.String, "REG_EXPAND_SZ"),
		"value_string": tftypes.NewValue(tftypes.String, "%PATH%"),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("REG_EXPAND_SZ with value_string should be valid: %v", rvDiagSummaries(resp.Diagnostics))
	}
}

// #636 C3: REG_SZ / REG_EXPAND_SZ keep their string handling — an empty
// string and strings that merely look non-canonical-as-a-number ("001")
// are valid Windows state and must not gain a canonical/range error from
// the CV-2/CV-3 decimal checks.
func TestCV1_REG_SZ_EXPAND_SZ_EmptyAndNumericLike_636(t *testing.T) {
	for _, typ := range []string{"REG_SZ", "REG_EXPAND_SZ"} {
		for _, val := range []string{"", "001"} {
			v := registryValueTypeDataValidator{}
			req := buildRVValidateReq(t, map[string]tftypes.Value{
				"type":         tftypes.NewValue(tftypes.String, typ),
				"value_string": tftypes.NewValue(tftypes.String, val),
			})
			resp := &resource.ValidateConfigResponse{}
			v.ValidateResource(context.Background(), req, resp)
			if resp.Diagnostics.HasError() {
				t.Errorf("type=%s value_string=%q should be valid (C3, #636): %v", typ, val, rvDiagSummaries(resp.Diagnostics))
			}
		}
	}
}

// CV-2: REG_DWORD
func TestCV2_REG_DWORD_Valid(t *testing.T) {
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type":         tftypes.NewValue(tftypes.String, "REG_DWORD"),
		"value_string": tftypes.NewValue(tftypes.String, "4294967295"),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("REG_DWORD with valid uint32 should be valid: %v", rvDiagSummaries(resp.Diagnostics))
	}
}

func TestCV2_REG_DWORD_MissingValueString(t *testing.T) {
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type":         tftypes.NewValue(tftypes.String, "REG_DWORD"),
		"value_string": tftypes.NewValue(tftypes.String, nil),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("REG_DWORD without value_string should fail CV-2")
	}
}

func TestCV2_REG_DWORD_Overflow(t *testing.T) {
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type":         tftypes.NewValue(tftypes.String, "REG_DWORD"),
		"value_string": tftypes.NewValue(tftypes.String, "4294967296"),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("REG_DWORD overflow should fail CV-2")
	}
}

func TestCV2_REG_DWORD_ForbiddenValueStrings(t *testing.T) {
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type":         tftypes.NewValue(tftypes.String, "REG_DWORD"),
		"value_string": tftypes.NewValue(tftypes.String, "42"),
		"value_strings": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{
			tftypes.NewValue(tftypes.String, "x"),
		}),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("REG_DWORD with value_strings should fail CV-2")
	}
}

// #636 C1 (CV-2): non-canonical REG_DWORD spellings are numerically in
// range but would perpetual-diff against the canonicalised read-back, so
// they must fail at plan time with a diagnostic naming the canonical form.
func TestCV2_REG_DWORD_NonCanonical_636(t *testing.T) {
	for _, tc := range []struct{ value, canonical string }{
		{"001", "1"},
		{"+1", "1"},
		{"00", "0"},
	} {
		t.Run(tc.value, func(t *testing.T) {
			v := registryValueTypeDataValidator{}
			req := buildRVValidateReq(t, map[string]tftypes.Value{
				"type":         tftypes.NewValue(tftypes.String, "REG_DWORD"),
				"value_string": tftypes.NewValue(tftypes.String, tc.value),
			})
			resp := &resource.ValidateConfigResponse{}
			v.ValidateResource(context.Background(), req, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatalf("REG_DWORD value_string=%q should fail CV-2 canonical check (#636)", tc.value)
			}
			found := false
			for _, d := range resp.Diagnostics {
				dp, ok := d.(diag.DiagnosticWithPath)
				if !ok || !dp.Path().Equal(path.Root("value_string")) {
					continue
				}
				if strings.Contains(d.Detail(), `canonical decimal form "`+tc.canonical+`"`) &&
					strings.Contains(d.Detail(), `got "`+tc.value+`"`) {
					found = true
				}
			}
			if !found {
				t.Errorf("REG_DWORD value_string=%q: expected value_string diagnostic naming canonical %q, got: %v",
					tc.value, tc.canonical, rvDiagSummaries(resp.Diagnostics))
			}
		})
	}
}

// #636 guard (CV-2): a signed out-of-range spelling is a range failure,
// not a canonical-spelling failure — "+4294967296" must keep the generic
// range diagnostic and must not gain a canonical-form diagnostic.
func TestCV2_REG_DWORD_SignedOverflow_636(t *testing.T) {
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type":         tftypes.NewValue(tftypes.String, "REG_DWORD"),
		"value_string": tftypes.NewValue(tftypes.String, "+4294967296"),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("REG_DWORD value_string=\"+4294967296\" should fail CV-2 range check (#636)")
	}
	foundRange := false
	for _, d := range resp.Diagnostics {
		dp, ok := d.(diag.DiagnosticWithPath)
		if !ok || !dp.Path().Equal(path.Root("value_string")) {
			continue
		}
		if strings.Contains(d.Detail(), "canonical decimal form") {
			t.Errorf("REG_DWORD signed overflow must not produce a canonical-form diagnostic, got: %v", rvDiagSummaries(resp.Diagnostics))
		}
		if strings.Contains(d.Detail(), `must be a decimal integer in [0,4294967295]; got "+4294967296"`) {
			foundRange = true
		}
	}
	if !foundRange {
		t.Errorf("REG_DWORD signed overflow: expected value_string range diagnostic, got: %v", rvDiagSummaries(resp.Diagnostics))
	}
}

// #636 C1 (CV-2): canonical REG_DWORD spellings still validate.
func TestCV2_REG_DWORD_ValidCanonical_636(t *testing.T) {
	for _, val := range []string{"0", "1", "4294967295"} {
		v := registryValueTypeDataValidator{}
		req := buildRVValidateReq(t, map[string]tftypes.Value{
			"type":         tftypes.NewValue(tftypes.String, "REG_DWORD"),
			"value_string": tftypes.NewValue(tftypes.String, val),
		})
		resp := &resource.ValidateConfigResponse{}
		v.ValidateResource(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("REG_DWORD canonical value_string=%q should be valid (#636): %v", val, rvDiagSummaries(resp.Diagnostics))
		}
	}
}

// CV-3: REG_QWORD
func TestCV3_REG_QWORD_Valid(t *testing.T) {
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type":         tftypes.NewValue(tftypes.String, "REG_QWORD"),
		"value_string": tftypes.NewValue(tftypes.String, "18446744073709551615"),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("REG_QWORD with valid uint64 should be valid: %v", rvDiagSummaries(resp.Diagnostics))
	}
}

func TestCV3_REG_QWORD_Overflow(t *testing.T) {
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type":         tftypes.NewValue(tftypes.String, "REG_QWORD"),
		"value_string": tftypes.NewValue(tftypes.String, "18446744073709551616"),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("REG_QWORD overflow should fail CV-3")
	}
}

func TestCV3_REG_QWORD_ForbiddenValueBinary(t *testing.T) {
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type":         tftypes.NewValue(tftypes.String, "REG_QWORD"),
		"value_string": tftypes.NewValue(tftypes.String, "42"),
		"value_binary": tftypes.NewValue(tftypes.String, "deadbeef"),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("REG_QWORD with value_binary should fail CV-3")
	}
}

// #636 C1 (CV-3): non-canonical REG_QWORD spellings must fail at plan
// time with a diagnostic naming the canonical form (see CV-2 above).
func TestCV3_REG_QWORD_NonCanonical_636(t *testing.T) {
	for _, tc := range []struct{ value, canonical string }{
		{"00042", "42"},
		{"+42", "42"},
	} {
		t.Run(tc.value, func(t *testing.T) {
			v := registryValueTypeDataValidator{}
			req := buildRVValidateReq(t, map[string]tftypes.Value{
				"type":         tftypes.NewValue(tftypes.String, "REG_QWORD"),
				"value_string": tftypes.NewValue(tftypes.String, tc.value),
			})
			resp := &resource.ValidateConfigResponse{}
			v.ValidateResource(context.Background(), req, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatalf("REG_QWORD value_string=%q should fail CV-3 canonical check (#636)", tc.value)
			}
			found := false
			for _, d := range resp.Diagnostics {
				dp, ok := d.(diag.DiagnosticWithPath)
				if !ok || !dp.Path().Equal(path.Root("value_string")) {
					continue
				}
				if strings.Contains(d.Detail(), `canonical decimal form "`+tc.canonical+`"`) &&
					strings.Contains(d.Detail(), `got "`+tc.value+`"`) {
					found = true
				}
			}
			if !found {
				t.Errorf("REG_QWORD value_string=%q: expected value_string diagnostic naming canonical %q, got: %v",
					tc.value, tc.canonical, rvDiagSummaries(resp.Diagnostics))
			}
		})
	}
}

// #636 C1 (CV-3): canonical REG_QWORD spellings still validate.
func TestCV3_REG_QWORD_ValidCanonical_636(t *testing.T) {
	for _, val := range []string{"0", "1", "4294967295", "18446744073709551615"} {
		v := registryValueTypeDataValidator{}
		req := buildRVValidateReq(t, map[string]tftypes.Value{
			"type":         tftypes.NewValue(tftypes.String, "REG_QWORD"),
			"value_string": tftypes.NewValue(tftypes.String, val),
		})
		resp := &resource.ValidateConfigResponse{}
		v.ValidateResource(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("REG_QWORD canonical value_string=%q should be valid (#636): %v", val, rvDiagSummaries(resp.Diagnostics))
		}
	}
}

// CV-4: REG_MULTI_SZ
func TestCV4_REG_MULTI_SZ_Valid(t *testing.T) {
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type":         tftypes.NewValue(tftypes.String, "REG_MULTI_SZ"),
		"value_string": tftypes.NewValue(tftypes.String, nil),
		"value_strings": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{
			tftypes.NewValue(tftypes.String, "line1"),
			tftypes.NewValue(tftypes.String, "line2"),
		}),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("REG_MULTI_SZ with value_strings should be valid: %v", rvDiagSummaries(resp.Diagnostics))
	}
}

func TestCV4_REG_MULTI_SZ_EmptyList(t *testing.T) {
	// EC-10: empty value_strings is valid
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type":          tftypes.NewValue(tftypes.String, "REG_MULTI_SZ"),
		"value_string":  tftypes.NewValue(tftypes.String, nil),
		"value_strings": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{}),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("REG_MULTI_SZ with empty value_strings should be valid (EC-10): %v", rvDiagSummaries(resp.Diagnostics))
	}
}

func TestCV4_REG_MULTI_SZ_MissingValueStrings(t *testing.T) {
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type":         tftypes.NewValue(tftypes.String, "REG_MULTI_SZ"),
		"value_string": tftypes.NewValue(tftypes.String, nil),
		// value_strings = null (the default)
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("REG_MULTI_SZ without value_strings should fail CV-4")
	}
}

func TestCV4_REG_MULTI_SZ_ForbiddenValueString(t *testing.T) {
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type": tftypes.NewValue(tftypes.String, "REG_MULTI_SZ"),
		// value_string still has default "1.0.0" unless cleared
		"value_strings": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{}),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("REG_MULTI_SZ with value_string set should fail CV-4")
	}
}

// CV-5: REG_BINARY
func TestCV5_REG_BINARY_Valid(t *testing.T) {
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type":         tftypes.NewValue(tftypes.String, "REG_BINARY"),
		"value_string": tftypes.NewValue(tftypes.String, nil),
		"value_binary": tftypes.NewValue(tftypes.String, "deadbeef"),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("REG_BINARY with value_binary should be valid: %v", rvDiagSummaries(resp.Diagnostics))
	}
}

func TestCV5_REG_BINARY_EmptyHex(t *testing.T) {
	// Empty hex (zero bytes) is valid for REG_BINARY
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type":         tftypes.NewValue(tftypes.String, "REG_BINARY"),
		"value_string": tftypes.NewValue(tftypes.String, nil),
		"value_binary": tftypes.NewValue(tftypes.String, ""),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("REG_BINARY with empty hex should be valid: %v", rvDiagSummaries(resp.Diagnostics))
	}
}

func TestCV5_REG_BINARY_MissingValueBinary(t *testing.T) {
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type":         tftypes.NewValue(tftypes.String, "REG_BINARY"),
		"value_string": tftypes.NewValue(tftypes.String, nil),
		// value_binary = null
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("REG_BINARY without value_binary should fail CV-5")
	}
}

func TestCV5_REG_BINARY_ForbiddenValueString(t *testing.T) {
	// value_string still has default "1.0.0" — forbidden for REG_BINARY
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type":         tftypes.NewValue(tftypes.String, "REG_BINARY"),
		"value_binary": tftypes.NewValue(tftypes.String, "deadbeef"),
		// value_string remains "1.0.0" from defaults
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("REG_BINARY with value_string set should fail CV-5")
	}
}

// CV-6: REG_NONE
func TestCV6_REG_NONE_Valid(t *testing.T) {
	// REG_NONE with no value attrs set is valid
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type":         tftypes.NewValue(tftypes.String, "REG_NONE"),
		"value_string": tftypes.NewValue(tftypes.String, nil),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("REG_NONE with no value attrs should be valid: %v", rvDiagSummaries(resp.Diagnostics))
	}
}

func TestCV6_REG_NONE_WithValueBinary(t *testing.T) {
	// value_binary is permitted for REG_NONE (no restriction in CV-6)
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type":         tftypes.NewValue(tftypes.String, "REG_NONE"),
		"value_string": tftypes.NewValue(tftypes.String, nil),
		"value_binary": tftypes.NewValue(tftypes.String, ""),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("REG_NONE with value_binary should be valid: %v", rvDiagSummaries(resp.Diagnostics))
	}
}

func TestCV6_REG_NONE_ForbiddenValueString(t *testing.T) {
	// value_string "1.0.0" still in defaults — should fail
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type": tftypes.NewValue(tftypes.String, "REG_NONE"),
		// value_string remains "1.0.0" from default
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("REG_NONE with value_string set should fail CV-6")
	}
}

func TestCV6_REG_NONE_ForbiddenValueStrings(t *testing.T) {
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type":         tftypes.NewValue(tftypes.String, "REG_NONE"),
		"value_string": tftypes.NewValue(tftypes.String, nil),
		"value_strings": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, []tftypes.Value{
			tftypes.NewValue(tftypes.String, "x"),
		}),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("REG_NONE with value_strings set should fail CV-6")
	}
}

func TestCV_TypeNull_NoError(t *testing.T) {
	// type is null — validator should skip
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type":         tftypes.NewValue(tftypes.String, nil),
		"value_string": tftypes.NewValue(tftypes.String, nil),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Error("null type should not produce error")
	}
}

func TestCV_Descriptions(t *testing.T) {
	v := registryValueTypeDataValidator{}
	if v.Description(context.Background()) == "" {
		t.Error("Description is empty")
	}
	if v.MarkdownDescription(context.Background()) == "" {
		t.Error("MarkdownDescription is empty")
	}
}

// CV-7: expand_environment_variables
func TestCV7_ExpandEnvVars_ValidWithREG_EXPAND_SZ(t *testing.T) {
	v := registryValueExpandEnvVarsValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"type":                         tftypes.NewValue(tftypes.String, "REG_EXPAND_SZ"),
		"value_string":                 tftypes.NewValue(tftypes.String, "%PATH%"),
		"expand_environment_variables": tftypes.NewValue(tftypes.Bool, true),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("expand=true with REG_EXPAND_SZ should be valid: %v", rvDiagSummaries(resp.Diagnostics))
	}
}

func TestCV7_ExpandEnvVars_InvalidWithREG_SZ(t *testing.T) {
	v := registryValueExpandEnvVarsValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"expand_environment_variables": tftypes.NewValue(tftypes.Bool, true),
		// type remains "REG_SZ" from defaults
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expand=true with REG_SZ should fail CV-7")
	}
}

func TestCV7_ExpandEnvVars_FalseWithREG_SZ_NoError(t *testing.T) {
	v := registryValueExpandEnvVarsValidator{}
	req := buildRVValidateReq(t, nil) // expand=false (default), type=REG_SZ
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("expand=false with REG_SZ should be valid: %v", rvDiagSummaries(resp.Diagnostics))
	}
}

func TestCV7_ExpandEnvVars_NullExpand_NoError(t *testing.T) {
	v := registryValueExpandEnvVarsValidator{}
	req := buildRVValidateReq(t, map[string]tftypes.Value{
		"expand_environment_variables": tftypes.NewValue(tftypes.Bool, nil),
	})
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Error("null expand should not produce error")
	}
}

func TestCV7_Descriptions(t *testing.T) {
	v := registryValueExpandEnvVarsValidator{}
	if v.Description(context.Background()) == "" {
		t.Error("Description is empty")
	}
	if v.MarkdownDescription(context.Background()) == "" {
		t.Error("MarkdownDescription is empty")
	}
}

// ---------------------------------------------------------------------------
// Configure handler
// ---------------------------------------------------------------------------

func TestRegistryValueConfigure_NilData(t *testing.T) {
	r := &windowsRegistryValueResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Error("nil ProviderData must not produce error")
	}
}

func TestRegistryValueConfigure_WrongType(t *testing.T) {
	r := &windowsRegistryValueResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: "not-a-client"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("wrong ProviderData type must produce error")
	}
}

// ---------------------------------------------------------------------------
// rvID helper
// ---------------------------------------------------------------------------

func TestRvID_NamedValue(t *testing.T) {
	id := rvID("HKLM", `SOFTWARE\MyApp`, "Version")
	want := `HKLM\SOFTWARE\MyApp\Version`
	if id != want {
		t.Errorf("rvID = %q, want %q", id, want)
	}
}

func TestRvID_DefaultValue(t *testing.T) {
	id := rvID("HKCU", `Software\Test`, "")
	want := `HKCU\Software\Test\`
	if id != want {
		t.Errorf("rvID default value = %q, want %q", id, want)
	}
}

// ---------------------------------------------------------------------------
// rvModelToInput — model → input conversion
// ---------------------------------------------------------------------------

func TestRvModelToInput_REG_SZ(t *testing.T) {
	m := &windowsRegistryValueModel{
		Hive:                       types.StringValue("HKLM"),
		Path:                       types.StringValue(`SOFTWARE\MyApp`),
		Name:                       types.StringValue("Version"),
		Type:                       types.StringValue("REG_SZ"),
		ValueString:                types.StringValue("hello"),
		ValueStrings:               types.ListNull(types.StringType),
		ValueBinary:                types.StringNull(),
		ExpandEnvironmentVariables: types.BoolValue(false),
	}
	input, err := rvModelToInput(m)
	if err != nil {
		t.Fatalf("rvModelToInput: %v", err)
	}
	if input.Kind != winclient.RegistryValueKindString {
		t.Errorf("Kind = %q", input.Kind)
	}
	if input.ValueString == nil || *input.ValueString != "hello" {
		t.Errorf("ValueString = %v", input.ValueString)
	}
}

func TestRvModelToInput_REG_MULTI_SZ(t *testing.T) {
	lst, _ := types.ListValue(types.StringType, []attr.Value{
		types.StringValue("a"),
		types.StringValue("b"),
	})
	m := &windowsRegistryValueModel{
		Hive:                       types.StringValue("HKLM"),
		Path:                       types.StringValue(`SOFTWARE\Test`),
		Name:                       types.StringValue("Multi"),
		Type:                       types.StringValue("REG_MULTI_SZ"),
		ValueString:                types.StringNull(),
		ValueStrings:               lst,
		ValueBinary:                types.StringNull(),
		ExpandEnvironmentVariables: types.BoolValue(false),
	}
	input, err := rvModelToInput(m)
	if err != nil {
		t.Fatalf("rvModelToInput: %v", err)
	}
	if input.Kind != winclient.RegistryValueKindMultiString {
		t.Errorf("Kind = %q", input.Kind)
	}
	if len(input.ValueStrings) != 2 || input.ValueStrings[0] != "a" {
		t.Errorf("ValueStrings = %v", input.ValueStrings)
	}
}

func TestRvModelToInput_REG_MULTI_SZ_Null(t *testing.T) {
	m := &windowsRegistryValueModel{
		Hive:                       types.StringValue("HKLM"),
		Path:                       types.StringValue(`SOFTWARE\Test`),
		Name:                       types.StringValue("Multi"),
		Type:                       types.StringValue("REG_MULTI_SZ"),
		ValueString:                types.StringNull(),
		ValueStrings:               types.ListNull(types.StringType),
		ValueBinary:                types.StringNull(),
		ExpandEnvironmentVariables: types.BoolValue(false),
	}
	input, err := rvModelToInput(m)
	if err != nil {
		t.Fatalf("rvModelToInput: %v", err)
	}
	// Null value_strings → empty slice
	if input.ValueStrings == nil || len(input.ValueStrings) != 0 {
		t.Errorf("null ValueStrings should produce empty slice, got %v", input.ValueStrings)
	}
}

func TestRvModelToInput_REG_BINARY(t *testing.T) {
	m := &windowsRegistryValueModel{
		Hive:                       types.StringValue("HKLM"),
		Path:                       types.StringValue(`SOFTWARE\Test`),
		Name:                       types.StringValue("Bin"),
		Type:                       types.StringValue("REG_BINARY"),
		ValueString:                types.StringNull(),
		ValueStrings:               types.ListNull(types.StringType),
		ValueBinary:                types.StringValue("deadbeef"),
		ExpandEnvironmentVariables: types.BoolValue(false),
	}
	input, err := rvModelToInput(m)
	if err != nil {
		t.Fatalf("rvModelToInput: %v", err)
	}
	if input.Kind != winclient.RegistryValueKindBinary {
		t.Errorf("Kind = %q", input.Kind)
	}
	if input.ValueBinary == nil || *input.ValueBinary != "deadbeef" {
		t.Errorf("ValueBinary = %v", input.ValueBinary)
	}
}

func TestRvModelToInput_REG_NONE_NullBinary(t *testing.T) {
	m := &windowsRegistryValueModel{
		Hive:                       types.StringValue("HKLM"),
		Path:                       types.StringValue(`SOFTWARE\Test`),
		Name:                       types.StringValue("None"),
		Type:                       types.StringValue("REG_NONE"),
		ValueString:                types.StringNull(),
		ValueStrings:               types.ListNull(types.StringType),
		ValueBinary:                types.StringNull(),
		ExpandEnvironmentVariables: types.BoolValue(false),
	}
	input, err := rvModelToInput(m)
	if err != nil {
		t.Fatalf("rvModelToInput: %v", err)
	}
	// Null ValueBinary → empty string pointer
	if input.ValueBinary == nil {
		t.Error("null ValueBinary should produce pointer to empty string")
	}
}

// ---------------------------------------------------------------------------
// applyRVState — state update for all 7 value kinds
// ---------------------------------------------------------------------------

func TestApplyRVState_REG_SZ(t *testing.T) {
	v := "hello"
	rv := &winclient.RegistryValueState{Kind: winclient.RegistryValueKindString, ValueString: &v}
	m := &windowsRegistryValueModel{}
	var diags diag.Diagnostics
	applyRVState(m, rv, &diags)
	if diags.HasError() {
		t.Fatalf("applyRVState: %v", diags)
	}
	if m.Type.ValueString() != "REG_SZ" {
		t.Errorf("Type = %q", m.Type.ValueString())
	}
	if m.ValueString.ValueString() != "hello" {
		t.Errorf("ValueString = %q", m.ValueString.ValueString())
	}
	if !m.ValueStrings.IsNull() {
		t.Error("ValueStrings should be null for REG_SZ")
	}
	if !m.ValueBinary.IsNull() {
		t.Error("ValueBinary should be null for REG_SZ")
	}
}

func TestApplyRVState_REG_MULTI_SZ(t *testing.T) {
	rv := &winclient.RegistryValueState{
		Kind:         winclient.RegistryValueKindMultiString,
		ValueStrings: []string{"a", "b", "c"},
	}
	m := &windowsRegistryValueModel{}
	var diags diag.Diagnostics
	applyRVState(m, rv, &diags)
	if diags.HasError() {
		t.Fatalf("applyRVState: %v", diags)
	}
	if m.Type.ValueString() != "REG_MULTI_SZ" {
		t.Errorf("Type = %q", m.Type.ValueString())
	}
	if m.ValueStrings.IsNull() {
		t.Error("ValueStrings should not be null for REG_MULTI_SZ")
	}
	elems := m.ValueStrings.Elements()
	if len(elems) != 3 {
		t.Errorf("ValueStrings len = %d", len(elems))
	}
}

func TestApplyRVState_REG_MULTI_SZ_Nil(t *testing.T) {
	rv := &winclient.RegistryValueState{
		Kind:         winclient.RegistryValueKindMultiString,
		ValueStrings: nil,
	}
	m := &windowsRegistryValueModel{}
	var diags diag.Diagnostics
	applyRVState(m, rv, &diags)
	if diags.HasError() {
		t.Fatalf("applyRVState REG_MULTI_SZ nil: %v", diags)
	}
	if len(m.ValueStrings.Elements()) != 0 {
		t.Errorf("nil ValueStrings should produce empty list, got %v", m.ValueStrings)
	}
}

func TestApplyRVState_REG_BINARY(t *testing.T) {
	hex := "deadbeef"
	rv := &winclient.RegistryValueState{Kind: winclient.RegistryValueKindBinary, ValueBinary: &hex}
	m := &windowsRegistryValueModel{}
	var diags diag.Diagnostics
	applyRVState(m, rv, &diags)
	if diags.HasError() {
		t.Fatalf("applyRVState: %v", diags)
	}
	if m.ValueBinary.ValueString() != "deadbeef" {
		t.Errorf("ValueBinary = %q", m.ValueBinary.ValueString())
	}
}

func TestApplyRVState_REG_NONE_NilBinary(t *testing.T) {
	rv := &winclient.RegistryValueState{Kind: winclient.RegistryValueKindNone, ValueBinary: nil}
	m := &windowsRegistryValueModel{}
	var diags diag.Diagnostics
	applyRVState(m, rv, &diags)
	if diags.HasError() {
		t.Fatalf("applyRVState: %v", diags)
	}
	// Aggressive CLI campaign (2026-11-16): a null plan/state value must
	// stay null. Storing "" instead trips "inconsistent values for
	// sensitive attribute" after every REG_NONE apply.
	if !m.ValueBinary.IsNull() {
		t.Errorf("null ValueBinary should stay null for REG_NONE, got %q", m.ValueBinary.ValueString())
	}
}

func TestApplyRVState_REG_NONE_ExplicitEmptyBinary(t *testing.T) {
	// An explicit value_binary (zero bytes, permitted by CV-6) round-trips
	// as the observed hex string instead of collapsing to null.
	empty := ""
	rv := &winclient.RegistryValueState{Kind: winclient.RegistryValueKindNone, ValueBinary: &empty}
	m := &windowsRegistryValueModel{ValueBinary: types.StringValue("")}
	var diags diag.Diagnostics
	applyRVState(m, rv, &diags)
	if diags.HasError() {
		t.Fatalf("applyRVState: %v", diags)
	}
	if m.ValueBinary.IsNull() || m.ValueBinary.ValueString() != "" {
		t.Errorf("explicit empty ValueBinary should round-trip as %q, got %v", "", m.ValueBinary)
	}
}

// #560: value_string always receives the raw form; the expanded form lands
// in value_string_expanded. This is what makes a %VAR%-style config
// converge: refreshed state equals config on the configured attribute.
func TestApplyRVState_REG_EXPAND_SZ_RawAndExpanded(t *testing.T) {
	raw := `%SystemRoot%\tfacc`
	expanded := `C:\Windows\tfacc`
	rv := &winclient.RegistryValueState{
		Kind:                winclient.RegistryValueKindExpandString,
		ValueString:         &raw,
		ExpandedValueString: &expanded,
	}
	m := &windowsRegistryValueModel{}
	var diags diag.Diagnostics
	applyRVState(m, rv, &diags)
	if diags.HasError() {
		t.Fatalf("applyRVState: %v", diags)
	}
	if m.ValueString.ValueString() != raw {
		t.Errorf("ValueString = %q, want raw %q", m.ValueString.ValueString(), raw)
	}
	if m.ValueStringExpanded.IsNull() || m.ValueStringExpanded.ValueString() != expanded {
		t.Errorf("ValueStringExpanded = %v, want %q", m.ValueStringExpanded, expanded)
	}
}

func TestApplyRVState_REG_EXPAND_SZ_NoExpanded_StaysNull(t *testing.T) {
	raw := `%SystemRoot%\tfacc`
	rv := &winclient.RegistryValueState{
		Kind:        winclient.RegistryValueKindExpandString,
		ValueString: &raw,
	}
	m := &windowsRegistryValueModel{ValueStringExpanded: types.StringValue("stale")}
	var diags diag.Diagnostics
	applyRVState(m, rv, &diags)
	if diags.HasError() {
		t.Fatalf("applyRVState: %v", diags)
	}
	if !m.ValueStringExpanded.IsNull() {
		t.Errorf("ValueStringExpanded should reset to null when no expanded form, got %v", m.ValueStringExpanded)
	}
}

// #560: numeric kinds never surface an expanded form.
func TestApplyRVState_REG_DWORD_ExpandedSuppressed(t *testing.T) {
	v := "42"
	rv := &winclient.RegistryValueState{
		Kind:                winclient.RegistryValueKindDWord,
		ValueString:         &v,
		ExpandedValueString: &v,
	}
	m := &windowsRegistryValueModel{}
	var diags diag.Diagnostics
	applyRVState(m, rv, &diags)
	if diags.HasError() {
		t.Fatalf("applyRVState: %v", diags)
	}
	if !m.ValueStringExpanded.IsNull() {
		t.Errorf("ValueStringExpanded should be null for REG_DWORD, got %v", m.ValueStringExpanded)
	}
}

// ---------------------------------------------------------------------------
// addRVDiag — diagnostic helper
// ---------------------------------------------------------------------------

func TestAddRVDiag_TypeConflict(t *testing.T) {
	var diags diag.Diagnostics
	err := winclient.NewRegistryValueError(winclient.RegistryValueErrorTypeConflict,
		"type_conflict: existing=REG_SZ declared=REG_DWORD", nil,
		map[string]string{"existing_type": "REG_SZ"})
	addRVDiag(&diags, "Create", err)
	if !diags.HasError() {
		t.Fatal("expected error diagnostic")
	}
	found := false
	for _, d := range diags {
		if strings.Contains(d.Summary(), "type conflict") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected 'type conflict' in summary, got: %v", rvDiagSummaries(diags))
	}
}

func TestAddRVDiag_Permission(t *testing.T) {
	var diags diag.Diagnostics
	err := winclient.NewRegistryValueError(winclient.RegistryValueErrorPermission,
		"access denied", nil, nil)
	addRVDiag(&diags, "Read", err)
	if !diags.HasError() {
		t.Fatal("expected error diagnostic")
	}
	if !strings.Contains(rvDiagSummaries(diags)[0], "permission denied") {
		t.Errorf("expected 'permission denied' in summary: %v", rvDiagSummaries(diags))
	}
}

func TestAddRVDiag_InvalidInput(t *testing.T) {
	var diags diag.Diagnostics
	err := winclient.NewRegistryValueError(winclient.RegistryValueErrorInvalidInput,
		"bad value", nil, nil)
	addRVDiag(&diags, "Update", err)
	if !diags.HasError() {
		t.Fatal("expected error diagnostic")
	}
	if !strings.Contains(rvDiagSummaries(diags)[0], "invalid input") {
		t.Errorf("expected 'invalid input' in summary: %v", rvDiagSummaries(diags))
	}
}

func TestAddRVDiag_Unknown(t *testing.T) {
	var diags diag.Diagnostics
	err := winclient.NewRegistryValueError(winclient.RegistryValueErrorUnknown,
		"something went wrong", nil, nil)
	addRVDiag(&diags, "Delete", err)
	if !diags.HasError() {
		t.Fatal("expected error diagnostic")
	}
}

func TestAddRVDiag_PlainError(t *testing.T) {
	var diags diag.Diagnostics
	addRVDiag(&diags, "Create", errors.New("plain error"))
	if !diags.HasError() {
		t.Fatal("expected error diagnostic for plain error")
	}
	if !strings.Contains(rvDiagSummaries(diags)[0], "plain error") {
		t.Errorf("expected 'plain error' in diag: %v", rvDiagSummaries(diags))
	}
}

// ---------------------------------------------------------------------------
// ImportState handler — EC-13 edge cases
// ---------------------------------------------------------------------------

func TestImportState_ValidNamedValue(t *testing.T) {
	r := &windowsRegistryValueResource{}
	s := windowsRegistryValueSchemaDefinition(context.Background())
	req := resource.ImportStateRequest{ID: `HKLM\SOFTWARE\MyApp\Version`}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(registryValueObjectType(), nil)}}
	r.ImportState(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ImportState valid named: %v", rvDiagSummaries(resp.Diagnostics))
	}
	var m windowsRegistryValueModel
	resp.State.Get(context.Background(), &m)
	if m.Hive.ValueString() != "HKLM" {
		t.Errorf("Hive = %q", m.Hive.ValueString())
	}
	if m.Path.ValueString() != `SOFTWARE\MyApp` {
		t.Errorf("Path = %q", m.Path.ValueString())
	}
	if m.Name.ValueString() != "Version" {
		t.Errorf("Name = %q", m.Name.ValueString())
	}
}

func TestImportState_ValidDefaultValue(t *testing.T) {
	// Trailing backslash → name="" (Default value)
	r := &windowsRegistryValueResource{}
	s := windowsRegistryValueSchemaDefinition(context.Background())
	req := resource.ImportStateRequest{ID: `HKCU\Software\Test\`}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(registryValueObjectType(), nil)}}
	r.ImportState(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ImportState default value: %v", rvDiagSummaries(resp.Diagnostics))
	}
	var m windowsRegistryValueModel
	resp.State.Get(context.Background(), &m)
	if m.Name.ValueString() != "" {
		t.Errorf("Name should be empty for default value, got %q", m.Name.ValueString())
	}
}

// #637 C3: the hive is case-sensitive everywhere. Import must reject a
// lowercase or mixed-case hive with the same EC-6a diagnostic as the
// config hive validator instead of silently upper-casing it (the old
// TestImportState_LowercaseHiveNormalized expectation).
func TestImportState_LowercaseHiveRejected_637(t *testing.T) {
	for _, hive := range []string{"hklm", "HkLm"} {
		t.Run(hive, func(t *testing.T) {
			r := &windowsRegistryValueResource{}
			s := windowsRegistryValueSchemaDefinition(context.Background())
			req := resource.ImportStateRequest{ID: hive + `\SOFTWARE\Test\Val`}
			resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(registryValueObjectType(), nil)}}
			r.ImportState(context.Background(), req, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatalf("ImportState hive %q should be rejected (#637 C3), got state: %v", hive, rvDiagSummaries(resp.Diagnostics))
			}
			found := false
			for _, d := range resp.Diagnostics {
				if strings.Contains(d.Detail(), "hive must be uppercase") &&
					strings.Contains(d.Detail(), "(EC-6a)") &&
					strings.Contains(d.Detail(), `got "`+hive+`"`) {
					found = true
				}
			}
			if !found {
				t.Errorf("ImportState hive %q: expected EC-6a uppercase diagnostic matching the config validator, got: %v", hive, rvDiagSummaries(resp.Diagnostics))
			}
		})
	}
}

func TestImportState_EC13_NoBackslash(t *testing.T) {
	// No backslash at all → error
	r := &windowsRegistryValueResource{}
	s := windowsRegistryValueSchemaDefinition(context.Background())
	req := resource.ImportStateRequest{ID: "HKLM"}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error for ID with no backslash (EC-13)")
	}
}

func TestImportState_EC13_UnknownHive(t *testing.T) {
	r := &windowsRegistryValueResource{}
	s := windowsRegistryValueSchemaDefinition(context.Background())
	req := resource.ImportStateRequest{ID: `BADH\SOFTWARE\Test\Val`}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error for unknown hive (EC-13)")
	}
}

func TestImportState_EC13_NoPathSeparator(t *testing.T) {
	// Only hive and one component: HKLM\SOFTWARE (no second backslash)
	r := &windowsRegistryValueResource{}
	s := windowsRegistryValueSchemaDefinition(context.Background())
	req := resource.ImportStateRequest{ID: `HKLM\SOFTWARE`}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error for ID with no path separator (EC-13)")
	}
}

func TestImportState_EC13_EmptyPath(t *testing.T) {
	// HKLM\\Value → empty path after hive
	r := &windowsRegistryValueResource{}
	s := windowsRegistryValueSchemaDefinition(context.Background())
	req := resource.ImportStateRequest{ID: `HKLM\\Version`}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error for empty path (EC-13)")
	}
}

// #637 C1: ImportState validates the path part with the same shared
// validateRegistryPathString rules as configuration (EC-6) and rejects a
// NUL byte in the value name, so import accepts exactly the paths config
// accepts. Diagnostics must carry the config validator's wording.
func TestImportState_RejectsInvalidPaths_637(t *testing.T) {
	cases := []struct {
		name string
		id   string
		want []string // substrings that must appear in a diagnostic detail
	}{
		{
			name: "hive_prefixed_path_HKLM",
			id:   `HKLM\HKLM\SOFTWARE\Version`,
			want: []string{"must not include the hive prefix (EC-6b)"},
		},
		{
			name: "hive_prefixed_path_HKEY_LOCAL_MACHINE",
			id:   `HKLM\HKEY_LOCAL_MACHINE\SOFTWARE\Version`,
			want: []string{"must not include the hive prefix (EC-6b)"},
		},
		{
			// Double backslash before the name: splitting on the last
			// backslash leaves a trailing-backslash path, which the
			// EC-6c/d/e regex rejects.
			name: "double_backslash_empty_segment",
			id:   `HKLM\SOFTWARE\\Version`,
			want: []string{"no leading/trailing backslash", "(EC-6c/d/e)"},
		},
		{
			name: "double_backslash_inside_path",
			id:   `HKLM\SOFTWARE\\MyApp\Version`,
			want: []string{"no leading/trailing backslash", "(EC-6c/d/e)"},
		},
		{
			name: "dot_segment",
			id:   `HKLM\SOFTWARE\.\Version`,
			want: []string{"path segments must not be empty, whitespace-only", "(path traversal)"},
		},
		{
			name: "dotdot_segment",
			id:   `HKLM\SOFTWARE\..\Version`,
			want: []string{"path segments must not be empty, whitespace-only", "(path traversal)"},
		},
		{
			name: "whitespace_only_segment",
			id:   `HKLM\SOFTWARE\   \Version`,
			want: []string{"path segments must not be empty, whitespace-only", "(path traversal)"},
		},
		{
			name: "whitespace_only_path",
			id:   `HKLM\   \Version`,
			want: []string{"must not be empty or whitespace-only (EC-6c/d/e)"},
		},
		{
			name: "nul_in_name",
			id:   "HKLM\\SOFTWARE\\MyApp\\Ver\x00sion",
			want: []string{"value name must not contain NUL bytes"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &windowsRegistryValueResource{}
			s := windowsRegistryValueSchemaDefinition(context.Background())
			req := resource.ImportStateRequest{ID: tc.id}
			resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s}}
			r.ImportState(context.Background(), req, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatalf("ImportState ID %q should be rejected (#637 C1), got: %v", tc.id, rvDiagSummaries(resp.Diagnostics))
			}
			for _, d := range resp.Diagnostics {
				if d.Severity() != diag.SeverityError {
					continue
				}
				if d.Summary() != "Invalid import ID" {
					t.Errorf("ImportState ID %q: diagnostic summary = %q, want \"Invalid import ID\"", tc.id, d.Summary())
				}
				for _, want := range tc.want {
					if !strings.Contains(d.Detail(), want) {
						t.Errorf("ImportState ID %q: expected diagnostic detail to contain %q, got: %q", tc.id, want, d.Detail())
					}
				}
			}
		})
	}
}

// #637 C1 (valid side): the stricter import validation still accepts the
// canonical IDs, including the trailing-backslash Default-value form.
func TestImportState_ValidIDsStillImport_637(t *testing.T) {
	cases := []struct {
		id                           string
		wantHive, wantPath, wantName string
	}{
		{`HKLM\SOFTWARE\MyApp\Version`, "HKLM", `SOFTWARE\MyApp`, "Version"},
		{`HKLM\SOFTWARE\MyApp\`, "HKLM", `SOFTWARE\MyApp`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			r := &windowsRegistryValueResource{}
			s := windowsRegistryValueSchemaDefinition(context.Background())
			req := resource.ImportStateRequest{ID: tc.id}
			resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(registryValueObjectType(), nil)}}
			r.ImportState(context.Background(), req, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("ImportState valid ID %q: %v", tc.id, rvDiagSummaries(resp.Diagnostics))
			}
			var m windowsRegistryValueModel
			resp.State.Get(context.Background(), &m)
			if m.Hive.ValueString() != tc.wantHive || m.Path.ValueString() != tc.wantPath || m.Name.ValueString() != tc.wantName {
				t.Errorf("ImportState ID %q: got hive=%q path=%q name=%q, want hive=%q path=%q name=%q",
					tc.id, m.Hive.ValueString(), m.Path.ValueString(), m.Name.ValueString(), tc.wantHive, tc.wantPath, tc.wantName)
			}
			if m.ID.ValueString() != tc.id {
				t.Errorf("ImportState ID %q: state id = %q", tc.id, m.ID.ValueString())
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Create handler
// ---------------------------------------------------------------------------

func TestRegistryValueCreate_HappyPath_REG_SZ(t *testing.T) {
	fake := &fakeRegistryValueClient{setOut: okRVState()}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	rawPlan := rvObj(nil) // defaults: HKLM, SOFTWARE\MyApp, Version, REG_SZ, "1.0.0"
	req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: s, Raw: rawPlan}}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}

	r.Create(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create REG_SZ: %v", rvDiagSummaries(resp.Diagnostics))
	}
}

// #560: the Set post-write read-back (symmetric expanded fetch in the
// winclient) populates value_string_expanded on Create, with value_string
// remaining raw so the created state matches the plan.
func TestRegistryValueCreate_ExpandTrue_PopulatesExpandedAttr(t *testing.T) {
	raw := `%SystemRoot%\tfacc`
	expanded := `C:\Windows\tfacc`
	fake := &fakeRegistryValueClient{setOut: &winclient.RegistryValueState{
		Hive:                "HKLM",
		Path:                `SOFTWARE\MyApp`,
		Name:                "Env",
		Kind:                winclient.RegistryValueKindExpandString,
		ValueString:         &raw,
		ExpandedValueString: &expanded,
	}}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	rawPlan := rvObj(map[string]tftypes.Value{
		"name":                         tftypes.NewValue(tftypes.String, "Env"),
		"type":                         tftypes.NewValue(tftypes.String, "REG_EXPAND_SZ"),
		"value_string":                 tftypes.NewValue(tftypes.String, raw),
		"expand_environment_variables": tftypes.NewValue(tftypes.Bool, true),
	})
	req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: s, Raw: rawPlan}}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
	r.Create(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create: %v", rvDiagSummaries(resp.Diagnostics))
	}
	if !fake.lastSetInput.ExpandEnvironmentVariables {
		t.Error("Create must forward expand_environment_variables=true in the Set input (#560)")
	}
	var m windowsRegistryValueModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("State.Get: %v", diags)
	}
	if m.ValueString.ValueString() != raw {
		t.Errorf("value_string = %q, want raw %q", m.ValueString.ValueString(), raw)
	}
	if m.ValueStringExpanded.ValueString() != expanded {
		t.Errorf("value_string_expanded = %q, want %q", m.ValueStringExpanded.ValueString(), expanded)
	}
}

func TestRegistryValueCreate_EC3_TypeConflict(t *testing.T) {
	fake := &fakeRegistryValueClient{
		setErr: winclient.NewRegistryValueError(winclient.RegistryValueErrorTypeConflict,
			"type_conflict: existing=REG_SZ declared=REG_DWORD", nil, nil),
	}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	rawPlan := rvObj(map[string]tftypes.Value{
		"type":         tftypes.NewValue(tftypes.String, "REG_DWORD"),
		"value_string": tftypes.NewValue(tftypes.String, "42"),
	})
	req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: s, Raw: rawPlan}}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}

	r.Create(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected type_conflict diagnostic (EC-3)")
	}
}

func TestRegistryValueCreate_PermissionDenied(t *testing.T) {
	fake := &fakeRegistryValueClient{
		setErr: winclient.NewRegistryValueError(winclient.RegistryValueErrorPermission,
			"access denied", nil, nil),
	}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	rawPlan := rvObj(nil)
	req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: s, Raw: rawPlan}}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}

	r.Create(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected permission denied diagnostic")
	}
}

func TestRegistryValueCreate_NilStateReturned(t *testing.T) {
	// Set returns (nil, nil) — should produce diagnostic
	fake := &fakeRegistryValueClient{setOut: nil, setErr: nil}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	rawPlan := rvObj(nil)
	req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: s, Raw: rawPlan}}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}

	r.Create(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected diagnostic when Set returns nil state")
	}
}

// ---------------------------------------------------------------------------
// Read handler
// ---------------------------------------------------------------------------

func TestRegistryValueRead_HappyPath(t *testing.T) {
	fake := &fakeRegistryValueClient{readOut: okRVState()}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	rawState := rvObj(map[string]tftypes.Value{
		"id": tftypes.NewValue(tftypes.String, `HKLM\SOFTWARE\MyApp\Version`),
	})
	st := tfsdk.State{Schema: s, Raw: rawState}
	req := resource.ReadRequest{State: st}
	resp := &resource.ReadResponse{State: st}

	r.Read(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read: %v", rvDiagSummaries(resp.Diagnostics))
	}
}

// #560 convergence (unit-level): with expand_environment_variables=true
// the resource passes the flag to the winclient, stores the RAW form in
// value_string (equal to the %VAR%-style config, so the follow-up plan is
// empty for that attribute) and the expanded form in
// value_string_expanded. No second-plan harness exists in this file, so
// this asserts the projection equality directly.
func TestRegistryValueRead_ExpandTrue_RawStateExpandedAttrConverges(t *testing.T) {
	raw := `%SystemRoot%\tfacc`
	expanded := `C:\Windows\tfacc`
	fake := &fakeRegistryValueClient{readOut: &winclient.RegistryValueState{
		Hive:                "HKLM",
		Path:                `SOFTWARE\MyApp`,
		Name:                "Env",
		Kind:                winclient.RegistryValueKindExpandString,
		ValueString:         &raw,
		ExpandedValueString: &expanded,
	}}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	rawState := rvObj(map[string]tftypes.Value{
		"id":                           tftypes.NewValue(tftypes.String, `HKLM\SOFTWARE\MyApp\Env`),
		"name":                         tftypes.NewValue(tftypes.String, "Env"),
		"type":                         tftypes.NewValue(tftypes.String, "REG_EXPAND_SZ"),
		"value_string":                 tftypes.NewValue(tftypes.String, raw),
		"expand_environment_variables": tftypes.NewValue(tftypes.Bool, true),
	})
	st := tfsdk.State{Schema: s, Raw: rawState}
	resp := &resource.ReadResponse{State: st}
	r.Read(context.Background(), resource.ReadRequest{State: st}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read: %v", rvDiagSummaries(resp.Diagnostics))
	}
	if !fake.lastReadExpand {
		t.Error("resource Read must pass expand_environment_variables=true to the winclient (#560)")
	}
	var m windowsRegistryValueModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("State.Get: %v", diags)
	}
	if m.ValueString.ValueString() != raw {
		t.Errorf("refreshed value_string = %q, want raw config value %q (convergence)", m.ValueString.ValueString(), raw)
	}
	if m.ValueStringExpanded.ValueString() != expanded {
		t.Errorf("value_string_expanded = %q, want %q", m.ValueStringExpanded.ValueString(), expanded)
	}
}

// #560: with the flag off the winclient returns no expanded form and the
// attribute stays null; the flag is still forwarded (false) on Read.
func TestRegistryValueRead_ExpandFalse_ExpandedNull(t *testing.T) {
	raw := `%SystemRoot%\tfacc`
	fake := &fakeRegistryValueClient{readOut: &winclient.RegistryValueState{
		Hive:        "HKLM",
		Path:        `SOFTWARE\MyApp`,
		Name:        "Env",
		Kind:        winclient.RegistryValueKindExpandString,
		ValueString: &raw,
	}}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	rawState := rvObj(map[string]tftypes.Value{
		"id":                           tftypes.NewValue(tftypes.String, `HKLM\SOFTWARE\MyApp\Env`),
		"name":                         tftypes.NewValue(tftypes.String, "Env"),
		"type":                         tftypes.NewValue(tftypes.String, "REG_EXPAND_SZ"),
		"value_string":                 tftypes.NewValue(tftypes.String, raw),
		"expand_environment_variables": tftypes.NewValue(tftypes.Bool, false),
	})
	st := tfsdk.State{Schema: s, Raw: rawState}
	resp := &resource.ReadResponse{State: st}
	r.Read(context.Background(), resource.ReadRequest{State: st}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read: %v", rvDiagSummaries(resp.Diagnostics))
	}
	if fake.lastReadExpand {
		t.Error("resource Read must forward expand_environment_variables=false (#560)")
	}
	var m windowsRegistryValueModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("State.Get: %v", diags)
	}
	if m.ValueString.ValueString() != raw {
		t.Errorf("value_string = %q, want raw %q", m.ValueString.ValueString(), raw)
	}
	if !m.ValueStringExpanded.IsNull() {
		t.Errorf("value_string_expanded should be null with flag off, got %v", m.ValueStringExpanded)
	}
}

func TestRegistryValueRead_EC4_NotFound(t *testing.T) {
	// Read returns nil → RemoveResource
	fake := &fakeRegistryValueClient{readOut: nil, readErr: nil}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	rawState := rvObj(map[string]tftypes.Value{
		"id": tftypes.NewValue(tftypes.String, `HKLM\SOFTWARE\MyApp\Version`),
	})
	st := tfsdk.State{Schema: s, Raw: rawState}
	req := resource.ReadRequest{State: st}
	resp := &resource.ReadResponse{State: st}

	r.Read(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read EC-4 must not produce error: %v", rvDiagSummaries(resp.Diagnostics))
	}
	if !resp.State.Raw.IsNull() {
		t.Error("state must be removed when value not found (EC-4)")
	}
}

func TestRegistryValueRead_Error(t *testing.T) {
	fake := &fakeRegistryValueClient{
		readErr: winclient.NewRegistryValueError(winclient.RegistryValueErrorPermission,
			"access denied", nil, nil),
	}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	rawState := rvObj(map[string]tftypes.Value{
		"id": tftypes.NewValue(tftypes.String, `HKLM\SOFTWARE\MyApp\Version`),
	})
	st := tfsdk.State{Schema: s, Raw: rawState}
	req := resource.ReadRequest{State: st}
	resp := &resource.ReadResponse{State: st}

	r.Read(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for read failure")
	}
}

// ---------------------------------------------------------------------------
// Update handler
// ---------------------------------------------------------------------------

func TestRegistryValueUpdate_HappyPath(t *testing.T) {
	fake := &fakeRegistryValueClient{setOut: okRVState()}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	rawPlan := rvObj(map[string]tftypes.Value{
		"id":           tftypes.NewValue(tftypes.String, `HKLM\SOFTWARE\MyApp\Version`),
		"value_string": tftypes.NewValue(tftypes.String, "2.0.0"),
	})
	rawState := rvObj(map[string]tftypes.Value{
		"id":           tftypes.NewValue(tftypes.String, `HKLM\SOFTWARE\MyApp\Version`),
		"value_string": tftypes.NewValue(tftypes.String, "1.0.0"),
	})

	req := resource.UpdateRequest{
		Plan:  tfsdk.Plan{Schema: s, Raw: rawPlan},
		State: tfsdk.State{Schema: s, Raw: rawState},
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: rawState}}

	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Update: %v", rvDiagSummaries(resp.Diagnostics))
	}
	if fake.lastSetInput.ValueString == nil || *fake.lastSetInput.ValueString != "2.0.0" {
		t.Errorf("Set should be called with new value_string, got: %v", fake.lastSetInput.ValueString)
	}
}

func TestRegistryValueUpdate_Error(t *testing.T) {
	fake := &fakeRegistryValueClient{
		setErr: winclient.NewRegistryValueError(winclient.RegistryValueErrorUnknown,
			"server error", nil, nil),
	}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	rawPlan := rvObj(map[string]tftypes.Value{
		"id": tftypes.NewValue(tftypes.String, `HKLM\SOFTWARE\MyApp\Version`),
	})
	rawState := rvObj(map[string]tftypes.Value{
		"id": tftypes.NewValue(tftypes.String, `HKLM\SOFTWARE\MyApp\Version`),
	})

	req := resource.UpdateRequest{
		Plan:  tfsdk.Plan{Schema: s, Raw: rawPlan},
		State: tfsdk.State{Schema: s, Raw: rawState},
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: rawState}}

	r.Update(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for update failure")
	}
}

// ---------------------------------------------------------------------------
// Delete handler
// ---------------------------------------------------------------------------

func TestRegistryValueDelete_HappyPath(t *testing.T) {
	fake := &fakeRegistryValueClient{deleteErr: nil}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	rawState := rvObj(map[string]tftypes.Value{
		"id": tftypes.NewValue(tftypes.String, `HKLM\SOFTWARE\MyApp\Version`),
	})
	req := resource.DeleteRequest{State: tfsdk.State{Schema: s, Raw: rawState}}
	resp := &resource.DeleteResponse{}

	r.Delete(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete: %v", rvDiagSummaries(resp.Diagnostics))
	}
	if !fake.deleteCalled {
		t.Error("Delete should have been called on the client")
	}
}

func TestRegistryValueDelete_Error(t *testing.T) {
	fake := &fakeRegistryValueClient{
		deleteErr: winclient.NewRegistryValueError(winclient.RegistryValueErrorPermission,
			"cannot delete", nil, nil),
	}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	rawState := rvObj(map[string]tftypes.Value{
		"id": tftypes.NewValue(tftypes.String, `HKLM\SOFTWARE\MyApp\Version`),
	})
	req := resource.DeleteRequest{State: tfsdk.State{Schema: s, Raw: rawState}}
	resp := &resource.DeleteResponse{}

	r.Delete(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for delete failure")
	}
}

func TestRegistryValueDelete_NotFound_Idempotent(t *testing.T) {
	fake := &fakeRegistryValueClient{
		deleteErr: winclient.NewRegistryValueError(winclient.RegistryValueErrorNotFound,
			"value not found", nil, nil),
	}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	rawState := rvObj(map[string]tftypes.Value{
		"id": tftypes.NewValue(tftypes.String, `HKLM\SOFTWARE\MyApp\Version`),
	})
	req := resource.DeleteRequest{State: tfsdk.State{Schema: s, Raw: rawState}}
	resp := &resource.DeleteResponse{}

	r.Delete(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete of a missing value should be a no-op, got: %v", rvDiagSummaries(resp.Diagnostics))
	}
}

// ---------------------------------------------------------------------------
// Timeouts (issue #139): a stalled registry operation must surface a bounded
// diagnostic instead of blocking Terraform indefinitely.
// ---------------------------------------------------------------------------

func TestRegistryValueSchema_HasTimeoutsBlock(t *testing.T) {
	s := windowsRegistryValueSchemaDefinition(context.Background())
	if _, ok := s.Attributes["timeouts"]; !ok {
		t.Fatal("schema missing timeouts block (issue #139: CRUD must be time-bounded)")
	}
}

// rvTimeoutsValue builds a `timeouts {}` value carrying a duration for one
// named operation (create/read/update/delete), the rest null.
func rvTimeoutsValue(op, d string) tftypes.Value {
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

// hangRegistryValueClient simulates the stalled transport from issue #139:
// Delete blocks until the passed context is done, then returns the context
// error — mirroring a registry operation that never answers.
type hangRegistryValueClient struct {
	fakeRegistryValueClient
}

func (f *hangRegistryValueClient) Delete(ctx context.Context, _, _, _ string) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestRegistryValueDelete_StalledTransportIsBounded(t *testing.T) {
	r := &windowsRegistryValueResource{client: &hangRegistryValueClient{}}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	prior := tfsdk.State{
		Schema: s,
		Raw: rvObj(map[string]tftypes.Value{
			"timeouts": rvTimeoutsValue("delete", "200ms"),
		}),
	}
	resp := &resource.DeleteResponse{State: prior}

	start := time.Now()
	r.Delete(context.Background(), resource.DeleteRequest{State: prior}, resp)
	elapsed := time.Since(start)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag when the transport stalls past the delete timeout")
	}
	if elapsed > 30*time.Second {
		t.Errorf("Delete blocked for %v with a 200ms timeout; the stalled-transport hang from issue #139 is back", elapsed)
	}
}

func TestRegistryValueCreate_PreservesTimeouts(t *testing.T) {
	fake := &fakeRegistryValueClient{setOut: okRVState()}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	rawPlan := rvObj(map[string]tftypes.Value{
		"timeouts": rvTimeoutsValue("create", "5m"),
	})
	req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: s, Raw: rawPlan}}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}

	r.Create(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create REG_SZ: %v", rvDiagSummaries(resp.Diagnostics))
	}
	var m windowsRegistryValueModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("State.Get: %v", diags)
	}
	got, diags := m.Timeouts.Create(context.Background(), registryValueDefaultTimeout)
	if diags.HasError() {
		t.Fatalf("Timeouts.Create: %v", diags)
	}
	if got != 5*time.Minute {
		t.Errorf("Timeouts not preserved through Create state projection: create = %v, want 5m", got)
	}
}

func TestRegistryValueImportState_LeavesTimeoutsNull(t *testing.T) {
	// ImportState uses SetAttribute (no full Set), so the timeouts value
	// stays null with the schema's types. Guards against regressions that
	// would break the subsequent Read.
	r := &windowsRegistryValueResource{}
	s := windowsRegistryValueSchemaDefinition(context.Background())
	req := resource.ImportStateRequest{ID: `HKLM\SOFTWARE\MyApp\Version`}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(registryValueObjectType(), nil)}}
	r.ImportState(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ImportState valid named: %v", rvDiagSummaries(resp.Diagnostics))
	}
	var m windowsRegistryValueModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("State.Get: %v", diags)
	}
	if !m.Timeouts.IsNull() {
		t.Errorf("imported timeouts should be null, got %v", m.Timeouts)
	}
}
