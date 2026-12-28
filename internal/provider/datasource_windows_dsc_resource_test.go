// Package provider — unit tests for the windows_dsc_resource data source.
//
// These tests exercise the data source Metadata, Schema, Configure and Read
// handlers without SSH. The fakeDSCResourceClient implements
// winclient.WindowsDSCResourceClient in-memory; the data source reuses the
// twin resource client's Read, so no new winclient code is under test here
// (winclient coverage lives in internal/winclient/dsc_resource_test.go).
//
// Config values are raw tftypes built against the real schema object type
// (the partition data source precedent), so the Dynamic `properties`
// attribute holds a concrete object value — tftypes.Object is UsableAs
// DynamicPseudoType — and the `timeouts` block reuses the shared
// dsTimeoutsObjType/dsNullTimeoutsValue helpers.
//
// Edge cases covered:
//
//	Metadata     — returns "windows_dsc_resource"
//	Schema       — 10 attributes (incl. timeouts); required/computed flags
//	Configure    — nil ProviderData / wrong type / valid client
//	Read (happy) — Test/Get round trip, state populated, id synthesised,
//	               properties forwarded, empty credentials
//	Read (pin)   — module_version pin forwarded and preserved
//	Read (null)  — null properties become an empty input map
//	Read (drift) — InDesiredState=false surfaces false (no error)
//	Read (nil)   — (nil, nil) result → not-found diagnostic (never silent)
//	Read (kind)  — typed module_not_found / resource_not_found errors →
//	               diagnostics carrying the kind
//	Read (other) — unknown error → diagnostic; empty ID → diagnostic
//	Read (guard) — nil client / unknown properties / blank-or-unknown lookup
//	               keys / blank module_version → error, no remote call;
//	               unknown module_version counts as unset; nil CurrentState
//	               encodes as {}
//	Read (time)  — bounded by timeouts.read (default + custom)
package provider

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	datasourceschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// fakeDSCResourceClient — in-memory WindowsDSCResourceClient
// ---------------------------------------------------------------------------

var _ winclient.WindowsDSCResourceClient = (*fakeDSCResourceClient)(nil)

type fakeDSCResourceClient struct {
	readIn      winclient.DSCEnsureInput
	readOut     *winclient.DSCEnsureResult
	readErr     error
	ensureIn    winclient.DSCEnsureInput
	ensureOut   *winclient.DSCEnsureResult
	ensureErr   error
	ensureCalls int
	deleteIn    winclient.DSCDeleteInput
	deleteCalls int
	deleteErr   error
	calls       int
}

func (f *fakeDSCResourceClient) Ensure(_ context.Context, in winclient.DSCEnsureInput) (*winclient.DSCEnsureResult, error) {
	f.ensureIn = in
	f.ensureCalls++
	if f.ensureErr != nil {
		return nil, f.ensureErr
	}
	if f.ensureOut != nil {
		return f.ensureOut, nil
	}
	return nil, nil // never used by the data source tests
}

func (f *fakeDSCResourceClient) Read(_ context.Context, in winclient.DSCEnsureInput) (*winclient.DSCEnsureResult, error) {
	f.calls++
	f.readIn = in
	return f.readOut, f.readErr
}

func (f *fakeDSCResourceClient) Delete(_ context.Context, in winclient.DSCDeleteInput) error {
	f.deleteIn = in
	f.deleteCalls++
	return f.deleteErr
}

// ---------------------------------------------------------------------------
// Schema-shaped config builders (raw tftypes against the real schema)
// ---------------------------------------------------------------------------

func dscDSSchema() datasourceschema.Schema {
	ds := &windowsDSCResourceDataSource{}
	resp := &datasource.SchemaResponse{}
	ds.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	return resp.Schema
}

// dscDSPropsValue builds a concrete object tftypes value for the Dynamic
// `properties` attribute. A null input yields a null DynamicPseudoType value.
func dscDSPropsValue(t *testing.T, m map[string]string) tftypes.Value {
	t.Helper()
	if m == nil {
		return tftypes.NewValue(tftypes.DynamicPseudoType, nil)
	}
	attrTypes := make(map[string]tftypes.Type, len(m))
	vals := make(map[string]tftypes.Value, len(m))
	for k, v := range m {
		attrTypes[k] = tftypes.String
		vals[k] = tftypes.NewValue(tftypes.String, v)
	}
	return tftypes.NewValue(tftypes.Object{AttributeTypes: attrTypes}, vals)
}

// dscDSBaseProps is the default properties object: the inbox Environment
// resource converging a test machine variable.
func dscDSBaseProps() map[string]string {
	return map[string]string{
		"Ensure": "Present",
		"Name":   "TF_ACC_DSC_TEST",
		"Value":  "one",
	}
}

// dscDSConfig builds a tfsdk.Config for the data source. The object type is
// derived from the real schema; overrides replace individual attributes
// (notably "properties" and "module_version").
func dscDSConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	ctx := context.Background()
	sch := dscDSSchema()
	rawType := sch.Type().TerraformType(ctx)
	objType, ok := rawType.(tftypes.Object)
	if !ok {
		t.Fatalf("datasource schema type = %T, want tftypes.Object", rawType)
	}
	base := map[string]tftypes.Value{
		"id":                      tftypes.NewValue(tftypes.String, nil),
		"module_name":             tftypes.NewValue(tftypes.String, "PSDesiredStateConfiguration"),
		"module_version":          tftypes.NewValue(tftypes.String, nil),
		"resource_name":           tftypes.NewValue(tftypes.String, "Environment"),
		"properties":              dscDSPropsValue(t, dscDSBaseProps()),
		"in_desired_state":        tftypes.NewValue(tftypes.Bool, nil),
		"current_state_json":      tftypes.NewValue(tftypes.String, nil),
		"resolved_module_version": tftypes.NewValue(tftypes.String, nil),
		"reboot_required":         tftypes.NewValue(tftypes.Bool, nil),
		"timeouts":                dsNullTimeoutsValue(),
	}
	for k, v := range overrides {
		base[k] = v
	}
	return tfsdk.Config{
		Schema: sch,
		Raw:    tftypes.NewValue(objType, base),
	}
}

// dscDSRead runs the data source Read handler against cfg with a fresh state.
func dscDSRead(t *testing.T, ds *windowsDSCResourceDataSource, cfg tfsdk.Config) *datasource.ReadResponse {
	t.Helper()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: dscDSSchema()}}
	ds.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)
	return resp
}

// dscDSOkResult returns a converged Test/Get outcome for the inbox
// Environment resource.
func dscDSOkResult() *winclient.DSCEnsureResult {
	return &winclient.DSCEnsureResult{
		ID:             "PSDesiredStateConfiguration|Environment|0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		InDesiredState: true,
		CurrentState: map[string]any{
			"Ensure": "Present",
			"Name":   "TF_ACC_DSC_TEST",
			"Value":  "one",
		},
		RebootRequired:        false,
		ResolvedModuleVersion: "1.1",
	}
}

var dscDSIDRe = regexp.MustCompile(`^PSDesiredStateConfiguration\|Environment\|[0-9a-f]{64}$`)

func dscDSDiagTexts(resp *datasource.ReadResponse) []string {
	out := make([]string, 0, len(resp.Diagnostics))
	for _, d := range resp.Diagnostics {
		out = append(out, d.Summary()+"\n"+d.Detail())
	}
	return out
}

// ---------------------------------------------------------------------------
// Metadata + Schema
// ---------------------------------------------------------------------------

func TestDSCDataSource_Metadata(t *testing.T) {
	ds := &windowsDSCResourceDataSource{}
	req := datasource.MetadataRequest{ProviderTypeName: "windows"}
	resp := &datasource.MetadataResponse{}
	ds.Metadata(context.Background(), req, resp)
	if resp.TypeName != "windows_dsc_resource" {
		t.Errorf("TypeName = %q, want %q (same TF type as the twin resource)", resp.TypeName, "windows_dsc_resource")
	}
}

func TestDSCDataSource_Schema_HasAttributes(t *testing.T) {
	s := dscDSSchema()
	want := []string{
		"id", "module_name", "module_version", "resource_name", "properties",
		"in_desired_state", "current_state_json", "resolved_module_version",
		"reboot_required", "timeouts",
	}
	for _, k := range want {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("datasource schema missing attribute %q", k)
		}
	}
	if len(s.Attributes) != len(want) {
		t.Errorf("datasource schema has %d attributes, want %d", len(s.Attributes), len(want))
	}
}

func TestDSCDataSource_Schema_Flags(t *testing.T) {
	s := dscDSSchema()
	type requiredAttr interface{ IsRequired() bool }

	for _, name := range []string{"module_name", "resource_name"} {
		ra, ok := s.Attributes[name].(requiredAttr)
		if !ok {
			t.Fatalf("%s has no IsRequired (unexpected attribute type %T)", name, s.Attributes[name])
		}
		if !ra.IsRequired() {
			t.Errorf("%s should be Required", name)
		}
	}
	for _, name := range []string{"module_version", "properties"} {
		oc, ok := s.Attributes[name].(interface {
			IsOptional() bool
			IsComputed() bool
		})
		if !ok {
			t.Fatalf("%s has no IsOptional/IsComputed (unexpected attribute type %T)", name, s.Attributes[name])
		}
		if !oc.IsOptional() || !oc.IsComputed() {
			t.Errorf("%s should be Optional+Computed", name)
		}
	}
	for _, name := range []string{"id", "in_desired_state", "current_state_json", "resolved_module_version", "reboot_required"} {
		ca, ok := s.Attributes[name].(interface{ IsComputed() bool })
		if !ok {
			t.Fatalf("%s has no IsComputed (unexpected attribute type %T)", name, s.Attributes[name])
		}
		if !ca.IsComputed() {
			t.Errorf("%s should be Computed", name)
		}
	}
	// properties is a DynamicAttribute: names are validated live against
	// Get-DscResource, so no value validators are expected.
	props, ok := s.Attributes["properties"].(datasourceschema.DynamicAttribute)
	if !ok {
		t.Fatalf("properties is %T, want datasourceschema.DynamicAttribute", s.Attributes["properties"])
	}
	if len(props.Validators) != 0 {
		t.Errorf("properties carries %d validators, want none", len(props.Validators))
	}
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func TestDSCDataSource_Configure_NilProviderData(t *testing.T) {
	ds := &windowsDSCResourceDataSource{}
	resp := &datasource.ConfigureResponse{}
	ds.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData should be a no-op, got %v", resp.Diagnostics)
	}
	if ds.dsc != nil {
		t.Error("nil ProviderData must leave dsc unset")
	}
}

func TestDSCDataSource_Configure_WrongType(t *testing.T) {
	ds := &windowsDSCResourceDataSource{}
	resp := &datasource.ConfigureResponse{}
	ds.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: "not-a-client"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("wrong-type ProviderData should error")
	}
}

func TestDSCDataSource_Configure_Valid(t *testing.T) {
	c, err := winclient.New(winclient.Config{Host: "h", Username: "u", Password: "p", InsecureIgnoreHostKey: winclient.BoolPtr(true)})
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	ds := &windowsDSCResourceDataSource{}
	resp := &datasource.ConfigureResponse{}
	ds.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: c}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if ds.dsc == nil {
		t.Error("Configure must populate dsc from the shared client")
	}
}

// ---------------------------------------------------------------------------
// Read — happy path
// ---------------------------------------------------------------------------

func TestDSCDataSource_Read_HappyPath(t *testing.T) {
	fake := &fakeDSCResourceClient{readOut: dscDSOkResult()}
	ds := &windowsDSCResourceDataSource{dsc: fake}

	resp := dscDSRead(t, ds, dscDSConfig(t, nil))
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if fake.calls != 1 {
		t.Fatalf("Read must reach the host exactly once, got %d calls", fake.calls)
	}

	// Input forwarding: lookup keys plus coerced properties, no version pin,
	// and an explicitly empty (never nil) credential map — the data source
	// takes no credential inputs by design.
	if fake.readIn.ModuleName != "PSDesiredStateConfiguration" {
		t.Errorf("ModuleName = %q", fake.readIn.ModuleName)
	}
	if fake.readIn.ResourceName != "Environment" {
		t.Errorf("ResourceName = %q", fake.readIn.ResourceName)
	}
	if fake.readIn.ModuleVersion != "" {
		t.Errorf("ModuleVersion = %q, want empty (null config value)", fake.readIn.ModuleVersion)
	}
	if fake.readIn.Properties["Name"] != "TF_ACC_DSC_TEST" || fake.readIn.Properties["Value"] != "one" {
		t.Errorf("Properties not forwarded: %v", fake.readIn.Properties)
	}
	if fake.readIn.Credentials == nil || len(fake.readIn.Credentials) != 0 {
		t.Errorf("Credentials = %v, want empty non-nil map", fake.readIn.Credentials)
	}

	// State projection.
	var m windowsDSCResourceDataSourceModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if !dscDSIDRe.MatchString(m.ID.ValueString()) {
		t.Errorf("id = %q, want PSDesiredStateConfiguration|Environment|<64hex>", m.ID.ValueString())
	}
	if m.ModuleName.ValueString() != "PSDesiredStateConfiguration" {
		t.Errorf("module_name = %q", m.ModuleName.ValueString())
	}
	if m.ResourceName.ValueString() != "Environment" {
		t.Errorf("resource_name = %q", m.ResourceName.ValueString())
	}
	if !m.InDesiredState.ValueBool() {
		t.Errorf("in_desired_state = %v, want true", m.InDesiredState)
	}
	if m.RebootRequired.ValueBool() {
		t.Errorf("reboot_required = %v, want false", m.RebootRequired)
	}
	if m.ResolvedModuleVersion.ValueString() != "1.1" {
		t.Errorf("resolved_module_version = %q, want 1.1", m.ResolvedModuleVersion.ValueString())
	}
	if !strings.Contains(m.CurrentStateJSON.ValueString(), `"Value":"one"`) {
		t.Errorf("current_state_json lacks the observed value: %s", m.CurrentStateJSON.ValueString())
	}
	if !strings.Contains(m.CurrentStateJSON.ValueString(), `"Name":"TF_ACC_DSC_TEST"`) {
		t.Errorf("current_state_json lacks the observed name: %s", m.CurrentStateJSON.ValueString())
	}
	if !m.ModuleVersion.IsNull() {
		t.Errorf("module_version = %v, want null preserved from config", m.ModuleVersion)
	}
}

func TestDSCDataSource_Read_ModuleVersionPin(t *testing.T) {
	fake := &fakeDSCResourceClient{readOut: dscDSOkResult()}
	ds := &windowsDSCResourceDataSource{dsc: fake}

	resp := dscDSRead(t, ds, dscDSConfig(t, map[string]tftypes.Value{
		"module_version": tftypes.NewValue(tftypes.String, "1.1"),
	}))
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if fake.readIn.ModuleVersion != "1.1" {
		t.Errorf("ModuleVersion = %q, want pinned 1.1", fake.readIn.ModuleVersion)
	}
	var m windowsDSCResourceDataSourceModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.ModuleVersion.ValueString() != "1.1" {
		t.Errorf("module_version = %v, want pinned value preserved", m.ModuleVersion)
	}
}

func TestDSCDataSource_Read_NullProperties(t *testing.T) {
	fake := &fakeDSCResourceClient{readOut: dscDSOkResult()}
	ds := &windowsDSCResourceDataSource{dsc: fake}

	resp := dscDSRead(t, ds, dscDSConfig(t, map[string]tftypes.Value{
		"properties": dscDSPropsValue(t, nil),
	}))
	if resp.Diagnostics.HasError() {
		t.Fatalf("null properties must become an empty input map, got: %v", resp.Diagnostics)
	}
	if len(fake.readIn.Properties) != 0 {
		t.Errorf("Properties = %v, want empty map", fake.readIn.Properties)
	}
}

// A drifted Test outcome is informational for a data source (there is no Set
// to converge): InDesiredState=false surfaces as false with fresh Get output.
func TestDSCDataSource_Read_Drifted(t *testing.T) {
	drifted := dscDSOkResult()
	drifted.InDesiredState = false
	fake := &fakeDSCResourceClient{readOut: drifted}
	ds := &windowsDSCResourceDataSource{dsc: fake}

	resp := dscDSRead(t, ds, dscDSConfig(t, nil))
	if resp.Diagnostics.HasError() {
		t.Fatalf("drifted state must not error, got: %v", resp.Diagnostics)
	}
	var m windowsDSCResourceDataSourceModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if m.InDesiredState.ValueBool() {
		t.Error("in_desired_state must reflect the drifted Test outcome (false)")
	}
	if !strings.Contains(m.CurrentStateJSON.ValueString(), `"Value":"one"`) {
		t.Errorf("current_state_json must still carry fresh Get output: %s", m.CurrentStateJSON.ValueString())
	}
}

// ---------------------------------------------------------------------------
// Read — not found / errors / guards
// ---------------------------------------------------------------------------

func TestDSCDataSource_Read_NilResult_NotFound(t *testing.T) {
	fake := &fakeDSCResourceClient{readOut: nil, readErr: nil}
	ds := &windowsDSCResourceDataSource{dsc: fake}

	resp := dscDSRead(t, ds, dscDSConfig(t, nil))
	if !resp.Diagnostics.HasError() {
		t.Fatal("nil result must surface a not-found error (data sources never drop state silently)")
	}
	joined := strings.Join(dscDSDiagTexts(resp), "\n")
	if !strings.Contains(strings.ToLower(joined), "not found") {
		t.Errorf("diagnostic should say not found, got:\n%s", joined)
	}
}

func TestDSCDataSource_Read_ModuleNotFoundKind(t *testing.T) {
	fake := &fakeDSCResourceClient{
		readErr: winclient.NewDSCResourceError(winclient.DSCResourceErrorModuleNotFound,
			"module NoSuchModuleTFACC is not installed", nil, map[string]string{"module": "NoSuchModuleTFACC"}),
	}
	ds := &windowsDSCResourceDataSource{dsc: fake}

	resp := dscDSRead(t, ds, dscDSConfig(t, nil))
	if !resp.Diagnostics.HasError() {
		t.Fatal("typed module_not_found error must surface a diagnostic")
	}
	joined := strings.Join(dscDSDiagTexts(resp), "\n")
	if !strings.Contains(joined, "module_not_found") {
		t.Errorf("diagnostic should carry the module_not_found kind, got:\n%s", joined)
	}
}

func TestDSCDataSource_Read_ResourceNotFoundKind(t *testing.T) {
	fake := &fakeDSCResourceClient{
		readErr: winclient.NewDSCResourceError(winclient.DSCResourceErrorResourceNotFound,
			"resource NoSuchResource is not exposed by module PSDesiredStateConfiguration", nil, nil),
	}
	ds := &windowsDSCResourceDataSource{dsc: fake}

	resp := dscDSRead(t, ds, dscDSConfig(t, nil))
	if !resp.Diagnostics.HasError() {
		t.Fatal("typed resource_not_found error must surface a diagnostic")
	}
	joined := strings.Join(dscDSDiagTexts(resp), "\n")
	if !strings.Contains(joined, "resource_not_found") {
		t.Errorf("diagnostic should carry the resource_not_found kind, got:\n%s", joined)
	}
}

func TestDSCDataSource_Read_UnknownError(t *testing.T) {
	fake := &fakeDSCResourceClient{
		readErr: winclient.NewDSCResourceError(winclient.DSCResourceErrorUnknown,
			"SSH timeout", nil, nil),
	}
	ds := &windowsDSCResourceDataSource{dsc: fake}

	resp := dscDSRead(t, ds, dscDSConfig(t, nil))
	if !resp.Diagnostics.HasError() {
		t.Fatal("transport/unknown error must surface a diagnostic")
	}
}

func TestDSCDataSource_Read_EmptyID(t *testing.T) {
	bad := dscDSOkResult()
	bad.ID = ""
	fake := &fakeDSCResourceClient{readOut: bad}
	ds := &windowsDSCResourceDataSource{dsc: fake}

	resp := dscDSRead(t, ds, dscDSConfig(t, nil))
	if !resp.Diagnostics.HasError() {
		t.Fatal("empty result ID must surface a provider-bug diagnostic")
	}
	joined := strings.Join(dscDSDiagTexts(resp), "\n")
	if !strings.Contains(joined, "no ID") {
		t.Errorf("diagnostic should mention the missing ID, got:\n%s", joined)
	}
}

func TestDSCDataSource_Read_NilClient(t *testing.T) {
	ds := &windowsDSCResourceDataSource{}

	resp := dscDSRead(t, ds, dscDSConfig(t, nil))
	if !resp.Diagnostics.HasError() {
		t.Fatal("nil client must error with 'Provider not configured'")
	}
	joined := strings.Join(dscDSDiagTexts(resp), "\n")
	if !strings.Contains(joined, "Provider not configured") {
		t.Errorf("diagnostic should say Provider not configured, got:\n%s", joined)
	}
}

func TestDSCDataSource_Read_UnknownProperties_NoRemoteCall(t *testing.T) {
	fake := &fakeDSCResourceClient{readOut: dscDSOkResult()}
	ds := &windowsDSCResourceDataSource{dsc: fake}

	resp := dscDSRead(t, ds, dscDSConfig(t, map[string]tftypes.Value{
		"properties": tftypes.NewValue(tftypes.DynamicPseudoType, tftypes.UnknownValue),
	}))
	if !resp.Diagnostics.HasError() {
		t.Fatal("unknown properties must error (host call cannot run on unresolved values)")
	}
	if fake.calls != 0 {
		t.Errorf("unreadable properties must not reach the host, calls=%d", fake.calls)
	}
}

func TestDSCDataSource_Read_BlankLookupKeys_NoRemoteCall(t *testing.T) {
	cases := map[string]map[string]tftypes.Value{
		"whitespace module": {
			"module_name": tftypes.NewValue(tftypes.String, "   "),
		},
		"whitespace resource": {
			"resource_name": tftypes.NewValue(tftypes.String, "  "),
		},
		"unknown module": {
			"module_name": tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		},
		"unknown resource": {
			"resource_name": tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		},
	}
	for name, overrides := range cases {
		t.Run(name, func(t *testing.T) {
			fake := &fakeDSCResourceClient{readOut: dscDSOkResult()}
			ds := &windowsDSCResourceDataSource{dsc: fake}

			resp := dscDSRead(t, ds, dscDSConfig(t, overrides))
			if !resp.Diagnostics.HasError() {
				t.Fatal("blank/unknown lookup keys must error before the host call")
			}
			if fake.calls != 0 {
				t.Errorf("invalid lookup must not reach the host, calls=%d", fake.calls)
			}
			joined := strings.Join(dscDSDiagTexts(resp), "\n")
			if !strings.Contains(joined, "Missing DSC lookup") {
				t.Errorf("diagnostic should say Missing DSC lookup, got:\n%s", joined)
			}
		})
	}
}

func TestDSCDataSource_Read_BlankModuleVersion_NoRemoteCall(t *testing.T) {
	fake := &fakeDSCResourceClient{readOut: dscDSOkResult()}
	ds := &windowsDSCResourceDataSource{dsc: fake}

	resp := dscDSRead(t, ds, dscDSConfig(t, map[string]tftypes.Value{
		"module_version": tftypes.NewValue(tftypes.String, "   "),
	}))
	if !resp.Diagnostics.HasError() {
		t.Fatal("blank module_version must error before the host call")
	}
	if fake.calls != 0 {
		t.Errorf("blank module_version must not reach the host, calls=%d", fake.calls)
	}
	joined := strings.Join(dscDSDiagTexts(resp), "\n")
	if !strings.Contains(joined, "Missing DSC lookup") {
		t.Errorf("diagnostic should say Missing DSC lookup, got:\n%s", joined)
	}
}

func TestDSCDataSource_Read_UnknownModuleVersion_AsUnset(t *testing.T) {
	fake := &fakeDSCResourceClient{readOut: dscDSOkResult()}
	ds := &windowsDSCResourceDataSource{dsc: fake}

	resp := dscDSRead(t, ds, dscDSConfig(t, map[string]tftypes.Value{
		"module_version": tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
	}))
	if resp.Diagnostics.HasError() {
		t.Fatalf("unknown module_version counts as unset, got: %v", resp.Diagnostics)
	}
	if fake.calls != 1 {
		t.Fatalf("unknown module_version must fall back to the highest installed version with one host call, got %d calls", fake.calls)
	}
	if fake.readIn.ModuleVersion != "" {
		t.Errorf("ModuleVersion = %q, want empty (unknown counts as unset)", fake.readIn.ModuleVersion)
	}
}

func TestDSCDataSource_Read_NilCurrentState_EmptyObject(t *testing.T) {
	res := dscDSOkResult()
	res.CurrentState = nil
	fake := &fakeDSCResourceClient{readOut: res}
	ds := &windowsDSCResourceDataSource{dsc: fake}

	resp := dscDSRead(t, ds, dscDSConfig(t, nil))
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	var m windowsDSCResourceDataSourceModel
	if d := resp.State.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if got := m.CurrentStateJSON.ValueString(); got != "{}" {
		t.Errorf("current_state_json = %q, want %q (nil CurrentState must encode as an empty object)", got, "{}")
	}
}

// ---------------------------------------------------------------------------
// Read — bounded by timeouts.read
// ---------------------------------------------------------------------------

type deadlineDSCDSClient struct {
	*fakeDSCResourceClient
	deadline time.Time
	ok       bool
}

func (f *deadlineDSCDSClient) Read(ctx context.Context, in winclient.DSCEnsureInput) (*winclient.DSCEnsureResult, error) {
	f.deadline, f.ok = ctx.Deadline()
	return f.fakeDSCResourceClient.Read(ctx, in)
}

func TestDSCDataSource_Read_BoundedByTimeouts(t *testing.T) {
	cases := []struct {
		name       string
		customRead string
		want       time.Duration
	}{
		{"default", "", dscResourceDSDefaultTimeout},
		{"custom", "8s", 8 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &deadlineDSCDSClient{fakeDSCResourceClient: &fakeDSCResourceClient{readOut: dscDSOkResult()}}
			ds := &windowsDSCResourceDataSource{dsc: fake}
			cfg := dscDSConfig(t, nil)
			if tc.customRead != "" {
				cfg = dsConfigWithReadTimeout(t, cfg, tc.customRead)
			}
			resp := dscDSRead(t, ds, cfg)
			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected diags: %v", resp.Diagnostics)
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

func TestDSCDataSource_DefaultTimeout(t *testing.T) {
	if dscResourceDSDefaultTimeout != 10*time.Minute {
		t.Errorf("dscResourceDSDefaultTimeout = %v, want 10m (same as the twin resource read default)", dscResourceDSDefaultTimeout)
	}
}
