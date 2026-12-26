// Package provider — unit tests for windows_dsc_resource helpers, schema and
// plan behaviour (issue #293).
//
// These tests do NOT drive the full TPF Create/Read/Update/Delete lifecycle
// (covered by resource_windows_dsc_resource_acc_test.go, which requires
// TF_ACC=1 and a real Windows host). Instead they exercise:
//
//   - Metadata + Schema shape / attribute presence, sensitivity and
//     WriteOnly flags (service/certificate Tier-3 precedent)
//   - ImportState refusal with adoption guidance
//   - The always-true in_desired_state plan modifier
//   - dscDynamicToGo conversion (scalars, nesting, null, unknown, shape)
//   - dscEnsureInputFromPlan credential/version fail-closed guards
//   - dscModelFromResult projection (ID, canonical JSON, timeout carry-over)
//   - addDSCDiag (typed kinds, password-key redaction, plain errors)
//   - Resource.Configure for nil + wrong-type ProviderData
package provider

import (
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// -----------------------------------------------------------------------------
// Metadata / Schema
// -----------------------------------------------------------------------------

func TestDSCMetadata(t *testing.T) {
	r := &windowsDSCResourceResource{}
	req := resource.MetadataRequest{ProviderTypeName: "windows"}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), req, resp)
	if resp.TypeName != "windows_dsc_resource" {
		t.Errorf("TypeName = %q, want %q", resp.TypeName, "windows_dsc_resource")
	}
}

func TestDSCSchema_HasRequiredAttributes(t *testing.T) {
	s := windowsDSCResourceSchemaDefinition(context.Background())
	wantAttrs := []string{
		"id", "module_name", "module_version", "resolved_module_version",
		"resource_name", "properties",
		"credential_properties_wo", "credential_properties_wo_version",
		"properties_wo", "properties_wo_version",
		"destroy_properties",
		"in_desired_state", "current_state_json", "reboot_required",
		"timeouts",
	}
	for _, k := range wantAttrs {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
	// properties must be Required dynamic.
	props, ok := s.Attributes["properties"].(interface{ IsRequired() bool })
	if !ok {
		t.Fatalf("properties attr does not implement IsRequired()")
	}
	if !props.IsRequired() {
		t.Error("properties must be Required")
	}
	// credential_properties_wo must be WriteOnly + Sensitive (Tier 3).
	woAttr, ok := s.Attributes["credential_properties_wo"].(interface {
		IsSensitive() bool
		IsWriteOnly() bool
	})
	if !ok {
		t.Fatalf("credential_properties_wo attr missing IsSensitive/IsWriteOnly")
	}
	if !woAttr.IsWriteOnly() {
		t.Error("credential_properties_wo must be WriteOnly (never persisted in state)")
	}
	if !woAttr.IsSensitive() {
		t.Error("credential_properties_wo must be Sensitive")
	}
	// properties_wo must be an Optional WriteOnly+Sensitive string map (issue #567).
	woStrAttr, ok := s.Attributes["properties_wo"].(schema.MapAttribute)
	if !ok {
		t.Fatalf("properties_wo is %T, want schema.MapAttribute", s.Attributes["properties_wo"])
	}
	if !woStrAttr.Optional || !woStrAttr.WriteOnly || !woStrAttr.Sensitive {
		t.Errorf("properties_wo Optional=%v WriteOnly=%v Sensitive=%v, want true/true/true",
			woStrAttr.Optional, woStrAttr.WriteOnly, woStrAttr.Sensitive)
	}
	if !woStrAttr.ElementType.Equal(types.StringType) {
		t.Errorf("properties_wo ElementType = %v, want string", woStrAttr.ElementType)
	}
	found := false
	for _, v := range woStrAttr.Validators {
		if strings.Contains(v.Description(context.Background()), "properties_wo_version") {
			found = true
		}
	}
	if !found {
		t.Error("properties_wo must AlsoRequires properties_wo_version (credential_properties_wo precedent)")
	}
	woVerAttr, ok := s.Attributes["properties_wo_version"].(interface{ IsOptional() bool })
	if !ok || !woVerAttr.IsOptional() {
		t.Error("properties_wo_version must be Optional")
	}
	// destroy_properties must be Optional dynamic.
	destroy, ok := s.Attributes["destroy_properties"].(interface{ IsOptional() bool })
	if !ok {
		t.Fatalf("destroy_properties attr does not implement IsOptional()")
	}
	if !destroy.IsOptional() {
		t.Error("destroy_properties must be Optional (unset means state-only destroy)")
	}
	if _, ok := s.Attributes["timeouts"]; !ok {
		t.Error("schema missing timeouts block")
	}
}

// -----------------------------------------------------------------------------
// ImportState — unsupported with guidance
// -----------------------------------------------------------------------------

func TestDSCImportState_Refused(t *testing.T) {
	r := &windowsDSCResourceResource{}
	req := resource.ImportStateRequest{ID: "PSDesiredStateConfiguration|Environment|abc"}
	resp := &resource.ImportStateResponse{}
	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("ImportState must fail: import is unsupported for windows_dsc_resource")
	}
	found := false
	for _, d := range resp.Diagnostics.Errors() {
		if strings.Contains(d.Detail(), "cannot be imported") {
			found = true
		}
	}
	if !found {
		t.Errorf("import diagnostic lacks adoption guidance: %v", resp.Diagnostics)
	}
}

// -----------------------------------------------------------------------------
// in_desired_state plan modifier — always true
// -----------------------------------------------------------------------------

func TestDSCInDesiredStateModifier_AlwaysTrue(t *testing.T) {
	m := dscInDesiredStateModifier{}
	for _, pv := range []types.Bool{types.BoolValue(false), types.BoolValue(true), types.BoolUnknown()} {
		resp := &planmodifier.BoolResponse{}
		m.PlanModifyBool(context.Background(), planmodifier.BoolRequest{PlanValue: pv}, resp)
		if !resp.PlanValue.Equal(types.BoolValue(true)) {
			t.Errorf("PlanModifyBool(%v) = %v, want true", pv, resp.PlanValue)
		}
	}
}

// -----------------------------------------------------------------------------
// dscDynamicToGo
// -----------------------------------------------------------------------------

func dscTestObject(t *testing.T, attrs map[string]attr.Type, vals map[string]attr.Value) types.Dynamic {
	t.Helper()
	obj, diags := types.ObjectValue(attrs, vals)
	if diags.HasError() {
		t.Fatalf("ObjectValue: %v", diags)
	}
	return types.DynamicValue(obj)
}

func TestDSCDynamicToGo(t *testing.T) {
	ctx := context.Background()

	dv := dscTestObject(t,
		map[string]attr.Type{
			"Name":   types.StringType,
			"Port":   types.NumberType,
			"Path":   types.BoolType,
			"Tags":   types.ListType{ElemType: types.StringType},
			"Nested": types.MapType{ElemType: types.StringType},
			"Gone":   types.StringType,
		},
		map[string]attr.Value{
			"Name":   types.StringValue("X"),
			"Port":   types.NumberValue(big.NewFloat(80)),
			"Path":   types.BoolValue(true),
			"Tags":   mustDSCList(t, "a", "b"),
			"Nested": mustDSCMap(t, map[string]string{"K": "v"}),
			"Gone":   types.StringNull(),
		},
	)
	got, diags := dscDynamicToGo(ctx, dv, path.Root("properties"))
	if diags.HasError() {
		t.Fatalf("dscDynamicToGo: %v", diags)
	}
	if got["Name"] != "X" || got["Port"] != int64(80) || got["Path"] != true {
		t.Errorf("scalar conversion wrong: %v", got)
	}
	tags, ok := got["Tags"].([]any)
	if !ok || len(tags) != 2 || tags[0] != "a" || tags[1] != "b" {
		t.Errorf("list conversion wrong: %v", got["Tags"])
	}
	nested, ok := got["Nested"].(map[string]any)
	if !ok || nested["K"] != "v" {
		t.Errorf("map conversion wrong: %v", got["Nested"])
	}
	if got["Gone"] != nil {
		t.Errorf("null must convert to nil, got %v", got["Gone"])
	}

	// Null dynamic converts to an empty map.
	got, diags = dscDynamicToGo(ctx, types.DynamicNull(), path.Root("properties"))
	if diags.HasError() {
		t.Fatalf("null dscDynamicToGo: %v", diags)
	}
	if len(got) != 0 {
		t.Errorf("null dynamic = %v, want empty map", got)
	}

	// Unknown dynamic is an error.
	if _, diags := dscDynamicToGo(ctx, types.DynamicUnknown(), path.Root("properties")); !diags.HasError() {
		t.Error("unknown dynamic must be an error")
	}

	// Non-object dynamic is an error.
	if _, diags := dscDynamicToGo(ctx, types.DynamicValue(types.StringValue("x")), path.Root("properties")); !diags.HasError() {
		t.Error("non-object dynamic must be an error")
	}

	// Nested unknown is an error.
	inner := dscTestObject(t,
		map[string]attr.Type{"A": types.StringType},
		map[string]attr.Value{"A": types.StringUnknown()},
	)
	_ = inner
	outer := dscTestObject(t,
		map[string]attr.Type{"Name": types.StringType, "Inner": inner.UnderlyingValue().Type(ctx)},
		map[string]attr.Value{"Name": types.StringValue("X"), "Inner": inner.UnderlyingValue()},
	)
	if _, diags := dscDynamicToGo(ctx, outer, path.Root("properties")); !diags.HasError() {
		t.Error("nested unknown must be an error")
	}
}

func mustDSCList(t *testing.T, elems ...string) attr.Value {
	t.Helper()
	vals := make([]attr.Value, 0, len(elems))
	for _, e := range elems {
		vals = append(vals, types.StringValue(e))
	}
	l, diags := types.ListValue(types.StringType, vals)
	if diags.HasError() {
		t.Fatalf("ListValue: %v", diags)
	}
	return l
}

func mustDSCMap(t *testing.T, m map[string]string) attr.Value {
	t.Helper()
	vals := make(map[string]attr.Value, len(m))
	for k, v := range m {
		vals[k] = types.StringValue(v)
	}
	mv, diags := types.MapValue(types.StringType, vals)
	if diags.HasError() {
		t.Fatalf("MapValue: %v", diags)
	}
	return mv
}

// -----------------------------------------------------------------------------
// dscEnsureInputFromPlan — credential/version guards
// -----------------------------------------------------------------------------

func dscTestPlan(configCreds map[string]dscCredentialModel, versionSet bool) (windowsDSCResourceModel, windowsDSCResourceModel) {
	props := dscTestObjectForPlan(map[string]attr.Value{"Name": types.StringValue("X")})
	plan := windowsDSCResourceModel{
		ModuleName:          types.StringValue("M"),
		ResourceName:        types.StringValue("R"),
		Properties:          props,
		PropertiesWO:        types.MapNull(types.StringType),
		PropertiesWOVersion: types.Int64Null(),
	}
	config := windowsDSCResourceModel{
		PropertiesWO: types.MapNull(types.StringType),
	}
	if configCreds != nil {
		vals := make(map[string]attr.Value, len(configCreds))
		for k, c := range configCreds {
			ov, d := types.ObjectValue(
				map[string]attr.Type{"username": types.StringType, "password": types.StringType},
				map[string]attr.Value{"username": c.Username, "password": c.Password},
			)
			if d.HasError() {
				panic(d)
			}
			vals[k] = ov
		}
		mv, d := types.MapValue(dscCredentialObjectType(), vals)
		if d.HasError() {
			panic(d)
		}
		config.CredentialPropertiesWO = mv
	} else {
		config.CredentialPropertiesWO = types.MapNull(dscCredentialObjectType())
	}
	if versionSet {
		plan.CredentialPropertiesWOVer = types.Int64Value(1)
	} else {
		plan.CredentialPropertiesWOVer = types.Int64Null()
	}
	return plan, config
}

func dscTestObjectForPlan(vals map[string]attr.Value) types.Dynamic {
	attrs := make(map[string]attr.Type, len(vals))
	for k, v := range vals {
		attrs[k] = v.Type(context.Background())
	}
	obj, diags := types.ObjectValue(attrs, vals)
	if diags.HasError() {
		panic(diags)
	}
	return types.DynamicValue(obj)
}

func TestDSCCredentialVersionGuards(t *testing.T) {
	ctx := context.Background()
	cred := map[string]dscCredentialModel{
		"Credential": {Username: types.StringValue("u"), Password: types.StringValue("p")},
	}

	// Credentials with a version pass and forward the secret from config.
	plan, config := dscTestPlan(cred, true)
	input, diags := dscEnsureInputFromPlan(ctx, plan, config)
	if diags.HasError() {
		t.Fatalf("creds+version: %v", diags)
	}
	if input.Credentials["Credential"].Password != "p" {
		t.Errorf("credential not forwarded from config: %v", input.Credentials)
	}

	// Credentials without a version fail closed.
	plan, config = dscTestPlan(cred, false)
	if _, diags := dscEnsureInputFromPlan(ctx, plan, config); !diags.HasError() {
		t.Error("creds without version must fail")
	}

	// A version without credentials fails closed.
	plan, config = dscTestPlan(nil, true)
	if _, diags := dscEnsureInputFromPlan(ctx, plan, config); !diags.HasError() {
		t.Error("version without creds must fail")
	}

	// Neither is the common no-credential path.
	plan, config = dscTestPlan(nil, false)
	input, diags = dscEnsureInputFromPlan(ctx, plan, config)
	if diags.HasError() {
		t.Fatalf("neither: %v", diags)
	}
	if len(input.Credentials) != 0 {
		t.Errorf("expected no credentials, got %v", input.Credentials)
	}
	if input.Properties["Name"] != "X" {
		t.Errorf("properties lost: %v", input.Properties)
	}
}

func TestDSCPropertiesWOVersionGuards(t *testing.T) {
	ctx := context.Background()
	setWO := func(config *windowsDSCResourceModel, m map[string]string) {
		vals := make(map[string]attr.Value, len(m))
		for k, v := range m {
			vals[k] = types.StringValue(v)
		}
		mv, d := types.MapValue(types.StringType, vals)
		if d.HasError() {
			panic(d)
		}
		config.PropertiesWO = mv
	}

	// Write-only values with a version pass and forward the secret from config.
	plan, config := dscTestPlan(nil, false)
	setWO(&config, map[string]string{"ApiKey": "s3cret-value"})
	plan.PropertiesWOVersion = types.Int64Value(1)
	input, diags := dscEnsureInputFromPlan(ctx, plan, config)
	if diags.HasError() {
		t.Fatalf("wo+version: %v", diags)
	}
	if input.PropertiesWO["ApiKey"] != "s3cret-value" {
		t.Errorf("write-only value not forwarded from config: %v", input.PropertiesWO)
	}

	// Write-only values without a version fail closed.
	plan, config = dscTestPlan(nil, false)
	setWO(&config, map[string]string{"ApiKey": "s3cret-value"})
	if _, diags := dscEnsureInputFromPlan(ctx, plan, config); !diags.HasError() {
		t.Error("wo without version must fail")
	}

	// A version without write-only values fails closed.
	plan, config = dscTestPlan(nil, false)
	plan.PropertiesWOVersion = types.Int64Value(1)
	if _, diags := dscEnsureInputFromPlan(ctx, plan, config); !diags.HasError() {
		t.Error("version without wo values must fail")
	}
}

// -----------------------------------------------------------------------------
// dscModelFromResult
// -----------------------------------------------------------------------------

func TestDSCModelFromResult(t *testing.T) {
	prior := windowsDSCResourceModel{
		ModuleName:                types.StringValue("M"),
		ModuleVersion:             types.StringNull(),
		ResourceName:              types.StringValue("R"),
		Properties:                dscTestObjectForPlan(map[string]attr.Value{"Name": types.StringValue("X")}),
		DestroyProperties:         types.DynamicNull(),
		CredentialPropertiesWOVer: types.Int64Null(),
		PropertiesWO:              types.MapNull(types.StringType),
		PropertiesWOVersion:       types.Int64Null(),
	}
	result := &winclient.DSCEnsureResult{
		ID:                    "M|R|abc",
		InDesiredState:        true,
		CurrentState:          map[string]any{"Name": "X", "Value": "1"},
		RebootRequired:        true,
		ResolvedModuleVersion: "1.1",
	}
	final, diags := dscModelFromResult(prior, result)
	if diags.HasError() {
		t.Fatalf("dscModelFromResult: %v", diags)
	}
	if final.ID.ValueString() != "M|R|abc" {
		t.Errorf("ID = %q", final.ID.ValueString())
	}
	if !final.InDesiredState.ValueBool() || !final.RebootRequired.ValueBool() {
		t.Errorf("flags lost: desired=%v reboot=%v", final.InDesiredState, final.RebootRequired)
	}
	if final.ResolvedModuleVersion.ValueString() != "1.1" {
		t.Errorf("resolved version = %q", final.ResolvedModuleVersion.ValueString())
	}
	if !final.CredentialPropertiesWO.IsNull() {
		t.Error("credential map must stay null in state")
	}
	if !final.PropertiesWO.IsNull() {
		t.Error("properties_wo map must stay null in state (issue #567)")
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(final.CurrentStateJSON.ValueString()), &decoded); err != nil {
		t.Fatalf("current_state_json is not JSON: %v", err)
	}
	if decoded["Name"] != "X" {
		t.Errorf("current_state_json = %s", final.CurrentStateJSON.ValueString())
	}
	// Missing ID is a hard error.
	bad := *result
	bad.ID = ""
	if _, diags := dscModelFromResult(prior, &bad); !diags.HasError() {
		t.Error("missing ID must be an error")
	}
}

// -----------------------------------------------------------------------------
// addDSCDiag
// -----------------------------------------------------------------------------

func TestAddDSCDiag(t *testing.T) {
	var ds diag.Diagnostics
	addDSCDiag(&ds, "summary", winclient.NewDSCResourceError(
		winclient.DSCResourceErrorLCMConflict,
		"RefreshMode is Pull",
		nil,
		map[string]string{"password_hint": "must never surface", "module": "M"},
	))
	if !ds.HasError() {
		t.Fatal("expected error diagnostic")
	}
	detail := ds.Errors()[0].Detail()
	if !strings.Contains(detail, "lcm_conflict") {
		t.Errorf("detail lacks kind: %q", detail)
	}
	if strings.Contains(detail, "must never surface") {
		t.Errorf("password-carrying context key leaked: %q", detail)
	}
	if !strings.Contains(detail, "module = M") {
		t.Errorf("safe context lost: %q", detail)
	}

	var plain diag.Diagnostics
	addDSCDiag(&plain, "summary", errors.New("boom"))
	if !plain.HasError() || !strings.Contains(plain.Errors()[0].Detail(), "boom") {
		t.Errorf("plain error mishandled: %v", plain)
	}
}

// -----------------------------------------------------------------------------
// Configure
// -----------------------------------------------------------------------------

func TestDSCConfigure(t *testing.T) {
	r := &windowsDSCResourceResource{}
	req := resource.ConfigureRequest{ProviderData: nil}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData must be a no-op: %v", resp.Diagnostics)
	}
	if r.dsc != nil {
		t.Error("nil ProviderData must not set a client")
	}

	reqBad := resource.ConfigureRequest{ProviderData: "nope"}
	respBad := &resource.ConfigureResponse{}
	r.Configure(context.Background(), reqBad, respBad)
	if !respBad.Diagnostics.HasError() {
		t.Error("wrong-type ProviderData must error")
	}
}

// -----------------------------------------------------------------------------
// Read — gone module/resource (F04)
// -----------------------------------------------------------------------------

// TestDSCResourceRead_GoneRemovesResource covers the winclient-to-handler
// contract behind F04: winclient Read propagates a typed module_not_found /
// resource_not_found error, and the resource Read handler maps it to
// RemoveResource (null state, no diagnostic) instead of an error.
func TestDSCResourceRead_GoneRemovesResource(t *testing.T) {
	for _, kind := range []winclient.DSCResourceErrorKind{
		winclient.DSCResourceErrorModuleNotFound,
		winclient.DSCResourceErrorResourceNotFound,
	} {
		t.Run(string(kind), func(t *testing.T) {
			ctx := context.Background()
			fake := &fakeDSCResourceClient{
				readErr: winclient.NewDSCResourceError(kind, "gone from host", nil, nil),
			}
			r := &windowsDSCResourceResource{dsc: fake}
			schemaDef := windowsDSCResourceSchemaDefinition(ctx)
			model, _ := dscBaseModels(t)
			prior := tfsdk.State{Schema: schemaDef}
			if diags := prior.Set(ctx, &model); diags.HasError() {
				t.Fatalf("State.Set: %v", diags)
			}
			resp := &resource.ReadResponse{State: tfsdk.State{Schema: schemaDef}}
			r.Read(ctx, resource.ReadRequest{State: prior}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("gone %s must not error, got: %v", kind, resp.Diagnostics)
			}
			if !resp.State.Raw.IsNull() {
				t.Errorf("gone %s must RemoveResource (null state)", kind)
			}
		})
	}
}

// Compile-time references so unused-import mistakes surface here rather than
// in the resource file: path is used by the resource for diagnostics.
var _ = path.Root

// -----------------------------------------------------------------------------
// F03: current_state_json unknown-on-update plan modifier
// -----------------------------------------------------------------------------

// dscNullTimeouts returns an all-null timeouts block value so models encode
// through tfsdk Plan/State Set (scheduled_task precedent).
func dscNullTimeouts(t *testing.T) timeouts.Value {
	t.Helper()
	obj, diags := types.ObjectValue(
		map[string]attr.Type{
			"create": types.StringType,
			"read":   types.StringType,
			"update": types.StringType,
			"delete": types.StringType,
		},
		map[string]attr.Value{
			"create": types.StringNull(),
			"read":   types.StringNull(),
			"update": types.StringNull(),
			"delete": types.StringNull(),
		},
	)
	if diags.HasError() {
		t.Fatalf("ObjectValue: %v", diags)
	}
	return timeouts.Value{Object: obj}
}

// dscBaseModels returns a state/plan pair with identical converge inputs and
// a clean (in desired state) observed outcome.
func dscBaseModels(t *testing.T) (windowsDSCResourceModel, windowsDSCResourceModel) {
	props := dscTestObjectForPlan(map[string]attr.Value{"Name": types.StringValue("X")})
	m := windowsDSCResourceModel{
		ModuleName:                types.StringValue("M"),
		ModuleVersion:             types.StringNull(),
		ResourceName:              types.StringValue("R"),
		Properties:                props,
		CredentialPropertiesWO:    types.MapNull(dscCredentialObjectType()),
		DestroyProperties:         types.DynamicNull(),
		CredentialPropertiesWOVer: types.Int64Null(),
		PropertiesWO:              types.MapNull(types.StringType),
		PropertiesWOVersion:       types.Int64Null(),
		InDesiredState:            types.BoolValue(true),
		CurrentStateJSON:          types.StringValue(`{"Name":"X"}`),
		Timeouts:                  dscNullTimeouts(t),
	}
	return m, m
}

func TestDSCCurrentStateNeedsUnknown(t *testing.T) {
	t.Run("drifted state forces unknown", func(t *testing.T) {
		state, plan := dscBaseModels(t)
		state.InDesiredState = types.BoolValue(false)
		state.CurrentStateJSON = types.StringValue(`{"Name":"hacked"}`)
		if !dscCurrentStateNeedsUnknown(state, plan) {
			t.Error("dscCurrentStateNeedsUnknown() = false on drifted state, want true")
		}
	})
	t.Run("clean state preserves", func(t *testing.T) {
		state, plan := dscBaseModels(t)
		if dscCurrentStateNeedsUnknown(state, plan) {
			t.Error("dscCurrentStateNeedsUnknown() = true on a clean no-op plan, want false")
		}
	})
	t.Run("unknown in_desired_state preserves", func(t *testing.T) {
		state, plan := dscBaseModels(t)
		state.InDesiredState = types.BoolUnknown()
		if dscCurrentStateNeedsUnknown(state, plan) {
			t.Error("dscCurrentStateNeedsUnknown() = true on unknown in_desired_state, want false")
		}
	})
	t.Run("properties change forces unknown", func(t *testing.T) {
		state, plan := dscBaseModels(t)
		plan.Properties = dscTestObjectForPlan(map[string]attr.Value{"Name": types.StringValue("Y")})
		if !dscCurrentStateNeedsUnknown(state, plan) {
			t.Error("dscCurrentStateNeedsUnknown() = false on properties change, want true")
		}
	})
	t.Run("module version change forces unknown", func(t *testing.T) {
		state, plan := dscBaseModels(t)
		plan.ModuleVersion = types.StringValue("2.0")
		if !dscCurrentStateNeedsUnknown(state, plan) {
			t.Error("dscCurrentStateNeedsUnknown() = false on module_version change, want true")
		}
	})
	t.Run("resource name change forces unknown", func(t *testing.T) {
		state, plan := dscBaseModels(t)
		plan.ResourceName = types.StringValue("Other")
		if !dscCurrentStateNeedsUnknown(state, plan) {
			t.Error("dscCurrentStateNeedsUnknown() = false on resource_name change, want true")
		}
	})
	t.Run("destroy properties change forces unknown", func(t *testing.T) {
		state, plan := dscBaseModels(t)
		plan.DestroyProperties = dscTestObjectForPlan(map[string]attr.Value{"Ensure": types.StringValue("Absent")})
		if !dscCurrentStateNeedsUnknown(state, plan) {
			t.Error("dscCurrentStateNeedsUnknown() = false on destroy_properties change, want true")
		}
	})
	t.Run("credential version bump forces unknown", func(t *testing.T) {
		state, plan := dscBaseModels(t)
		plan.CredentialPropertiesWOVer = types.Int64Value(2)
		if !dscCurrentStateNeedsUnknown(state, plan) {
			t.Error("dscCurrentStateNeedsUnknown() = false on credential version bump, want true")
		}
	})
	t.Run("properties_wo version bump forces unknown", func(t *testing.T) {
		state, plan := dscBaseModels(t)
		plan.PropertiesWOVersion = types.Int64Value(2)
		if !dscCurrentStateNeedsUnknown(state, plan) {
			t.Error("dscCurrentStateNeedsUnknown() = false on properties_wo version bump, want true")
		}
	})
}

// dscPlanStateRaw encodes a model into Plan/State raw values through the
// schema, so the modifier tests exercise the real tfsdk decode path instead
// of hand-written tftypes (file_acl ModifyPlan precedent).
func dscPlanStateRaw(t *testing.T, sch schema.Schema, m windowsDSCResourceModel, forPlan bool) tftypes.Value {
	t.Helper()
	ctx := context.Background()
	typ := sch.Type().TerraformType(ctx)
	objTyp, ok := typ.(tftypes.Object)
	if !ok {
		t.Fatalf("schema terraform type = %T, want tftypes.Object", typ)
	}
	nullRaw := tftypes.NewValue(objTyp, nil)
	if forPlan {
		store := tfsdk.Plan{Schema: sch, Raw: nullRaw}
		if d := store.Set(ctx, &m); d.HasError() {
			t.Fatalf("Plan.Set: %v", d)
		}
		return store.Raw
	}
	store := tfsdk.State{Schema: sch, Raw: nullRaw}
	if d := store.Set(ctx, &m); d.HasError() {
		t.Fatalf("State.Set: %v", d)
	}
	return store.Raw
}

func TestDSCCurrentStateModifier_CreateKeepsUnknown(t *testing.T) {
	ctx := context.Background()
	sch := windowsDSCResourceSchemaDefinition(ctx)
	nullRaw := tftypes.NewValue(sch.Type().TerraformType(ctx), nil)
	m := dscCurrentStateUnknownOnUpdateModifier{}
	req := planmodifier.StringRequest{
		Plan:       tfsdk.Plan{Schema: sch, Raw: nullRaw},
		State:      tfsdk.State{Schema: sch, Raw: nullRaw},
		PlanValue:  types.StringUnknown(),
		StateValue: types.StringNull(),
	}
	resp := &planmodifier.StringResponse{}
	m.PlanModifyString(ctx, req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("PlanModifyString: %v", resp.Diagnostics)
	}
	// No opinion on create: the response stays null so the framework keeps
	// the proposed unknown.
	if !resp.PlanValue.IsNull() {
		t.Errorf("PlanValue = %v on create, want null (no opinion)", resp.PlanValue)
	}
}

func TestDSCCurrentStateModifier_DriftPlansUnknown(t *testing.T) {
	ctx := context.Background()
	sch := windowsDSCResourceSchemaDefinition(ctx)
	state, plan := dscBaseModels(t)
	// Refresh observed drift: Test outcome false, Get output hacked.
	state.InDesiredState = types.BoolValue(false)
	state.CurrentStateJSON = types.StringValue(`{"Name":"hacked"}`)
	// The plan still carries the drifted refresh (in_desired_state is
	// pre-modifier unknown here; the decision keys off state + inputs).
	plan.InDesiredState = types.BoolUnknown()
	plan.CurrentStateJSON = types.StringValue(`{"Name":"hacked"}`)
	m := dscCurrentStateUnknownOnUpdateModifier{}
	req := planmodifier.StringRequest{
		Plan:       tfsdk.Plan{Schema: sch, Raw: dscPlanStateRaw(t, sch, plan, true)},
		State:      tfsdk.State{Schema: sch, Raw: dscPlanStateRaw(t, sch, state, false)},
		PlanValue:  types.StringValue(`{"Name":"hacked"}`),
		StateValue: types.StringValue(`{"Name":"hacked"}`),
	}
	resp := &planmodifier.StringResponse{}
	m.PlanModifyString(ctx, req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("PlanModifyString: %v", resp.Diagnostics)
	}
	if !resp.PlanValue.IsUnknown() {
		t.Errorf("PlanValue = %v on drift, want unknown", resp.PlanValue)
	}
}

func TestDSCCurrentStateModifier_CleanPreservesState(t *testing.T) {
	ctx := context.Background()
	sch := windowsDSCResourceSchemaDefinition(ctx)
	state, plan := dscBaseModels(t)
	converged := types.StringValue(`{"Name":"X"}`)
	state.CurrentStateJSON = converged
	plan.CurrentStateJSON = converged
	m := dscCurrentStateUnknownOnUpdateModifier{}
	req := planmodifier.StringRequest{
		Plan:       tfsdk.Plan{Schema: sch, Raw: dscPlanStateRaw(t, sch, plan, true)},
		State:      tfsdk.State{Schema: sch, Raw: dscPlanStateRaw(t, sch, state, false)},
		PlanValue:  types.StringUnknown(),
		StateValue: converged,
	}
	resp := &planmodifier.StringResponse{}
	m.PlanModifyString(ctx, req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("PlanModifyString: %v", resp.Diagnostics)
	}
	if !resp.PlanValue.Equal(converged) {
		t.Errorf("PlanValue = %v on a clean plan, want the preserved state", resp.PlanValue)
	}
}

// TestDSCCurrentStateModifier_WiredInSchema asserts the modifier is attached
// to current_state_json (a missing attachment silently reintroduces F03).
func TestDSCCurrentStateModifier_WiredInSchema(t *testing.T) {
	s := windowsDSCResourceSchemaDefinition(context.Background())
	rawAttr, ok := s.Attributes["current_state_json"]
	if !ok {
		t.Fatal("schema missing current_state_json")
	}
	strAttr, ok := rawAttr.(schema.StringAttribute)
	if !ok {
		t.Fatalf("current_state_json is %T, want schema.StringAttribute", rawAttr)
	}
	found := false
	for _, pm := range strAttr.PlanModifiers {
		if _, ok := pm.(dscCurrentStateUnknownOnUpdateModifier); ok {
			found = true
		}
	}
	if !found {
		t.Error("current_state_json lacks dscCurrentStateUnknownOnUpdateModifier")
	}
}

// -----------------------------------------------------------------------------
// Secret-name warning validator + properties_wo private-state names (#567)
// -----------------------------------------------------------------------------

// dscTestConfig encodes a model as tfsdk.Config through the real schema, so
// the validator tests exercise the real decode path.
func dscTestConfig(t *testing.T, m windowsDSCResourceModel) tfsdk.Config {
	t.Helper()
	sch := windowsDSCResourceSchemaDefinition(context.Background())
	// tfsdk.Config has no Set: encode through a Plan store (same schema),
	// then reuse its Raw (dscPlanStateRaw precedent).
	raw := dscPlanStateRaw(t, sch, m, true)
	return tfsdk.Config{Schema: sch, Raw: raw}
}

func dscValidatorModel(t *testing.T, props map[string]attr.Value, destroy map[string]attr.Value) windowsDSCResourceModel {
	t.Helper()
	_, plan := dscBaseModels(t)
	plan.Properties = dscTestObjectForPlan(props)
	if destroy != nil {
		plan.DestroyProperties = dscTestObjectForPlan(destroy)
	}
	return plan
}

func dscWarningPaths(diags diag.Diagnostics) []string {
	var out []string
	for _, w := range diags.Warnings() {
		if wp, ok := w.(interface{ Path() path.Path }); ok {
			out = append(out, wp.Path().String())
		} else {
			out = append(out, "<no-path>")
		}
	}
	return out
}

func TestDSCSecretNameConfigValidator(t *testing.T) {
	ctx := context.Background()
	v := dscSecretNameConfigValidator{}
	run := func(t *testing.T, m windowsDSCResourceModel) diag.Diagnostics {
		t.Helper()
		resp := &resource.ValidateConfigResponse{}
		v.ValidateResource(ctx, resource.ValidateConfigRequest{Config: dscTestConfig(t, m)}, resp)
		return resp.Diagnostics
	}

	t.Run("suspicious properties name warns on properties", func(t *testing.T) {
		m := dscValidatorModel(t, map[string]attr.Value{
			"Name":   types.StringValue("X"),
			"ApiKey": types.StringValue("plain-value"),
		}, nil)
		diags := run(t, m)
		if diags.HasError() {
			t.Fatalf("must warn, not error: %v", diags)
		}
		paths := dscWarningPaths(diags)
		if len(paths) != 1 || paths[0] != "properties" {
			t.Errorf("warning paths = %v, want [properties]", paths)
		}
	})

	t.Run("suspicious destroy name warns on destroy_properties", func(t *testing.T) {
		m := dscValidatorModel(t, map[string]attr.Value{"Name": types.StringValue("X")}, map[string]attr.Value{
			"Ensure": types.StringValue("Absent"),
			"Token":  types.StringValue("plain-value"),
		})
		diags := run(t, m)
		if diags.HasError() {
			t.Fatalf("must warn, not error: %v", diags)
		}
		paths := dscWarningPaths(diags)
		if len(paths) != 1 || paths[0] != "destroy_properties" {
			t.Errorf("warning paths = %v, want [destroy_properties]", paths)
		}
	})

	t.Run("benign names do not warn", func(t *testing.T) {
		m := dscValidatorModel(t, map[string]attr.Value{
			"Name":  types.StringValue("X"),
			"Path":  types.BoolValue(true),
			"Value": types.StringValue("1"),
		}, map[string]attr.Value{"Ensure": types.StringValue("Absent")})
		if diags := run(t, m); len(diags.Warnings()) != 0 {
			t.Errorf("benign names must not warn: %v", diags)
		}
	})

	t.Run("secret-sounding bool name warns (accepted false positive)", func(t *testing.T) {
		m := dscValidatorModel(t, map[string]attr.Value{
			"Name":                 types.StringValue("X"),
			"PasswordNeverExpires": types.BoolValue(true),
		}, nil)
		diags := run(t, m)
		if len(diags.Warnings()) != 1 {
			t.Fatalf("PasswordNeverExpires must warn (name-only heuristic): %v", diags)
		}
	})

	t.Run("unknown dynamic properties skip the check", func(t *testing.T) {
		m := dscValidatorModel(t, map[string]attr.Value{"Name": types.StringValue("X")}, nil)
		m.Properties = types.DynamicUnknown()
		m.DestroyProperties = types.DynamicUnknown()
		if diags := run(t, m); len(diags.Warnings()) != 0 {
			t.Errorf("unknown dynamics must skip, got: %v", diags)
		}
	})
}

func TestDSCSuspiciousPropertyNames_UnknownAndNullSkip(t *testing.T) {
	ctx := context.Background()
	if got := dscSuspiciousPropertyNames(ctx, types.DynamicUnknown()); len(got) != 0 {
		t.Errorf("unknown = %v, want none", got)
	}
	if got := dscSuspiciousPropertyNames(ctx, types.DynamicNull()); len(got) != 0 {
		t.Errorf("null = %v, want none", got)
	}
	dv := dscTestObject(t,
		map[string]attr.Type{"ApiKey": types.StringType, "Name": types.StringType, "UserPassword": types.StringType},
		map[string]attr.Value{
			"ApiKey":       types.StringValue("v"),
			"Name":         types.StringValue("X"),
			"UserPassword": types.StringValue("v"),
		})
	got := dscSuspiciousPropertyNames(ctx, dv)
	if len(got) != 2 || got[0] != "ApiKey" || got[1] != "UserPassword" {
		t.Errorf("suspicious = %v, want [ApiKey UserPassword]", got)
	}
}

func TestDSCWOPropNamesPrivateRoundtrip(t *testing.T) {
	ctx := context.Background()
	resp := &resource.ReadResponse{}
	allocEventLogPrivate(t, resp) // same-package reflect allocator (eventlog tests)
	if diags := dscStoreWOPropNames(ctx, resp.Private.SetKey, []string{"ApiKey", "Name"}); diags.HasError() {
		t.Fatalf("store: %v", diags)
	}
	got := dscWOPropNamesFromPrivate(ctx, resp.Private.GetKey)
	if len(got) != 2 || got[0] != "ApiKey" || got[1] != "Name" {
		t.Errorf("roundtrip = %v, want [ApiKey Name]", got)
	}
	// Nil accessors (manually built requests) are safe no-ops.
	if diags := dscStoreWOPropNames(ctx, nil, []string{"ApiKey"}); diags.HasError() {
		t.Errorf("nil setKey must be a no-op: %v", diags)
	}
	if names := dscWOPropNamesFromPrivate(ctx, nil); names != nil {
		t.Errorf("nil getKey = %v, want nil", names)
	}
	// SetKey failures surface as diagnostics, never swallowed (issue #567
	// review): the helper takes the accessor as a func, so inject failure.
	failing := func(context.Context, string, []byte) diag.Diagnostics {
		var d diag.Diagnostics
		d.AddError("boom", "injected private-state failure")
		return d
	}
	if diags := dscStoreWOPropNames(ctx, failing, []string{"ApiKey"}); !diags.HasError() {
		t.Error("SetKey failure must surface as an error diagnostic")
	}
}

func TestDSCResourceRead_PassesRecordedWONames(t *testing.T) {
	ctx := context.Background()
	fake := &fakeDSCResourceClient{readOut: &winclient.DSCEnsureResult{
		ID:                    "M|R|abc",
		InDesiredState:        true,
		CurrentState:          map[string]any{"Name": "X"},
		ResolvedModuleVersion: "1.1",
	}}
	r := &windowsDSCResourceResource{dsc: fake}
	schemaDef := windowsDSCResourceSchemaDefinition(ctx)
	model, _ := dscBaseModels(t)
	prior := tfsdk.State{Schema: schemaDef}
	if diags := prior.Set(ctx, &model); diags.HasError() {
		t.Fatalf("State.Set: %v", diags)
	}
	req := resource.ReadRequest{State: prior}
	allocEventLogPrivate(t, &req)
	dscStoreWOPropNames(ctx, req.Private.SetKey, []string{"ApiKey"})
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: schemaDef}}
	r.Read(ctx, req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read: %v", resp.Diagnostics)
	}
	found := false
	for _, n := range fake.readIn.SecretPropertyNames {
		if n == "ApiKey" {
			found = true
		}
	}
	if !found {
		t.Errorf("Read input SecretPropertyNames = %v, want ApiKey from private state", fake.readIn.SecretPropertyNames)
	}
	if len(fake.readIn.PropertiesWO) != 0 {
		t.Errorf("Read must not carry write-only values: %v", fake.readIn.PropertiesWO)
	}
}
