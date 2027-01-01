// Package provider — unit tests for the windows_registry_value write-only
// companions (#634), mirroring the windows_environment_variable value_wo
// contract (#574/#664):
//
//   - value_string_wo / value_strings_wo / value_binary_wo are
//     Sensitive+WriteOnly with a required value_wo_version companion
//     (AlsoRequires), validated per registry type (plain XOR _wo).
//   - Applying with a _wo variant leaves every plain value attribute
//     (including the computed value_string_expanded) null in state; the
//     secret reaches the winclient from config only.
//   - Read never resurrects the observed secret into state in _wo mode
//     (version recorded, including the import sentinel 0).
//   - Rotation is in-place via Update on a value_wo_version bump
//     (no RequiresReplace); a _wo-only change without a bump produces no
//     plan diff and is a documented no-op.
//   - Import stores the state-only sentinel value_wo_version=0 and a
//     warning, never the observed value.
package provider

import (
	"context"
	"strings"
	"testing"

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

const rvWOCanary = "canary-wo-secret-634"

func rvWONullStr() tftypes.Value { return tftypes.NewValue(tftypes.String, nil) }
func rvWONullList() tftypes.Value {
	return tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, nil)
}
func rvWONullNum() tftypes.Value { return tftypes.NewValue(tftypes.Number, nil) }
func rvWOStr(s string) tftypes.Value {
	return tftypes.NewValue(tftypes.String, s)
}
func rvWONum(n int64) tftypes.Value { return tftypes.NewValue(tftypes.Number, n) }
func rvWOList(vals ...string) tftypes.Value {
	elems := make([]tftypes.Value, len(vals))
	for i, v := range vals {
		elems[i] = tftypes.NewValue(tftypes.String, v)
	}
	return tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, elems)
}

// rvWOBaseOverrides is a REG_SZ write-only configuration shape (plain null,
// _wo carried separately by plan/config overrides where needed).
func rvWOBaseOverrides() map[string]tftypes.Value {
	return map[string]tftypes.Value{
		"value_string":  rvWONullStr(),
		"value_strings": rvWONullList(),
		"value_binary":  rvWONullStr(),
	}
}

func rvWOValidate(t *testing.T, overrides map[string]tftypes.Value) diag.Diagnostics {
	t.Helper()
	v := registryValueTypeDataValidator{}
	req := buildRVValidateReq(t, overrides)
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), req, resp)
	return resp.Diagnostics
}

func TestRegistryValueSchema_WriteOnlyCompanions(t *testing.T) {
	s := windowsRegistryValueSchemaDefinition(context.Background())

	strWO := func(name string) schema.StringAttribute {
		t.Helper()
		a, ok := s.Attributes[name].(schema.StringAttribute)
		if !ok {
			t.Fatalf("%s is %T, want StringAttribute", name, s.Attributes[name])
		}
		return a
	}
	for _, name := range []string{"value_string_wo", "value_binary_wo"} {
		a := strWO(name)
		if !a.Sensitive || !a.WriteOnly || !a.Optional || a.Computed || a.Required {
			t.Errorf("%s must be Sensitive+WriteOnly+Optional (not Computed/Required), got sensitive=%v wo=%v opt=%v computed=%v required=%v",
				name, a.Sensitive, a.WriteOnly, a.Optional, a.Computed, a.Required)
		}
		if len(a.Validators) == 0 {
			t.Errorf("%s must carry validators incl. AlsoRequires(value_wo_version)", name)
		}
		if len(a.PlanModifiers) != 0 {
			t.Errorf("%s must not carry RequiresReplace (rotation is in-place via Update, #664 precedent)", name)
		}
	}

	listAttr, ok := s.Attributes["value_strings_wo"].(schema.ListAttribute)
	if !ok {
		t.Fatalf("value_strings_wo is %T, want ListAttribute", s.Attributes["value_strings_wo"])
	}
	if !listAttr.Sensitive || !listAttr.WriteOnly || !listAttr.Optional || listAttr.Computed {
		t.Errorf("value_strings_wo must be Sensitive+WriteOnly+Optional, got sensitive=%v wo=%v opt=%v computed=%v",
			listAttr.Sensitive, listAttr.WriteOnly, listAttr.Optional, listAttr.Computed)
	}
	if len(listAttr.Validators) == 0 {
		t.Errorf("value_strings_wo must carry AlsoRequires(value_wo_version)")
	}
	if len(listAttr.PlanModifiers) != 0 {
		t.Errorf("value_strings_wo must not carry RequiresReplace")
	}

	ver, ok := s.Attributes["value_wo_version"].(schema.Int64Attribute)
	if !ok {
		t.Fatalf("value_wo_version is %T, want Int64Attribute", s.Attributes["value_wo_version"])
	}
	if !ver.Optional || ver.Computed || ver.Required {
		t.Errorf("value_wo_version must be Optional only, got opt=%v computed=%v required=%v", ver.Optional, ver.Computed, ver.Required)
	}
	if len(ver.Validators) == 0 {
		t.Errorf("value_wo_version must carry AtLeast(1)")
	}
	if len(ver.PlanModifiers) != 0 {
		t.Errorf("value_wo_version must not carry RequiresReplace (in-place rotation)")
	}
}

func TestRegistryValueSchema_PlainDescriptionsSteerToWriteOnly(t *testing.T) {
	s := windowsRegistryValueSchemaDefinition(context.Background())
	descriptions := map[string]schema.Attribute{
		"value_string":  s.Attributes["value_string"],
		"value_strings": s.Attributes["value_strings"],
		"value_binary":  s.Attributes["value_binary"],
	}
	wantWO := map[string]string{
		"value_string":  "value_string_wo",
		"value_strings": "value_strings_wo",
		"value_binary":  "value_binary_wo",
	}
	for name, attr := range descriptions {
		var desc string
		switch a := attr.(type) {
		case schema.StringAttribute:
			desc = a.GetDescription()
		case schema.ListAttribute:
			desc = a.GetDescription()
		}
		if !strings.Contains(desc, "persists in state") {
			t.Errorf("%s description must state the value persists in state (C5), got: %q", name, desc)
		}
		if !strings.Contains(desc, wantWO[name]) {
			t.Errorf("%s description must point to %s (C5), got: %q", name, wantWO[name], desc)
		}
	}
}

func TestRegistryValueTypeValidator_WriteOnlyPerType(t *testing.T) {
	cases := []struct {
		name      string
		overrides map[string]tftypes.Value
		wantErr   bool
	}{
		{
			name: "REG_SZ value_string_wo alone valid",
			overrides: mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
				"value_string_wo":  rvWOStr(rvWOCanary),
				"value_wo_version": rvWONum(1),
			}),
			wantErr: false,
		},
		{
			name: "REG_SZ plain and _wo both set invalid",
			overrides: mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
				"value_string":     rvWOStr("plain"),
				"value_string_wo":  rvWOStr(rvWOCanary),
				"value_wo_version": rvWONum(1),
			}),
			wantErr: true,
		},
		{
			name: "REG_SZ neither plain nor _wo invalid",
			overrides: mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
				"value_wo_version": rvWONullNum(),
			}),
			wantErr: true,
		},
		{
			name: "value_wo_version without any _wo invalid",
			overrides: mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
				"value_string":     rvWOStr("plain"),
				"value_wo_version": rvWONum(1),
			}),
			wantErr: true,
		},
		{
			name: "REG_MULTI_SZ value_strings_wo alone valid",
			overrides: mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
				"type":             rvWOStr("REG_MULTI_SZ"),
				"value_strings_wo": rvWOList("a", "b"),
				"value_wo_version": rvWONum(1),
			}),
			wantErr: false,
		},
		{
			name: "REG_MULTI_SZ plain and _wo both set invalid",
			overrides: mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
				"type":             rvWOStr("REG_MULTI_SZ"),
				"value_strings":    rvWOList("plain"),
				"value_strings_wo": rvWOList("wo"),
				"value_wo_version": rvWONum(1),
			}),
			wantErr: true,
		},
		{
			name: "REG_BINARY plain and _wo both set invalid",
			overrides: mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
				"type":             rvWOStr("REG_BINARY"),
				"value_binary":     rvWOStr("00"),
				"value_binary_wo":  rvWOStr("deadbeef"),
				"value_wo_version": rvWONum(1),
			}),
			wantErr: true,
		},
		{
			name: "REG_MULTI_SZ value_string_wo forbidden",
			overrides: mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
				"type":             rvWOStr("REG_MULTI_SZ"),
				"value_strings_wo": rvWOList("a"),
				"value_string_wo":  rvWOStr("x"),
				"value_wo_version": rvWONum(1),
			}),
			wantErr: true,
		},
		{
			name: "REG_BINARY value_binary_wo alone valid",
			overrides: mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
				"type":             rvWOStr("REG_BINARY"),
				"value_binary_wo":  rvWOStr("deadbeef"),
				"value_wo_version": rvWONum(1),
			}),
			wantErr: false,
		},
		{
			name: "REG_DWORD value_string_wo numeric valid",
			overrides: mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
				"type":             rvWOStr("REG_DWORD"),
				"value_string_wo":  rvWOStr("4294967295"),
				"value_wo_version": rvWONum(1),
			}),
			wantErr: false,
		},
		{
			name: "REG_DWORD value_string_wo overflow invalid",
			overrides: mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
				"type":             rvWOStr("REG_DWORD"),
				"value_string_wo":  rvWOStr("4294967296"),
				"value_wo_version": rvWONum(1),
			}),
			wantErr: true,
		},
		{
			name: "REG_EXPAND_SZ value_string_wo alone valid",
			overrides: mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
				"type":             rvWOStr("REG_EXPAND_SZ"),
				"value_string_wo":  rvWOStr("%PATH%"),
				"value_wo_version": rvWONum(1),
			}),
			wantErr: false,
		},
		{
			name: "REG_QWORD value_string_wo max uint64 valid",
			overrides: mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
				"type":             rvWOStr("REG_QWORD"),
				"value_string_wo":  rvWOStr("18446744073709551615"),
				"value_wo_version": rvWONum(1),
			}),
			wantErr: false,
		},
		{
			name: "REG_QWORD value_string_wo overflow invalid",
			overrides: mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
				"type":             rvWOStr("REG_QWORD"),
				"value_string_wo":  rvWOStr("18446744073709551616"),
				"value_wo_version": rvWONum(1),
			}),
			wantErr: true,
		},
		{
			name: "REG_NONE value_binary_wo (zero bytes) valid",
			overrides: mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
				"type":             rvWOStr("REG_NONE"),
				"value_binary_wo":  rvWOStr(""),
				"value_wo_version": rvWONum(1),
			}),
			wantErr: false,
		},
		{
			name: "REG_NONE value_string_wo forbidden",
			overrides: mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
				"type":             rvWOStr("REG_NONE"),
				"value_string_wo":  rvWOStr("x"),
				"value_wo_version": rvWONum(1),
			}),
			wantErr: true,
		},
		{
			name: "REG_SZ value_binary_wo forbidden",
			overrides: mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
				"value_string_wo":  rvWOStr("x"),
				"value_binary_wo":  rvWOStr("deadbeef"),
				"value_wo_version": rvWONum(1),
			}),
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			diags := rvWOValidate(t, tc.overrides)
			if tc.wantErr && !diags.HasError() {
				t.Errorf("want validator error, got clean (diags: %v)", rvDiagSummaries(diags))
			}
			if !tc.wantErr && diags.HasError() {
				t.Errorf("want clean, got: %v", rvDiagSummaries(diags))
			}
		})
	}
}

func mergeRVWO(base, overrides map[string]tftypes.Value) map[string]tftypes.Value {
	out := make(map[string]tftypes.Value, len(base)+len(overrides))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range overrides {
		out[k] = v
	}
	return out
}

func rvWOStateWith(secret string) *winclient.RegistryValueState {
	v := secret
	return &winclient.RegistryValueState{
		Hive:        "HKLM",
		Path:        `SOFTWARE\MyApp`,
		Name:        "Version",
		Kind:        winclient.RegistryValueKindString,
		ValueString: &v,
	}
}

func rvWOGetModel(t *testing.T, st tfsdk.State) windowsRegistryValueModel {
	t.Helper()
	var m windowsRegistryValueModel
	if d := st.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	return m
}

func assertRVWOStateClean(t *testing.T, m windowsRegistryValueModel, wantVersion int64) {
	t.Helper()
	if !m.ValueString.IsNull() {
		t.Errorf("write-only state must keep value_string null, got %q", m.ValueString.ValueString())
	}
	if !m.ValueStringExpanded.IsNull() {
		t.Errorf("write-only state must keep value_string_expanded null, got %q", m.ValueStringExpanded.ValueString())
	}
	if !m.ValueStrings.IsNull() {
		t.Errorf("write-only state must keep value_strings null, got %v", m.ValueStrings)
	}
	if !m.ValueBinary.IsNull() {
		t.Errorf("write-only state must keep value_binary null, got %q", m.ValueBinary.ValueString())
	}
	if !m.ValueStringWO.IsNull() || !m.ValueStringsWO.IsNull() || !m.ValueBinaryWO.IsNull() {
		t.Errorf("write-only attributes must be null in state, got string_wo=%v strings_wo=%v binary_wo=%v",
			m.ValueStringWO, m.ValueStringsWO, m.ValueBinaryWO)
	}
	if m.ValueWOVersion.IsNull() || m.ValueWOVersion.ValueInt64() != wantVersion {
		t.Errorf("state value_wo_version = %v, want %d", m.ValueWOVersion, wantVersion)
	}
}

// #634 C1/C4: Create with value_string_wo — secret from config reaches the
// client, plain attributes stay null in state.
func TestRegistryValueCreate_WriteOnlyValueKeepsStateClean(t *testing.T) {
	fake := &fakeRegistryValueClient{setOut: rvWOStateWith(rvWOCanary)}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	planRaw := rvObj(mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
		"value_wo_version": rvWONum(1),
	}))
	configRaw := rvObj(mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
		"value_string_wo":  rvWOStr(rvWOCanary),
		"value_wo_version": rvWONum(1),
	}))
	req := resource.CreateRequest{
		Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
		Config: tfsdk.Config{Schema: s, Raw: configRaw},
	}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
	r.Create(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create WO: %v", rvDiagSummaries(resp.Diagnostics))
	}
	if fake.lastSetInput.ValueString == nil || *fake.lastSetInput.ValueString != rvWOCanary {
		t.Fatalf("client Set input must carry the write-only secret from config, got %v", fake.lastSetInput.ValueString)
	}
	assertRVWOStateClean(t, rvWOGetModel(t, resp.State), 1)
}

// #634: REG_MULTI_SZ write-only list reaches the client; state stays null.
func TestRegistryValueCreate_WriteOnlyMultiString(t *testing.T) {
	secret := rvWOCanary
	fake := &fakeRegistryValueClient{setOut: &winclient.RegistryValueState{
		Hive:         "HKLM",
		Path:         `SOFTWARE\MyApp`,
		Name:         "Version",
		Kind:         winclient.RegistryValueKindMultiString,
		ValueStrings: []string{secret, "second"},
	}}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	base := mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
		"type":             rvWOStr("REG_MULTI_SZ"),
		"value_wo_version": rvWONum(1),
	})
	planRaw := rvObj(base)
	configRaw := rvObj(mergeRVWO(base, map[string]tftypes.Value{
		"value_strings_wo": rvWOList(secret, "second"),
	}))
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
	r.Create(context.Background(), resource.CreateRequest{
		Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
		Config: tfsdk.Config{Schema: s, Raw: configRaw},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create WO MULTI: %v", rvDiagSummaries(resp.Diagnostics))
	}
	if len(fake.lastSetInput.ValueStrings) != 2 || fake.lastSetInput.ValueStrings[0] != secret {
		t.Fatalf("client input ValueStrings = %v, want [%q second]", fake.lastSetInput.ValueStrings, secret)
	}
	assertRVWOStateClean(t, rvWOGetModel(t, resp.State), 1)
}

// #634 C4: bumping value_wo_version rotates in place via Update.
func TestRegistryValueUpdate_WriteOnlyVersionBumpInPlace(t *testing.T) {
	const rotated = "canary-rotated-634"
	fake := &fakeRegistryValueClient{setOut: rvWOStateWith(rotated)}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	planRaw := rvObj(mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
		"id":               rvWOStr(`HKLM\SOFTWARE\MyApp\Version`),
		"value_wo_version": rvWONum(2),
	}))
	configRaw := rvObj(mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
		"id":               rvWOStr(`HKLM\SOFTWARE\MyApp\Version`),
		"value_string_wo":  rvWOStr(rotated),
		"value_wo_version": rvWONum(2),
	}))
	stateRaw := rvObj(mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
		"id":               rvWOStr(`HKLM\SOFTWARE\MyApp\Version`),
		"value_wo_version": rvWONum(1),
	}))
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: stateRaw}}
	r.Update(context.Background(), resource.UpdateRequest{
		Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
		Config: tfsdk.Config{Schema: s, Raw: configRaw},
		State:  tfsdk.State{Schema: s, Raw: stateRaw},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Update WO bump: %v", rvDiagSummaries(resp.Diagnostics))
	}
	if fake.lastSetInput.ValueString == nil || *fake.lastSetInput.ValueString != rotated {
		t.Fatalf("rotation must forward the new configured secret, got %v", fake.lastSetInput.ValueString)
	}
	if fake.deleteCalled {
		t.Error("in-place rotation must never call Delete")
	}
	assertRVWOStateClean(t, rvWOGetModel(t, resp.State), 2)
}

// #634: Read in write-only mode (version recorded) must not write the
// observed secret — raw or expanded — back into state.
func TestRegistryValueRead_WriteOnlyKeepsPlainNull(t *testing.T) {
	expanded := "canary-expanded-634"
	rawCanary := rvWOCanary
	fake := &fakeRegistryValueClient{readOut: &winclient.RegistryValueState{
		Hive:                "HKLM",
		Path:                `SOFTWARE\MyApp`,
		Name:                "Version",
		Kind:                winclient.RegistryValueKindExpandString,
		ValueString:         &rawCanary,
		ExpandedValueString: &expanded,
	}}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	stateRaw := rvObj(mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
		"id":                           rvWOStr(`HKLM\SOFTWARE\MyApp\Version`),
		"type":                         rvWOStr("REG_EXPAND_SZ"),
		"value_wo_version":             rvWONum(1),
		"expand_environment_variables": tftypes.NewValue(tftypes.Bool, true),
	}))
	st := tfsdk.State{Schema: s, Raw: stateRaw}
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: s, Raw: stateRaw.Copy()}}
	r.Read(context.Background(), resource.ReadRequest{State: st}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read WO: %v", rvDiagSummaries(resp.Diagnostics))
	}
	assertRVWOStateClean(t, rvWOGetModel(t, resp.State), 1)
	if got := rvWOGetModel(t, resp.State).Type.ValueString(); got != "REG_EXPAND_SZ" {
		t.Errorf("Read WO must still record the observed type, got %q", got)
	}
}

// #634: Read after import (sentinel version 0) keeps plain attributes null.
func TestRegistryValueRead_ImportSentinelKeepsPlainNull(t *testing.T) {
	fake := &fakeRegistryValueClient{readOut: rvWOStateWith(rvWOCanary)}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	stateRaw := rvObj(mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
		"id":               rvWOStr(`HKLM\SOFTWARE\MyApp\Version`),
		"value_wo_version": rvWONum(0),
	}))
	st := tfsdk.State{Schema: s, Raw: stateRaw}
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: s, Raw: stateRaw.Copy()}}
	r.Read(context.Background(), resource.ReadRequest{State: st}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read after import: %v", rvDiagSummaries(resp.Diagnostics))
	}
	assertRVWOStateClean(t, rvWOGetModel(t, resp.State), 0)
}

// #634: plain adoption after import clears the sentinel and refreshes.
func TestRegistryValueUpdate_ImportSentinelPlainAdoption(t *testing.T) {
	fake := &fakeRegistryValueClient{setOut: rvWOStateWith("adopted-plain-634")}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	planRaw := rvObj(mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
		"id":           rvWOStr(`HKLM\SOFTWARE\MyApp\Version`),
		"value_string": rvWOStr("adopted-plain-634"),
	}))
	stateRaw := rvObj(mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
		"id":               rvWOStr(`HKLM\SOFTWARE\MyApp\Version`),
		"value_wo_version": rvWONum(0),
	}))
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: stateRaw}}
	r.Update(context.Background(), resource.UpdateRequest{
		Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
		Config: tfsdk.Config{Schema: s, Raw: planRaw.Copy()},
		State:  tfsdk.State{Schema: s, Raw: stateRaw},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("plain adoption: %v", rvDiagSummaries(resp.Diagnostics))
	}
	m := rvWOGetModel(t, resp.State)
	if m.ValueString.ValueString() != "adopted-plain-634" {
		t.Errorf("plain adoption state value_string = %q, want adopted-plain-634", m.ValueString.ValueString())
	}
	if !m.ValueWOVersion.IsNull() {
		t.Errorf("plain adoption must clear the 0 sentinel, got %v", m.ValueWOVersion)
	}
	if fake.deleteCalled {
		t.Error("plain adoption must reconcile in place, never Delete")
	}
}

// #634: import stores the sentinel and warns; plain attributes stay null.
func TestRegistryValueImportState_SentinelAndWarning(t *testing.T) {
	r := &windowsRegistryValueResource{}
	s := windowsRegistryValueSchemaDefinition(context.Background())
	req := resource.ImportStateRequest{ID: `HKLM\SOFTWARE\MyApp\Version`}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(registryValueObjectType(), nil)}}
	r.ImportState(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ImportState: %v", rvDiagSummaries(resp.Diagnostics))
	}
	foundWarning := false
	for _, d := range resp.Diagnostics {
		if d.Severity() == diag.SeverityWarning && strings.Contains(d.Summary(), "not stored in state") {
			foundWarning = true
		}
	}
	if !foundWarning {
		t.Errorf("import must warn the observed value was not stored, got: %v", rvDiagSummaries(resp.Diagnostics))
	}
	m := rvWOGetModel(t, resp.State)
	if !m.ValueString.IsNull() || !m.ValueStrings.IsNull() || !m.ValueBinary.IsNull() {
		t.Errorf("imported plain value attributes must be null, got string=%v strings=%v binary=%v",
			m.ValueString, m.ValueStrings, m.ValueBinary)
	}
	if m.ValueWOVersion.IsNull() || m.ValueWOVersion.ValueInt64() != 0 {
		t.Errorf("imported value_wo_version must be the 0 sentinel, got %v", m.ValueWOVersion)
	}
}

// #634: applyRVState gate — a recorded version nulls the projection, a
// pre-#634 (zero) model still projects plain values.
func TestApplyRVState_WriteOnlyGate(t *testing.T) {
	rv := rvWOStateWith(rvWOCanary)

	woModel := &windowsRegistryValueModel{ValueWOVersion: types.Int64Value(3)}
	var diags diag.Diagnostics
	applyRVState(woModel, rv, &diags)
	if diags.HasError() {
		t.Fatalf("applyRVState WO: %v", diags)
	}
	if !woModel.ValueString.IsNull() {
		t.Errorf("WO gate must keep value_string null, got %q", woModel.ValueString.ValueString())
	}

	plainModel := &windowsRegistryValueModel{}
	diags = nil
	applyRVState(plainModel, rv, &diags)
	if diags.HasError() {
		t.Fatalf("applyRVState plain: %v", diags)
	}
	if plainModel.ValueString.ValueString() != rvWOCanary {
		t.Errorf("plain projection must carry the observed value, got %q", plainModel.ValueString.ValueString())
	}
}

// #634 probe: a _wo value without value_wo_version is rejected by the
// attribute-level AlsoRequires validators (behavioural, driven with a
// full tfsdk.Config), and accepted once the version is present. The
// resource-level validator alone cannot prove this direction.
func TestRegistryValueWriteOnly_WithoutVersionRejected(t *testing.T) {
	ctx := context.Background()
	s := windowsRegistryValueSchemaDefinition(ctx)

	diagText := func(diags diag.Diagnostics) string {
		var b strings.Builder
		for _, d := range diags {
			b.WriteString(d.Summary())
			b.WriteString(": ")
			b.WriteString(d.Detail())
			b.WriteString("\n")
		}
		return b.String()
	}

	for _, tc := range []struct{ attr, val string }{
		{"value_string_wo", rvWOCanary},
		{"value_binary_wo", "deadbeef"},
	} {
		noVer := rvConfig(t, mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
			tc.attr: rvWOStr(tc.val),
		}))
		withVer := rvConfig(t, mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
			tc.attr:            rvWOStr(tc.val),
			"value_wo_version": rvWONum(1),
		}))
		a, ok := s.Attributes[tc.attr].(schema.StringAttribute)
		if !ok {
			t.Fatalf("%s is %T, want StringAttribute", tc.attr, s.Attributes[tc.attr])
		}
		run := func(cfg tfsdk.Config) diag.Diagnostics {
			var diags diag.Diagnostics
			for _, v := range a.Validators {
				resp := &validator.StringResponse{}
				v.ValidateString(ctx, validator.StringRequest{
					Path:           path.Root(tc.attr),
					PathExpression: path.MatchRoot(tc.attr),
					ConfigValue:    types.StringValue(tc.val),
					Config:         cfg,
				}, resp)
				diags.Append(resp.Diagnostics...)
			}
			return diags
		}
		if diags := run(noVer); !diags.HasError() || !strings.Contains(diagText(diags), "value_wo_version") {
			t.Errorf("%s without value_wo_version must be rejected naming the version, got: %v", tc.attr, diagText(diags))
		}
		if diags := run(withVer); diags.HasError() {
			t.Errorf("%s with value_wo_version=1 must pass its validators, got: %v", tc.attr, diagText(diags))
		}
	}

	// List variant: value_strings_wo without the version.
	listAttr, ok := s.Attributes["value_strings_wo"].(schema.ListAttribute)
	if !ok {
		t.Fatalf("value_strings_wo is %T, want ListAttribute", s.Attributes["value_strings_wo"])
	}
	listVal, diags := types.ListValueFrom(ctx, types.StringType, []string{"a"})
	if diags.HasError() {
		t.Fatalf("ListValueFrom: %v", diags)
	}
	runList := func(cfg tfsdk.Config) diag.Diagnostics {
		var out diag.Diagnostics
		for _, v := range listAttr.Validators {
			resp := &validator.ListResponse{}
			v.ValidateList(ctx, validator.ListRequest{
				Path:           path.Root("value_strings_wo"),
				PathExpression: path.MatchRoot("value_strings_wo"),
				ConfigValue:    listVal,
				Config:         cfg,
			}, resp)
			out.Append(resp.Diagnostics...)
		}
		return out
	}
	noVerList := rvConfig(t, mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
		"value_strings_wo": rvWOList("a"),
	}))
	withVerList := rvConfig(t, mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
		"value_strings_wo": rvWOList("a"),
		"value_wo_version": rvWONum(1),
	}))
	if diags := runList(noVerList); !diags.HasError() || !strings.Contains(diagText(diags), "value_wo_version") {
		t.Errorf("value_strings_wo without value_wo_version must be rejected naming the version, got: %v", diagText(diags))
	}
	if diags := runList(withVerList); diags.HasError() {
		t.Errorf("value_strings_wo with value_wo_version=1 must pass its validators, got: %v", diagText(diags))
	}
}

// #634 C4 (documented contract): the _wo descriptions state that a
// _wo-only change without a version bump is a no-op, and the version
// description documents the import sentinel 0.
func TestRegistryValueWriteOnly_DescriptionsDocumentRotationNoOp(t *testing.T) {
	s := windowsRegistryValueSchemaDefinition(context.Background())
	for _, name := range []string{"value_string_wo", "value_strings_wo", "value_binary_wo"} {
		var desc string
		switch a := s.Attributes[name].(type) {
		case schema.StringAttribute:
			desc = a.GetDescription()
		case schema.ListAttribute:
			desc = a.GetDescription()
		default:
			t.Fatalf("%s is %T", name, s.Attributes[name])
		}
		if !strings.Contains(desc, "no-op") || !strings.Contains(desc, "value_wo_version") {
			t.Errorf("%s description must document the no-op without a bump and point at value_wo_version, got: %q", name, desc)
		}
	}
	ver, ok := s.Attributes["value_wo_version"].(schema.Int64Attribute)
	if !ok {
		t.Fatalf("value_wo_version is %T, want schema.Int64Attribute", s.Attributes["value_wo_version"])
	}
	if desc := ver.GetDescription(); !strings.Contains(desc, "sentinel") || !strings.Contains(desc, "`0`") {
		t.Errorf("value_wo_version description must document the import sentinel 0, got: %q", desc)
	}
}

// #634: REG_BINARY write-only hex reaches the client; state stays null.
func TestRegistryValueCreate_WriteOnlyBinary(t *testing.T) {
	hex := "deadbeef"
	fake := &fakeRegistryValueClient{setOut: &winclient.RegistryValueState{
		Hive:        "HKLM",
		Path:        `SOFTWARE\MyApp`,
		Name:        "Version",
		Kind:        winclient.RegistryValueKindBinary,
		ValueBinary: &hex,
	}}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	base := mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
		"type":             rvWOStr("REG_BINARY"),
		"value_wo_version": rvWONum(1),
	})
	planRaw := rvObj(base)
	configRaw := rvObj(mergeRVWO(base, map[string]tftypes.Value{
		"value_binary_wo": rvWOStr(hex),
	}))
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
	r.Create(context.Background(), resource.CreateRequest{
		Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
		Config: tfsdk.Config{Schema: s, Raw: configRaw},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create WO BINARY: %v", rvDiagSummaries(resp.Diagnostics))
	}
	if fake.lastSetInput.ValueBinary == nil || *fake.lastSetInput.ValueBinary != hex {
		t.Fatalf("client input ValueBinary = %v, want %q", fake.lastSetInput.ValueBinary, hex)
	}
	assertRVWOStateClean(t, rvWOGetModel(t, resp.State), 1)
}

// #634 probe: first apply after import in _wo mode — state carries the
// 0 sentinel, config sets a _wo value with version 1; Update reconciles
// in place and records version 1 with plain attributes still null.
func TestRegistryValueUpdate_ImportSentinelWOAdoption(t *testing.T) {
	fake := &fakeRegistryValueClient{setOut: rvWOStateWith(rvWOCanary)}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())

	planRaw := rvObj(mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
		"id":               rvWOStr(`HKLM\SOFTWARE\MyApp\Version`),
		"value_wo_version": rvWONum(1),
	}))
	configRaw := rvObj(mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
		"id":               rvWOStr(`HKLM\SOFTWARE\MyApp\Version`),
		"value_string_wo":  rvWOStr(rvWOCanary),
		"value_wo_version": rvWONum(1),
	}))
	stateRaw := rvObj(mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
		"id":               rvWOStr(`HKLM\SOFTWARE\MyApp\Version`),
		"value_wo_version": rvWONum(0),
	}))
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: stateRaw}}
	r.Update(context.Background(), resource.UpdateRequest{
		Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
		Config: tfsdk.Config{Schema: s, Raw: configRaw},
		State:  tfsdk.State{Schema: s, Raw: stateRaw},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("WO adoption after import: %v", rvDiagSummaries(resp.Diagnostics))
	}
	if fake.lastSetInput.ValueString == nil || *fake.lastSetInput.ValueString != rvWOCanary {
		t.Fatalf("WO adoption must forward the configured secret, got %v", fake.lastSetInput.ValueString)
	}
	if fake.deleteCalled {
		t.Error("WO adoption must reconcile in place, never Delete")
	}
	assertRVWOStateClean(t, rvWOGetModel(t, resp.State), 1)
}

// #634: plain Create still round-trips (regression guard for the gate).
func TestRegistryValueCreate_PlainStillProjects(t *testing.T) {
	fake := &fakeRegistryValueClient{setOut: okRVState()}
	r := &windowsRegistryValueResource{client: fake}
	s := windowsRegistryValueSchemaDefinition(context.Background())
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
	r.Create(context.Background(), resource.CreateRequest{
		Plan: tfsdk.Plan{Schema: s, Raw: rvObj(nil)},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("plain Create: %v", rvDiagSummaries(resp.Diagnostics))
	}
	m := rvWOGetModel(t, resp.State)
	if m.ValueString.ValueString() != "1.0.0" {
		t.Errorf("plain Create state value_string = %q, want 1.0.0", m.ValueString.ValueString())
	}
	if !m.ValueWOVersion.IsNull() {
		t.Errorf("plain Create must keep value_wo_version null, got %v", m.ValueWOVersion)
	}
}

// #634 C1: value_wo_version carries AtLeast(1) behaviourally — 0 (the
// import sentinel, never a valid configured value) and negatives are
// rejected, 1 passes. The schema test above only counts validators.
func TestRegistryValueVersion_AtLeastOneBehavioural(t *testing.T) {
	ctx := context.Background()
	s := windowsRegistryValueSchemaDefinition(ctx)
	ver, ok := s.Attributes["value_wo_version"].(schema.Int64Attribute)
	if !ok {
		t.Fatalf("value_wo_version is %T, want Int64Attribute", s.Attributes["value_wo_version"])
	}
	run := func(v int64) diag.Diagnostics {
		var diags diag.Diagnostics
		for _, val := range ver.Validators {
			resp := &validator.Int64Response{}
			val.ValidateInt64(ctx, validator.Int64Request{
				Path:           path.Root("value_wo_version"),
				PathExpression: path.MatchRoot("value_wo_version"),
				ConfigValue:    types.Int64Value(v),
				Config:         rvConfig(t, rvWOBaseOverrides()),
			}, resp)
			diags.Append(resp.Diagnostics...)
		}
		return diags
	}
	for _, tc := range []struct {
		v       int64
		wantErr bool
	}{
		{0, true},
		{-1, true},
		{1, false},
		{2, false},
	} {
		if d := run(tc.v); d.HasError() != tc.wantErr {
			t.Errorf("value_wo_version=%d error=%v, want error=%v (diags: %v)", tc.v, d.HasError(), tc.wantErr, d)
		}
	}
}

// #634 C1: value_binary_wo hex validators are behavioural — lowercase
// even-length hex (including the empty zero-byte form) passes; odd
// length, uppercase and non-hex are rejected. Driven with a version
// present so the AlsoRequires companion does not mask the hex result.
func TestRegistryValueBinaryWO_HexValidatorsBehavioural(t *testing.T) {
	ctx := context.Background()
	s := windowsRegistryValueSchemaDefinition(ctx)
	a, ok := s.Attributes["value_binary_wo"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("value_binary_wo is %T, want StringAttribute", s.Attributes["value_binary_wo"])
	}
	cfg := rvConfig(t, mergeRVWO(rvWOBaseOverrides(), map[string]tftypes.Value{
		"value_wo_version": rvWONum(1),
	}))
	run := func(v string) diag.Diagnostics {
		var diags diag.Diagnostics
		for _, val := range a.Validators {
			resp := &validator.StringResponse{}
			val.ValidateString(ctx, validator.StringRequest{
				Path:           path.Root("value_binary_wo"),
				PathExpression: path.MatchRoot("value_binary_wo"),
				ConfigValue:    types.StringValue(v),
				Config:         cfg,
			}, resp)
			diags.Append(resp.Diagnostics...)
		}
		return diags
	}
	for _, tc := range []struct {
		v       string
		wantErr bool
	}{
		{"deadbeef", false},
		{"", false},
		{"abc", true},      // odd length
		{"DEADBEEF", true}, // uppercase
		{"zz", true},       // non-hex
		{"de ad", true},    // separator
	} {
		if d := run(tc.v); d.HasError() != tc.wantErr {
			t.Errorf("value_binary_wo=%q error=%v, want error=%v (diags: %v)", tc.v, d.HasError(), tc.wantErr, d)
		}
	}
}
