// Package provider — unit tests for the windows_power_plan resource.
//
// These tests exercise the schema, validators, settings projection and
// CRUD handlers without SSH. A fakePowerPlanClient is injected into
// windowsPowerPlanResource.pp.
//
// Edge cases covered (issue #288):
//
//	Metadata                 — returns "windows_power_plan"
//	Schema                   — plan Required (GUID or alias), settings
//	                           Optional+Computed, create_if_missing /
//	                           restore_on_destroy defaults, timeouts block,
//	                           computed plan_guid/plan_name
//	Plan validator           — GUID (any case) or alias; names rejected
//	No canonical modifier    — the configured plan spelling is preserved
//	                           in state when it resolves to the observed
//	                           active GUID (genuine drift surfaces the GUID)
//	Config validator        — each setting needs ac_value or dc_value
//	Settings projection      — only configured values sent, unknown defers
//	State projection        — plan canonicalised, intent preserved, id
//	                           fallback
//	Create (happy)           — snapshot captured when restore_on_destroy,
//	                           owned duplicated plan recorded
//	Create (plan_not_found)  — diagnostic error
//	Create (unsupported)     — diagnostic error (e.g. containers)
//	Read (happy)             — state refreshed, intent preserved
//	Read (error)             — diagnostic error (singleton never removed)
//	Update (happy)           — forwards delta, leaves snapshot untouched
//	Delete (default)         — no remote change
//	Delete (restore)         — re-applies snapshot; missing snapshot warns
//	Delete (owned cleanup)   — inactive duplicated plan deleted, active
//	                           owned plan warns and stays
//	ImportState (happy)      — snapshot captured, any non-empty ID
//	ImportState (invalid)    — empty ID diagnostic error
package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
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
// fakePowerPlanClient
// ---------------------------------------------------------------------------

type fakePowerPlanClient struct {
	readOut   *winclient.PowerPlanState
	readErr   error
	readKeys  []winclient.PowerPlanSettingKey
	readCalls int

	readPlanOut   *winclient.PowerPlanState
	readPlanErr   error
	readPlanGUID  string
	readPlanKeys  []winclient.PowerPlanSettingKey
	readPlanCalls int

	applyIn    winclient.PowerPlanInput
	applyOut   *winclient.PowerPlanState
	applyErr   error
	applyCalls int

	listOut *winclient.PowerPlanListState
	listErr error

	restoreIn  winclient.PowerPlanSnapshot
	restoreOut *winclient.PowerPlanState
	restoreErr error

	deleted   []string
	deleteErr error
}

func (f *fakePowerPlanClient) Read(_ context.Context, keys []winclient.PowerPlanSettingKey) (*winclient.PowerPlanState, error) {
	f.readKeys = keys
	f.readCalls++
	return f.readOut, f.readErr
}

// ReadPlan is the targeted counterpart of Read used for target-plan
// snapshot capture (F03).
func (f *fakePowerPlanClient) ReadPlan(_ context.Context, plan string, keys []winclient.PowerPlanSettingKey) (*winclient.PowerPlanState, error) {
	f.readPlanGUID = plan
	f.readPlanKeys = keys
	f.readPlanCalls++
	return f.readPlanOut, f.readPlanErr
}

func (f *fakePowerPlanClient) Apply(_ context.Context, in winclient.PowerPlanInput) (*winclient.PowerPlanState, error) {
	f.applyIn = in
	f.applyCalls++
	return f.applyOut, f.applyErr
}

func (f *fakePowerPlanClient) List(_ context.Context) (*winclient.PowerPlanListState, error) {
	return f.listOut, f.listErr
}

func (f *fakePowerPlanClient) Restore(_ context.Context, snap winclient.PowerPlanSnapshot) (*winclient.PowerPlanState, error) {
	f.restoreIn = snap
	return f.restoreOut, f.restoreErr
}

func (f *fakePowerPlanClient) DeletePlan(_ context.Context, guid string) error {
	f.deleted = append(f.deleted, guid)
	return f.deleteErr
}

func ppInt64(v int64) *int64 { return &v }

func okPowerPlanState() *winclient.PowerPlanState {
	return &winclient.PowerPlanState{
		MachineID: "11111111-2222-3333-4444-555555555555",
		PlanGUID:  winclient.PowerPlanHighPerformanceGUID,
		PlanName:  "High performance",
		Settings: []winclient.PowerPlanSettingState{{
			SubgroupGUID: "238c9fa8-0aad-41ed-83f4-97be242c8f20",
			SettingGUID:  "29f6c1db-86da-48c5-9fdb-f2b67b1f44da",
			ACValue:      ppInt64(0),
			DCValue:      ppInt64(0),
		}},
	}
}

func okPowerPlanList() *winclient.PowerPlanListState {
	return &winclient.PowerPlanListState{
		MachineID:      "11111111-2222-3333-4444-555555555555",
		ActivePlanGUID: winclient.PowerPlanHighPerformanceGUID,
		ActivePlanName: "High performance",
		Plans: []winclient.PowerPlanInfo{
			{GUID: winclient.PowerPlanBalancedGUID, Name: "Balanced"},
			{GUID: winclient.PowerPlanHighPerformanceGUID, Name: "High performance", IsActive: true},
		},
	}
}

// ---------------------------------------------------------------------------
// tftypes helpers for the windows_power_plan schema
// ---------------------------------------------------------------------------

func ppSettingObjType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"subgroup": tftypes.String,
		"setting":  tftypes.String,
		"ac_value": tftypes.Number,
		"dc_value": tftypes.Number,
	}}
}

func ppObjType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                        tftypes.String,
		"plan":                      tftypes.String,
		"settings":                  tftypes.List{ElementType: ppSettingObjType()},
		"create_if_missing":         tftypes.Bool,
		"restore_on_destroy":        tftypes.Bool,
		"restore_snapshot_captured": tftypes.Bool,
		"plan_guid":                 tftypes.String,
		"plan_name":                 tftypes.String,
		"timeouts": tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": tftypes.String,
			"read":   tftypes.String,
			"update": tftypes.String,
			"delete": tftypes.String,
		}},
	}}
}

func ppNullStr() tftypes.Value { return tftypes.NewValue(tftypes.String, nil) }

func ppNullList() tftypes.Value {
	return tftypes.NewValue(tftypes.List{ElementType: ppSettingObjType()}, nil)
}

func ppNullTimeouts() tftypes.Value {
	return tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, nil)
}

func ppSettingVal(subgroup, setting string, ac, dc any) tftypes.Value {
	acV := tftypes.NewValue(tftypes.Number, nil)
	if ac != nil {
		acV = tftypes.NewValue(tftypes.Number, ac)
	}
	dcV := tftypes.NewValue(tftypes.Number, nil)
	if dc != nil {
		dcV = tftypes.NewValue(tftypes.Number, dc)
	}
	return tftypes.NewValue(ppSettingObjType(), map[string]tftypes.Value{
		"subgroup": tftypes.NewValue(tftypes.String, subgroup),
		"setting":  tftypes.NewValue(tftypes.String, setting),
		"ac_value": acV,
		"dc_value": dcV,
	})
}

func ppObjBase() map[string]tftypes.Value {
	return map[string]tftypes.Value{
		"id":                        ppNullStr(),
		"plan":                      tftypes.NewValue(tftypes.String, winclient.PowerPlanHighPerformanceGUID),
		"settings":                  ppNullList(),
		"create_if_missing":         tftypes.NewValue(tftypes.Bool, false),
		"restore_on_destroy":        tftypes.NewValue(tftypes.Bool, false),
		"restore_snapshot_captured": tftypes.NewValue(tftypes.Bool, false),
		"plan_guid":                 ppNullStr(),
		"plan_name":                 ppNullStr(),
		"timeouts":                  ppNullTimeouts(),
	}
}

func ppObj(overrides map[string]tftypes.Value) tftypes.Value {
	base := ppObjBase()
	for k, v := range overrides {
		base[k] = v
	}
	return tftypes.NewValue(ppObjType(), base)
}

func ppState(t *testing.T, overrides map[string]tftypes.Value) tfsdk.State {
	t.Helper()
	s := windowsPowerPlanSchemaDefinition(context.Background())
	return tfsdk.State{Raw: ppObj(overrides), Schema: s}
}

func ppPlan(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Plan {
	t.Helper()
	s := windowsPowerPlanSchemaDefinition(context.Background())
	return tfsdk.Plan{Raw: ppObj(overrides), Schema: s}
}

func ppConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	s := windowsPowerPlanSchemaDefinition(context.Background())
	return tfsdk.Config{Raw: ppObj(overrides), Schema: s}
}

func ppDiagSummaries(d diag.Diagnostics) []string {
	out := make([]string, 0, len(d))
	for _, x := range d {
		out = append(out, x.Summary()+": "+x.Detail())
	}
	return out
}

// allocPowerPlanPrivate allocates the framework private-state value on a
// response or request so handler tests can capture snapshots without the
// framework server.
func allocPowerPlanPrivate(t *testing.T, holder any) {
	t.Helper()
	v := reflect.ValueOf(holder).Elem().FieldByName("Private")
	if !v.IsValid() || v.Type().Kind() != reflect.Pointer || !v.CanSet() {
		t.Fatalf("holder %T has no settable Private pointer field", holder)
	}
	v.Set(reflect.New(v.Type().Elem()))
}

// ---------------------------------------------------------------------------
// Metadata / Schema
// ---------------------------------------------------------------------------

func TestWindowsPowerPlanResource_Metadata(t *testing.T) {
	r := &windowsPowerPlanResource{}
	req := resource.MetadataRequest{ProviderTypeName: "windows"}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), req, resp)
	if resp.TypeName != "windows_power_plan" {
		t.Errorf("TypeName = %q, want windows_power_plan", resp.TypeName)
	}
}

func TestWindowsPowerPlanResource_Schema(t *testing.T) {
	s := windowsPowerPlanSchemaDefinition(context.Background())
	for _, name := range []string{
		"id", "plan", "settings", "create_if_missing", "restore_on_destroy",
		"plan_guid", "plan_name", "timeouts",
	} {
		if _, ok := s.Attributes[name]; !ok {
			t.Errorf("schema missing attribute %q", name)
		}
	}
	planAttr, ok := s.Attributes["plan"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", planAttr)
	}
	if !planAttr.Required {
		t.Error("plan must be Required")
	}
	if len(planAttr.Validators) == 0 {
		t.Error("plan must carry the GUID-or-alias validator")
	}
	settingsAttr, ok := s.Attributes["settings"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatalf("expected schema.ListNestedAttribute, got %T", settingsAttr)
	}
	if !settingsAttr.Optional || !settingsAttr.Computed {
		t.Error("settings must be Optional+Computed (only listed settings are managed)")
	}
	for _, n := range []string{"create_if_missing", "restore_on_destroy"} {
		a, ok := s.Attributes[n].(schema.BoolAttribute)
		if !ok {
			t.Fatalf("expected schema.BoolAttribute, got %T", a)
		}
		if !a.Optional || !a.Computed {
			t.Errorf("%s must be Optional+Computed (default false)", n)
		}
	}
	for _, n := range []string{"plan_guid", "plan_name"} {
		a, ok := s.Attributes[n].(schema.StringAttribute)
		if !ok {
			t.Fatalf("expected schema.StringAttribute, got %T", a)
		}
		if !a.Computed || a.Optional || a.Required {
			t.Errorf("%s must be Computed-only", n)
		}
	}
}

// ---------------------------------------------------------------------------
// Plan validator and canonical modifier
// ---------------------------------------------------------------------------

func TestPowerPlanReferenceValidator(t *testing.T) {
	s := windowsPowerPlanSchemaDefinition(context.Background())
	planAttr, ok := s.Attributes["plan"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", planAttr)
	}
	if len(planAttr.Validators) == 0 {
		t.Fatal("plan must carry a validator")
	}
	for _, tc := range []struct {
		val     types.String
		wantErr bool
	}{
		{types.StringValue(winclient.PowerPlanHighPerformanceGUID), false},
		{types.StringValue("8C5E7FDA-E8BF-4A96-9A85-A6E23A8C635C"), false},
		{types.StringValue("high_performance"), false},
		{types.StringValue("High_Performance"), false},
		{types.StringValue("ultimate_performance"), false},
		{types.StringValue("High performance"), true},
		{types.StringValue("Power saver (recommended)"), true},
		{types.StringValue(""), true},
		{types.StringNull(), false},
		{types.StringUnknown(), false},
	} {
		resp := &validator.StringResponse{}
		planAttr.Validators[0].ValidateString(context.Background(), validator.StringRequest{
			Path: path.Root("plan"), ConfigValue: tc.val,
		}, resp)
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("plan %v: wantErr=%v, got %v", tc.val, tc.wantErr, resp.Diagnostics)
		}
	}
}

func TestPowerPlanNoCanonicalModifier(t *testing.T) {
	s := windowsPowerPlanSchemaDefinition(context.Background())
	planAttr, ok := s.Attributes["plan"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", planAttr)
	}
	if len(planAttr.PlanModifiers) != 0 {
		t.Errorf("plan must carry no plan modifiers (the configured spelling is preserved in state at apply time), got %d", len(planAttr.PlanModifiers))
	}
}

func TestPowerPlanStateToModel_PreservesPlanSpelling(t *testing.T) {
	newPrior := func(plan string) windowsPowerPlanModel {
		return windowsPowerPlanModel{
			Plan:             types.StringValue(plan),
			CreateIfMissing:  types.BoolValue(false),
			RestoreOnDestroy: types.BoolValue(false),
		}
	}
	for _, tc := range []struct {
		name     string
		prior    string
		observed string
		want     string
	}{
		{"alias preserved", "high_performance", winclient.PowerPlanHighPerformanceGUID, "high_performance"},
		{"alias case preserved", "High_Performance", winclient.PowerPlanHighPerformanceGUID, "High_Performance"},
		{"guid case preserved", "8C5E7FDA-E8BF-4A96-9A85-A6E23A8C635C", winclient.PowerPlanHighPerformanceGUID, "8C5E7FDA-E8BF-4A96-9A85-A6E23A8C635C"},
		{"genuine drift surfaces observed guid", "high_performance", winclient.PowerPlanBalancedGUID, winclient.PowerPlanBalancedGUID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := okPowerPlanState()
			st.PlanGUID = tc.observed
			m, diags := powerPlanStateToModel(st, newPrior(tc.prior))
			if diags.HasError() {
				t.Fatalf("stateToModel: %v", diags)
			}
			if m.Plan.ValueString() != tc.want {
				t.Errorf("plan = %q, want %q", m.Plan.ValueString(), tc.want)
			}
			if m.PlanGUID.ValueString() != tc.observed {
				t.Errorf("plan_guid = %q, want observed %q", m.PlanGUID.ValueString(), tc.observed)
			}
		})
	}
	// No usable prior ref (e.g. import): the observed GUID is surfaced.
	st := okPowerPlanState()
	m, diags := powerPlanStateToModel(st, windowsPowerPlanModel{})
	if diags.HasError() {
		t.Fatalf("stateToModel: %v", diags)
	}
	if m.Plan.ValueString() != st.PlanGUID {
		t.Errorf("plan without prior = %q, want observed %q", m.Plan.ValueString(), st.PlanGUID)
	}
}

// regress-F04: after a successful /duplicatescheme the observed GUID
// is fresh while the configured spelling resolves to the template
// GUID. When the observed GUID is the recorded owned duplicate, the
// projection must preserve the configured spelling in plan while
// plan_guid carries the fresh GUID. Any other observed GUID keeps
// the existing drift behaviour.
func TestPowerPlanStateToModelWithOwnedPlan_F04(t *testing.T) {
	const freshDup = "b2c3d4e5-f6a7-48b9-9c0d-e2f3a4b5c6d7"
	const otherDup = "c3d4e5f6-a7b8-49c0-9d0e-f3a4b5c6d7e8"
	newPrior := func(plan string) windowsPowerPlanModel {
		return windowsPowerPlanModel{
			Plan:             types.StringValue(plan),
			CreateIfMissing:  types.BoolValue(true),
			RestoreOnDestroy: types.BoolValue(false),
		}
	}
	for _, tc := range []struct {
		name     string
		prior    string
		observed string
		owned    string
		want     string
	}{
		{"alias preserved for owned duplicate", "ultimate_performance", freshDup, freshDup, "ultimate_performance"},
		{"template guid preserved for owned duplicate", winclient.PowerPlanUltimatePerformanceGUID, freshDup, freshDup, winclient.PowerPlanUltimatePerformanceGUID},
		{"drift surfaces observed guid", "ultimate_performance", winclient.PowerPlanBalancedGUID, freshDup, winclient.PowerPlanBalancedGUID},
		{"owned mismatch surfaces observed guid", "ultimate_performance", otherDup, freshDup, otherDup},
		{"no owned duplicate surfaces observed guid", "ultimate_performance", freshDup, "", freshDup},
		{"template observed still preserved without owned", "ultimate_performance", winclient.PowerPlanUltimatePerformanceGUID, "", "ultimate_performance"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := okPowerPlanState()
			st.PlanGUID = tc.observed
			m, diags := powerPlanStateToModelWithOwnedPlan(st, newPrior(tc.prior), tc.owned)
			if diags.HasError() {
				t.Fatalf("stateToModelWithOwnedPlan: %v", diags)
			}
			if m.Plan.ValueString() != tc.want {
				t.Errorf("plan = %q, want %q", m.Plan.ValueString(), tc.want)
			}
			if m.PlanGUID.ValueString() != tc.observed {
				t.Errorf("plan_guid = %q, want observed %q", m.PlanGUID.ValueString(), tc.observed)
			}
		})
	}
}

// regress-F04 (Create): Apply succeeds on a freshly duplicated plan
// (observed GUID == duplicated GUID); the resulting state must keep
// the configured alias in plan, carry the fresh GUID in plan_guid,
// and still record the duplicate in private state.
func TestWindowsPowerPlanResource_CreateF04_DuplicatedPreservesConfiguredSpelling(t *testing.T) {
	const freshDup = "b2c3d4e5-f6a7-48b9-9c0d-e2f3a4b5c6d7"
	applied := okPowerPlanState()
	applied.PlanGUID = freshDup
	applied.PlanName = "Ultimate Performance"
	applied.DuplicatedPlanGUID = freshDup
	fc := &fakePowerPlanClient{applyOut: applied}
	r := &windowsPowerPlanResource{pp: fc}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	allocPowerPlanPrivate(t, resp)
	r.Create(context.Background(), resource.CreateRequest{Plan: ppPlan(t, map[string]tftypes.Value{
		"plan":              tftypes.NewValue(tftypes.String, "ultimate_performance"),
		"create_if_missing": tftypes.NewValue(tftypes.Bool, true),
	})}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", ppDiagSummaries(resp.Diagnostics))
	}
	var model windowsPowerPlanModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.Plan.ValueString() != "ultimate_performance" || model.PlanGUID.ValueString() != freshDup {
		t.Errorf("plan/plan_guid = %q/%q, want ultimate_performance/%s", model.Plan.ValueString(), model.PlanGUID.ValueString(), freshDup)
	}
	snap, ok := getPowerPlanSnapshot(context.Background(), resp.Private.GetKey)
	if !ok || snap == nil || snap.OwnedPlanGUID != freshDup {
		t.Errorf("owned duplicate not recorded: %+v", snap)
	}
}

// regress-F04 (Read companion): refresh with state plan=<template
// spelling> and the recorded owned duplicate active must project the
// spelling again (no perpetual diff / re-duplication churn).
func TestWindowsPowerPlanResource_ReadF04_OwnedDuplicatePreservesSpelling(t *testing.T) {
	const freshDup = "b2c3d4e5-f6a7-48b9-9c0d-e2f3a4b5c6d7"
	live := okPowerPlanState()
	live.PlanGUID = freshDup
	live.PlanName = "Ultimate Performance"
	fc := &fakePowerPlanClient{readOut: live}
	r := &windowsPowerPlanResource{pp: fc}

	state := ppState(t, map[string]tftypes.Value{
		"plan":              tftypes.NewValue(tftypes.String, "ultimate_performance"),
		"create_if_missing": tftypes.NewValue(tftypes.Bool, true),
		"plan_guid":         tftypes.NewValue(tftypes.String, freshDup),
	})
	req := resource.ReadRequest{State: state}
	allocPowerPlanPrivate(t, &req)
	seedRaw, _ := json.Marshal(winclient.PowerPlanSnapshot{OwnedPlanGUID: freshDup})
	if diags := req.Private.SetKey(context.Background(), powerPlanPrivateKey, seedRaw); diags.HasError() {
		t.Fatalf("seed owned-only snapshot: %v", diags)
	}
	resp := &resource.ReadResponse{State: ppState(t, nil)}
	r.Read(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", ppDiagSummaries(resp.Diagnostics))
	}
	var model windowsPowerPlanModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.Plan.ValueString() != "ultimate_performance" || model.PlanGUID.ValueString() != freshDup {
		t.Errorf("plan/plan_guid = %q/%q, want ultimate_performance/%s", model.Plan.ValueString(), model.PlanGUID.ValueString(), freshDup)
	}
}

// regress-F04 (Update): a successful Update must project like Create.
// When this Apply duplicated a fresh plan, the fresh GUID is the owned
// duplicate; when it did not (host already on the previously recorded
// owned duplicate), the projection falls back to the prior snapshot's
// OwnedPlanGUID. Both branches must preserve the configured spelling in
// plan while plan_guid carries the observed duplicate GUID — otherwise an
// in-place settings update on a create_if_missing resource reintroduces
// the inconsistent-result-after-apply failure F04 fixed for Create.
func TestWindowsPowerPlanResource_UpdateF04_FreshAndPriorOwnedPreserveSpelling(t *testing.T) {
	const freshDup = "b2c3d4e5-f6a7-48b9-9c0d-e2f3a4b5c6d7"

	plan := func() tfsdk.Plan {
		return ppPlan(t, map[string]tftypes.Value{
			"plan":              tftypes.NewValue(tftypes.String, "ultimate_performance"),
			"create_if_missing": tftypes.NewValue(tftypes.Bool, true),
		})
	}
	assertModel := func(t *testing.T, resp *resource.UpdateResponse) {
		t.Helper()
		if resp.Diagnostics.HasError() {
			t.Fatalf("unexpected diagnostics: %v", ppDiagSummaries(resp.Diagnostics))
		}
		var model windowsPowerPlanModel
		resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
		if model.Plan.ValueString() != "ultimate_performance" || model.PlanGUID.ValueString() != freshDup {
			t.Errorf("plan/plan_guid = %q/%q, want ultimate_performance/%s", model.Plan.ValueString(), model.PlanGUID.ValueString(), freshDup)
		}
		snap, ok := getPowerPlanSnapshot(context.Background(), resp.Private.GetKey)
		if !ok || snap == nil || snap.OwnedPlanGUID != freshDup {
			t.Errorf("owned duplicate not recorded: %+v", snap)
		}
	}

	t.Run("freshly duplicated plan from this Apply", func(t *testing.T) {
		applied := okPowerPlanState()
		applied.PlanGUID = freshDup
		applied.PlanName = "Ultimate Performance"
		applied.DuplicatedPlanGUID = freshDup
		fc := &fakePowerPlanClient{applyOut: applied}
		r := &windowsPowerPlanResource{pp: fc}

		req := resource.UpdateRequest{Plan: plan(), State: ppState(t, nil)}
		allocPowerPlanPrivate(t, &req)
		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
		allocPowerPlanPrivate(t, resp)
		r.Update(context.Background(), req, resp)
		assertModel(t, resp)
	})

	t.Run("prior recorded owned duplicate fallback", func(t *testing.T) {
		applied := okPowerPlanState()
		applied.PlanGUID = freshDup
		applied.PlanName = "Ultimate Performance"
		// DuplicatedPlanGUID stays empty: this Apply duplicated nothing,
		// the host is already active on the previously recorded duplicate.
		fc := &fakePowerPlanClient{applyOut: applied}
		r := &windowsPowerPlanResource{pp: fc}

		req := resource.UpdateRequest{Plan: plan(), State: ppState(t, nil)}
		allocPowerPlanPrivate(t, &req)
		seedRaw, _ := json.Marshal(winclient.PowerPlanSnapshot{OwnedPlanGUID: freshDup})
		if diags := req.Private.SetKey(context.Background(), powerPlanPrivateKey, seedRaw); diags.HasError() {
			t.Fatalf("seed owned-only snapshot: %v", diags)
		}
		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
		allocPowerPlanPrivate(t, resp)
		r.Update(context.Background(), req, resp)
		assertModel(t, resp)
	})
}

// ---------------------------------------------------------------------------
// Config validator
// ---------------------------------------------------------------------------

func TestWindowsPowerPlanConfigValidator(t *testing.T) {
	r, ok := NewWindowsPowerPlanResource().(*windowsPowerPlanResource)
	if !ok {
		t.Fatalf("expected *windowsPowerPlanResource, got %T", r)
	}
	var v windowsPowerPlanConfigValidator
	for _, cv := range r.ConfigValidators(context.Background()) {
		if ev, ok := cv.(windowsPowerPlanConfigValidator); ok {
			v = ev
		}
	}
	settingsList := func(vals ...tftypes.Value) tftypes.Value {
		return tftypes.NewValue(tftypes.List{ElementType: ppSettingObjType()}, vals)
	}
	cases := []struct {
		name      string
		overrides map[string]tftypes.Value
		wantErr   bool
	}{
		{"ac only ok", map[string]tftypes.Value{
			"settings": settingsList(ppSettingVal("SUB_DISK", "DISKIDLE", 0, nil)),
		}, false},
		{"dc only ok", map[string]tftypes.Value{
			"settings": settingsList(ppSettingVal("SUB_SLEEP", "STANDBYIDLE", nil, 0)),
		}, false},
		{"both ok", map[string]tftypes.Value{
			"settings": settingsList(ppSettingVal("SUB_DISK", "DISKIDLE", 0, 0)),
		}, false},
		{"neither errors", map[string]tftypes.Value{
			"settings": settingsList(ppSettingVal("SUB_DISK", "DISKIDLE", nil, nil)),
		}, true},
		{"unset clean", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := &resource.ValidateConfigResponse{}
			v.ValidateResource(context.Background(), resource.ValidateConfigRequest{
				Config: ppConfig(t, tc.overrides),
			}, resp)
			if resp.Diagnostics.HasError() != tc.wantErr {
				t.Errorf("wantErr=%v, diagnostics: %v", tc.wantErr, ppDiagSummaries(resp.Diagnostics))
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Settings projection: only configured values sent
// ---------------------------------------------------------------------------

func TestPowerPlanModelToInput_OnlyConfigured(t *testing.T) {
	ctx := context.Background()
	var m windowsPowerPlanModel
	if diags := ppPlan(t, nil).Get(ctx, &m); diags.HasError() {
		t.Fatalf("plan.Get: %v", diags)
	}
	in, diags := powerPlanModelToInput(ctx, m)
	if diags.HasError() {
		t.Fatalf("modelToInput: %v", diags)
	}
	if len(in.Settings) != 0 {
		t.Errorf("null settings must produce no inputs, got %+v", in.Settings)
	}
}

func TestPowerPlanModelToInput_Forwards(t *testing.T) {
	ctx := context.Background()
	var m windowsPowerPlanModel
	plan := ppPlan(t, map[string]tftypes.Value{
		"plan": tftypes.NewValue(tftypes.String, "high_performance"),
		"settings": tftypes.NewValue(tftypes.List{ElementType: ppSettingObjType()}, []tftypes.Value{
			ppSettingVal("SUB_DISK", "DISKIDLE", 0, nil),
		}),
		"create_if_missing": tftypes.NewValue(tftypes.Bool, true),
	})
	if diags := plan.Get(ctx, &m); diags.HasError() {
		t.Fatalf("plan.Get: %v", diags)
	}
	in, diags := powerPlanModelToInput(ctx, m)
	if diags.HasError() {
		t.Fatalf("modelToInput: %v", diags)
	}
	if in.Plan != "high_performance" || !in.CreateIfMissing {
		t.Errorf("plan/flag not forwarded: %+v", in)
	}
	if len(in.Settings) != 1 {
		t.Fatalf("want 1 setting, got %+v", in.Settings)
	}
	s := in.Settings[0]
	if s.Subgroup != "SUB_DISK" || s.Setting != "DISKIDLE" {
		t.Errorf("setting refs not forwarded: %+v", s)
	}
	if s.ACValue == nil || *s.ACValue != 0 || s.DCValue != nil {
		t.Errorf("AC/DC not forwarded (DC must stay nil): %+v", s)
	}
}

func TestPowerPlanModelToInput_UnknownDefers(t *testing.T) {
	m := windowsPowerPlanModel{
		Plan:     types.StringValue("balanced"),
		Settings: types.ListUnknown(powerPlanSettingElementObjectType()),
	}
	in, diags := powerPlanModelToInput(context.Background(), m)
	if diags.HasError() {
		t.Fatalf("modelToInput: %v", diags)
	}
	if len(in.Settings) != 0 {
		t.Errorf("unknown settings must stay unmanaged, got %+v", in.Settings)
	}
}

// ---------------------------------------------------------------------------
// State projection
// ---------------------------------------------------------------------------

func TestPowerPlanStateToModel(t *testing.T) {
	m, diags := powerPlanStateToModel(okPowerPlanState(), windowsPowerPlanModel{})
	if diags.HasError() {
		t.Fatalf("stateToModel: %v", diags)
	}
	if m.ID.ValueString() != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("id = %q, want machine ID", m.ID.ValueString())
	}
	if m.Plan.ValueString() != winclient.PowerPlanHighPerformanceGUID || m.PlanGUID.ValueString() != winclient.PowerPlanHighPerformanceGUID {
		t.Errorf("plan/plan_guid = %q/%q, want canonical GUID", m.Plan.ValueString(), m.PlanGUID.ValueString())
	}
	if m.PlanName.ValueString() != "High performance" {
		t.Errorf("plan_name = %q", m.PlanName.ValueString())
	}
	var elems []windowsPowerPlanSettingModel
	if d := m.Settings.ElementsAs(context.Background(), &elems, false); d.HasError() {
		t.Fatalf("settings ElementsAs: %v", d)
	}
	if len(elems) != 1 || elems[0].Subgroup.ValueString() != "238c9fa8-0aad-41ed-83f4-97be242c8f20" {
		t.Errorf("settings not projected: %+v", elems)
	}
	if m.RestoreOnDestroy.ValueBool() || m.CreateIfMissing.ValueBool() {
		t.Error("intent flags must default to false without prior state")
	}
}

func TestPowerPlanStateToModel_PreservesIntentAndIDFallback(t *testing.T) {
	prior := windowsPowerPlanModel{
		ID:               types.StringValue("prior-id"),
		CreateIfMissing:  types.BoolValue(true),
		RestoreOnDestroy: types.BoolValue(true),
		Timeouts:         mustPowerPlanTimeouts(t, map[string]string{"create": "5m"}),
	}
	st := okPowerPlanState()
	st.MachineID = ""
	m, diags := powerPlanStateToModel(st, prior)
	if diags.HasError() {
		t.Fatalf("stateToModel: %v", diags)
	}
	if m.ID.ValueString() != "prior-id" {
		t.Errorf("empty MachineGuid must keep the anchored ID, got %q", m.ID.ValueString())
	}
	if !m.CreateIfMissing.ValueBool() || !m.RestoreOnDestroy.ValueBool() {
		t.Error("intent flags must be preserved across the projection")
	}
	got, d := m.Timeouts.Create(context.Background(), powerPlanDefaultTimeout)
	if d.HasError() {
		t.Fatalf("Timeouts.Create: %v", d)
	}
	if got != 5*time.Minute {
		t.Errorf("Timeouts not preserved: create = %v", got)
	}
}

func TestPowerPlanStateToModel_EmptyMachineIDNoPriorErrors(t *testing.T) {
	st := okPowerPlanState()
	st.MachineID = ""
	_, diags := powerPlanStateToModel(st, windowsPowerPlanModel{})
	if !diags.HasError() {
		t.Fatal("expected error diagnostic when MachineGuid is missing with no prior ID")
	}
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

func TestWindowsPowerPlanResource_Create_HappyPath(t *testing.T) {
	fc := &fakePowerPlanClient{
		readOut:  okPowerPlanState(),
		applyOut: okPowerPlanState(),
	}
	r := &windowsPowerPlanResource{pp: fc}

	req := resource.CreateRequest{Plan: ppPlan(t, map[string]tftypes.Value{
		"settings": tftypes.NewValue(tftypes.List{ElementType: ppSettingObjType()}, []tftypes.Value{
			ppSettingVal("SUB_DISK", "DISKIDLE", 0, 0),
		}),
	})}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	r.Create(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", ppDiagSummaries(resp.Diagnostics))
	}
	if fc.applyIn.Plan != winclient.PowerPlanHighPerformanceGUID {
		t.Errorf("apply plan = %q, want canonical GUID", fc.applyIn.Plan)
	}
	if len(fc.applyIn.Settings) != 1 || fc.applyIn.Settings[0].Setting != "DISKIDLE" {
		t.Errorf("apply settings wrong: %+v", fc.applyIn.Settings)
	}
	if len(fc.readKeys) != 0 {
		t.Errorf("restore disabled: no pre-read expected, got %+v", fc.readKeys)
	}
	var model windowsPowerPlanModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.ID.ValueString() != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("id = %q, want machine ID", model.ID.ValueString())
	}
	if model.PlanGUID.ValueString() != winclient.PowerPlanHighPerformanceGUID {
		t.Errorf("plan_guid = %q", model.PlanGUID.ValueString())
	}
}

func TestWindowsPowerPlanResource_Create_SnapshotOnlyWhenRestore(t *testing.T) {
	fc := &fakePowerPlanClient{
		readOut:  okPowerPlanState(),
		applyOut: okPowerPlanState(),
	}
	r := &windowsPowerPlanResource{pp: fc}
	req := resource.CreateRequest{Plan: ppPlan(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	allocPowerPlanPrivate(t, resp)
	r.Create(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", ppDiagSummaries(resp.Diagnostics))
	}
	raw, diags := resp.Private.GetKey(context.Background(), powerPlanPrivateKey)
	if diags.HasError() {
		t.Fatalf("GetKey: %v", diags)
	}
	if len(raw) == 0 {
		t.Fatal("expected a snapshot in private state")
	}
	var snap winclient.PowerPlanSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("snapshot is not valid JSON: %v", err)
	}
	if snap.PlanGUID != winclient.PowerPlanHighPerformanceGUID {
		t.Errorf("snapshot plan wrong: %+v", snap)
	}

	// Default (false): no snapshot.
	fc2 := &fakePowerPlanClient{applyOut: okPowerPlanState()}
	r2 := &windowsPowerPlanResource{pp: fc2}
	resp2 := &resource.CreateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	r2.Create(context.Background(), resource.CreateRequest{Plan: ppPlan(t, nil)}, resp2)
	if resp2.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", ppDiagSummaries(resp2.Diagnostics))
	}
	if raw, _ := resp2.Private.GetKey(context.Background(), powerPlanPrivateKey); len(raw) != 0 {
		t.Error("restore disabled: no snapshot expected in private state")
	}
}

func TestWindowsPowerPlanResource_Create_RecordsDuplicatedPlan(t *testing.T) {
	duped := okPowerPlanState()
	duped.DuplicatedPlanGUID = "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6"
	fc := &fakePowerPlanClient{applyOut: duped}
	r := &windowsPowerPlanResource{pp: fc}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	allocPowerPlanPrivate(t, resp)
	r.Create(context.Background(), resource.CreateRequest{Plan: ppPlan(t, map[string]tftypes.Value{
		"plan":              tftypes.NewValue(tftypes.String, "ultimate_performance"),
		"create_if_missing": tftypes.NewValue(tftypes.Bool, true),
	})}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", ppDiagSummaries(resp.Diagnostics))
	}
	raw, diags := resp.Private.GetKey(context.Background(), powerPlanPrivateKey)
	if diags.HasError() || len(raw) == 0 {
		t.Fatalf("expected owned-plan record in private state: %v", diags)
	}
	var snap winclient.PowerPlanSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("snapshot is not valid JSON: %v", err)
	}
	if snap.OwnedPlanGUID != "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6" {
		t.Errorf("owned plan not recorded: %+v", snap)
	}
}

func TestWindowsPowerPlanResource_Create_PlanNotFound(t *testing.T) {
	fc := &fakePowerPlanClient{
		applyErr: winclient.NewPowerPlanError(winclient.PowerPlanErrorPlanNotFound, "power plan missing was not found", nil, nil),
	}
	r := &windowsPowerPlanResource{pp: fc}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	r.Create(context.Background(), resource.CreateRequest{Plan: ppPlan(t, nil)}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("missing plan must error, not converge")
	}
	joined := strings.Join(ppDiagSummaries(resp.Diagnostics), "\n")
	if !strings.Contains(joined, "plan_not_found") {
		t.Errorf("diagnostic must name the kind, got:\n%s", joined)
	}
}

func TestWindowsPowerPlanResource_Create_Unsupported(t *testing.T) {
	fc := &fakePowerPlanClient{
		applyErr: winclient.NewPowerPlanError(winclient.PowerPlanErrorUnsupported,
			"powercfg.exe is not available on the target host", nil, nil),
	}
	r := &windowsPowerPlanResource{pp: fc}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	r.Create(context.Background(), resource.CreateRequest{Plan: ppPlan(t, nil)}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected an unsupported diagnostic")
	}
	joined := strings.Join(ppDiagSummaries(resp.Diagnostics), "\n")
	if !strings.Contains(joined, "unsupported") {
		t.Errorf("diagnostic must name the kind, got:\n%s", joined)
	}
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

func TestWindowsPowerPlanResource_Read_HappyPath(t *testing.T) {
	live := okPowerPlanState()
	live.PlanGUID = winclient.PowerPlanBalancedGUID
	live.PlanName = "Balanced"
	fc := &fakePowerPlanClient{readOut: live}
	r := &windowsPowerPlanResource{pp: fc}

	req := resource.ReadRequest{State: ppState(t, nil)}
	resp := &resource.ReadResponse{State: ppState(t, nil)}
	r.Read(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", ppDiagSummaries(resp.Diagnostics))
	}
	if len(fc.readKeys) != 0 {
		// Base state carries null settings: no keys to refresh.
		t.Errorf("unexpected read keys: %+v", fc.readKeys)
	}
	var model windowsPowerPlanModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	// Drift surfaces: the observed balanced plan replaces the
	// high_performance state plan.
	if model.Plan.ValueString() != winclient.PowerPlanBalancedGUID || model.PlanGUID.ValueString() != winclient.PowerPlanBalancedGUID {
		t.Errorf("drift not surfaced: plan=%q plan_guid=%q", model.Plan.ValueString(), model.PlanGUID.ValueString())
	}
	if model.PlanName.ValueString() != "Balanced" {
		t.Errorf("plan_name = %q", model.PlanName.ValueString())
	}
}

func TestWindowsPowerPlanResource_Read_ErrorIsDiagnostic(t *testing.T) {
	fc := &fakePowerPlanClient{
		readErr: winclient.NewPowerPlanError(winclient.PowerPlanErrorAccessDenied, "denied", nil, nil),
	}
	r := &windowsPowerPlanResource{pp: fc}

	req := resource.ReadRequest{State: ppState(t, nil)}
	resp := &resource.ReadResponse{State: ppState(t, nil)}
	r.Read(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("access_denied must surface a diagnostic, not remove the singleton")
	}
}

// ---------------------------------------------------------------------------
// Update / Delete
// ---------------------------------------------------------------------------

func TestWindowsPowerPlanResource_Update_HappyPath(t *testing.T) {
	st := okPowerPlanState()
	fc := &fakePowerPlanClient{applyOut: st}
	r := &windowsPowerPlanResource{pp: fc}

	req := resource.UpdateRequest{
		Plan: ppPlan(t, map[string]tftypes.Value{
			"settings": tftypes.NewValue(tftypes.List{ElementType: ppSettingObjType()}, []tftypes.Value{
				ppSettingVal("SUB_DISK", "DISKIDLE", 0, 0),
			}),
		}),
		State: ppState(t, nil),
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", ppDiagSummaries(resp.Diagnostics))
	}
	if len(fc.applyIn.Settings) != 1 || fc.applyIn.Settings[0].DCValue == nil {
		t.Errorf("update must forward the delta, got %+v", fc.applyIn.Settings)
	}
}

func TestWindowsPowerPlanResource_Update_LateEnableCapturesSnapshot(t *testing.T) {
	// restore_on_destroy flipped false -> true on Update with only an
	// owned-only record (no usable snapshot): the live pre-update plan
	// and target-plan values must be captured Create-style before
	// Apply, and the recorded owned-plan GUID preserved.
	diskSub := "238c9fa8-0aad-41ed-83f4-97be242c8f20"
	diskGUID := "29f6c1db-86da-48c5-9fdb-f2b67b1f44da"
	ownedGUID := "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6"
	active := okPowerPlanState()
	active.Settings = []winclient.PowerPlanSettingState{
		{SubgroupGUID: diskSub, SettingGUID: diskGUID, ACValue: ppInt64(100), DCValue: ppInt64(100), PlanGUID: winclient.PowerPlanHighPerformanceGUID},
	}
	target := &winclient.PowerPlanState{
		MachineID: active.MachineID,
		PlanGUID:  winclient.PowerPlanBalancedGUID,
		PlanName:  "Balanced",
		Settings: []winclient.PowerPlanSettingState{
			{SubgroupGUID: diskSub, SettingGUID: diskGUID, ACValue: ppInt64(0), DCValue: nil, PlanGUID: winclient.PowerPlanBalancedGUID},
		},
	}
	fc := &fakePowerPlanClient{readOut: active, readPlanOut: target, applyOut: okPowerPlanState()}
	r := &windowsPowerPlanResource{pp: fc}

	plan := ppPlan(t, map[string]tftypes.Value{
		"plan":               tftypes.NewValue(tftypes.String, "balanced"),
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
		"settings": tftypes.NewValue(tftypes.List{ElementType: ppSettingObjType()}, []tftypes.Value{
			ppSettingVal("SUB_DISK", "DISKIDLE", 45, nil),
		}),
	})
	req := resource.UpdateRequest{Plan: plan, State: ppState(t, nil)}
	allocPowerPlanPrivate(t, &req)
	seedRaw, _ := json.Marshal(winclient.PowerPlanSnapshot{OwnedPlanGUID: ownedGUID})
	if diags := req.Private.SetKey(context.Background(), powerPlanPrivateKey, seedRaw); diags.HasError() {
		t.Fatalf("seed owned-only snapshot: %v", diags)
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	allocPowerPlanPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", ppDiagSummaries(resp.Diagnostics))
	}
	if fc.readCalls != 1 {
		t.Errorf("late capture must read the live active plan once, reads=%d", fc.readCalls)
	}
	if fc.readPlanCalls != 1 || !strings.EqualFold(fc.readPlanGUID, winclient.PowerPlanBalancedGUID) {
		t.Errorf("late capture must read target-plan values once via ReadPlan(balanced), calls=%d guid=%q", fc.readPlanCalls, fc.readPlanGUID)
	}
	if fc.applyCalls != 1 {
		t.Fatalf("Apply calls = %d, want 1", fc.applyCalls)
	}
	snap, ok := getPowerPlanSnapshot(context.Background(), resp.Private.GetKey)
	if !ok || snap == nil {
		t.Fatal("expected a captured snapshot in private state")
	}
	if snap.PlanGUID != winclient.PowerPlanHighPerformanceGUID {
		t.Errorf("snapshot plan must be the live active plan at enablement, got %q", snap.PlanGUID)
	}
	if snap.OwnedPlanGUID != ownedGUID {
		t.Errorf("owned-plan GUID must survive late capture, got %q", snap.OwnedPlanGUID)
	}
	byPlan := map[string]winclient.PowerPlanSettingState{}
	for _, s := range snap.Settings {
		byPlan[powerPlanSnapshotEntryKey(s.PlanGUID, s.SettingGUID, snap.PlanGUID)] = s
	}
	hpEntry, found := byPlan[powerPlanSnapshotEntryKey(winclient.PowerPlanHighPerformanceGUID, diskGUID, snap.PlanGUID)]
	if !found || hpEntry.ACValue == nil || *hpEntry.ACValue != 100 {
		t.Errorf("snapshot must carry the HP baseline (AC=100), got %+v", snap.Settings)
	}
	balEntry, found := byPlan[powerPlanSnapshotEntryKey(winclient.PowerPlanBalancedGUID, diskGUID, snap.PlanGUID)]
	if !found || balEntry.ACValue == nil || *balEntry.ACValue != 0 {
		t.Errorf("snapshot must carry the Balanced baseline (AC=0), got %+v", snap.Settings)
	}
}

func TestWindowsPowerPlanResource_Update_LateCaptureFailureAbortsBeforeApply(t *testing.T) {
	fc := &fakePowerPlanClient{
		readErr:  winclient.NewPowerPlanError(winclient.PowerPlanErrorUnknown, "ssh boom", nil, nil),
		applyOut: okPowerPlanState(),
	}
	r := &windowsPowerPlanResource{pp: fc}

	req := resource.UpdateRequest{
		Plan: ppPlan(t, map[string]tftypes.Value{
			"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
		}),
		State: ppState(t, nil),
	}
	allocPowerPlanPrivate(t, &req)
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	allocPowerPlanPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("snapshot capture read failure must error")
	}
	if fc.applyCalls != 0 {
		t.Error("host must not be changed when the restore snapshot cannot be captured")
	}
	if fc.readPlanCalls != 0 {
		t.Errorf("target read must not run after the active-plan read failed, calls=%d", fc.readPlanCalls)
	}
}

func TestWindowsPowerPlanResource_Update_RestoreDisabledDropsSnapshot(t *testing.T) {
	// restore_on_destroy false: the restore snapshot (PlanGUID/Settings)
	// is dropped — no capture read, no extend merge, nothing carried
	// into the response. A later enablement re-captures live state.
	fc := &fakePowerPlanClient{readOut: okPowerPlanState(), readPlanOut: okPowerPlanState(), applyOut: okPowerPlanState()}
	r := &windowsPowerPlanResource{pp: fc}

	req := resource.UpdateRequest{
		Plan: ppPlan(t, map[string]tftypes.Value{
			"settings": tftypes.NewValue(tftypes.List{ElementType: ppSettingObjType()}, []tftypes.Value{
				ppSettingVal("SUB_DISK", "DISKIDLE", 0, nil),
			}),
		}), // restore_on_destroy defaults to false
		State: ppState(t, nil),
	}
	allocPowerPlanPrivate(t, &req)
	seedRaw, _ := json.Marshal(winclient.PowerPlanSnapshot{
		PlanGUID: winclient.PowerPlanBalancedGUID,
		Settings: okPowerPlanState().Settings,
	})
	if diags := req.Private.SetKey(context.Background(), powerPlanPrivateKey, seedRaw); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	allocPowerPlanPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", ppDiagSummaries(resp.Diagnostics))
	}
	if fc.readCalls != 0 || fc.readPlanCalls != 0 {
		t.Errorf("restore disabled must not read for a snapshot, reads=%d readPlans=%d", fc.readCalls, fc.readPlanCalls)
	}
	if fc.applyCalls != 1 {
		t.Errorf("Apply calls = %d, want 1", fc.applyCalls)
	}
	if raw, _ := resp.Private.GetKey(context.Background(), powerPlanPrivateKey); len(raw) != 0 {
		t.Error("restore_on_destroy=false must drop the snapshot from private state")
	}
}

func TestWindowsPowerPlanResource_Update_RestoreDisabledKeepsOwnedPlanOnly(t *testing.T) {
	// The owned-plan GUID shares the snapshot record: disabling restore
	// drops PlanGUID/Settings but must keep the owned record so stale
	// duplicate cleanup and destroy-time cleanup keep working. The
	// response store starts empty (fresh per framework), seeded only
	// via the request snapshot.
	oldOwned := "11111111-2222-3333-4444-555555555555"
	newOwned := "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6"
	live := okPowerPlanState()
	live.PlanGUID = newOwned
	live.DuplicatedPlanGUID = newOwned
	fc := &fakePowerPlanClient{readOut: live, applyOut: live}
	r := &windowsPowerPlanResource{pp: fc}

	req := resource.UpdateRequest{
		Plan:  ppPlan(t, nil), // restore_on_destroy defaults to false
		State: ppState(t, nil),
	}
	allocPowerPlanPrivate(t, &req)
	seedRaw, _ := json.Marshal(winclient.PowerPlanSnapshot{
		PlanGUID:      winclient.PowerPlanBalancedGUID,
		Settings:      okPowerPlanState().Settings,
		OwnedPlanGUID: oldOwned,
	})
	if diags := req.Private.SetKey(context.Background(), powerPlanPrivateKey, seedRaw); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	allocPowerPlanPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", ppDiagSummaries(resp.Diagnostics))
	}
	found := false
	for _, g := range fc.deleted {
		if strings.EqualFold(g, oldOwned) {
			found = true
		}
	}
	if !found {
		t.Errorf("stale owned plan %q must be deleted, got %v", oldOwned, fc.deleted)
	}
	snap, ok := getPowerPlanSnapshot(context.Background(), resp.Private.GetKey)
	if !ok || snap == nil {
		t.Fatal("expected the owned-plan record carried forward")
	}
	if snap.PlanGUID != "" || len(snap.Settings) != 0 {
		t.Errorf("restore snapshot must be dropped on disable, got %+v", snap)
	}
	if !strings.EqualFold(snap.OwnedPlanGUID, newOwned) {
		t.Errorf("owned plan must be overwritten with %q, got %+v", newOwned, snap)
	}
}

func TestWindowsPowerPlanResource_Delete_DefaultNoRemoteChange(t *testing.T) {
	fc := &fakePowerPlanClient{restoreOut: okPowerPlanState()}
	r := &windowsPowerPlanResource{pp: fc}

	req := resource.DeleteRequest{State: ppState(t, nil)}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", ppDiagSummaries(resp.Diagnostics))
	}
	if fc.restoreIn.PlanGUID != "" {
		t.Errorf("default delete must make no remote change, got restore of %+v", fc.restoreIn)
	}
	if len(fc.deleted) != 0 {
		t.Errorf("default delete must not delete plans, got %v", fc.deleted)
	}
}

func seedPowerPlanSnapshot(t *testing.T, req *resource.DeleteRequest, snap winclient.PowerPlanSnapshot) {
	t.Helper()
	allocPowerPlanPrivate(t, req)
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	if diags := req.Private.SetKey(context.Background(), powerPlanPrivateKey, raw); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
}

func TestWindowsPowerPlanResource_Delete_Restore(t *testing.T) {
	restored := okPowerPlanState()
	restored.PlanGUID = winclient.PowerPlanBalancedGUID
	fc := &fakePowerPlanClient{restoreOut: restored, readOut: restored}
	r := &windowsPowerPlanResource{pp: fc}

	state := ppState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})
	req := resource.DeleteRequest{State: state}
	seedPowerPlanSnapshot(t, &req, winclient.PowerPlanSnapshot{
		PlanGUID: winclient.PowerPlanBalancedGUID,
		Settings: okPowerPlanState().Settings,
	})
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", ppDiagSummaries(resp.Diagnostics))
	}
	if fc.restoreIn.PlanGUID != winclient.PowerPlanBalancedGUID {
		t.Errorf("restore must re-apply the captured snapshot verbatim, got %+v", fc.restoreIn)
	}
}

func TestWindowsPowerPlanResource_Delete_RestoreMissingSnapshotWarns(t *testing.T) {
	fc := &fakePowerPlanClient{restoreOut: okPowerPlanState()}
	r := &windowsPowerPlanResource{pp: fc}

	state := ppState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})
	// No snapshot seeded (Private is nil, which GetKey tolerates as "no
	// snapshot"): warn, don't error or restore.
	req := resource.DeleteRequest{State: state}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("missing snapshot must warn, not error: %v", ppDiagSummaries(resp.Diagnostics))
	}
	if fc.restoreIn.PlanGUID != "" {
		t.Errorf("without a snapshot nothing may be re-applied, got %+v", fc.restoreIn)
	}
	foundWarn := false
	for _, d := range resp.Diagnostics {
		if d.Severity() == diag.SeverityWarning {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Error("missing snapshot with restore_on_destroy must warn")
	}
}

func TestWindowsPowerPlanResource_Delete_CorruptSnapshotWarns(t *testing.T) {
	fc := &fakePowerPlanClient{restoreOut: okPowerPlanState()}
	r := &windowsPowerPlanResource{pp: fc}

	state := ppState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})
	req := resource.DeleteRequest{State: state}
	allocPowerPlanPrivate(t, &req)
	if diags := req.Private.SetKey(context.Background(), powerPlanPrivateKey, []byte(`"corrupt"`)); diags.HasError() {
		t.Fatalf("seed corrupt snapshot: %v", diags)
	}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("corrupt snapshot must warn, not error: %v", ppDiagSummaries(resp.Diagnostics))
	}
	if fc.restoreIn.PlanGUID != "" {
		t.Errorf("with an unreadable snapshot nothing may be re-applied, got %+v", fc.restoreIn)
	}
	foundWarn := false
	for _, d := range resp.Diagnostics {
		if d.Severity() == diag.SeverityWarning {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Error("corrupt snapshot with restore_on_destroy must warn")
	}
}

func TestWindowsPowerPlanResource_Delete_OwnedPlanInactiveDeleted(t *testing.T) {
	// Snapshot plan restored (balanced); the owned duplicated plan is
	// inactive afterwards and must be deleted.
	restored := okPowerPlanState()
	restored.PlanGUID = winclient.PowerPlanBalancedGUID
	fc := &fakePowerPlanClient{restoreOut: restored, readOut: restored}
	r := &windowsPowerPlanResource{pp: fc}

	state := ppState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})
	req := resource.DeleteRequest{State: state}
	seedPowerPlanSnapshot(t, &req, winclient.PowerPlanSnapshot{
		PlanGUID:      winclient.PowerPlanBalancedGUID,
		OwnedPlanGUID: "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6",
	})
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", ppDiagSummaries(resp.Diagnostics))
	}
	if len(fc.deleted) != 1 || fc.deleted[0] != "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6" {
		t.Errorf("inactive owned plan must be deleted, got %v", fc.deleted)
	}
}

func TestWindowsPowerPlanResource_Delete_OwnedPlanActiveWarns(t *testing.T) {
	// The owned duplicated plan is still active: it cannot be deleted
	// while active, so Delete warns and leaves it in place.
	active := okPowerPlanState()
	active.PlanGUID = "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6"
	fc := &fakePowerPlanClient{readOut: active}
	r := &windowsPowerPlanResource{pp: fc}

	state := ppState(t, nil)
	req := resource.DeleteRequest{State: state}
	seedPowerPlanSnapshot(t, &req, winclient.PowerPlanSnapshot{
		OwnedPlanGUID: "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6",
	})
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("active owned plan must warn, not error: %v", ppDiagSummaries(resp.Diagnostics))
	}
	if len(fc.deleted) != 0 {
		t.Errorf("active owned plan must not be deleted, got %v", fc.deleted)
	}
	foundWarn := false
	for _, d := range resp.Diagnostics {
		if d.Severity() == diag.SeverityWarning {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Error("active owned plan must warn")
	}
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

func TestWindowsPowerPlanResource_ImportState_HappyPath(t *testing.T) {
	fc := &fakePowerPlanClient{readOut: okPowerPlanState()}
	r := &windowsPowerPlanResource{pp: fc}

	req := resource.ImportStateRequest{ID: "current"}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	allocPowerPlanPrivate(t, resp)
	r.ImportState(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", ppDiagSummaries(resp.Diagnostics))
	}
	var model windowsPowerPlanModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.Plan.ValueString() != winclient.PowerPlanHighPerformanceGUID || model.ID.ValueString() != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("unexpected imported state: plan=%q id=%q", model.Plan.ValueString(), model.ID.ValueString())
	}
	if model.RestoreOnDestroy.ValueBool() || model.CreateIfMissing.ValueBool() {
		t.Error("imported intents must default to false")
	}
	raw, diags := resp.Private.GetKey(context.Background(), powerPlanPrivateKey)
	if diags.HasError() || len(raw) == 0 {
		t.Fatalf("import must capture the restore snapshot: %v", diags)
	}
}

func TestWindowsPowerPlanResource_ImportState_InvalidID(t *testing.T) {
	r := &windowsPowerPlanResource{pp: &fakePowerPlanClient{readOut: okPowerPlanState()}}
	req := resource.ImportStateRequest{ID: "   "}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	allocPowerPlanPrivate(t, resp)
	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected diagnostic error for an empty import ID")
	}
}

// ---------------------------------------------------------------------------
// Timeouts: a stalled remote command must surface a bounded diagnostic
// ---------------------------------------------------------------------------

func TestWindowsPowerPlanSchema_HasTimeoutsBlock(t *testing.T) {
	s := windowsPowerPlanSchemaDefinition(context.Background())
	if _, ok := s.Attributes["timeouts"]; !ok {
		t.Fatal("schema missing timeouts block: CRUD must be time-bounded")
	}
}

// hangPowerPlanClient simulates a stalled transport: Apply blocks until the
// passed context is done, then returns the context error.
type hangPowerPlanClient struct {
	fakePowerPlanClient
}

func (f *hangPowerPlanClient) Apply(ctx context.Context, _ winclient.PowerPlanInput) (*winclient.PowerPlanState, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// ppTimeoutsRaw builds the raw tftypes value for a timeouts block carrying
// the given per-operation durations.
func ppTimeoutsRaw(durations map[string]string) tftypes.Value {
	vals := map[string]tftypes.Value{
		"create": tftypes.NewValue(tftypes.String, nil),
		"read":   tftypes.NewValue(tftypes.String, nil),
		"update": tftypes.NewValue(tftypes.String, nil),
		"delete": tftypes.NewValue(tftypes.String, nil),
	}
	for op, d := range durations {
		vals[op] = tftypes.NewValue(tftypes.String, d)
	}
	return tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, vals)
}

func TestWindowsPowerPlanResource_Create_StalledTransportIsBounded(t *testing.T) {
	r := &windowsPowerPlanResource{pp: &hangPowerPlanClient{}}

	req := resource.CreateRequest{Plan: ppPlan(t, map[string]tftypes.Value{
		"timeouts": ppTimeoutsRaw(map[string]string{"create": "200ms"}),
	})}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}

	start := time.Now()
	r.Create(context.Background(), req, resp)
	elapsed := time.Since(start)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag when the transport stalls past the create timeout")
	}
	if elapsed > 30*time.Second {
		t.Errorf("Create blocked for %v with a 200ms timeout", elapsed)
	}
}

func TestWindowsPowerPlanModel_PreservesTimeouts(t *testing.T) {
	ctx := context.Background()
	prior := windowsPowerPlanModel{
		Timeouts: mustPowerPlanTimeouts(t, map[string]string{"create": "5m"}),
	}
	m := prior
	got, diags := m.Timeouts.Create(ctx, powerPlanDefaultTimeout)
	if diags.HasError() {
		t.Fatalf("Timeouts.Create: %v", diags)
	}
	if got != 5*time.Minute {
		t.Errorf("Timeouts not preserved through projection: create = %v, want 5m", got)
	}
}

// mustPowerPlanTimeouts decodes ppTimeoutsRaw through the resource schema,
// the same path the framework takes for real plans.
func mustPowerPlanTimeouts(t *testing.T, durations map[string]string) timeouts.Value {
	t.Helper()
	ctx := context.Background()
	plan := tfsdk.Plan{
		Schema: windowsPowerPlanSchemaDefinition(ctx),
		Raw: ppObj(map[string]tftypes.Value{
			"timeouts": ppTimeoutsRaw(durations),
		}),
	}
	var m windowsPowerPlanModel
	if diags := plan.Get(ctx, &m); diags.HasError() {
		t.Fatalf("plan.Get timeouts: %v", diags)
	}
	return m.Timeouts
}

func TestPowerPlanErrorDiag_Kinds(t *testing.T) {
	for _, kind := range []winclient.PowerPlanErrorKind{
		winclient.PowerPlanErrorPlanNotFound,
		winclient.PowerPlanErrorSettingNotFound,
		winclient.PowerPlanErrorInvalidValue,
		winclient.PowerPlanErrorUnsupported,
		winclient.PowerPlanErrorAccessDenied,
		winclient.PowerPlanErrorUnknown,
	} {
		var diags diag.Diagnostics
		addPowerPlanDiag(&diags, "Error creating Windows power plan",
			winclient.NewPowerPlanError(kind, "boom", nil, map[string]string{"plan": "balanced"}))
		if !diags.HasError() {
			t.Fatalf("kind %q: expected an error diagnostic", kind)
		}
		joined := strings.Join(ppDiagSummaries(diags), "\n")
		if !strings.Contains(joined, string(kind)) {
			t.Errorf("kind %q: diagnostic must name the kind, got:\n%s", kind, joined)
		}
	}
}

func TestPowerPlanSnapshot_RoundTrip(t *testing.T) {
	ctx := context.Background()
	// setPowerPlanSnapshot/getPowerPlanSnapshot round-trip through
	// injectable closures so the JSON private-state format is pinned.
	store := map[string][]byte{}
	setKey := func(_ context.Context, k string, v []byte) diag.Diagnostics {
		store[k] = v
		return nil
	}
	getKey := func(_ context.Context, k string) ([]byte, diag.Diagnostics) {
		return store[k], nil
	}
	want := &winclient.PowerPlanSnapshot{
		PlanGUID:      winclient.PowerPlanBalancedGUID,
		Settings:      okPowerPlanState().Settings,
		OwnedPlanGUID: "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6",
	}
	if err := setPowerPlanSnapshot(ctx, setKey, want); err != nil {
		t.Fatalf("set: %v", err)
	}
	got, ok := getPowerPlanSnapshot(ctx, getKey)
	if !ok || got == nil {
		t.Fatal("expected a snapshot back")
	}
	if got.PlanGUID != winclient.PowerPlanBalancedGUID || got.OwnedPlanGUID != want.OwnedPlanGUID || len(got.Settings) != 1 {
		t.Errorf("snapshot round-trip lost data: %+v", got)
	}
	// Empty store: no snapshot, still ok.
	got, ok = getPowerPlanSnapshot(ctx, func(_ context.Context, _ string) ([]byte, diag.Diagnostics) {
		return nil, nil
	})
	if !ok || got != nil {
		t.Errorf("empty store must be (nil, true), got (%+v, %v)", got, ok)
	}
	// Corrupt JSON: not ok.
	got, ok = getPowerPlanSnapshot(ctx, func(_ context.Context, _ string) ([]byte, diag.Diagnostics) {
		return []byte("{nope"), nil
	})
	if ok {
		t.Errorf("corrupt snapshot must not be ok, got %+v", got)
	}
}

func TestPowerPlanStateToModel_PreservesConfiguredRefs(t *testing.T) {
	ctx := context.Background()
	// Prior (configured) refs use aliases; observed state carries GUIDs.
	// The projection must keep the aliases and only refresh AC/DC.
	prior := windowsPowerPlanModel{
		Settings: mustPowerPlanSettingsValue(t, []powerPlanSettingInput{
			{Subgroup: "SUB_DISK", Setting: "DISKIDLE", AC: 0},
		}),
	}
	observed := okPowerPlanState()
	// Simulate host reporting canonical GUIDs with a changed value.
	observed.Settings[0].SubgroupGUID = "238c9fa8-0aad-41ed-83f4-97be242c8f20"
	observed.Settings[0].SettingGUID = "29f6c1db-86da-48c5-9fdb-f2b67b1f44da"
	observed.Settings[0].ACValue = ppInt64(600)
	m, diags := powerPlanStateToModel(observed, prior)
	if diags.HasError() {
		t.Fatalf("stateToModel: %v", diags)
	}
	var elems []windowsPowerPlanSettingModel
	if d := m.Settings.ElementsAs(ctx, &elems, false); d.HasError() {
		t.Fatalf("settings ElementsAs: %v", d)
	}
	if len(elems) != 1 {
		t.Fatalf("want 1 setting, got %+v", elems)
	}
	if elems[0].Subgroup.ValueString() != "SUB_DISK" || elems[0].Setting.ValueString() != "DISKIDLE" {
		t.Errorf("configured refs not preserved: %+v", elems[0])
	}
	if elems[0].ACValue.ValueInt64() != 600 {
		t.Errorf("observed value not applied: %+v", elems[0])
	}
}

// powerPlanSettingInput is a test-only helper for building settings values.
type powerPlanSettingInput struct {
	Subgroup string
	Setting  string
	AC       any
	DC       any
}

func mustPowerPlanSettingsValue(t *testing.T, in []powerPlanSettingInput) types.List {
	t.Helper()
	vals := make([]attr.Value, 0, len(in))
	for _, s := range in {
		ac := types.Int64Null()
		if v, ok := s.AC.(int); ok {
			ac = types.Int64Value(int64(v))
		}
		dc := types.Int64Null()
		if v, ok := s.DC.(int); ok {
			dc = types.Int64Value(int64(v))
		}
		obj, d := types.ObjectValue(powerPlanSettingElementAttrTypes(), map[string]attr.Value{
			"subgroup": types.StringValue(s.Subgroup),
			"setting":  types.StringValue(s.Setting),
			"ac_value": ac,
			"dc_value": dc,
		})
		if d.HasError() {
			t.Fatalf("ObjectValue: %v", d)
		}
		vals = append(vals, obj)
	}
	lv, d := types.ListValue(powerPlanSettingElementObjectType(), vals)
	if d.HasError() {
		t.Fatalf("ListValue: %v", d)
	}
	return lv
}

func TestWindowsPowerPlanResource_Update_StaleOwnedCleaned(t *testing.T) {
	oldOwned := "11111111-2222-3333-4444-555555555555"
	newOwned := "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6"
	// Live host is on the new plan: the stale owned plan is inactive and
	// must be deleted before overwriting.
	live := okPowerPlanState()
	live.PlanGUID = newOwned
	live.DuplicatedPlanGUID = newOwned
	stale := okPowerPlanState()
	stale.PlanGUID = newOwned
	fc := &fakePowerPlanClient{readOut: stale, applyOut: live}
	r := &windowsPowerPlanResource{pp: fc}

	req := resource.UpdateRequest{
		Plan:  ppPlan(t, nil),
		State: ppState(t, nil),
	}
	allocPowerPlanPrivate(t, &req)
	seedSnapshot := winclient.PowerPlanSnapshot{
		PlanGUID:      winclient.PowerPlanBalancedGUID,
		OwnedPlanGUID: oldOwned,
	}
	rawSeed, err := json.Marshal(seedSnapshot)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	if diags := req.Private.SetKey(context.Background(), powerPlanPrivateKey, rawSeed); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	allocPowerPlanPrivate(t, resp)
	// Seed the response store with the same prior snapshot (Update reads
	// the snapshot from the response store after extension copies it
	// forward).
	seedPowerPlanSnapshotResp(t, resp, winclient.PowerPlanSnapshot{
		PlanGUID:      winclient.PowerPlanBalancedGUID,
		OwnedPlanGUID: oldOwned,
	})
	// The fake's pre-update read returns stale (active=new), so the stale
	// oldOwned is deletable.
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", ppDiagSummaries(resp.Diagnostics))
	}
	found := false
	for _, g := range fc.deleted {
		if strings.EqualFold(g, oldOwned) {
			found = true
		}
	}
	if !found {
		t.Errorf("stale owned plan %q must be deleted, got %v", oldOwned, fc.deleted)
	}
	raw, diags := resp.Private.GetKey(context.Background(), powerPlanPrivateKey)
	if diags.HasError() || len(raw) == 0 {
		t.Fatalf("expected snapshot in private state: %v", diags)
	}
	var snap winclient.PowerPlanSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("snapshot JSON: %v", err)
	}
	if !strings.EqualFold(snap.OwnedPlanGUID, newOwned) {
		t.Errorf("owned plan not overwritten with %q: %+v", newOwned, snap)
	}
}

func TestWindowsPowerPlanResource_Delete_ReadFailureWarns(t *testing.T) {
	fc := &fakePowerPlanClient{
		readErr: winclient.NewPowerPlanError(winclient.PowerPlanErrorUnknown, "ssh boom", nil, nil),
	}
	r := &windowsPowerPlanResource{pp: fc}
	req := resource.DeleteRequest{State: ppState(t, nil)}
	seedPowerPlanSnapshot(t, &req, winclient.PowerPlanSnapshot{
		OwnedPlanGUID: "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6",
	})
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("read failure must warn, not error: %v", ppDiagSummaries(resp.Diagnostics))
	}
	foundWarn := false
	for _, d := range resp.Diagnostics {
		if d.Severity() == diag.SeverityWarning {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Error("read failure during owned cleanup must warn")
	}
	if len(fc.deleted) != 0 {
		t.Errorf("no delete without a verified inactive plan, got %v", fc.deleted)
	}
}

func TestWindowsPowerPlanResource_Delete_RestoreErrorStillCleansUp(t *testing.T) {
	restored := okPowerPlanState()
	restored.PlanGUID = winclient.PowerPlanBalancedGUID
	fc := &fakePowerPlanClient{
		restoreErr: winclient.NewPowerPlanError(winclient.PowerPlanErrorUnknown, "restore boom", nil, nil),
		readOut:    restored,
	}
	r := &windowsPowerPlanResource{pp: fc}
	state := ppState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})
	req := resource.DeleteRequest{State: state}
	seedPowerPlanSnapshot(t, &req, winclient.PowerPlanSnapshot{
		PlanGUID:      winclient.PowerPlanBalancedGUID,
		OwnedPlanGUID: "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6",
	})
	resp := &resource.DeleteResponse{}
	// Point the restored read at a non-owned active plan so cleanup runs.
	fc.readOut = restored
	r.Delete(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("restore failure must still error")
	}
	if len(fc.deleted) != 1 || fc.deleted[0] != "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6" {
		t.Errorf("cleanup must run after restore error, got %v", fc.deleted)
	}
}

func seedPowerPlanSnapshotResp(t *testing.T, resp *resource.UpdateResponse, snap winclient.PowerPlanSnapshot) {
	t.Helper()
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	if diags := resp.Private.SetKey(context.Background(), powerPlanPrivateKey, raw); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
}

func TestWindowsPowerPlanResource_Update_ExtendsSnapshot(t *testing.T) {
	// Prior snapshot covers DISKIDLE only; the plan adds VIDEOIDLE. The
	// pre-Update read returns both values and the merged snapshot must
	// contain both keys.
	diskGUID := "29f6c1db-86da-48c5-9fdb-f2b67b1f44da"
	videoGUID := "7516b95f-f776-4464-8c53-06167f40cc99"
	pre := okPowerPlanState()
	pre.Settings = []winclient.PowerPlanSettingState{
		{SubgroupGUID: "238c9fa8-0aad-41ed-83f4-97be242c8f20", SettingGUID: diskGUID, ACValue: ppInt64(0)},
		{SubgroupGUID: "7516b95f-f776-4464-8c53-06167f40cc99", SettingGUID: videoGUID, ACValue: ppInt64(300)},
	}
	fc := &fakePowerPlanClient{readPlanOut: pre, applyOut: okPowerPlanState()}
	r := &windowsPowerPlanResource{pp: fc}

	// Snapshot maintenance only runs while restore_on_destroy is
	// enabled; with the flag false the snapshot is dropped instead.
	plan := ppPlan(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
		"settings": tftypes.NewValue(tftypes.List{ElementType: ppSettingObjType()}, []tftypes.Value{
			ppSettingVal("SUB_DISK", "DISKIDLE", 0, nil),
			ppSettingVal("SUB_VIDEO", "VIDEOIDLE", 300, nil),
		}),
	})
	req := resource.UpdateRequest{Plan: plan, State: ppState(t, nil)}
	allocPowerPlanPrivate(t, &req)
	priorSnap := winclient.PowerPlanSnapshot{
		PlanGUID: winclient.PowerPlanHighPerformanceGUID,
		Settings: []winclient.PowerPlanSettingState{
			{SubgroupGUID: "238c9fa8-0aad-41ed-83f4-97be242c8f20", SettingGUID: diskGUID, ACValue: ppInt64(0)},
		},
	}
	rawSeed, err := json.Marshal(priorSnap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	if diags := req.Private.SetKey(context.Background(), powerPlanPrivateKey, rawSeed); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	allocPowerPlanPrivate(t, resp)
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", ppDiagSummaries(resp.Diagnostics))
	}
	raw, diags := resp.Private.GetKey(context.Background(), powerPlanPrivateKey)
	if diags.HasError() || len(raw) == 0 {
		t.Fatalf("expected extended snapshot: %v", diags)
	}
	var snap winclient.PowerPlanSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("snapshot JSON: %v", err)
	}
	if fc.readCalls != 0 {
		t.Errorf("extend path must not run a full-capture Read, reads=%d", fc.readCalls)
	}
	if len(snap.Settings) != 2 {
		t.Fatalf("extended snapshot must merge missing keys, got %+v", snap.Settings)
	}
}

func TestWindowsPowerPlanResource_Delete_RestoreWarningsSurface(t *testing.T) {
	// F01: values that survive the best-effort unset are warned
	// explicitly at destroy instead of exiting silently.
	restored := okPowerPlanState()
	restored.PlanGUID = winclient.PowerPlanBalancedGUID
	restored.RestoreWarnings = []string{"power setting 29f6c1db-86da-48c5-9fdb-f2b67b1f44da still carries a host value"}
	fc := &fakePowerPlanClient{restoreOut: restored, readOut: restored}
	r := &windowsPowerPlanResource{pp: fc}

	state := ppState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})
	req := resource.DeleteRequest{State: state}
	seedPowerPlanSnapshot(t, &req, winclient.PowerPlanSnapshot{
		PlanGUID: winclient.PowerPlanBalancedGUID,
	})
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("restore warnings must not error: %v", ppDiagSummaries(resp.Diagnostics))
	}
	foundWarn := false
	for _, d := range resp.Diagnostics {
		if d.Severity() == diag.SeverityWarning && strings.Contains(d.Detail(), "still carries a host value") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Errorf("host unset failures must warn explicitly, got: %v", ppDiagSummaries(resp.Diagnostics))
	}
}

func TestWindowsPowerPlanResource_Update_ExtendsSnapshotAttributesPlan(t *testing.T) {
	// F02: entries merged at Update keep their capture plan so Restore
	// replays them on that plan instead of the snapshot plan.
	otherPlan := "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6"
	videoGUID := "7516b95f-f776-4464-8c53-06167f40cc99"
	pre := okPowerPlanState()
	pre.Settings = []winclient.PowerPlanSettingState{
		{SubgroupGUID: "7516b95f-f776-4464-8c53-06167f40cc99", SettingGUID: videoGUID, ACValue: ppInt64(300), PlanGUID: otherPlan},
	}
	fc := &fakePowerPlanClient{readPlanOut: pre, applyOut: okPowerPlanState()}
	r := &windowsPowerPlanResource{pp: fc}

	// Snapshot maintenance only runs while restore_on_destroy is
	// enabled; with the flag false the snapshot is dropped instead.
	plan := ppPlan(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
		"settings": tftypes.NewValue(tftypes.List{ElementType: ppSettingObjType()}, []tftypes.Value{
			ppSettingVal("SUB_VIDEO", "VIDEOIDLE", 300, nil),
		}),
	})
	req := resource.UpdateRequest{Plan: plan, State: ppState(t, nil)}
	allocPowerPlanPrivate(t, &req)
	priorSnap := winclient.PowerPlanSnapshot{PlanGUID: winclient.PowerPlanBalancedGUID}
	rawSeed, err := json.Marshal(priorSnap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	if diags := req.Private.SetKey(context.Background(), powerPlanPrivateKey, rawSeed); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	allocPowerPlanPrivate(t, resp)
	r.Update(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", ppDiagSummaries(resp.Diagnostics))
	}
	raw, diags := resp.Private.GetKey(context.Background(), powerPlanPrivateKey)
	if diags.HasError() || len(raw) == 0 {
		t.Fatalf("expected extended snapshot: %v", diags)
	}
	var snap winclient.PowerPlanSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("snapshot JSON: %v", err)
	}
	if fc.readCalls != 0 {
		t.Errorf("extend path must not run a full-capture Read, reads=%d", fc.readCalls)
	}
	if len(snap.Settings) != 1 {
		t.Fatalf("expected 1 merged entry, got %+v", snap.Settings)
	}
	if snap.Settings[0].PlanGUID != otherPlan {
		t.Errorf("merged entry must keep its capture plan %q, got %q", otherPlan, snap.Settings[0].PlanGUID)
	}
}

func TestWindowsPowerPlanResource_Configure(t *testing.T) {
	r := &windowsPowerPlanResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData must not produce error: %v", resp.Diagnostics)
	}

	resp = &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: "wrong"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("wrong ProviderData type must produce error")
	}

	resp = &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: &winclient.Client{}}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("unexpected error: %v", resp.Diagnostics)
	}
}

// ---------------------------------------------------------------------------
// F03: restore_on_destroy must restore managed values on the target plan
// ---------------------------------------------------------------------------

func TestWindowsPowerPlanResource_Create_CapturesTargetPlanSnapshot(t *testing.T) {
	// Origin active plan is HP; the managed plan is Balanced. Create must
	// snapshot the pre-existing values on BOTH plans, so destroy replays
	// the Balanced baseline instead of leaving the applied AC value
	// orphaned on Balanced.
	diskSub := "238c9fa8-0aad-41ed-83f4-97be242c8f20"
	diskGUID := "29f6c1db-86da-48c5-9fdb-f2b67b1f44da"
	active := okPowerPlanState()
	active.Settings = []winclient.PowerPlanSettingState{
		{SubgroupGUID: diskSub, SettingGUID: diskGUID, ACValue: ppInt64(100), DCValue: ppInt64(100), PlanGUID: winclient.PowerPlanHighPerformanceGUID},
	}
	target := &winclient.PowerPlanState{
		MachineID: active.MachineID,
		PlanGUID:  winclient.PowerPlanBalancedGUID,
		PlanName:  "Balanced",
		Settings: []winclient.PowerPlanSettingState{
			{SubgroupGUID: diskSub, SettingGUID: diskGUID, ACValue: ppInt64(0), DCValue: nil, PlanGUID: winclient.PowerPlanBalancedGUID},
		},
	}
	applied := &winclient.PowerPlanState{
		MachineID: active.MachineID,
		PlanGUID:  winclient.PowerPlanBalancedGUID,
		PlanName:  "Balanced",
		Settings: []winclient.PowerPlanSettingState{
			{SubgroupGUID: diskSub, SettingGUID: diskGUID, ACValue: ppInt64(45), DCValue: nil, PlanGUID: winclient.PowerPlanBalancedGUID},
		},
	}
	fc := &fakePowerPlanClient{readOut: active, readPlanOut: target, applyOut: applied}
	r := &windowsPowerPlanResource{pp: fc}

	req := resource.CreateRequest{Plan: ppPlan(t, map[string]tftypes.Value{
		"plan": tftypes.NewValue(tftypes.String, "balanced"),
		"settings": tftypes.NewValue(tftypes.List{ElementType: ppSettingObjType()}, []tftypes.Value{
			ppSettingVal("SUB_DISK", "DISKIDLE", 45, nil),
		}),
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	allocPowerPlanPrivate(t, resp)
	r.Create(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", ppDiagSummaries(resp.Diagnostics))
	}
	if !strings.EqualFold(fc.readPlanGUID, winclient.PowerPlanBalancedGUID) {
		t.Fatalf("target plan pre-values must be read via ReadPlan(%q), got %q", winclient.PowerPlanBalancedGUID, fc.readPlanGUID)
	}
	raw, diags := resp.Private.GetKey(context.Background(), powerPlanPrivateKey)
	if diags.HasError() || len(raw) == 0 {
		t.Fatalf("expected a snapshot in private state: %v", diags)
	}
	var snap winclient.PowerPlanSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("snapshot is not valid JSON: %v", err)
	}
	if snap.PlanGUID != winclient.PowerPlanHighPerformanceGUID {
		t.Errorf("snapshot plan must stay the origin active plan, got %q", snap.PlanGUID)
	}
	byPlan := map[string]winclient.PowerPlanSettingState{}
	for _, s := range snap.Settings {
		byPlan[strings.ToLower(s.PlanGUID)+"\x00"+strings.ToLower(s.SettingGUID)] = s
	}
	hpEntry, ok := byPlan[winclient.PowerPlanHighPerformanceGUID+"\x00"+diskGUID]
	if !ok || hpEntry.ACValue == nil || *hpEntry.ACValue != 100 {
		t.Errorf("snapshot must carry the HP baseline (AC=100), got %+v", snap.Settings)
	}
	balEntry, ok := byPlan[winclient.PowerPlanBalancedGUID+"\x00"+diskGUID]
	if !ok || balEntry.ACValue == nil || *balEntry.ACValue != 0 {
		t.Errorf("snapshot must carry the Balanced baseline (AC=0), got %+v", snap.Settings)
	}
}

func TestWindowsPowerPlanResource_Create_TargetMissingWithCreateIfMissingRecordsNil(t *testing.T) {
	// The target plan does not exist yet and will be duplicated via
	// create_if_missing: record nil baselines so Restore unsets the
	// applied values best-effort (F01 path) instead of orphaning them.
	fc := &fakePowerPlanClient{
		readOut:     okPowerPlanState(),
		readPlanErr: winclient.NewPowerPlanError(winclient.PowerPlanErrorPlanNotFound, "power plan missing was not found", nil, nil),
		applyOut:    okPowerPlanState(),
	}
	r := &windowsPowerPlanResource{pp: fc}

	req := resource.CreateRequest{Plan: ppPlan(t, map[string]tftypes.Value{
		"plan":              tftypes.NewValue(tftypes.String, "balanced"),
		"create_if_missing": tftypes.NewValue(tftypes.Bool, true),
		"settings": tftypes.NewValue(tftypes.List{ElementType: ppSettingObjType()}, []tftypes.Value{
			ppSettingVal("SUB_DISK", "DISKIDLE", 45, nil),
		}),
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	allocPowerPlanPrivate(t, resp)
	r.Create(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", ppDiagSummaries(resp.Diagnostics))
	}
	raw, diags := resp.Private.GetKey(context.Background(), powerPlanPrivateKey)
	if diags.HasError() || len(raw) == 0 {
		t.Fatalf("expected a snapshot in private state: %v", diags)
	}
	var snap winclient.PowerPlanSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("snapshot is not valid JSON: %v", err)
	}
	foundNil := false
	for _, s := range snap.Settings {
		if strings.EqualFold(s.PlanGUID, winclient.PowerPlanBalancedGUID) && s.ACValue == nil && s.DCValue == nil {
			foundNil = true
		}
	}
	if !foundNil {
		t.Errorf("snapshot must record a nil baseline on the missing target plan, got %+v", snap.Settings)
	}
}

func TestWindowsPowerPlanResource_Create_SamePlanSkipsTargetRead(t *testing.T) {
	// Target == active: the active-plan read already covers the baseline,
	// no targeted read is needed.
	fc := &fakePowerPlanClient{readOut: okPowerPlanState(), applyOut: okPowerPlanState()}
	r := &windowsPowerPlanResource{pp: fc}

	req := resource.CreateRequest{Plan: ppPlan(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	allocPowerPlanPrivate(t, resp)
	r.Create(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", ppDiagSummaries(resp.Diagnostics))
	}
	if fc.readPlanGUID != "" {
		t.Errorf("same-plan create must not issue a targeted read, got %q", fc.readPlanGUID)
	}
}

// ---------------------------------------------------------------------------
// Restore snapshot (#658)
// ---------------------------------------------------------------------------

func TestWindowsPowerPlanRestoreSnapshot658(t *testing.T) {
	ctx := context.Background()
	trueVal := map[string]tftypes.Value{"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true)}
	diagJoined := func(d diag.Diagnostics) string { return strings.Join(ppDiagSummaries(d), "\n") }
	usableRaw, _ := json.Marshal(winclient.PowerPlanSnapshot{PlanGUID: winclient.PowerPlanBalancedGUID, Settings: okPowerPlanState().Settings})
	stubRaw, _ := json.Marshal(winclient.PowerPlanSnapshot{OwnedPlanGUID: "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6"})

	runModifyPlan := func(t *testing.T, planOver, stateOver map[string]tftypes.Value, seed []byte) (windowsPowerPlanModel, diag.Diagnostics) {
		t.Helper()
		r := &windowsPowerPlanResource{}
		plan := ppPlan(t, planOver)
		req := resource.ModifyPlanRequest{
			Config: ppConfig(t, planOver),
			Plan:   plan,
			State:  ppState(t, stateOver),
		}
		allocPowerPlanPrivate(t, &req)
		if seed != nil {
			if diags := req.Private.SetKey(ctx, powerPlanPrivateKey, seed); diags.HasError() {
				t.Fatalf("seed snapshot: %v", diags)
			}
		}
		resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: plan.Schema, Raw: plan.Raw.Copy()}}
		r.ModifyPlan(ctx, req, resp)
		var m windowsPowerPlanModel
		if d := resp.Plan.Get(ctx, &m); d.HasError() {
			t.Fatalf("plan Get: %v", d)
		}
		return m, resp.Diagnostics
	}

	t.Run("ModifyPlan matrix incl owned-only stub", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			seed []byte
			want string // unknown | true | false
		}{
			{"true+absent", nil, "unknown"},
			{"true+stub-only", stubRaw, "unknown"},
			{"true+usable", usableRaw, "true"},
		} {
			m, diags := runModifyPlan(t, trueVal, trueVal, tc.seed)
			switch tc.want {
			case "unknown":
				if !m.RestoreSnapshotCaptured.IsUnknown() || !strings.Contains(diagJoined(diags), "Destroy will not restore") {
					t.Errorf("%s: captured=%v diags=%q, want unknown + warning", tc.name, m.RestoreSnapshotCaptured, diagJoined(diags))
				}
			case "true":
				if !m.RestoreSnapshotCaptured.ValueBool() || strings.Contains(diagJoined(diags), "Destroy will not restore") {
					t.Errorf("%s: captured=%v diags=%q, want true no warning", tc.name, m.RestoreSnapshotCaptured.ValueBool(), diagJoined(diags))
				}
			}
		}
		m, diags := runModifyPlan(t, nil, nil, usableRaw)
		if m.RestoreSnapshotCaptured.ValueBool() || m.RestoreSnapshotCaptured.IsUnknown() || len(diags) != 0 {
			t.Errorf("false flag: captured=%v diags=%v, want known false", m.RestoreSnapshotCaptured, diags)
		}
		r := &windowsPowerPlanResource{}
		s := windowsPowerPlanSchemaDefinition(ctx)
		fullPlan := ppPlan(t, trueVal)
		nullState := tfsdk.State{Schema: s, Raw: tftypes.NewValue(ppObjType(), nil)}
		resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: fullPlan.Raw.Copy()}}
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{Config: ppConfig(t, trueVal), Plan: fullPlan, State: nullState}, resp)
		if resp.Diagnostics.HasError() || !resp.Plan.Raw.Equal(fullPlan.Raw) {
			t.Error("null-state ModifyPlan must be a no-op")
		}
	})
	t.Run("Read stub-only is not usable; usable and legacy fill true", func(t *testing.T) {
		fc := &fakePowerPlanClient{readOut: okPowerPlanState()}
		r := &windowsPowerPlanResource{pp: fc}
		req := resource.ReadRequest{State: ppState(t, trueVal)}
		allocPowerPlanPrivate(t, &req)
		_ = req.Private.SetKey(ctx, powerPlanPrivateKey, stubRaw)
		resp := &resource.ReadResponse{State: ppState(t, nil)}
		r.Read(ctx, req, resp)
		var m windowsPowerPlanModel
		resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
		if m.RestoreSnapshotCaptured.ValueBool() || !strings.Contains(diagJoined(resp.Diagnostics), "Destroy will not restore") {
			t.Errorf("stub-only Read: captured=%v diags=%q, want false + warning", m.RestoreSnapshotCaptured.ValueBool(), diagJoined(resp.Diagnostics))
		}
		legacyOver := map[string]tftypes.Value{
			"restore_on_destroy":        tftypes.NewValue(tftypes.Bool, true),
			"restore_snapshot_captured": tftypes.NewValue(tftypes.Bool, nil),
		}
		fc2 := &fakePowerPlanClient{readOut: okPowerPlanState()}
		r2 := &windowsPowerPlanResource{pp: fc2}
		req2 := resource.ReadRequest{State: ppState(t, legacyOver)}
		allocPowerPlanPrivate(t, &req2)
		_ = req2.Private.SetKey(ctx, powerPlanPrivateKey, usableRaw)
		resp2 := &resource.ReadResponse{State: ppState(t, nil)}
		r2.Read(ctx, req2, resp2)
		var m2 windowsPowerPlanModel
		resp2.Diagnostics.Append(resp2.State.Get(ctx, &m2)...)
		if !m2.RestoreSnapshotCaptured.ValueBool() || strings.Contains(diagJoined(resp2.Diagnostics), "Destroy will not restore") {
			t.Errorf("usable/legacy Read: captured=%v diags=%q, want true filled no warning", m2.RestoreSnapshotCaptured.ValueBool(), diagJoined(resp2.Diagnostics))
		}
	})
	captureSetup := func(t *testing.T, priorOver map[string]tftypes.Value) (*fakePowerPlanClient, *windowsPowerPlanResource, resource.UpdateRequest, *resource.UpdateResponse) {
		t.Helper()
		diskSub := "238c9fa8-0aad-41ed-83f4-97be242c8f20"
		diskGUID := "29f6c1db-86da-48c5-9fdb-f2b67b1f44da"
		active := okPowerPlanState()
		active.Settings = []winclient.PowerPlanSettingState{
			{SubgroupGUID: diskSub, SettingGUID: diskGUID, ACValue: ppInt64(100), DCValue: ppInt64(100), PlanGUID: winclient.PowerPlanHighPerformanceGUID},
		}
		target := &winclient.PowerPlanState{
			MachineID: active.MachineID,
			PlanGUID:  winclient.PowerPlanBalancedGUID,
			Settings: []winclient.PowerPlanSettingState{
				{SubgroupGUID: diskSub, SettingGUID: diskGUID, ACValue: ppInt64(0), PlanGUID: winclient.PowerPlanBalancedGUID},
			},
		}
		fc := &fakePowerPlanClient{readOut: active, readPlanOut: target, applyOut: okPowerPlanState()}
		r := &windowsPowerPlanResource{pp: fc}
		plan := ppPlan(t, map[string]tftypes.Value{
			"plan":               tftypes.NewValue(tftypes.String, "balanced"),
			"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
			"settings": tftypes.NewValue(tftypes.List{ElementType: ppSettingObjType()}, []tftypes.Value{
				ppSettingVal("SUB_DISK", "DISKIDLE", 45, nil),
			}),
		})
		req := resource.UpdateRequest{Plan: plan, State: ppState(t, priorOver)}
		allocPowerPlanPrivate(t, &req)
		_ = req.Private.SetKey(ctx, powerPlanPrivateKey, stubRaw)
		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(ctx)}}
		allocPowerPlanPrivate(t, resp)
		return fc, r, req, resp
	}
	t.Run("Update re-baseline preserves OwnedPlanGUID", func(t *testing.T) {
		fc, r, req, resp := captureSetup(t, trueVal)
		r.Update(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("re-baseline diags: %v", ppDiagSummaries(resp.Diagnostics))
		}
		if fc.applyCalls != 1 {
			t.Fatalf("applyCalls=%d want 1", fc.applyCalls)
		}
		var m windowsPowerPlanModel
		resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
		if !m.RestoreSnapshotCaptured.ValueBool() || !strings.Contains(diagJoined(resp.Diagnostics), "pre-Terraform values were never captured") {
			t.Errorf("re-baseline: captured=%v diags=%q", m.RestoreSnapshotCaptured.ValueBool(), diagJoined(resp.Diagnostics))
		}
		snap, ok := getPowerPlanSnapshot(ctx, resp.Private.GetKey)
		if !ok || snap == nil || snap.PlanGUID == "" {
			t.Fatalf("captured snapshot = %+v ok=%v", snap, ok)
		}
		if snap.OwnedPlanGUID != "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6" {
			t.Errorf("OwnedPlanGUID must survive re-baseline capture, got %q", snap.OwnedPlanGUID)
		}
		if meta := getRestoreSnapshotMeta(ctx, resp.Private.GetKey); meta.Origin != restoreOriginRebaseline {
			t.Errorf("meta=%q want rebaseline", meta.Origin)
		}
	})
	t.Run("Update late-enable with stub has no re-baseline warning", func(t *testing.T) {
		_, r, req, resp := captureSetup(t, nil)
		r.Update(ctx, req, resp)
		if strings.Contains(diagJoined(resp.Diagnostics), "re-baselined") || getRestoreSnapshotMeta(ctx, resp.Private.GetKey).Origin != restoreOriginLateEnable {
			t.Errorf("late-enable: diags=%q meta=%q", diagJoined(resp.Diagnostics), getRestoreSnapshotMeta(ctx, resp.Private.GetKey).Origin)
		}
		snap, _ := getPowerPlanSnapshot(ctx, resp.Private.GetKey)
		if snap == nil || snap.OwnedPlanGUID != "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6" {
			t.Errorf("late-enable must preserve OwnedPlanGUID, got %+v", snap)
		}
	})
	t.Run("Update capture failure aborts before Apply", func(t *testing.T) {
		fc := &fakePowerPlanClient{
			readErr:  winclient.NewPowerPlanError(winclient.PowerPlanErrorUnknown, "ssh boom", nil, nil),
			applyOut: okPowerPlanState(),
		}
		r := &windowsPowerPlanResource{pp: fc}
		req := resource.UpdateRequest{Plan: ppPlan(t, trueVal), State: ppState(t, trueVal)}
		allocPowerPlanPrivate(t, &req)
		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(ctx)}}
		allocPowerPlanPrivate(t, resp)
		r.Update(ctx, req, resp)
		if !resp.Diagnostics.HasError() || fc.applyCalls != 0 {
			t.Errorf("capture failure: hasError=%v applyCalls=%d, want error + 0", resp.Diagnostics.HasError(), fc.applyCalls)
		}
	})
	t.Run("Create captured follows flag with meta create", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			plan map[string]tftypes.Value
			want bool
		}{{"false", nil, false}, {"true", trueVal, true}} {
			fc := &fakePowerPlanClient{readOut: okPowerPlanState(), applyOut: okPowerPlanState()}
			r := &windowsPowerPlanResource{pp: fc}
			resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(ctx)}}
			allocPowerPlanPrivate(t, resp)
			r.Create(ctx, resource.CreateRequest{Plan: ppPlan(t, tc.plan)}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("%s Create diags: %v", tc.name, ppDiagSummaries(resp.Diagnostics))
			}
			var m windowsPowerPlanModel
			resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
			if m.RestoreSnapshotCaptured.ValueBool() != tc.want || (tc.want && getRestoreSnapshotMeta(ctx, resp.Private.GetKey).Origin != restoreOriginCreate) {
				t.Errorf("%s captured=%v want %v meta=%q", tc.name, m.RestoreSnapshotCaptured.ValueBool(), tc.want, getRestoreSnapshotMeta(ctx, resp.Private.GetKey).Origin)
			}
		}
	})
	t.Run("Import captured false + meta import", func(t *testing.T) {
		fc := &fakePowerPlanClient{readOut: okPowerPlanState()}
		r := &windowsPowerPlanResource{pp: fc}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(ctx)}}
		allocPowerPlanPrivate(t, resp)
		r.ImportState(ctx, resource.ImportStateRequest{ID: "current"}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Import diags: %v", ppDiagSummaries(resp.Diagnostics))
		}
		var m windowsPowerPlanModel
		resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
		if m.RestoreSnapshotCaptured.ValueBool() || getRestoreSnapshotMeta(ctx, resp.Private.GetKey).Origin != restoreOriginImport {
			t.Errorf("import captured=%v meta=%q", m.RestoreSnapshotCaptured.ValueBool(), getRestoreSnapshotMeta(ctx, resp.Private.GetKey).Origin)
		}
	})
	t.Run("Delete origin rebaseline and legacy", func(t *testing.T) {
		metaRaw, _ := encodeRestoreSnapshotMeta(restoreSnapshotMeta{Origin: restoreOriginRebaseline, CapturedAt: "2026-12-27T01:02:03Z"})
		restored := okPowerPlanState()
		restored.PlanGUID = winclient.PowerPlanBalancedGUID
		fc := &fakePowerPlanClient{restoreOut: restored, readOut: restored}
		r := &windowsPowerPlanResource{pp: fc}
		req := resource.DeleteRequest{State: ppState(t, trueVal)}
		allocPowerPlanPrivate(t, &req)
		_ = req.Private.SetKey(ctx, powerPlanPrivateKey, usableRaw)
		_ = req.Private.SetKey(ctx, restoreSnapshotMetaPrivateKey, metaRaw)
		resp := &resource.DeleteResponse{}
		r.Delete(ctx, req, resp)
		if !strings.Contains(diagJoined(resp.Diagnostics), "re-baselined at 2026-12-27T01:02:03Z") {
			t.Errorf("Delete origin missing: %q", diagJoined(resp.Diagnostics))
		}
		fc2 := &fakePowerPlanClient{restoreOut: restored, readOut: restored}
		r2 := &windowsPowerPlanResource{pp: fc2}
		req2 := resource.DeleteRequest{State: ppState(t, trueVal)}
		allocPowerPlanPrivate(t, &req2)
		_ = req2.Private.SetKey(ctx, powerPlanPrivateKey, usableRaw)
		resp2 := &resource.DeleteResponse{}
		r2.Delete(ctx, req2, resp2)
		if resp2.Diagnostics.HasError() || strings.Contains(diagJoined(resp2.Diagnostics), "Restoring values") {
			t.Errorf("legacy Delete: diags=%q, want no origin line", diagJoined(resp2.Diagnostics))
		}
	})
}

// ---------------------------------------------------------------------------
// #620: Apply error carrying duplicated_plan_guid — best-effort backstop.
// On Update (prior state exists) the helper makes a Go-side deletion
// attempt and records a surviving GUID in the response private-state
// store, subject to the prior-owned-plan survival rule. These are
// store-level tests against a fake store: they prove the helper writes
// to the store it is given, NOT that Terraform Core persists private
// data — on a failed first Create Core discards private data (the
// response state is null), so Create uses Go-side deletion only (see
// TestWindowsPowerPlanResource_Create620_* below). Live-host cleanup
// remains lab proof (C2/C3-lab).
// ---------------------------------------------------------------------------

// ppDupGUID620 is the duplicated-plan GUID used across the #620 tests.
const ppDupGUID620 = "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6"

// ppPriorGUID620 is a stale previously-owned duplicated-plan GUID (X in the
// F2 prior-owned survival cases below, where the Apply error carries the new
// duplicated GUID Y = ppDupGUID620).
const ppPriorGUID620 = "12345678-9abc-4def-8abc-123456789abc"

func TestPowerPlanRecordDuplicatedGUIDFromError620(t *testing.T) {
	ctx := context.Background()
	validErr := func() error {
		return winclient.NewPowerPlanError(winclient.PowerPlanErrorInvalidValue,
			"powercfg /setacvalueindex failed (exit 87): Invalid Parameters", nil,
			map[string]string{"step": "set", "duplicated_plan_guid": ppDupGUID620})
	}
	for _, tc := range []struct {
		name       string
		err        error
		seed       *winclient.PowerPlanSnapshot // nil: empty store
		listOut    *winclient.PowerPlanListState
		listErr    error
		deleteErr  error
		wantOwned  string // "" when nothing must be recorded
		wantPlan   string // snapshot PlanGUID preserved from seed
		wantSet    int    // snapshot settings preserved from seed
		wantDelete []string
	}{
		{name: "valid GUID recorded", err: validErr(), wantOwned: ppDupGUID620},
		{name: "upper-case padded GUID recorded lower-cased", err: winclient.NewPowerPlanError(winclient.PowerPlanErrorUnknown, "verify failed", nil,
			map[string]string{"duplicated_plan_guid": "  " + strings.ToUpper(ppDupGUID620) + "  "}), wantOwned: ppDupGUID620},
		{name: "wrapped PowerPlanError recorded", err: fmt.Errorf("apply failed: %w", validErr()), wantOwned: ppDupGUID620},
		{name: "existing snapshot preserved", err: validErr(),
			seed:      &winclient.PowerPlanSnapshot{PlanGUID: winclient.PowerPlanBalancedGUID, Settings: okPowerPlanState().Settings},
			wantOwned: ppDupGUID620, wantPlan: winclient.PowerPlanBalancedGUID, wantSet: 1},
		// The fake List returns no plans, so the stale owned plan is
		// confirmed gone by absence (no Delete call needed) and may be
		// overwritten. The F2 prior-owned survival rule (a surviving stale
		// plan keeps the prior GUID; the new GUID is not recorded) is
		// covered by the seeded cases immediately below.
		{name: "stale owned confirmed gone then overwritten", err: validErr(),
			seed:      &winclient.PowerPlanSnapshot{OwnedPlanGUID: "11111111-2222-3333-4444-555555555555"},
			wantOwned: ppDupGUID620},
		// F2: prior owned X still present and ACTIVE. The helper first
		// tries to delete the new GUID Y (present and inactive here, so Y
		// is deleted), then fails to remove X, so Owned stays X and Y is
		// recorded nowhere (it survives only in the Apply diagnostic).
		{name: "prior owned active survives, new GUID not recorded", err: validErr(),
			seed: &winclient.PowerPlanSnapshot{OwnedPlanGUID: ppPriorGUID620},
			listOut: &winclient.PowerPlanListState{
				ActivePlanGUID: ppPriorGUID620,
				Plans: []winclient.PowerPlanInfo{
					{GUID: ppPriorGUID620, IsActive: true},
					{GUID: ppDupGUID620},
				},
			},
			wantOwned:  ppPriorGUID620,
			wantDelete: []string{ppDupGUID620}},
		// F2 complement: prior owned X present but inactive is deleted
		// (after the new GUID Y attempt, hence delete order [Y, X]) and
		// only then may Owned be overwritten with Y.
		{name: "prior owned inactive deleted then overwritten", err: validErr(),
			seed: &winclient.PowerPlanSnapshot{OwnedPlanGUID: ppPriorGUID620},
			listOut: &winclient.PowerPlanListState{
				ActivePlanGUID: winclient.PowerPlanHighPerformanceGUID,
				Plans: []winclient.PowerPlanInfo{
					{GUID: winclient.PowerPlanHighPerformanceGUID, IsActive: true},
					{GUID: ppPriorGUID620},
					{GUID: ppDupGUID620},
				},
			},
			wantOwned:  ppDupGUID620,
			wantDelete: []string{ppDupGUID620, ppPriorGUID620}},
		// F2 complement: prior owned X absent from List is confirmed gone
		// (no Delete call for X) and Owned becomes Y. Y itself is present
		// and inactive, so the Go-side attempt deletes it first; the
		// recorded Y then names an already-deleted plan (idempotent
		// no-op at destroy time).
		{name: "prior owned absent confirmed gone then overwritten", err: validErr(),
			seed: &winclient.PowerPlanSnapshot{OwnedPlanGUID: ppPriorGUID620},
			listOut: &winclient.PowerPlanListState{
				ActivePlanGUID: winclient.PowerPlanHighPerformanceGUID,
				Plans: []winclient.PowerPlanInfo{
					{GUID: winclient.PowerPlanHighPerformanceGUID, IsActive: true},
					{GUID: ppDupGUID620},
				},
			},
			wantOwned:  ppDupGUID620,
			wantDelete: []string{ppDupGUID620}},
		// F2: prior owned X unconfirmable (List fails) is kept, and no
		// plan is deleted (neither the new GUID nor the prior one).
		{name: "prior owned unconfirmable on List error kept", err: validErr(),
			seed:      &winclient.PowerPlanSnapshot{OwnedPlanGUID: ppPriorGUID620},
			listErr:   errors.New("list boom"),
			wantOwned: ppPriorGUID620},
		// F2: prior owned X delete fails (both delete attempts are made
		// and recorded, neither succeeds), so Owned stays X.
		{name: "prior owned delete failure kept", err: validErr(),
			seed: &winclient.PowerPlanSnapshot{OwnedPlanGUID: ppPriorGUID620},
			listOut: &winclient.PowerPlanListState{
				ActivePlanGUID: winclient.PowerPlanHighPerformanceGUID,
				Plans: []winclient.PowerPlanInfo{
					{GUID: winclient.PowerPlanHighPerformanceGUID, IsActive: true},
					{GUID: ppPriorGUID620},
					{GUID: ppDupGUID620},
				},
			},
			deleteErr:  errors.New("delete boom"),
			wantOwned:  ppPriorGUID620,
			wantDelete: []string{ppDupGUID620, ppPriorGUID620}},
		{name: "no GUID key ignored", err: winclient.NewPowerPlanError(winclient.PowerPlanErrorInvalidValue, "boom", nil,
			map[string]string{"step": "set"})},
		{name: "empty GUID ignored", err: winclient.NewPowerPlanError(winclient.PowerPlanErrorInvalidValue, "boom", nil,
			map[string]string{"duplicated_plan_guid": ""})},
		{name: "whitespace GUID ignored", err: winclient.NewPowerPlanError(winclient.PowerPlanErrorInvalidValue, "boom", nil,
			map[string]string{"duplicated_plan_guid": "   "})},
		{name: "malformed GUID ignored", err: winclient.NewPowerPlanError(winclient.PowerPlanErrorInvalidValue, "boom", nil,
			map[string]string{"duplicated_plan_guid": "not-a-guid"})},
		{name: "braced GUID ignored", err: winclient.NewPowerPlanError(winclient.PowerPlanErrorInvalidValue, "boom", nil,
			map[string]string{"duplicated_plan_guid": "{" + ppDupGUID620 + "}"})},
		{name: "truncated GUID ignored", err: winclient.NewPowerPlanError(winclient.PowerPlanErrorInvalidValue, "boom", nil,
			map[string]string{"duplicated_plan_guid": "a1b2c3d4-e5f6-47a8-9b0c"})},
		{name: "nil context ignored", err: winclient.NewPowerPlanError(winclient.PowerPlanErrorInvalidValue, "boom", nil, nil)},
		{name: "plain error ignored", err: errors.New("duplicated_plan_guid=" + ppDupGUID620)},
		{name: "nil error ignored", err: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := map[string][]byte{}
			setKey := func(_ context.Context, k string, v []byte) diag.Diagnostics {
				store[k] = v
				return nil
			}
			getKey := func(_ context.Context, k string) ([]byte, diag.Diagnostics) {
				return store[k], nil
			}
			if tc.seed != nil {
				if err := setPowerPlanSnapshot(ctx, setKey, tc.seed); err != nil {
					t.Fatalf("seed snapshot: %v", err)
				}
			}
			fc := &fakePowerPlanClient{readOut: okPowerPlanState(), listOut: tc.listOut, listErr: tc.listErr, deleteErr: tc.deleteErr}
			recordPowerPlanDuplicatedGUIDFromError(ctx, fc, getKey, setKey, tc.err)
			if tc.wantOwned == "" {
				if tc.seed == nil && len(store) != 0 {
					t.Errorf("nothing must be recorded, store = %v", store)
				}
				if snap, ok := getPowerPlanSnapshot(ctx, getKey); ok && snap != nil && snap.OwnedPlanGUID != "" {
					t.Errorf("no owned GUID must be recorded, got %+v", snap)
				}
				if len(fc.deleted) != 0 {
					t.Errorf("ignored errors must not delete plans, got %v", fc.deleted)
				}
				return
			}
			snap, ok := getPowerPlanSnapshot(ctx, getKey)
			if !ok || snap == nil {
				t.Fatalf("expected a recorded snapshot, got (%+v, %v)", snap, ok)
			}
			if snap.OwnedPlanGUID != tc.wantOwned {
				t.Errorf("OwnedPlanGUID = %q, want %q", snap.OwnedPlanGUID, tc.wantOwned)
			}
			if snap.PlanGUID != tc.wantPlan {
				t.Errorf("snapshot PlanGUID = %q, want preserved %q", snap.PlanGUID, tc.wantPlan)
			}
			if len(snap.Settings) != tc.wantSet {
				t.Errorf("snapshot settings = %d, want preserved %d", len(snap.Settings), tc.wantSet)
			}
			if len(fc.deleted) != len(tc.wantDelete) {
				t.Errorf("deleted = %v, want %v", fc.deleted, tc.wantDelete)
			}
			for i, g := range tc.wantDelete {
				if i < len(fc.deleted) && fc.deleted[i] != g {
					t.Errorf("deleted[%d] = %q, want %q", i, fc.deleted[i], g)
				}
			}
		})
	}
}

func TestWindowsPowerPlanResource_Create620_ApplyErrorCleansUpDuplicatedGUID(t *testing.T) {
	// restore_on_destroy=true: the snapshot captured before Apply stays
	// in the (test) private store, but the error-path GUID must NOT be
	// recorded as owned: Terraform Core discards private data on a
	// failed first Create (no state), so Create instead deletes the
	// duplicated plan best-effort from Go (List confirms it exists and
	// is inactive, then Delete). The store-level Owned assertion below
	// proves only that no recording is attempted — persistence on
	// Create is impossible by design, not proven here.
	fc := &fakePowerPlanClient{
		readOut: okPowerPlanState(),
		listOut: &winclient.PowerPlanListState{
			ActivePlanGUID: winclient.PowerPlanHighPerformanceGUID,
			Plans: []winclient.PowerPlanInfo{
				{GUID: winclient.PowerPlanHighPerformanceGUID, IsActive: true},
				{GUID: ppDupGUID620},
			},
		},
		applyErr: winclient.NewPowerPlanError(winclient.PowerPlanErrorInvalidValue,
			"powercfg /setacvalueindex failed (exit 87): Invalid Parameters", nil,
			map[string]string{"step": "set", "duplicated_plan_guid": strings.ToUpper(ppDupGUID620)}),
	}
	r := &windowsPowerPlanResource{pp: fc}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	allocPowerPlanPrivate(t, resp)
	r.Create(context.Background(), resource.CreateRequest{Plan: ppPlan(t, map[string]tftypes.Value{
		"plan":               tftypes.NewValue(tftypes.String, "ultimate_performance"),
		"create_if_missing":  tftypes.NewValue(tftypes.Bool, true),
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
		"settings": tftypes.NewValue(tftypes.List{ElementType: ppSettingObjType()}, []tftypes.Value{
			ppSettingVal("SUB_DISK", "DISKIDLE", 0, 0),
		}),
	})}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("the Apply error must still surface as a diagnostic")
	}
	if joined := strings.Join(ppDiagSummaries(resp.Diagnostics), "\n"); !strings.Contains(joined, "invalid_value") {
		t.Errorf("diagnostic must name the kind, got:\n%s", joined)
	}
	if fc.applyCalls != 1 {
		t.Fatalf("Apply calls = %d, want 1", fc.applyCalls)
	}
	snap, ok := getPowerPlanSnapshot(context.Background(), resp.Private.GetKey)
	if !ok || snap == nil {
		t.Fatalf("expected snapshot in private state after Apply error, got (%+v, %v)", snap, ok)
	}
	if len(fc.deleted) != 1 || fc.deleted[0] != ppDupGUID620 {
		t.Errorf("Go-side cleanup deleted = %v, want [%s] (lower-cased error GUID deleted when inactive)", fc.deleted, ppDupGUID620)
	}
	if snap.OwnedPlanGUID != "" {
		t.Errorf("OwnedPlanGUID = %q, want empty: Create must not record private-state ownership on error (Core would discard it)", snap.OwnedPlanGUID)
	}
	if snap.PlanGUID != winclient.PowerPlanHighPerformanceGUID || len(snap.Settings) == 0 {
		t.Errorf("pre-Apply restore snapshot must be preserved, got %+v", snap)
	}
}

// TestWindowsPowerPlanResource_Create620_ApplyErrorGoSideDeleteGating
// covers the F1 gating matrix of the Create-path Go-side deletion
// (cleanupPowerPlanDuplicatedGUIDFromError -> tryDeleteInactivePowerPlan)
// beyond the present-and-inactive case above: a duplicated plan that is
// still active must NOT be deleted, a List failure must not delete
// anything, and an already-absent plan needs no delete. In every case the
// original Apply error is preserved verbatim in the diagnostic (kind,
// message and duplicated_plan_guid context) and no private-state ownership
// is recorded.
func TestWindowsPowerPlanResource_Create620_ApplyErrorGoSideDeleteGating(t *testing.T) {
	for _, tc := range []struct {
		name       string
		listOut    *winclient.PowerPlanListState
		listErr    error
		wantDelete []string
	}{
		{
			name: "duplicated plan active is not deleted",
			listOut: &winclient.PowerPlanListState{
				ActivePlanGUID: ppDupGUID620,
				Plans: []winclient.PowerPlanInfo{
					{GUID: winclient.PowerPlanHighPerformanceGUID},
					{GUID: ppDupGUID620, IsActive: true},
				},
			},
		},
		{
			name:    "List failure deletes nothing",
			listErr: errors.New("list boom"),
		},
		{
			name: "duplicated plan absent needs no delete",
			listOut: &winclient.PowerPlanListState{
				ActivePlanGUID: winclient.PowerPlanHighPerformanceGUID,
				Plans: []winclient.PowerPlanInfo{
					{GUID: winclient.PowerPlanHighPerformanceGUID, IsActive: true},
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := &fakePowerPlanClient{
				readOut: okPowerPlanState(),
				listOut: tc.listOut,
				listErr: tc.listErr,
				applyErr: winclient.NewPowerPlanError(winclient.PowerPlanErrorInvalidValue,
					"powercfg /setacvalueindex failed (exit 87): Invalid Parameters", nil,
					map[string]string{"step": "set", "duplicated_plan_guid": strings.ToUpper(ppDupGUID620)}),
			}
			r := &windowsPowerPlanResource{pp: fc}
			resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
			allocPowerPlanPrivate(t, resp)
			r.Create(context.Background(), resource.CreateRequest{Plan: ppPlan(t, map[string]tftypes.Value{
				"plan":               tftypes.NewValue(tftypes.String, "ultimate_performance"),
				"create_if_missing":  tftypes.NewValue(tftypes.Bool, true),
				"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
				"settings": tftypes.NewValue(tftypes.List{ElementType: ppSettingObjType()}, []tftypes.Value{
					ppSettingVal("SUB_DISK", "DISKIDLE", 0, 0),
				}),
			})}, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatal("the original Apply error must still surface as a diagnostic")
			}
			joined := strings.Join(ppDiagSummaries(resp.Diagnostics), "\n")
			for _, want := range []string{
				"invalid_value",
				"powercfg /setacvalueindex failed (exit 87): Invalid Parameters",
				"duplicated_plan_guid=" + strings.ToUpper(ppDupGUID620),
			} {
				if !strings.Contains(joined, want) {
					t.Errorf("original Apply diagnostic must be preserved (%q missing) in:\n%s", want, joined)
				}
			}
			if fc.applyCalls != 1 {
				t.Fatalf("Apply calls = %d, want 1", fc.applyCalls)
			}
			if len(fc.deleted) != len(tc.wantDelete) {
				t.Errorf("Go-side deleted = %v, want %v", fc.deleted, tc.wantDelete)
			}
			for i, g := range tc.wantDelete {
				if i < len(fc.deleted) && fc.deleted[i] != g {
					t.Errorf("deleted[%d] = %q, want %q", i, fc.deleted[i], g)
				}
			}
			snap, ok := getPowerPlanSnapshot(context.Background(), resp.Private.GetKey)
			if !ok || snap == nil {
				t.Fatalf("expected the pre-Apply restore snapshot, got (%+v, %v)", snap, ok)
			}
			if snap.OwnedPlanGUID != "" {
				t.Errorf("OwnedPlanGUID = %q, want empty: Create must not record ownership on error", snap.OwnedPlanGUID)
			}
		})
	}
}

func TestWindowsPowerPlanResource_Create620_ApplyErrorWithoutGUIDLeavesPrivateEmpty(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"no GUID in context", winclient.NewPowerPlanError(winclient.PowerPlanErrorInvalidValue, "boom", nil,
			map[string]string{"step": "set"})},
		{"malformed GUID in context", winclient.NewPowerPlanError(winclient.PowerPlanErrorInvalidValue, "boom", nil,
			map[string]string{"duplicated_plan_guid": "not-a-guid"})},
		{"nil context", winclient.NewPowerPlanError(winclient.PowerPlanErrorInvalidValue, "boom", nil, nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := &fakePowerPlanClient{applyErr: tc.err}
			r := &windowsPowerPlanResource{pp: fc}
			resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
			allocPowerPlanPrivate(t, resp)
			r.Create(context.Background(), resource.CreateRequest{Plan: ppPlan(t, map[string]tftypes.Value{
				"plan":              tftypes.NewValue(tftypes.String, "ultimate_performance"),
				"create_if_missing": tftypes.NewValue(tftypes.Bool, true),
			})}, resp)
			if !resp.Diagnostics.HasError() {
				t.Fatal("the Apply error must still surface as a diagnostic")
			}
			if raw, _ := resp.Private.GetKey(context.Background(), powerPlanPrivateKey); len(raw) != 0 {
				t.Errorf("error without a valid GUID must leave private state unchanged, got %s", raw)
			}
		})
	}
}

func TestWindowsPowerPlanResource_Update620_ApplyErrorRecordsDuplicatedGUID(t *testing.T) {
	fc := &fakePowerPlanClient{
		readOut: okPowerPlanState(),
		applyErr: winclient.NewPowerPlanError(winclient.PowerPlanErrorUnknown,
			"power plan change did not take effect", nil,
			map[string]string{"step": "verify", "duplicated_plan_guid": ppDupGUID620}),
	}
	r := &windowsPowerPlanResource{pp: fc}
	req := resource.UpdateRequest{
		Plan: ppPlan(t, map[string]tftypes.Value{
			"plan":              tftypes.NewValue(tftypes.String, "ultimate_performance"),
			"create_if_missing": tftypes.NewValue(tftypes.Bool, true),
		}),
		State: ppState(t, nil),
	}
	allocPowerPlanPrivate(t, &req)
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	allocPowerPlanPrivate(t, resp)
	r.Update(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("the Apply error must still surface as a diagnostic")
	}
	snap, ok := getPowerPlanSnapshot(context.Background(), resp.Private.GetKey)
	if !ok || snap == nil {
		t.Fatalf("expected snapshot in private state after Apply error, got (%+v, %v)", snap, ok)
	}
	if snap.OwnedPlanGUID != ppDupGUID620 {
		t.Errorf("OwnedPlanGUID = %q, want %q from the error context", snap.OwnedPlanGUID, ppDupGUID620)
	}
	if snap.PlanGUID != "" {
		t.Errorf("no prior snapshot: PlanGUID must stay empty, got %+v", snap)
	}
}

// TestWindowsPowerPlanResource_Update620_PriorOwnedActiveSurvives is the
// Update-wiring half of F2: with a prior owned GUID X seeded in the request
// private state and still present+active on the host (per the fake List),
// an Apply error carrying a new duplicated GUID Y must leave OwnedPlanGUID
// at X in the response private state; Y appears only in the error
// diagnostic (for manual cleanup). The helper first attempts the Go-side
// deletion of Y (present and inactive, so Y is deleted) and then fails to
// remove X, so no surviving plan is forgotten.
func TestWindowsPowerPlanResource_Update620_PriorOwnedActiveSurvives(t *testing.T) {
	ctx := context.Background()
	fc := &fakePowerPlanClient{
		readOut: okPowerPlanState(),
		listOut: &winclient.PowerPlanListState{
			ActivePlanGUID: ppPriorGUID620,
			Plans: []winclient.PowerPlanInfo{
				{GUID: ppPriorGUID620, IsActive: true},
				{GUID: ppDupGUID620},
			},
		},
		applyErr: winclient.NewPowerPlanError(winclient.PowerPlanErrorUnknown,
			"power plan change did not take effect", nil,
			map[string]string{"step": "verify", "duplicated_plan_guid": ppDupGUID620}),
	}
	r := &windowsPowerPlanResource{pp: fc}
	req := resource.UpdateRequest{
		Plan: ppPlan(t, map[string]tftypes.Value{
			"plan":              tftypes.NewValue(tftypes.String, "ultimate_performance"),
			"create_if_missing": tftypes.NewValue(tftypes.Bool, true),
		}),
		State: ppState(t, nil),
	}
	allocPowerPlanPrivate(t, &req)
	if err := setPowerPlanSnapshot(ctx, req.Private.SetKey, &winclient.PowerPlanSnapshot{OwnedPlanGUID: ppPriorGUID620}); err != nil {
		t.Fatalf("seed prior owned snapshot: %v", err)
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsPowerPlanSchemaDefinition(context.Background())}}
	allocPowerPlanPrivate(t, resp)
	r.Update(ctx, req, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("the Apply error must still surface as a diagnostic")
	}
	joined := strings.Join(ppDiagSummaries(resp.Diagnostics), "\n")
	if !strings.Contains(joined, "duplicated_plan_guid="+ppDupGUID620) {
		t.Errorf("the new GUID must remain in the diagnostic for manual cleanup, got:\n%s", joined)
	}
	if len(fc.deleted) != 1 || fc.deleted[0] != ppDupGUID620 {
		t.Errorf("Go-side deleted = %v, want [%s] (new GUID attempted first; prior active plan untouched)", fc.deleted, ppDupGUID620)
	}
	snap, ok := getPowerPlanSnapshot(ctx, resp.Private.GetKey)
	if !ok || snap == nil {
		t.Fatalf("expected snapshot in private state after Apply error, got (%+v, %v)", snap, ok)
	}
	if snap.OwnedPlanGUID != ppPriorGUID620 {
		t.Errorf("OwnedPlanGUID = %q, want prior surviving %q (new GUID stays diagnostic-only)", snap.OwnedPlanGUID, ppPriorGUID620)
	}
}
