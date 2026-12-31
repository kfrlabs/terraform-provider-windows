// Package provider — unit tests for the windows_ntp resource.
//
// These tests exercise the schema, validators, model projection and CRUD
// handlers without SSH. A fakeNTPClient is injected into
// windowsNTPResource.ntp.
//
// Edge cases covered (issue #287):
//
//	Metadata              — returns "windows_ntp"
//	Schema                — type Required + OneOf, servers Optional+Computed
//	                        (address Required + no-space/comma validator,
//	                        flags default 0x9 + strict lower-case hex
//	                        validator, no plan modifier), poll 16-86400, phase corrections >= 0,
//	                        manage_service/resync defaults true,
//	                        restore_on_destroy default false, timeouts 5m
//	Flags case            — "0X9"/"0X1" rejected (strict lower-case), "0x1"/"0xf" accepted
//	Config matrix         — peers required for NTP/AllSync, forbidden for
//	                        NT5DS/NoSync; poll-without-0x1 warns
//	Create (happy)        — snapshot captured when restore_on_destroy,
//	                        Set input forwarded, computed mapped, ID anchored
//	Create (no restore)   — snapshot skipped
//	Create (set error)    — service_unavailable diagnostic
//	Create (resync warn)  — resync failure warns, never errors
//	Create (domain/GPO)   — warnings surface
//	Read (happy)          — refreshes all computed, never removed
//	Read (error)          — diagnostic
//	Update (happy)        — forwards delta, keeps snapshot intent
//	Delete (default)      — no remote change
//	Delete (restore)      — re-applies snapshot verbatim (AnnounceFlags,
//	                        no resync, manage_service honoured); missing
//	                        snapshot warns; restore failure errors
//	ImportState (happy)   — any ID accepted, snapshot captured
//	ImportState (empty)   — diagnostic error
//	Issue642              — reliable unconfigured (config null/unknown)
//	                        omits the AnnounceFlags write even when the
//	                        planned derived bool is false for a custom host
//	                        value (13); configured false/true forwards
//	                        Reliable; announce_flags projects the raw DWORD
//	                        and warns only outside 5/10; old-state (null
//	                        announce_flags) upgrade still omits
package provider

import (
	"context"
	"encoding/json"
	"fmt"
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

// ---------------------------------------------------------------------------
// fakeNTPClient
// ---------------------------------------------------------------------------

type fakeNTPClient struct {
	readOut   *winclient.NTPState
	readErr   error
	readCalls int

	setIn    winclient.NTPInput
	setCalls int
	setOut   *winclient.NTPState
	setErr   error
}

func (f *fakeNTPClient) Read(_ context.Context) (*winclient.NTPState, error) {
	f.readCalls++
	return f.readOut, f.readErr
}

func (f *fakeNTPClient) Set(_ context.Context, in winclient.NTPInput) (*winclient.NTPState, error) {
	f.setIn = in
	f.setCalls++
	return f.setOut, f.setErr
}

func okNTPState() *winclient.NTPState {
	return &winclient.NTPState{
		MachineID:                    "11111111-2222-3333-4444-555555555555",
		Type:                         "NTP",
		Servers:                      []winclient.NTPPeer{{Address: "0.fr.pool.ntp.org", Flags: "0x9"}},
		SpecialPollIntervalSeconds:   900,
		Reliable:                     false,
		AnnounceFlags:                10,
		NtpServerEnabled:             false,
		MaxPosPhaseCorrectionSeconds: 54000,
		MaxNegPhaseCorrectionSeconds: 54000,
		CurrentSource:                "0.fr.pool.ntp.org,0x9",
		PolicyOverride:               false,
		DomainJoined:                 false,
		VMICEnabled:                  false,
	}
}

// ---------------------------------------------------------------------------
// tftypes helpers for the windows_ntp schema
// ---------------------------------------------------------------------------

func ntpServerElemObjType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"address": tftypes.String,
		"flags":   tftypes.String,
	}}
}

func ntpServerListType() tftypes.List {
	return tftypes.List{ElementType: ntpServerElemObjType()}
}

func ntpServersTFTypesValue(peers ...[2]string) tftypes.Value {
	vals := make([]tftypes.Value, 0, len(peers))
	for _, p := range peers {
		vals = append(vals, tftypes.NewValue(ntpServerElemObjType(), map[string]tftypes.Value{
			"address": tftypes.NewValue(tftypes.String, p[0]),
			"flags":   tftypes.NewValue(tftypes.String, p[1]),
		}))
	}
	return tftypes.NewValue(ntpServerListType(), vals)
}

func ntpObjType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                               tftypes.String,
		"type":                             tftypes.String,
		"servers":                          ntpServerListType(),
		"special_poll_interval_seconds":    tftypes.Number,
		"reliable":                         tftypes.Bool,
		"announce_flags":                   tftypes.Number,
		"ntp_server_enabled":               tftypes.Bool,
		"max_pos_phase_correction_seconds": tftypes.Number,
		"max_neg_phase_correction_seconds": tftypes.Number,
		"manage_service":                   tftypes.Bool,
		"resync_on_apply":                  tftypes.Bool,
		"restore_on_destroy":               tftypes.Bool,
		"restore_snapshot_captured":        tftypes.Bool,
		"current_source":                   tftypes.String,
		"policy_override":                  tftypes.Bool,
		"domain_joined":                    tftypes.Bool,
		"timeouts": tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": tftypes.String,
			"read":   tftypes.String,
			"update": tftypes.String,
			"delete": tftypes.String,
		}},
	}}
}

func ntpNullTimeoutsTFTypesValue() tftypes.Value {
	return tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, nil)
}

func ntpObjBase() map[string]tftypes.Value {
	return map[string]tftypes.Value{
		"id":                               tftypes.NewValue(tftypes.String, nil),
		"type":                             tftypes.NewValue(tftypes.String, "NTP"),
		"servers":                          ntpServersTFTypesValue([2]string{"0.fr.pool.ntp.org", "0x9"}),
		"special_poll_interval_seconds":    tftypes.NewValue(tftypes.Number, nil),
		"reliable":                         tftypes.NewValue(tftypes.Bool, nil),
		"announce_flags":                   tftypes.NewValue(tftypes.Number, nil),
		"ntp_server_enabled":               tftypes.NewValue(tftypes.Bool, nil),
		"max_pos_phase_correction_seconds": tftypes.NewValue(tftypes.Number, nil),
		"max_neg_phase_correction_seconds": tftypes.NewValue(tftypes.Number, nil),
		"manage_service":                   tftypes.NewValue(tftypes.Bool, true),
		"resync_on_apply":                  tftypes.NewValue(tftypes.Bool, true),
		"restore_on_destroy":               tftypes.NewValue(tftypes.Bool, false),
		"restore_snapshot_captured":        tftypes.NewValue(tftypes.Bool, false),
		"current_source":                   tftypes.NewValue(tftypes.String, nil),
		"policy_override":                  tftypes.NewValue(tftypes.Bool, nil),
		"domain_joined":                    tftypes.NewValue(tftypes.Bool, nil),
		"timeouts":                         ntpNullTimeoutsTFTypesValue(),
	}
}

func ntpObj(overrides map[string]tftypes.Value) tftypes.Value {
	base := ntpObjBase()
	for k, v := range overrides {
		base[k] = v
	}
	return tftypes.NewValue(ntpObjType(), base)
}

func ntpState(t *testing.T, overrides map[string]tftypes.Value) tfsdk.State {
	t.Helper()
	s := windowsNTPSchemaDefinition(context.Background())
	return tfsdk.State{Raw: ntpObj(overrides), Schema: s}
}

func ntpPlan(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Plan {
	t.Helper()
	s := windowsNTPSchemaDefinition(context.Background())
	return tfsdk.Plan{Raw: ntpObj(overrides), Schema: s}
}

func ntpConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	s := windowsNTPSchemaDefinition(context.Background())
	return tfsdk.Config{Raw: ntpObj(overrides), Schema: s}
}

// ---------------------------------------------------------------------------
// Metadata / Schema
// ---------------------------------------------------------------------------

func TestWindowsNTPResource_Metadata(t *testing.T) {
	r := &windowsNTPResource{}
	req := resource.MetadataRequest{ProviderTypeName: "windows"}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), req, resp)
	if resp.TypeName != "windows_ntp" {
		t.Errorf("TypeName = %q, want windows_ntp", resp.TypeName)
	}
}

func TestWindowsNTPResource_Schema(t *testing.T) {
	s := windowsNTPSchemaDefinition(context.Background())
	for _, name := range []string{
		"id", "type", "servers", "special_poll_interval_seconds", "reliable",
		"ntp_server_enabled", "max_pos_phase_correction_seconds",
		"max_neg_phase_correction_seconds", "manage_service", "resync_on_apply",
		"restore_on_destroy", "current_source", "policy_override",
		"domain_joined", "timeouts",
	} {
		if _, ok := s.Attributes[name]; !ok {
			t.Errorf("schema missing attribute %q", name)
		}
	}
	typAttr, ok := s.Attributes["type"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", s.Attributes["type"])
	}
	if !typAttr.Required {
		t.Error("type must be Required")
	}
	if len(typAttr.Validators) == 0 {
		t.Error("type must carry the OneOf validator")
	}
	serversAttr, ok := s.Attributes["servers"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatalf("expected schema.ListNestedAttribute, got %T", s.Attributes["servers"])
	}
	if !serversAttr.Optional || !serversAttr.Computed {
		t.Error("servers must be Optional+Computed")
	}
	addrAttr, ok := serversAttr.NestedObject.Attributes["address"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute for address, got %T", serversAttr.NestedObject.Attributes["address"])
	}
	if !addrAttr.Required || len(addrAttr.Validators) == 0 {
		t.Error("servers[].address must be Required with validators")
	}
	flagsAttr, ok := serversAttr.NestedObject.Attributes["flags"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute for flags, got %T", serversAttr.NestedObject.Attributes["flags"])
	}
	if !flagsAttr.Optional || !flagsAttr.Computed {
		t.Error("servers[].flags must be Optional+Computed")
	}
	if len(flagsAttr.Validators) == 0 {
		t.Error("servers[].flags must carry the hex validator")
	}
	if len(flagsAttr.PlanModifiers) != 0 {
		t.Error("servers[].flags must not carry a plan modifier: the validator rejects anything it would rewrite")
	}
	for _, n := range []string{"manage_service", "resync_on_apply", "restore_on_destroy"} {
		a, ok := s.Attributes[n].(schema.BoolAttribute)
		if !ok {
			t.Fatalf("expected schema.BoolAttribute, got %T", s.Attributes[n])
		}
		if !a.Optional || !a.Computed {
			t.Errorf("%s must be Optional+Computed", n)
		}
	}
	idAttr, ok := s.Attributes["id"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", s.Attributes["id"])
	}
	if !idAttr.Computed || idAttr.Optional || idAttr.Required {
		t.Error("id must be computed only")
	}
}

// ---------------------------------------------------------------------------
// Validators
// ---------------------------------------------------------------------------

func TestNTPTypeValidator(t *testing.T) {
	s := windowsNTPSchemaDefinition(context.Background())
	typAttr, ok := s.Attributes["type"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", s.Attributes["type"])
	}
	for _, tc := range []struct {
		val     types.String
		wantErr bool
	}{
		{types.StringValue("NTP"), false},
		{types.StringValue("NT5DS"), false},
		{types.StringValue("AllSync"), false},
		{types.StringValue("NoSync"), false},
		{types.StringValue("ntp"), true},
		{types.StringValue("PDC"), true},
		{types.StringNull(), false},
		{types.StringUnknown(), false},
	} {
		resp := &validator.StringResponse{}
		for _, v := range typAttr.Validators {
			v.ValidateString(context.Background(), validator.StringRequest{
				Path: path.Root("type"), ConfigValue: tc.val,
			}, resp)
			if resp.Diagnostics.HasError() {
				break
			}
		}
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("type %v: wantErr=%v, got %v", tc.val, tc.wantErr, resp.Diagnostics)
		}
	}
}

func TestNTPServerElementValidators(t *testing.T) {
	s := windowsNTPSchemaDefinition(context.Background())
	serversAttr, ok := s.Attributes["servers"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatalf("expected schema.ListNestedAttribute, got %T", s.Attributes["servers"])
	}
	addrAttr, ok := serversAttr.NestedObject.Attributes["address"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", serversAttr.NestedObject.Attributes["address"])
	}
	for _, tc := range []struct {
		val     types.String
		wantErr bool
	}{
		{types.StringValue("0.fr.pool.ntp.org"), false},
		{types.StringValue("192.0.2.1"), false},
		{types.StringValue("has space.example"), true},
		{types.StringValue("a,b"), true},
		{types.StringNull(), false},
		{types.StringUnknown(), false},
	} {
		resp := &validator.StringResponse{}
		for _, v := range addrAttr.Validators {
			v.ValidateString(context.Background(), validator.StringRequest{
				Path: path.Root("address"), ConfigValue: tc.val,
			}, resp)
			if resp.Diagnostics.HasError() {
				break
			}
		}
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("address %v: wantErr=%v, got %v", tc.val, tc.wantErr, resp.Diagnostics)
		}
	}
	flagsAttr, ok := serversAttr.NestedObject.Attributes["flags"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", serversAttr.NestedObject.Attributes["flags"])
	}
	for _, tc := range []struct {
		val     types.String
		wantErr bool
	}{
		{types.StringValue("0x9"), false},
		{types.StringValue("0x1"), false},
		{types.StringValue("0xf"), false},
		{types.StringValue("0xa"), false},
		{types.StringValue("0X1"), true},
		{types.StringValue("0X9"), true},
		{types.StringValue("0Xf"), true},
		{types.StringValue("0xF"), true},
		{types.StringValue("0x0"), true},
		{types.StringValue("0x10"), true},
		{types.StringValue("9"), true},
		{types.StringNull(), false},
		{types.StringUnknown(), false},
	} {
		resp := &validator.StringResponse{}
		for _, v := range flagsAttr.Validators {
			v.ValidateString(context.Background(), validator.StringRequest{
				Path: path.Root("flags"), ConfigValue: tc.val,
			}, resp)
			if resp.Diagnostics.HasError() {
				break
			}
		}
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("flags %v: wantErr=%v, got %v", tc.val, tc.wantErr, resp.Diagnostics)
		}
	}
}

func TestNTPFlagsRejectUppercaseFailClosed(t *testing.T) {
	// Regression for F01: the flags validator is strict lower-case
	// (^0x[1-9a-f]$) and no plan modifier rewrites the value, so an
	// uppercase config such as "0X1" is rejected at validation time
	// instead of reaching the core as a plan/config mismatch
	// ("planned cty.StringVal(0x1) does not match config cty.StringVal(0X1)").
	s := windowsNTPSchemaDefinition(context.Background())
	serversAttr, ok := s.Attributes["servers"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatalf("expected schema.ListNestedAttribute, got %T", s.Attributes["servers"])
	}
	flagsAttr, ok := serversAttr.NestedObject.Attributes["flags"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", serversAttr.NestedObject.Attributes["flags"])
	}
	if len(flagsAttr.PlanModifiers) != 0 {
		t.Fatal("flags must not carry a plan modifier: nothing may rewrite the configured value")
	}
	for _, tc := range []struct {
		val     types.String
		wantErr bool
	}{
		{types.StringValue("0x1"), false},
		{types.StringValue("0xf"), false},
		{types.StringValue("0X1"), true},
		{types.StringValue("0X9"), true},
	} {
		resp := &validator.StringResponse{}
		for _, v := range flagsAttr.Validators {
			v.ValidateString(context.Background(), validator.StringRequest{
				Path: path.Root("flags"), ConfigValue: tc.val,
			}, resp)
			if resp.Diagnostics.HasError() {
				break
			}
		}
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("flags %v: wantErr=%v, got %v", tc.val, tc.wantErr, resp.Diagnostics)
		}
	}
}

// ---------------------------------------------------------------------------
// ConfigValidator matrix
// ---------------------------------------------------------------------------

func TestNTPConfigValidator_Matrix(t *testing.T) {
	v := windowsNTPConfigValidator{}
	nullServers := tftypes.NewValue(ntpServerListType(), nil)
	unknownServers := tftypes.NewValue(ntpServerListType(), tftypes.UnknownValue)
	for _, tc := range []struct {
		name      string
		typ       string
		servers   tftypes.Value
		wantErr   bool
		wantWarn  bool
		pollUnset bool
	}{
		{"ntp with peers", "NTP", ntpServersTFTypesValue([2]string{"h.example", "0x9"}), false, true, false},
		{"ntp without peers", "NTP", nullServers, true, false, true},
		{"allsync with peers", "AllSync", ntpServersTFTypesValue([2]string{"h.example", "0x1"}), false, false, false},
		{"nt5ds without peers", "NT5DS", nullServers, false, false, true},
		{"nt5ds with peers", "NT5DS", ntpServersTFTypesValue([2]string{"h.example", "0x9"}), true, false, true},
		{"nosync with peers", "NoSync", ntpServersTFTypesValue([2]string{"h.example", "0x9"}), true, false, true},
		{"unknown servers defers", "NTP", unknownServers, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			poll := tftypes.NewValue(tftypes.Number, 900)
			if tc.pollUnset {
				poll = tftypes.NewValue(tftypes.Number, nil)
			}
			cfg := ntpConfig(t, map[string]tftypes.Value{
				"type":                          tftypes.NewValue(tftypes.String, tc.typ),
				"servers":                       tc.servers,
				"special_poll_interval_seconds": poll,
				"manage_service":                tftypes.NewValue(tftypes.Bool, true),
				"resync_on_apply":               tftypes.NewValue(tftypes.Bool, true),
				"restore_on_destroy":            tftypes.NewValue(tftypes.Bool, false),
			})
			req := resource.ValidateConfigRequest{Config: cfg}
			resp := &resource.ValidateConfigResponse{}
			v.ValidateResource(context.Background(), req, resp)
			if resp.Diagnostics.HasError() != tc.wantErr {
				t.Errorf("wantErr=%v, got %v (%v)", tc.wantErr, resp.Diagnostics.HasError(), fpDiagSummaries(resp.Diagnostics))
			}
			if (resp.Diagnostics.WarningsCount() > 0) != tc.wantWarn {
				t.Errorf("wantWarn=%v, got %d warnings (%v)", tc.wantWarn, resp.Diagnostics.WarningsCount(), fpDiagSummaries(resp.Diagnostics))
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

func TestWindowsNTPResource_CreateHappy(t *testing.T) {
	live := okNTPState()
	fc := &fakeNTPClient{readOut: live, setOut: live}
	r := &windowsNTPResource{ntp: fc}

	req := resource.CreateRequest{Plan: ntpPlan(t, map[string]tftypes.Value{
		"restore_on_destroy":            tftypes.NewValue(tftypes.Bool, true),
		"special_poll_interval_seconds": tftypes.NewValue(tftypes.Number, 900),
		"reliable":                      tftypes.NewValue(tftypes.Bool, false),
	})}
	resp := &resource.CreateResponse{
		State: ntpState(t, nil),
	}
	allocPrivate(t, resp)

	r.Create(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Create diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.setIn.Type != "NTP" {
		t.Errorf("Set type = %q, want NTP", fc.setIn.Type)
	}
	if len(fc.setIn.Servers) != 1 || fc.setIn.Servers[0].Flags != "0x9" {
		t.Errorf("Set servers = %+v", fc.setIn.Servers)
	}
	if fc.setIn.SpecialPollIntervalSeconds == nil || *fc.setIn.SpecialPollIntervalSeconds != 900 {
		t.Errorf("Set poll = %+v", fc.setIn.SpecialPollIntervalSeconds)
	}
	if !fc.setIn.ManageService || !fc.setIn.ResyncOnApply {
		t.Errorf("manage_service/resync_on_apply must default true, got %+v", fc.setIn)
	}
	raw, diags := resp.Private.GetKey(context.Background(), ntpPrivateKey)
	if diags.HasError() {
		t.Fatalf("GetKey: %v", diags)
	}
	if len(raw) == 0 {
		t.Fatal("expected a snapshot in private state")
	}
	var m windowsNTPModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("State.Get: %v", resp.Diagnostics)
	}
	if m.ID.ValueString() != live.MachineID {
		t.Errorf("id = %q, want machine %q", m.ID.ValueString(), live.MachineID)
	}
	if m.CurrentSource.ValueString() != live.CurrentSource {
		t.Errorf("current_source = %q", m.CurrentSource.ValueString())
	}
	if m.ManageService.ValueBool() != true || m.ResyncOnApply.ValueBool() != true {
		t.Error("input-only intent must be preserved in state")
	}
}

func TestWindowsNTPResource_CreateNoRestoreSkipsSnapshot(t *testing.T) {
	live := okNTPState()
	fc := &fakeNTPClient{readOut: live, setOut: live}
	r := &windowsNTPResource{ntp: fc}

	resp := &resource.CreateResponse{
		State: ntpState(t, nil),
	}
	allocPrivate(t, resp)
	r.Create(context.Background(), resource.CreateRequest{Plan: ntpPlan(t, nil)}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Create diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if raw, _ := resp.Private.GetKey(context.Background(), ntpPrivateKey); len(raw) != 0 {
		t.Error("restore disabled: no snapshot expected in private state")
	}
}

func TestWindowsNTPResource_CreateSetError(t *testing.T) {
	fc := &fakeNTPClient{
		readOut: okNTPState(),
		setErr:  winclient.NewNTPError(winclient.NTPErrorServiceUnavailable, "no W32Time", nil, nil),
	}
	r := &windowsNTPResource{ntp: fc}

	resp := &resource.CreateResponse{
		State: ntpState(t, nil),
	}
	allocPrivate(t, resp)
	r.Create(context.Background(), resource.CreateRequest{Plan: ntpPlan(t, nil)}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when Set fails")
	}
	if !strings.Contains(strings.Join(fpDiagSummaries(resp.Diagnostics), " "), "service_unavailable") {
		t.Errorf("diagnostic must carry the kind, got %v", fpDiagSummaries(resp.Diagnostics))
	}
}

func TestWindowsNTPResource_CreateResyncFailureWarns(t *testing.T) {
	live := okNTPState()
	live.ResyncWarning = "w32tm /resync /rediscover exited 1: No time data was available"
	fc := &fakeNTPClient{readOut: okNTPState(), setOut: live}
	r := &windowsNTPResource{ntp: fc}

	resp := &resource.CreateResponse{
		State: ntpState(t, nil),
	}
	allocPrivate(t, resp)
	r.Create(context.Background(), resource.CreateRequest{Plan: ntpPlan(t, nil)}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("resync failure must warn, not error: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if resp.Diagnostics.WarningsCount() == 0 {
		t.Fatal("resync failure must emit a warning")
	}
}

func TestWindowsNTPResource_CreateWarningsTable(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*winclient.NTPState)
		want   string
	}{
		{"domain joined non-NT5DS", func(s *winclient.NTPState) { s.DomainJoined = true }, "Domain-joined"},
		{"policy override", func(s *winclient.NTPState) { s.PolicyOverride = true }, "Group Policy"},
		{"ntp server enabled", func(s *winclient.NTPState) { s.NtpServerEnabled = true }, "UDP/123"},
		{"hyper-v time sync", func(s *winclient.NTPState) { s.VMICEnabled = true }, "Hyper-V"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			live := okNTPState()
			tc.mutate(live)
			fc := &fakeNTPClient{readOut: okNTPState(), setOut: live}
			r := &windowsNTPResource{ntp: fc}
			resp := &resource.CreateResponse{State: ntpState(t, nil)}
			allocPrivate(t, resp)
			r.Create(context.Background(), resource.CreateRequest{Plan: ntpPlan(t, nil)}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Create diags: %v", fpDiagSummaries(resp.Diagnostics))
			}
			if resp.Diagnostics.WarningsCount() == 0 {
				t.Fatalf("expected a %q warning", tc.want)
			}
			if !strings.Contains(strings.Join(fpDiagSummaries(resp.Diagnostics), " "), tc.want) {
				t.Errorf("warning must mention %q, got %v", tc.want, fpDiagSummaries(resp.Diagnostics))
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

func TestWindowsNTPResource_ReadHappy(t *testing.T) {
	live := okNTPState()
	live.Type = "NT5DS"
	live.Servers = nil
	fc := &fakeNTPClient{readOut: live}
	r := &windowsNTPResource{ntp: fc}

	req := resource.ReadRequest{State: ntpState(t, nil)}
	resp := &resource.ReadResponse{
		State: ntpState(t, nil),
	}
	r.Read(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Read diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	var m windowsNTPModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("State.Get: %v", resp.Diagnostics)
	}
	if m.Type.ValueString() != "NT5DS" {
		t.Errorf("type = %q, want drifted live value NT5DS", m.Type.ValueString())
	}
	if !m.Servers.IsNull() && len(m.Servers.Elements()) != 0 {
		t.Errorf("empty host peer list must project to an empty list, got %v", m.Servers)
	}
}

func TestWindowsNTPResource_ReadError(t *testing.T) {
	fc := &fakeNTPClient{
		readErr: winclient.NewNTPError(winclient.NTPErrorUnknown, "boom", nil, nil),
	}
	r := &windowsNTPResource{ntp: fc}

	req := resource.ReadRequest{State: ntpState(t, nil)}
	resp := &resource.ReadResponse{
		State: ntpState(t, nil),
	}
	r.Read(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when Read fails")
	}
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

func TestWindowsNTPResource_UpdateHappy(t *testing.T) {
	live := okNTPState()
	live.SpecialPollIntervalSeconds = 3600
	fc := &fakeNTPClient{setOut: live}
	r := &windowsNTPResource{ntp: fc}

	req := resource.UpdateRequest{
		Plan: ntpPlan(t, map[string]tftypes.Value{
			"special_poll_interval_seconds": tftypes.NewValue(tftypes.Number, 3600),
		}),
		State: ntpState(t, nil),
	}
	resp := &resource.UpdateResponse{
		State: ntpState(t, nil),
	}
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Update diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.setIn.SpecialPollIntervalSeconds == nil || *fc.setIn.SpecialPollIntervalSeconds != 3600 {
		t.Errorf("Set poll = %+v, want 3600", fc.setIn.SpecialPollIntervalSeconds)
	}
	if resp.Private != nil {
		if raw, diags := resp.Private.GetKey(context.Background(), ntpPrivateKey); !diags.HasError() && len(raw) != 0 {
			t.Error("Update must not overwrite the restore snapshot")
		}
	}
	var m windowsNTPModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("State.Get: %v", resp.Diagnostics)
	}
	if m.SpecialPollIntervalSeconds.ValueInt64() != 3600 {
		t.Errorf("poll = %d", m.SpecialPollIntervalSeconds.ValueInt64())
	}
}

func TestWindowsNTPResource_UpdateError(t *testing.T) {
	fc := &fakeNTPClient{
		setErr: winclient.NewNTPError(winclient.NTPErrorAccessDenied, "denied", nil, nil),
	}
	r := &windowsNTPResource{ntp: fc}

	req := resource.UpdateRequest{Plan: ntpPlan(t, nil), State: ntpState(t, nil)}
	resp := &resource.UpdateResponse{
		State: ntpState(t, nil),
	}
	r.Update(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when Set fails")
	}
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

func TestWindowsNTPResource_UpdateCapturesSnapshotWhenRestoreEnabledWithoutOne(t *testing.T) {
	// restore_on_destroy flipped false -> true on Update: no snapshot was
	// captured at Create, so the live pre-update state must be captured
	// before Set (otherwise a later destroy would have nothing to restore).
	pre := okNTPState()
	pre.Type = "NT5DS"
	pre.Servers = nil
	pre.AnnounceFlags = 5
	fc := &fakeNTPClient{readOut: pre, setOut: okNTPState()}
	r := &windowsNTPResource{ntp: fc}

	req := resource.UpdateRequest{
		Plan: ntpPlan(t, map[string]tftypes.Value{
			"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
		}),
		State: ntpState(t, nil),
	}
	allocPrivate(t, &req)
	resp := &resource.UpdateResponse{State: ntpState(t, nil)}
	allocPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Update diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.readCalls != 1 {
		t.Errorf("snapshot capture must read the live pre-update state once, reads=%d", fc.readCalls)
	}
	if fc.setCalls != 1 {
		t.Fatalf("Set calls = %d, want 1", fc.setCalls)
	}
	snap, ok := getNTPSnapshot(context.Background(), resp.Private.GetKey)
	if !ok || snap == nil {
		t.Fatal("expected a captured snapshot in private state")
	}
	if snap.Type != "NT5DS" || snap.AnnounceFlags != 5 {
		t.Errorf("captured snapshot = %+v, want the pre-update live state (NT5DS/5)", snap)
	}
}

func TestWindowsNTPResource_UpdateNeverOverwritesExistingSnapshot(t *testing.T) {
	// A snapshot captured at Create must survive Update verbatim: Update
	// must not re-read/replace it with the pre-update state.
	existing := okNTPState()
	existing.Type = "NT5DS"
	existing.Servers = nil
	existing.AnnounceFlags = 5
	fc := &fakeNTPClient{readOut: okNTPState(), setOut: okNTPState()}
	r := &windowsNTPResource{ntp: fc}

	req := resource.UpdateRequest{
		Plan: ntpPlan(t, map[string]tftypes.Value{
			"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
		}),
		State: ntpState(t, nil),
	}
	allocPrivate(t, &req)
	snapRaw, _ := json.Marshal(existing)
	if diags := req.Private.SetKey(context.Background(), ntpPrivateKey, snapRaw); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
	resp := &resource.UpdateResponse{State: ntpState(t, nil)}
	allocPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Update diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.readCalls != 0 {
		t.Errorf("existing snapshot must not trigger a pre-update read, reads=%d", fc.readCalls)
	}
	if fc.setCalls != 1 {
		t.Errorf("Set calls = %d, want 1", fc.setCalls)
	}
	snap, ok := getNTPSnapshot(context.Background(), resp.Private.GetKey)
	if !ok || snap == nil {
		t.Fatal("expected the existing snapshot carried forward")
	}
	if snap.Type != "NT5DS" || snap.AnnounceFlags != 5 {
		t.Errorf("snapshot after Update = %+v, want the original Create-time snapshot verbatim", snap)
	}
}

func TestWindowsNTPResource_UpdateSnapshotCaptureFailureAbortsBeforeSet(t *testing.T) {
	fc := &fakeNTPClient{
		readErr: winclient.NewNTPError(winclient.NTPErrorAccessDenied, "denied", nil, nil),
		setOut:  okNTPState(),
	}
	r := &windowsNTPResource{ntp: fc}

	req := resource.UpdateRequest{
		Plan: ntpPlan(t, map[string]tftypes.Value{
			"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
		}),
		State: ntpState(t, nil),
	}
	allocPrivate(t, &req)
	resp := &resource.UpdateResponse{State: ntpState(t, nil)}
	allocPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("snapshot capture read failure must error")
	}
	if fc.setCalls != 0 {
		t.Error("host must not be changed when the restore snapshot cannot be captured")
	}
}

func TestWindowsNTPResource_UpdateRestoreDisabledDropsSnapshot(t *testing.T) {
	// restore_on_destroy flipped true -> false: the snapshot captured
	// earlier is not carried forward and no pre-update read happens, so
	// a later destroy is a plain state removal.
	fc := &fakeNTPClient{readOut: okNTPState(), setOut: okNTPState()}
	r := &windowsNTPResource{ntp: fc}

	req := resource.UpdateRequest{
		Plan:  ntpPlan(t, nil), // restore_on_destroy defaults to false
		State: ntpState(t, nil),
	}
	allocPrivate(t, &req)
	snapRaw, _ := json.Marshal(okNTPState())
	if diags := req.Private.SetKey(context.Background(), ntpPrivateKey, snapRaw); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
	resp := &resource.UpdateResponse{State: ntpState(t, nil)}
	allocPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Update diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.readCalls != 0 || fc.setCalls != 1 {
		t.Errorf("restore disabled: reads=%d sets=%d, want 0/1", fc.readCalls, fc.setCalls)
	}
	if raw, _ := resp.Private.GetKey(context.Background(), ntpPrivateKey); len(raw) != 0 {
		t.Error("restore_on_destroy=false must drop the snapshot from private state")
	}
}

func TestWindowsNTPResource_DeleteDefaultIsNoop(t *testing.T) {
	fc := &fakeNTPClient{setOut: okNTPState()}
	r := &windowsNTPResource{ntp: fc}

	req := resource.DeleteRequest{State: ntpState(t, nil)}
	resp := &resource.DeleteResponse{
		State: ntpState(t, nil),
	}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.setCalls != 0 {
		t.Error("default destroy must make no remote change")
	}
}

func TestWindowsNTPResource_DeleteRestore(t *testing.T) {
	prior := okNTPState()
	prior.Type = "NT5DS"
	prior.Servers = nil
	prior.AnnounceFlags = 5
	prior.Reliable = true
	restored := okNTPState()
	restored.Type = "NT5DS"
	fc := &fakeNTPClient{setOut: restored}
	r := &windowsNTPResource{ntp: fc}

	req := resource.DeleteRequest{State: ntpState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
		"manage_service":     tftypes.NewValue(tftypes.Bool, false),
	})}
	allocPrivate(t, &req)
	if diags := req.Private.SetKey(context.Background(), ntpPrivateKey, mustMarshalNTP(t, prior)); diags.HasError() {
		t.Fatalf("SetKey: %v", diags)
	}
	resp := &resource.DeleteResponse{
		State: ntpState(t, nil),
	}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.setCalls != 1 {
		t.Fatalf("restore destroy must re-apply the snapshot, got %d Set calls", fc.setCalls)
	}
	if fc.setIn.Type != "NT5DS" {
		t.Errorf("restore type = %q, want snapshot NT5DS", fc.setIn.Type)
	}
	if fc.setIn.AnnounceFlags == nil || *fc.setIn.AnnounceFlags != 5 {
		t.Errorf("restore must carry the verbatim AnnounceFlags, got %+v", fc.setIn.AnnounceFlags)
	}
	if fc.setIn.ResyncOnApply {
		t.Error("delete-time restore must not resync")
	}
	if fc.setIn.ManageService {
		t.Error("restore must honour manage_service=false and leave the service untouched")
	}
	if len(fc.setIn.Servers) != 0 {
		t.Errorf("empty snapshot peer list must stay unmanaged, got %+v", fc.setIn.Servers)
	}
}

func TestWindowsNTPResource_DeleteRestoreMissingSnapshotWarns(t *testing.T) {
	fc := &fakeNTPClient{setOut: okNTPState()}
	r := &windowsNTPResource{ntp: fc}

	req := resource.DeleteRequest{State: ntpState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})}
	resp := &resource.DeleteResponse{
		State: ntpState(t, nil),
	}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("missing snapshot must warn, not error: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if resp.Diagnostics.WarningsCount() == 0 {
		t.Fatal("missing snapshot must warn")
	}
	if fc.setCalls != 0 {
		t.Error("missing snapshot: host must be left untouched")
	}
}

func TestWindowsNTPResource_DeleteRestoreFailureErrors(t *testing.T) {
	prior := okNTPState()
	fc := &fakeNTPClient{
		setErr: winclient.NewNTPError(winclient.NTPErrorAccessDenied, "denied", nil, nil),
	}
	r := &windowsNTPResource{ntp: fc}

	req := resource.DeleteRequest{State: ntpState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})}
	allocPrivate(t, &req)
	if diags := req.Private.SetKey(context.Background(), ntpPrivateKey, mustMarshalNTP(t, prior)); diags.HasError() {
		t.Fatalf("SetKey: %v", diags)
	}
	resp := &resource.DeleteResponse{
		State: ntpState(t, nil),
	}
	r.Delete(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("restore failure must surface an error diagnostic")
	}
}

func mustMarshalNTP(t *testing.T, st *winclient.NTPState) []byte {
	t.Helper()
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	return raw
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

func TestWindowsNTPResource_ImportState(t *testing.T) {
	live := okNTPState()
	fc := &fakeNTPClient{readOut: live}
	r := &windowsNTPResource{ntp: fc}

	req := resource.ImportStateRequest{ID: "current"}
	resp := &resource.ImportStateResponse{
		State: ntpState(t, nil),
	}
	allocPrivate(t, resp)
	r.ImportState(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Import diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	var m windowsNTPModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &m)...)
	if resp.Diagnostics.HasError() {
		t.Fatalf("State.Get: %v", resp.Diagnostics)
	}
	if m.ID.ValueString() != live.MachineID {
		t.Errorf("id = %q, want live machine %q", m.ID.ValueString(), live.MachineID)
	}
	if m.Type.ValueString() != live.Type {
		t.Errorf("type = %q", m.Type.ValueString())
	}
	if m.RestoreOnDestroy.ValueBool() {
		t.Error("imported restore_on_destroy must start false")
	}
	if !m.ManageService.ValueBool() || !m.ResyncOnApply.ValueBool() {
		t.Error("imported manage_service/resync_on_apply must default true")
	}
	raw, diags := resp.Private.GetKey(context.Background(), ntpPrivateKey)
	if diags.HasError() {
		t.Fatalf("GetKey: %v", diags)
	}
	if len(raw) == 0 {
		t.Fatal("import must capture the snapshot for a later restore")
	}
}

func TestWindowsNTPResource_ImportStateEmptyID(t *testing.T) {
	r := &windowsNTPResource{ntp: &fakeNTPClient{}}

	req := resource.ImportStateRequest{ID: "  "}
	resp := &resource.ImportStateResponse{
		State: ntpState(t, nil),
	}
	allocPrivate(t, resp)
	r.ImportState(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("empty import ID must error")
	}
}

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

func TestNTPStateToModel_EmptyPeersAndIDFallback(t *testing.T) {
	live := okNTPState()
	live.Servers = nil
	live.MachineID = ""
	prior := windowsNTPModel{
		ID:               types.StringValue("anchored-id"),
		ManageService:    types.BoolNull(),
		ResyncOnApply:    types.BoolUnknown(),
		RestoreOnDestroy: types.BoolNull(),
		Timeouts:         ntpNullTimeouts(),
	}
	m, diags := ntpStateToModel(live, prior)
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if m.ID.ValueString() != "anchored-id" {
		t.Errorf("missing MachineGuid must keep the anchored ID, got %q", m.ID.ValueString())
	}
	if len(m.Servers.Elements()) != 0 {
		t.Errorf("nil peers must project to an empty list, got %v", m.Servers)
	}
	if !m.ManageService.ValueBool() || !m.ResyncOnApply.ValueBool() || m.RestoreOnDestroy.ValueBool() {
		t.Error("null/unknown intent must fall back to the schema defaults")
	}
}

func TestNTPStateToModel_EmptyMachineIDNoPriorErrors(t *testing.T) {
	live := okNTPState()
	live.MachineID = ""
	_, diags := ntpStateToModel(live, windowsNTPModel{Timeouts: ntpNullTimeouts()})
	if !diags.HasError() {
		t.Fatal("expected error diagnostic when MachineGuid is missing with no prior ID")
	}
}

func TestNTPModelToInput_NullAndUnknownSkip(t *testing.T) {
	m := windowsNTPModel{
		Type:                         types.StringValue("NT5DS"),
		Servers:                      types.ListNull(ntpServerElementObjectType()),
		SpecialPollIntervalSeconds:   types.Int64Unknown(),
		Reliable:                     types.BoolNull(),
		NtpServerEnabled:             types.BoolNull(),
		MaxPosPhaseCorrectionSeconds: types.Int64Null(),
		MaxNegPhaseCorrectionSeconds: types.Int64Null(),
		ManageService:                types.BoolValue(false),
		ResyncOnApply:                types.BoolValue(false),
	}
	in, diags := ntpModelToInput(context.Background(), m, types.BoolNull())
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if in.Servers != nil || in.SpecialPollIntervalSeconds != nil || in.Reliable != nil ||
		in.NtpServerEnabled != nil || in.MaxPosPhaseCorrectionSeconds != nil || in.MaxNegPhaseCorrectionSeconds != nil {
		t.Errorf("null/unknown attributes must stay unmanaged, got %+v", in)
	}
	if in.ManageService || in.ResyncOnApply {
		t.Errorf("manage/resync flags must pass through, got %+v", in)
	}
}

func TestNTPSnapshotToInput_Verbatim(t *testing.T) {
	snap := okNTPState()
	snap.AnnounceFlags = 11
	snap.Reliable = false
	in, diags := ntpSnapshotToInput(snap, true)
	if diags.HasError() {
		t.Fatalf("snapshot diags: %v", diags)
	}
	if in.AnnounceFlags == nil || *in.AnnounceFlags != 11 {
		t.Errorf("restore must carry the verbatim AnnounceFlags, got %+v", in.AnnounceFlags)
	}
	if in.ResyncOnApply {
		t.Error("restore must not resync")
	}
	if !in.ManageService {
		t.Error("restore must honour manage_service=true")
	}
	if in.SpecialPollIntervalSeconds == nil || *in.SpecialPollIntervalSeconds != 900 {
		t.Errorf("restore must carry the snapshot poll interval, got %+v", in.SpecialPollIntervalSeconds)
	}
}

// ---------------------------------------------------------------------------
// Restore snapshot (#658)
// ---------------------------------------------------------------------------

func TestWindowsNTPRestoreSnapshot658(t *testing.T) {
	ctx := context.Background()
	trueVal := map[string]tftypes.Value{"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true)}
	diagJoined := func(d diag.Diagnostics) string {
		var sb strings.Builder
		for _, x := range d {
			sb.WriteString(x.Summary() + ": " + x.Detail() + "\n")
		}
		return sb.String()
	}
	snapRaw, _ := json.Marshal(okNTPState())

	runModifyPlan := func(t *testing.T, planOver, stateOver map[string]tftypes.Value, seed []byte) (windowsNTPModel, diag.Diagnostics) {
		t.Helper()
		r := &windowsNTPResource{}
		plan := ntpPlan(t, planOver)
		req := resource.ModifyPlanRequest{
			Config: ntpConfig(t, planOver),
			Plan:   plan,
			State:  ntpState(t, stateOver),
		}
		allocPrivate(t, &req)
		if seed != nil {
			if diags := req.Private.SetKey(ctx, ntpPrivateKey, seed); diags.HasError() {
				t.Fatalf("seed snapshot: %v", diags)
			}
		}
		resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: plan.Schema, Raw: plan.Raw.Copy()}}
		r.ModifyPlan(ctx, req, resp)
		var m windowsNTPModel
		if d := resp.Plan.Get(ctx, &m); d.HasError() {
			t.Fatalf("plan Get: %v", d)
		}
		return m, resp.Diagnostics
	}

	t.Run("ModifyPlan matrix", func(t *testing.T) {
		m, diags := runModifyPlan(t, trueVal, trueVal, nil)
		if !m.RestoreSnapshotCaptured.IsUnknown() || !strings.Contains(diagJoined(diags), "Destroy will not restore") {
			t.Errorf("true+absent: captured=%v diags=%q", m.RestoreSnapshotCaptured, diagJoined(diags))
		}
		m, diags = runModifyPlan(t, trueVal, trueVal, snapRaw)
		if !m.RestoreSnapshotCaptured.ValueBool() || strings.Contains(diagJoined(diags), "Destroy will not restore") {
			t.Errorf("true+present: captured=%v diags=%q", m.RestoreSnapshotCaptured.ValueBool(), diagJoined(diags))
		}
		m, diags = runModifyPlan(t, nil, nil, nil)
		if m.RestoreSnapshotCaptured.IsUnknown() || m.RestoreSnapshotCaptured.ValueBool() || len(diags) != 0 {
			t.Errorf("false: captured=%v diags=%v", m.RestoreSnapshotCaptured, diags)
		}
		r := &windowsNTPResource{}
		s := windowsNTPSchemaDefinition(ctx)
		fullPlan := ntpPlan(t, trueVal)
		nullState := tfsdk.State{Schema: s, Raw: tftypes.NewValue(ntpObjType(), nil)}
		resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: fullPlan.Raw.Copy()}}
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{Config: ntpConfig(t, trueVal), Plan: fullPlan, State: nullState}, resp)
		if resp.Diagnostics.HasError() || !resp.Plan.Raw.Equal(fullPlan.Raw) {
			t.Error("null-state ModifyPlan must be a no-op")
		}
	})
	t.Run("Read missing/present/legacy", func(t *testing.T) {
		fc := &fakeNTPClient{readOut: okNTPState()}
		r := &windowsNTPResource{ntp: fc}
		req := resource.ReadRequest{State: ntpState(t, trueVal)}
		allocPrivate(t, &req)
		resp := &resource.ReadResponse{State: ntpState(t, nil)}
		r.Read(ctx, req, resp)
		var m windowsNTPModel
		resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
		if m.RestoreSnapshotCaptured.ValueBool() || !strings.Contains(diagJoined(resp.Diagnostics), "Destroy will not restore") {
			t.Errorf("absent: captured=%v diags=%q", m.RestoreSnapshotCaptured.ValueBool(), diagJoined(resp.Diagnostics))
		}
		legacyOver := map[string]tftypes.Value{
			"restore_on_destroy":        tftypes.NewValue(tftypes.Bool, true),
			"restore_snapshot_captured": tftypes.NewValue(tftypes.Bool, nil),
		}
		fc2 := &fakeNTPClient{readOut: okNTPState()}
		r2 := &windowsNTPResource{ntp: fc2}
		req2 := resource.ReadRequest{State: ntpState(t, legacyOver)}
		allocPrivate(t, &req2)
		_ = req2.Private.SetKey(ctx, ntpPrivateKey, snapRaw)
		resp2 := &resource.ReadResponse{State: ntpState(t, nil)}
		r2.Read(ctx, req2, resp2)
		var m2 windowsNTPModel
		resp2.Diagnostics.Append(resp2.State.Get(ctx, &m2)...)
		if !m2.RestoreSnapshotCaptured.ValueBool() || strings.Contains(diagJoined(resp2.Diagnostics), "Destroy will not restore") {
			t.Errorf("present/legacy: captured=%v diags=%q", m2.RestoreSnapshotCaptured.ValueBool(), diagJoined(resp2.Diagnostics))
		}
	})
	t.Run("Update re-baseline/late-enable/capture-failure", func(t *testing.T) {
		fc := &fakeNTPClient{readOut: okNTPState(), setOut: okNTPState()}
		r := &windowsNTPResource{ntp: fc}
		req := resource.UpdateRequest{Plan: ntpPlan(t, trueVal), State: ntpState(t, trueVal)}
		allocPrivate(t, &req)
		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsNTPSchemaDefinition(ctx)}}
		allocPrivate(t, resp)
		r.Update(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("re-baseline diags: %s", diagJoined(resp.Diagnostics))
		}
		var m windowsNTPModel
		resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
		if !m.RestoreSnapshotCaptured.ValueBool() || !strings.Contains(diagJoined(resp.Diagnostics), "pre-Terraform values were never captured") {
			t.Errorf("re-baseline: captured=%v diags=%q", m.RestoreSnapshotCaptured.ValueBool(), diagJoined(resp.Diagnostics))
		}
		if meta := getRestoreSnapshotMeta(ctx, resp.Private.GetKey); meta.Origin != restoreOriginRebaseline {
			t.Errorf("meta=%q want rebaseline", meta.Origin)
		}
		fc2 := &fakeNTPClient{readOut: okNTPState(), setOut: okNTPState()}
		r2 := &windowsNTPResource{ntp: fc2}
		req2 := resource.UpdateRequest{Plan: ntpPlan(t, trueVal), State: ntpState(t, nil)}
		allocPrivate(t, &req2)
		resp2 := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsNTPSchemaDefinition(ctx)}}
		allocPrivate(t, resp2)
		r2.Update(ctx, req2, resp2)
		if strings.Contains(diagJoined(resp2.Diagnostics), "re-baselined") || getRestoreSnapshotMeta(ctx, resp2.Private.GetKey).Origin != restoreOriginLateEnable {
			t.Errorf("late-enable: diags=%q meta=%q, want no re-baseline warning + late_enable", diagJoined(resp2.Diagnostics), getRestoreSnapshotMeta(ctx, resp2.Private.GetKey).Origin)
		}
		fc3 := &fakeNTPClient{readErr: winclient.NewNTPError(winclient.NTPErrorUnknown, "boom", nil, nil), setOut: okNTPState()}
		r3 := &windowsNTPResource{ntp: fc3}
		req3 := resource.UpdateRequest{Plan: ntpPlan(t, trueVal), State: ntpState(t, trueVal)}
		allocPrivate(t, &req3)
		resp3 := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsNTPSchemaDefinition(ctx)}}
		allocPrivate(t, resp3)
		r3.Update(ctx, req3, resp3)
		if !resp3.Diagnostics.HasError() || fc3.setCalls != 0 {
			t.Errorf("capture failure: hasError=%v setCalls=%d, want error + 0", resp3.Diagnostics.HasError(), fc3.setCalls)
		}
	})
	t.Run("Create captured follows flag with meta create", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			plan map[string]tftypes.Value
			want bool
		}{{"false", nil, false}, {"true", trueVal, true}} {
			fc := &fakeNTPClient{readOut: okNTPState(), setOut: okNTPState()}
			r := &windowsNTPResource{ntp: fc}
			resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsNTPSchemaDefinition(ctx)}}
			allocPrivate(t, resp)
			r.Create(ctx, resource.CreateRequest{Plan: ntpPlan(t, tc.plan)}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("%s Create diags: %s", tc.name, diagJoined(resp.Diagnostics))
			}
			var m windowsNTPModel
			resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
			if m.RestoreSnapshotCaptured.ValueBool() != tc.want || (tc.want && getRestoreSnapshotMeta(ctx, resp.Private.GetKey).Origin != restoreOriginCreate) {
				t.Errorf("%s captured=%v want %v meta=%q", tc.name, m.RestoreSnapshotCaptured.ValueBool(), tc.want, getRestoreSnapshotMeta(ctx, resp.Private.GetKey).Origin)
			}
		}
	})
	t.Run("Import captured false + meta import", func(t *testing.T) {
		fc := &fakeNTPClient{readOut: okNTPState()}
		r := &windowsNTPResource{ntp: fc}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: windowsNTPSchemaDefinition(ctx)}}
		allocPrivate(t, resp)
		r.ImportState(ctx, resource.ImportStateRequest{ID: "current"}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Import diags: %s", diagJoined(resp.Diagnostics))
		}
		var m windowsNTPModel
		resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
		if m.RestoreSnapshotCaptured.ValueBool() || getRestoreSnapshotMeta(ctx, resp.Private.GetKey).Origin != restoreOriginImport {
			t.Errorf("import captured=%v meta=%q", m.RestoreSnapshotCaptured.ValueBool(), getRestoreSnapshotMeta(ctx, resp.Private.GetKey).Origin)
		}
	})
	t.Run("Delete origin rebaseline and legacy", func(t *testing.T) {
		metaRaw, _ := encodeRestoreSnapshotMeta(restoreSnapshotMeta{Origin: restoreOriginRebaseline, CapturedAt: "2026-12-27T01:02:03Z"})
		fc := &fakeNTPClient{setOut: okNTPState()}
		r := &windowsNTPResource{ntp: fc}
		req := resource.DeleteRequest{State: ntpState(t, trueVal)}
		allocPrivate(t, &req)
		_ = req.Private.SetKey(ctx, ntpPrivateKey, snapRaw)
		_ = req.Private.SetKey(ctx, restoreSnapshotMetaPrivateKey, metaRaw)
		resp := &resource.DeleteResponse{}
		r.Delete(ctx, req, resp)
		if !strings.Contains(diagJoined(resp.Diagnostics), "re-baselined at 2026-12-27T01:02:03Z") {
			t.Errorf("Delete origin missing: %q", diagJoined(resp.Diagnostics))
		}
		fc2 := &fakeNTPClient{setOut: okNTPState()}
		r2 := &windowsNTPResource{ntp: fc2}
		req2 := resource.DeleteRequest{State: ntpState(t, trueVal)}
		allocPrivate(t, &req2)
		_ = req2.Private.SetKey(ctx, ntpPrivateKey, snapRaw)
		resp2 := &resource.DeleteResponse{}
		r2.Delete(ctx, req2, resp2)
		if fc2.setCalls != 1 || strings.Contains(diagJoined(resp2.Diagnostics), "Restoring values") {
			t.Errorf("legacy Delete: setCalls=%d diags=%q", fc2.setCalls, diagJoined(resp2.Diagnostics))
		}
	})
}

// ---------------------------------------------------------------------------
// Issue #642: custom AnnounceFlags must not collapse to 5/10
// ---------------------------------------------------------------------------
//
// A host carrying a custom AnnounceFlags DWORD (13, 1, 0, ...) observes as
// reliable=false (AnnounceFlags==5 is the only true case). Because
// `reliable` is Optional+Computed, that derived false lands in the plan
// even when the user never configured `reliable`. The fix resolves
// configured-ness from the *config* (ntpConfiguredReliable): null or
// unknown config must omit the AnnounceFlags write entirely (both
// NTPInput.Reliable and NTPInput.AnnounceFlags nil), while a configured
// false/true forwards Reliable=&false/&true. The winclient-side mapping
// Reliable=false->10 / true->5 and its inverse are already pinned by
// TestNTPAnnounceFlagsMapping (internal/winclient) and are deliberately
// not duplicated here; these tests assert the provider-layer input at
// the seam the criteria name. Host behaviour (13 actually surviving an
// unrelated update on a real Windows host) is tier B and needs the lab
// acceptance scenario — see test_report.yaml proof_gaps (C2).

func issue642LiveState(flags int64) *winclient.NTPState {
	s := okNTPState()
	s.AnnounceFlags = flags
	s.Reliable = winclient.NTPReliableFromAnnounceFlags(flags)
	return s
}

func issue642BoolPtr(b bool) *bool { return &b }

// issue642AnnounceWarnings returns only the custom-AnnounceFlags warnings
// (severity warning, attribute path announce_flags), ignoring any other
// diagnostics a fixture may legitimately produce.
func issue642AnnounceWarnings(diags diag.Diagnostics) []diag.Diagnostic {
	var out []diag.Diagnostic
	for _, d := range diags {
		if d.Severity() != diag.SeverityWarning {
			continue
		}
		if dp, ok := d.(diag.DiagnosticWithPath); ok && dp.Path().Equal(path.Root("announce_flags")) {
			out = append(out, d)
		}
	}
	return out
}

func issue642AssertAnnounceWarning(t *testing.T, diags diag.Diagnostics, flags int64, want bool) {
	t.Helper()
	warns := issue642AnnounceWarnings(diags)
	if !want {
		if len(warns) != 0 {
			t.Errorf("AnnounceFlags %d must not warn, got %q: %q", flags, warns[0].Summary(), warns[0].Detail())
		}
		return
	}
	if len(warns) != 1 {
		t.Fatalf("AnnounceFlags %d must emit exactly one announce_flags warning, got %d (%v)", flags, len(warns), fpDiagSummaries(diags))
	}
	if warns[0].Summary() != "Custom W32Time AnnounceFlags observed" {
		t.Errorf("warning summary = %q, want %q", warns[0].Summary(), "Custom W32Time AnnounceFlags observed")
	}
	if wantDetail := fmt.Sprintf("AnnounceFlags is %d", flags); !strings.Contains(warns[0].Detail(), wantDetail) {
		t.Errorf("warning detail %q must mention %q", warns[0].Detail(), wantDetail)
	}
	if !strings.Contains(warns[0].Detail(), "neither 5 (reliable) nor 10 (not reliable)") {
		t.Errorf("warning detail %q must explain the 5/10 mapping", warns[0].Detail())
	}
}

func issue642AssertInputOmitted(t *testing.T, in winclient.NTPInput) {
	t.Helper()
	if in.Reliable != nil {
		t.Errorf("captured Reliable = %v, want nil (omit AnnounceFlags write, never a false that collapses custom flags to 10)", *in.Reliable)
	}
	if in.AnnounceFlags != nil {
		t.Errorf("captured AnnounceFlags = %d, want nil (omit AnnounceFlags write)", *in.AnnounceFlags)
	}
}

func issue642AssertInputReliable(t *testing.T, in winclient.NTPInput, want bool) {
	t.Helper()
	if in.Reliable == nil {
		t.Fatalf("captured Reliable = nil, want &%v (configured reliable must be forwarded)", want)
	}
	if *in.Reliable != want {
		t.Errorf("captured Reliable = %v, want %v", *in.Reliable, want)
	}
	if in.AnnounceFlags != nil {
		t.Errorf("captured AnnounceFlags = %d, want nil (builder never writes the verbatim DWORD; only delete-restore does)", *in.AnnounceFlags)
	}
}

func issue642ModelFromState(t *testing.T, s tfsdk.State) windowsNTPModel {
	t.Helper()
	var m windowsNTPModel
	var diags diag.Diagnostics
	diags.Append(s.Get(context.Background(), &m)...)
	if diags.HasError() {
		t.Fatalf("State.Get: %v", fpDiagSummaries(diags))
	}
	return m
}

func TestWindowsNTPResource_Issue642_ReliableConfig_CreateAndUpdate(t *testing.T) {
	ctx := context.Background()
	nullBool := tftypes.NewValue(tftypes.Bool, nil)
	unknownBool := tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue)
	falseBool := tftypes.NewValue(tftypes.Bool, false)
	trueBool := tftypes.NewValue(tftypes.Bool, true)

	// planReliable=false with a custom host 13 is the #642 trap: it is the
	// derived bool (13==5 is false), not a user choice. liveFlags is the
	// host state the fake Set returns (the post-apply readback).
	for _, tc := range []struct {
		name           string
		update         bool
		configReliable tftypes.Value
		planReliable   tftypes.Value
		liveFlags      int64
		wantReliable   *bool // nil means omit
		wantCustomWarn bool
	}{
		{"create config null with custom 13 omits despite derived false plan", false, nullBool, falseBool, 13, nil, true},
		{"create config false forwards reliable=false", false, falseBool, falseBool, 10, issue642BoolPtr(false), false},
		{"create config true forwards reliable=true", false, trueBool, trueBool, 5, issue642BoolPtr(true), false},
		{"create config unknown omits despite derived false plan", false, unknownBool, falseBool, 13, nil, true},
		{"update config null with custom 13 omits despite derived false plan", true, nullBool, falseBool, 13, nil, true},
		{"update config false forwards reliable=false", true, falseBool, falseBool, 10, issue642BoolPtr(false), false},
		{"update config true forwards reliable=true", true, trueBool, trueBool, 5, issue642BoolPtr(true), false},
		{"update config unknown omits despite derived false plan", true, unknownBool, falseBool, 13, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := &fakeNTPClient{readOut: issue642LiveState(13), setOut: issue642LiveState(tc.liveFlags)}
			r := &windowsNTPResource{ntp: fc}
			planOver := map[string]tftypes.Value{"reliable": tc.planReliable}
			configOver := map[string]tftypes.Value{"reliable": tc.configReliable}

			check := func(diags diag.Diagnostics, state tfsdk.State) {
				t.Helper()
				if diags.HasError() {
					t.Fatalf("handler diags: %v", fpDiagSummaries(diags))
				}
				if fc.setCalls != 1 {
					t.Fatalf("Set calls = %d, want 1", fc.setCalls)
				}
				if tc.wantReliable == nil {
					issue642AssertInputOmitted(t, fc.setIn)
				} else {
					issue642AssertInputReliable(t, fc.setIn, *tc.wantReliable)
				}
				m := issue642ModelFromState(t, state)
				if m.AnnounceFlags.ValueInt64() != tc.liveFlags {
					t.Errorf("state announce_flags = %d, want raw readback %d", m.AnnounceFlags.ValueInt64(), tc.liveFlags)
				}
				if wantReliable := tc.liveFlags == winclient.NTPAnnounceFlagsReliable; m.Reliable.ValueBool() != wantReliable {
					t.Errorf("state reliable = %v, want %v (derived as AnnounceFlags==5)", m.Reliable.ValueBool(), wantReliable)
				}
				issue642AssertAnnounceWarning(t, diags, tc.liveFlags, tc.wantCustomWarn)
			}

			if tc.update {
				priorOver := map[string]tftypes.Value{
					"id":             tftypes.NewValue(tftypes.String, "11111111-2222-3333-4444-555555555555"),
					"reliable":       falseBool,
					"announce_flags": tftypes.NewValue(tftypes.Number, 13),
				}
				req := resource.UpdateRequest{
					Plan:   ntpPlan(t, planOver),
					State:  ntpState(t, priorOver),
					Config: ntpConfig(t, configOver),
				}
				resp := &resource.UpdateResponse{State: ntpState(t, nil)}
				allocPrivate(t, resp)
				r.Update(ctx, req, resp)
				check(resp.Diagnostics, resp.State)
				return
			}

			req := resource.CreateRequest{
				Plan:   ntpPlan(t, planOver),
				Config: ntpConfig(t, configOver),
			}
			resp := &resource.CreateResponse{State: ntpState(t, nil)}
			allocPrivate(t, resp)
			r.Create(ctx, req, resp)
			check(resp.Diagnostics, resp.State)
		})
	}
}

func TestWindowsNTPResource_Issue642_OldStateUpgrade_UpdateOmitsAndReadbackFillsAnnounceFlags(t *testing.T) {
	// Pre-fix state has no announce_flags value: in the current schema
	// shape that is a null announce_flags with the derived reliable=false
	// (from custom 13) already persisted. An unrelated update (poll
	// interval) with reliable still unconfigured must omit the
	// AnnounceFlags write (not consult the prior flags) and the readback
	// must fill announce_flags=13 from the fake host state.
	ctx := context.Background()
	live := issue642LiveState(13)
	live.SpecialPollIntervalSeconds = 3600
	fc := &fakeNTPClient{readOut: issue642LiveState(13), setOut: live}
	r := &windowsNTPResource{ntp: fc}

	priorOver := map[string]tftypes.Value{
		"id":             tftypes.NewValue(tftypes.String, live.MachineID),
		"reliable":       tftypes.NewValue(tftypes.Bool, false),
		"announce_flags": tftypes.NewValue(tftypes.Number, nil),
	}
	planOver := map[string]tftypes.Value{
		"reliable":                      tftypes.NewValue(tftypes.Bool, false),
		"announce_flags":                tftypes.NewValue(tftypes.Number, tftypes.UnknownValue),
		"special_poll_interval_seconds": tftypes.NewValue(tftypes.Number, 3600),
	}
	configOver := map[string]tftypes.Value{
		"reliable":                      tftypes.NewValue(tftypes.Bool, nil),
		"special_poll_interval_seconds": tftypes.NewValue(tftypes.Number, 3600),
	}
	req := resource.UpdateRequest{
		Plan:   ntpPlan(t, planOver),
		State:  ntpState(t, priorOver),
		Config: ntpConfig(t, configOver),
	}
	resp := &resource.UpdateResponse{State: ntpState(t, nil)}
	allocPrivate(t, resp)
	r.Update(ctx, req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Update diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	issue642AssertInputOmitted(t, fc.setIn)
	if fc.setIn.SpecialPollIntervalSeconds == nil || *fc.setIn.SpecialPollIntervalSeconds != 3600 {
		t.Fatalf("unrelated poll update must still be forwarded, got %+v", fc.setIn.SpecialPollIntervalSeconds)
	}
	m := issue642ModelFromState(t, resp.State)
	if m.AnnounceFlags.ValueInt64() != 13 {
		t.Errorf("readback announce_flags = %d, want 13 filled from host state", m.AnnounceFlags.ValueInt64())
	}
	if m.Reliable.ValueBool() {
		t.Error("readback reliable must be false for custom flags 13 (only 5 is reliable)")
	}
	issue642AssertAnnounceWarning(t, resp.Diagnostics, 13, true)
}

func TestWindowsNTPResource_Issue642_Read_AnnounceFlagsProjectionAndWarning(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		flags        int64
		wantReliable bool
		wantWarn     bool
	}{
		{0, false, true},
		{1, false, true},
		{5, true, false},
		{10, false, false},
		{13, false, true},
	} {
		t.Run(fmt.Sprintf("flags=%d", tc.flags), func(t *testing.T) {
			fc := &fakeNTPClient{readOut: issue642LiveState(tc.flags)}
			r := &windowsNTPResource{ntp: fc}
			// Prior state carries null announce_flags/reliable (base
			// fixture), so Read must fill both from the live host.
			req := resource.ReadRequest{State: ntpState(t, nil)}
			resp := &resource.ReadResponse{State: ntpState(t, nil)}
			r.Read(ctx, req, resp)

			if resp.Diagnostics.HasError() {
				t.Fatalf("Read diags: %v", fpDiagSummaries(resp.Diagnostics))
			}
			m := issue642ModelFromState(t, resp.State)
			if m.AnnounceFlags.ValueInt64() != tc.flags {
				t.Errorf("state announce_flags = %d, want raw observed %d", m.AnnounceFlags.ValueInt64(), tc.flags)
			}
			if m.Reliable.ValueBool() != tc.wantReliable {
				t.Errorf("state reliable = %v for flags %d, want %v (true only for 5)", m.Reliable.ValueBool(), tc.flags, tc.wantReliable)
			}
			issue642AssertAnnounceWarning(t, resp.Diagnostics, tc.flags, tc.wantWarn)
		})
	}
}

func TestNTPModelToInput_Issue642_ConfiguredReliableIsAuthoritative(t *testing.T) {
	// Builder-level pin: ntpModelToInput must key off the configured
	// reliable value, never the plan model value (which carries the
	// prior-state derived bool). AnnounceFlags stays nil on every path;
	// only delete-restore (ntpSnapshotToInput) writes it verbatim.
	for _, tc := range []struct {
		name          string
		modelReliable types.Bool
		configured    types.Bool
		want          *bool // nil means omit
	}{
		{"null configured omits despite false plan", types.BoolValue(false), types.BoolNull(), nil},
		{"unknown configured omits despite false plan", types.BoolValue(false), types.BoolUnknown(), nil},
		{"false configured wins over true plan", types.BoolValue(true), types.BoolValue(false), issue642BoolPtr(false)},
		{"true configured wins over false plan", types.BoolValue(false), types.BoolValue(true), issue642BoolPtr(true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := windowsNTPModel{
				Type:                         types.StringValue("NT5DS"),
				Servers:                      types.ListNull(ntpServerElementObjectType()),
				Reliable:                     tc.modelReliable,
				SpecialPollIntervalSeconds:   types.Int64Null(),
				NtpServerEnabled:             types.BoolNull(),
				MaxPosPhaseCorrectionSeconds: types.Int64Null(),
				MaxNegPhaseCorrectionSeconds: types.Int64Null(),
				ManageService:                types.BoolValue(false),
				ResyncOnApply:                types.BoolValue(false),
			}
			in, diags := ntpModelToInput(context.Background(), m, tc.configured)
			if diags.HasError() {
				t.Fatalf("diags: %v", fpDiagSummaries(diags))
			}
			if tc.want == nil {
				issue642AssertInputOmitted(t, in)
			} else {
				issue642AssertInputReliable(t, in, *tc.want)
			}
		})
	}
}

func TestNTPConfiguredReliable_Issue642_ConfigAuthoritativeWithPlanFallback(t *testing.T) {
	ctx := context.Background()

	withCfg := func(reliable tftypes.Value) tfsdk.Config {
		return ntpConfig(t, map[string]tftypes.Value{"reliable": reliable})
	}
	for _, tc := range []struct {
		name     string
		config   tfsdk.Config
		planned  types.Bool
		wantKind string // "null", "unknown", "true", "false"
	}{
		{"config null stays null, plan not consulted", withCfg(tftypes.NewValue(tftypes.Bool, nil)), types.BoolValue(false), "null"},
		{"config unknown stays unknown, plan not consulted", withCfg(tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue)), types.BoolValue(true), "unknown"},
		{"config true wins over false plan", withCfg(tftypes.NewValue(tftypes.Bool, true)), types.BoolValue(false), "true"},
		{"config false wins over true plan", withCfg(tftypes.NewValue(tftypes.Bool, false)), types.BoolValue(true), "false"},
		{"bare config without schema falls back to planned true", tfsdk.Config{}, types.BoolValue(true), "true"},
		{"bare config without schema falls back to planned false", tfsdk.Config{}, types.BoolValue(false), "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ntpConfiguredReliable(ctx, tc.config, tc.planned)
			switch tc.wantKind {
			case "null":
				if !got.IsNull() {
					t.Errorf("got %v, want null (unconfigured)", got)
				}
			case "unknown":
				if !got.IsUnknown() {
					t.Errorf("got %v, want unknown (treated unconfigured by the builder)", got)
				}
			case "true":
				if got.IsNull() || got.IsUnknown() || !got.ValueBool() {
					t.Errorf("got %v, want true", got)
				}
			case "false":
				if got.IsNull() || got.IsUnknown() || got.ValueBool() {
					t.Errorf("got %v, want false", got)
				}
			}
		})
	}
}

func TestWindowsNTPResource_Issue642_Schema_ReliableAndAnnounceFlagsShape(t *testing.T) {
	s := windowsNTPSchemaDefinition(context.Background())

	rel, ok := s.Attributes["reliable"].(schema.BoolAttribute)
	if !ok {
		t.Fatalf("reliable must be schema.BoolAttribute, got %T", s.Attributes["reliable"])
	}
	if !rel.Optional || !rel.Computed {
		t.Error("reliable must stay Optional+Computed (Option B): configured values are honoured, unconfigured ones report the observed bool")
	}

	ann, ok := s.Attributes["announce_flags"].(schema.Int64Attribute)
	if !ok {
		t.Fatalf("announce_flags must exist as schema.Int64Attribute, got %T", s.Attributes["announce_flags"])
	}
	if !ann.Computed || ann.Optional || ann.Required {
		t.Error("announce_flags must be computed-only: it projects the raw observed DWORD and is never user-configured")
	}
}

func TestWindowsNTPResource_Issue642_SteadyState_SecondApplyStillOmitsCustomFlags(t *testing.T) {
	// Steady-state guard at the handler seam: with reliable
	// unconfigured and a custom host value 13, a second apply (prior
	// state taken from the first apply's readback) must again omit the
	// AnnounceFlags write and reproduce identical state. A literal
	// terraform-core plan-diff assertion needs the core harness (acc),
	// which this package's unit fixtures cannot express; the handler
	// property proven here (repeat omission + stable readback) is the
	// condition that keeps the core plan empty when config is unchanged.
	ctx := context.Background()
	live := issue642LiveState(13)
	fc := &fakeNTPClient{setOut: live}
	r := &windowsNTPResource{ntp: fc}

	runUpdate := func(prior tfsdk.State) (tfsdk.State, diag.Diagnostics) {
		t.Helper()
		fc.setIn = winclient.NTPInput{}
		req := resource.UpdateRequest{
			Plan: ntpPlan(t, map[string]tftypes.Value{
				"reliable":       tftypes.NewValue(tftypes.Bool, false),
				"announce_flags": tftypes.NewValue(tftypes.Number, tftypes.UnknownValue),
			}),
			State: prior,
			Config: ntpConfig(t, map[string]tftypes.Value{
				"reliable": tftypes.NewValue(tftypes.Bool, nil),
			}),
		}
		resp := &resource.UpdateResponse{State: ntpState(t, nil)}
		allocPrivate(t, resp)
		r.Update(ctx, req, resp)
		return resp.State, resp.Diagnostics
	}

	prior := ntpState(t, map[string]tftypes.Value{
		"id":             tftypes.NewValue(tftypes.String, live.MachineID),
		"reliable":       tftypes.NewValue(tftypes.Bool, false),
		"announce_flags": tftypes.NewValue(tftypes.Number, 13),
	})

	state1, diags1 := runUpdate(prior)
	if diags1.HasError() {
		t.Fatalf("first apply diags: %v", fpDiagSummaries(diags1))
	}
	issue642AssertInputOmitted(t, fc.setIn)
	m1 := issue642ModelFromState(t, state1)

	state2, diags2 := runUpdate(state1)
	if diags2.HasError() {
		t.Fatalf("second apply diags: %v", fpDiagSummaries(diags2))
	}
	issue642AssertInputOmitted(t, fc.setIn)
	m2 := issue642ModelFromState(t, state2)

	if fc.setCalls != 2 {
		t.Errorf("Set calls = %d, want 2 (one per apply)", fc.setCalls)
	}
	if m1.AnnounceFlags.ValueInt64() != 13 || m2.AnnounceFlags.ValueInt64() != 13 {
		t.Errorf("announce_flags must stay 13 across applies, got %d then %d", m1.AnnounceFlags.ValueInt64(), m2.AnnounceFlags.ValueInt64())
	}
	if m1.Reliable.ValueBool() || m2.Reliable.ValueBool() {
		t.Errorf("reliable must stay false (derived) across applies, got %v then %v", m1.Reliable.ValueBool(), m2.Reliable.ValueBool())
	}
	issue642AssertAnnounceWarning(t, diags1, 13, true)
	issue642AssertAnnounceWarning(t, diags2, 13, true)
}

// ---------------------------------------------------------------------------
// Issue #642 review round (R1/R3): fail-safe reliable resolution and
// Delete-restore warning suppression
// ---------------------------------------------------------------------------

// issue642BrokenReliableConfig builds a config that carries the real
// schema (Schema != nil) but whose raw `reliable` attribute has the wrong
// tftypes type (String instead of Bool), so GetAttribute("reliable")
// demonstrably errors. This is the production-unreachable-but-hardened
// branch of ntpConfiguredReliable: a schema-bearing config whose read
// fails must fail safe to null (omit the AnnounceFlags write), never to
// the planned derived bool (which would write 5/10, the #642 bug).
func issue642BrokenReliableConfig(t *testing.T) tfsdk.Config {
	t.Helper()
	attrTypes := map[string]tftypes.Type{}
	for name, typ := range ntpObjType().AttributeTypes {
		attrTypes[name] = typ
	}
	attrTypes["reliable"] = tftypes.String
	base := ntpObjBase()
	base["reliable"] = tftypes.NewValue(tftypes.String, "true")
	return tfsdk.Config{
		Raw:    tftypes.NewValue(tftypes.Object{AttributeTypes: attrTypes}, base),
		Schema: windowsNTPSchemaDefinition(context.Background()),
	}
}

// issue642RequireReliableReadError verifies the premise of the R1 pins:
// the broken config really carries a schema and GetAttribute("reliable")
// really errors on it. Without this check a helper that silently stopped
// erroring would make the pins pass for the wrong reason.
func issue642RequireReliableReadError(t *testing.T, config tfsdk.Config) {
	t.Helper()
	if config.Schema == nil {
		t.Fatal("broken config must carry a schema: a nil schema takes the planned-value fallback branch, not the read-error branch")
	}
	var probe types.Bool
	diags := config.GetAttribute(context.Background(), path.Root("reliable"), &probe)
	if !diags.HasError() {
		t.Fatalf("premise failed: GetAttribute(reliable) on the broken config must error, got probe=%v diags=%v", probe, diags)
	}
}

func TestNTPConfiguredReliable_Issue642_ConfigReadErrorFailsSafeToNull(t *testing.T) {
	ctx := context.Background()
	config := issue642BrokenReliableConfig(t)
	issue642RequireReliableReadError(t, config)

	planned := types.BoolValue(true)
	got := ntpConfiguredReliable(ctx, config, planned)
	// Result differs from the known planned bool (true): a schema-bearing
	// read failure returns null, i.e. omit, instead of forwarding planned
	// (which downstream would map to AnnounceFlags=5).
	if !got.IsNull() || got.IsUnknown() {
		t.Errorf("config-read error with schema present: got %v, want BoolNull (fail-safe omit)", got)
	}
	if got.IsNull() == planned.IsNull() {
		t.Errorf("result %v must differ from planned %v (null vs known true)", got, planned)
	}

	// Contrast (already pinned in
	// TestNTPConfiguredReliable_Issue642_ConfigAuthoritativeWithPlanFallback):
	// only a bare request without a schema falls back to the planned value.
	bare := ntpConfiguredReliable(ctx, tfsdk.Config{}, planned)
	if bare.IsNull() || bare.IsUnknown() || !bare.ValueBool() {
		t.Errorf("bare config (no schema) contrast: got %v, want planned true", bare)
	}
}

func TestWindowsNTPResource_Issue642_Update_ConfigReadErrorOmitsReliable(t *testing.T) {
	// Handler-level R1 pin: Update with the broken config and a planned
	// reliable=true (derived) must capture an NTPInput with Reliable nil
	// (and AnnounceFlags nil) — never a forwarded true that winclient
	// would write as AnnounceFlags=5.
	ctx := context.Background()
	config := issue642BrokenReliableConfig(t)
	issue642RequireReliableReadError(t, config)

	fc := &fakeNTPClient{readOut: issue642LiveState(5), setOut: issue642LiveState(5)}
	r := &windowsNTPResource{ntp: fc}
	priorOver := map[string]tftypes.Value{
		"id":             tftypes.NewValue(tftypes.String, "11111111-2222-3333-4444-555555555555"),
		"reliable":       tftypes.NewValue(tftypes.Bool, true),
		"announce_flags": tftypes.NewValue(tftypes.Number, 5),
	}
	planOver := map[string]tftypes.Value{
		"reliable": tftypes.NewValue(tftypes.Bool, true),
	}
	req := resource.UpdateRequest{
		Plan:   ntpPlan(t, planOver),
		State:  ntpState(t, priorOver),
		Config: config,
	}
	resp := &resource.UpdateResponse{State: ntpState(t, nil)}
	allocPrivate(t, resp)
	r.Update(ctx, req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Update diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.setCalls != 1 {
		t.Fatalf("Set calls = %d, want 1", fc.setCalls)
	}
	issue642AssertInputOmitted(t, fc.setIn)
	m := issue642ModelFromState(t, resp.State)
	if m.AnnounceFlags.ValueInt64() != 5 || !m.Reliable.ValueBool() {
		t.Errorf("readback announce_flags/reliable = %d/%v, want 5/true from host state", m.AnnounceFlags.ValueInt64(), m.Reliable.ValueBool())
	}
	issue642AssertAnnounceWarning(t, resp.Diagnostics, 5, false)
}

func TestWindowsNTPResource_Issue642_DeleteRestore_SuppressesCustomAnnounceFlagsWarning(t *testing.T) {
	// R3 pin: Delete-restore deliberately reinstates the exact snapshot
	// (including a custom AnnounceFlags DWORD) as the resource goes away,
	// so the custom-flags warning — whose text speaks of applies and
	// convergence — is suppressed at this call site only
	// (addNTPStateWarnings includeAnnounceFlagsWarning=false). Contrast:
	// Read warns for the same value 13 (see
	// TestWindowsNTPResource_Issue642_Read_AnnounceFlagsProjectionAndWarning/flags=13),
	// as do Create/Update/Import readbacks; that contrast pin already
	// exists and is deliberately not duplicated here. The other state
	// warnings in the same helper (domain/GPO/NTP-server) must still emit.
	ctx := context.Background()
	prior := issue642LiveState(13)
	restored := issue642LiveState(13)
	restored.DomainJoined = true
	restored.PolicyOverride = true
	restored.NtpServerEnabled = true
	fc := &fakeNTPClient{setOut: restored}
	r := &windowsNTPResource{ntp: fc}

	req := resource.DeleteRequest{State: ntpState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
		"reliable":           tftypes.NewValue(tftypes.Bool, false),
		"announce_flags":     tftypes.NewValue(tftypes.Number, 13),
	})}
	allocPrivate(t, &req)
	if diags := req.Private.SetKey(ctx, ntpPrivateKey, mustMarshalNTP(t, prior)); diags.HasError() {
		t.Fatalf("SetKey: %v", diags)
	}
	resp := &resource.DeleteResponse{State: ntpState(t, nil)}
	r.Delete(ctx, req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete diags: %v", fpDiagSummaries(resp.Diagnostics))
	}
	if fc.setCalls != 1 {
		t.Fatalf("restore destroy must re-apply the snapshot, got %d Set calls", fc.setCalls)
	}
	if fc.setIn.AnnounceFlags == nil || *fc.setIn.AnnounceFlags != 13 {
		t.Errorf("restore must carry the verbatim custom AnnounceFlags=13, got %+v", fc.setIn.AnnounceFlags)
	}
	// No diagnostic at path announce_flags, and none with the warning summary.
	issue642AssertAnnounceWarning(t, resp.Diagnostics, 13, false)
	for _, d := range resp.Diagnostics {
		if d.Summary() == "Custom W32Time AnnounceFlags observed" {
			t.Errorf("Delete-restore must suppress the custom-flags warning, got %q: %q", d.Summary(), d.Detail())
		}
	}
	// Other state warnings from the same helper are unaffected by suppression.
	joined := strings.Join(fpDiagSummaries(resp.Diagnostics), " ")
	for _, want := range []string{
		"Domain-joined host not using domain time hierarchy",
		"Group Policy manages W32Time",
		"NTP server role enabled",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("other state warning %q must still emit on Delete, got %v", want, fpDiagSummaries(resp.Diagnostics))
		}
	}
}
