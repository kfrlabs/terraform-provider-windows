// Package provider — unit tests for the windows_eventlog resource.
//
// These tests exercise the schema, validators, settings projection and
// CRUD handlers without SSH. A fakeEventLogClient is injected into
// windowsEventLogResource.el.
//
// Edge cases covered (issue #289):
//
//	Metadata                 — returns "windows_eventlog"
//	Schema                   — name Required/ForceNew (literal, "/" allowed),
//	                           settings Optional+Computed, restore_on_destroy
//	                           default, timeouts block, computed-only counters
//	Name validator           — LengthAtLeast(1); no OneOf (modern channels)
//	Size validator           — 1 MiB floor, 64 KiB multiple, null/unknown skip
//	Size rounding modifier   — already-converged host rounding only (F01),
//	                           adjacent valid steps still plan a change
//	Retention validator      — OneOf overwrite/archive/retain at plan time
//	Retain-on-Security       — warns, never errors; non-Security clean
//	Settings projection      — only configured attrs sent, unknown defers
//	State projection        — LogMode mapping, counters verbatim
//	Create (happy)           — snapshot captured when restore_on_destroy,
//	                           skipped otherwise; warnings (shrink, 4 GiB
//	                           classic, GPO) surface
//	Create (host rounding)    — host-rounded read-back persists the plan
//	                           with a dedicated warning (F01)
//	Create (not_found)       — diagnostic error
//	Delete (restore rounded)   — host-rounded snapshot warns about
//	                           normalization to the nearest valid multiple
//	Create (unsupported)     — diagnostic error (classic disable)
//	Read (happy)             — state refreshed, intent preserved
//	Read (missing)           — RemoveResource (nil and not_found)
//	Update (happy)           — forwards delta, keeps snapshot intent
//	Delete (default)         — no remote change
//	Delete (restore)         — re-applies snapshot; missing snapshot warns
//	Delete (restore fail #621) — verification error diagnostics, state and
//	                           private snapshot untouched, retry possible
//	ImportState (happy)      — snapshot captured, by exact name incl. "/"
//	ImportState (invalid)    — empty ID diagnostic error
package provider

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// fakeEventLogClient
// ---------------------------------------------------------------------------

type fakeEventLogClient struct {
	readOut   *winclient.EventLogState
	readErr   error
	readName  string
	readCalls int

	applyIn    winclient.EventLogSettings
	applyName  string
	applyOut   *winclient.EventLogState
	applyErr   error
	applyCalls int

	restoreIn  winclient.EventLogState
	restoreOut *winclient.EventLogState
	restoreErr error
}

func (f *fakeEventLogClient) Read(_ context.Context, name string) (*winclient.EventLogState, error) {
	f.readName = name
	f.readCalls++
	return f.readOut, f.readErr
}

func (f *fakeEventLogClient) Apply(_ context.Context, name string, s winclient.EventLogSettings) (*winclient.EventLogState, error) {
	f.applyName = name
	f.applyCalls++
	f.applyIn = s
	return f.applyOut, f.applyErr
}

func (f *fakeEventLogClient) Restore(_ context.Context, snap winclient.EventLogState) (*winclient.EventLogState, error) {
	f.restoreIn = snap
	return f.restoreOut, f.restoreErr
}

func okEventLogState(name string) *winclient.EventLogState {
	return &winclient.EventLogState{
		Name:             name,
		LogType:          "Administrative",
		IsClassic:        true,
		IsEnabled:        true,
		LogMode:          "Circular",
		MaximumSizeBytes: 20971520,
		LogFilePath:      `%SystemRoot%\System32\Winevt\Logs\Application.evtx`,
		RecordCount:      1234,
		FileSizeBytes:    2105344,
		PolicyOverride:   false,
	}
}

func okModernEventLogState(name string) *winclient.EventLogState {
	return &winclient.EventLogState{
		Name:             name,
		LogType:          "Operational",
		IsClassic:        false,
		IsEnabled:        true,
		LogMode:          "Circular",
		MaximumSizeBytes: 1048576,
		LogFilePath:      `%SystemRoot%\System32\Winevt\Logs\Microsoft-Windows-PowerShell%4Operational.evtx`,
		RecordCount:      42,
		FileSizeBytes:    69632,
		PolicyOverride:   false,
	}
}

// ---------------------------------------------------------------------------
// tftypes helpers for the windows_eventlog schema
// ---------------------------------------------------------------------------

func elObjType() tftypes.Object {
	return tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id":                        tftypes.String,
		"name":                      tftypes.String,
		"maximum_size_bytes":        tftypes.Number,
		"retention":                 tftypes.String,
		"enabled":                   tftypes.Bool,
		"log_file_path":             tftypes.String,
		"restore_on_destroy":        tftypes.Bool,
		"restore_snapshot_captured": tftypes.Bool,
		"log_type":                  tftypes.String,
		"is_classic_log":            tftypes.Bool,
		"record_count":              tftypes.Number,
		"file_size_bytes":           tftypes.Number,
		"policy_override":           tftypes.Bool,
		"timeouts": tftypes.Object{AttributeTypes: map[string]tftypes.Type{
			"create": tftypes.String,
			"read":   tftypes.String,
			"update": tftypes.String,
			"delete": tftypes.String,
		}},
	}}
}

func elNullStr() tftypes.Value  { return tftypes.NewValue(tftypes.String, nil) }
func elNullBool() tftypes.Value { return tftypes.NewValue(tftypes.Bool, nil) }
func elNullNum() tftypes.Value  { return tftypes.NewValue(tftypes.Number, nil) }

func elNullTimeouts() tftypes.Value {
	return tftypes.NewValue(tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"create": tftypes.String,
		"read":   tftypes.String,
		"update": tftypes.String,
		"delete": tftypes.String,
	}}, nil)
}

func elObjBase() map[string]tftypes.Value {
	return map[string]tftypes.Value{
		"id":                        tftypes.NewValue(tftypes.String, "Application"),
		"name":                      tftypes.NewValue(tftypes.String, "Application"),
		"maximum_size_bytes":        elNullNum(),
		"retention":                 elNullStr(),
		"enabled":                   elNullBool(),
		"log_file_path":             elNullStr(),
		"restore_on_destroy":        tftypes.NewValue(tftypes.Bool, false),
		"restore_snapshot_captured": tftypes.NewValue(tftypes.Bool, false),
		"log_type":                  elNullStr(),
		"is_classic_log":            elNullBool(),
		"record_count":              elNullNum(),
		"file_size_bytes":           elNullNum(),
		"policy_override":           elNullBool(),
		"timeouts":                  elNullTimeouts(),
	}
}

func elObj(overrides map[string]tftypes.Value) tftypes.Value {
	base := elObjBase()
	for k, v := range overrides {
		base[k] = v
	}
	return tftypes.NewValue(elObjType(), base)
}

func elState(t *testing.T, overrides map[string]tftypes.Value) tfsdk.State {
	t.Helper()
	s := windowsEventLogSchemaDefinition(context.Background())
	return tfsdk.State{Raw: elObj(overrides), Schema: s}
}

func elPlan(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Plan {
	t.Helper()
	s := windowsEventLogSchemaDefinition(context.Background())
	return tfsdk.Plan{Raw: elObj(overrides), Schema: s}
}

func elConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	s := windowsEventLogSchemaDefinition(context.Background())
	return tfsdk.Config{Raw: elObj(overrides), Schema: s}
}

func elDiagSummaries(d diag.Diagnostics) []string {
	out := make([]string, 0, len(d))
	for _, x := range d {
		out = append(out, x.Summary()+": "+x.Detail())
	}
	return out
}

// allocEventLogPrivate allocates the framework private-state value on a
// response or request so handler tests can capture snapshots without the
// framework server. Mirrors allocPrivate (firewall profile tests) under a
// collision-free name.
func allocEventLogPrivate(t *testing.T, holder any) {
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

func TestWindowsEventLogResource_Metadata(t *testing.T) {
	r := &windowsEventLogResource{}
	req := resource.MetadataRequest{ProviderTypeName: "windows"}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), req, resp)
	if resp.TypeName != "windows_eventlog" {
		t.Errorf("TypeName = %q, want windows_eventlog", resp.TypeName)
	}
}

func TestWindowsEventLogResource_Schema(t *testing.T) {
	s := windowsEventLogSchemaDefinition(context.Background())
	for _, name := range []string{
		"id", "name", "maximum_size_bytes", "retention", "enabled",
		"log_file_path", "restore_on_destroy", "log_type", "is_classic_log",
		"record_count", "file_size_bytes", "policy_override", "timeouts",
	} {
		if _, ok := s.Attributes[name]; !ok {
			t.Errorf("schema missing attribute %q", name)
		}
	}
	// name is Required + ForceNew and accepts channel names containing "/":
	// no OneOf validator gates the value.
	nameAttr, ok := s.Attributes["name"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", nameAttr)
	}
	if !nameAttr.Required {
		t.Error("name must be Required")
	}
	if len(nameAttr.PlanModifiers) == 0 {
		t.Error("name must be ForceNew (RequiresReplace)")
	}
	// Every setting is Optional+Computed: only configured attrs are assigned
	// before SaveChanges.
	for _, n := range []string{"maximum_size_bytes", "retention", "enabled", "log_file_path"} {
		a := s.Attributes[n]
		if !isOptionalComputedAttr(a) {
			t.Errorf("%s must be Optional+Computed (partial management)", n)
		}
	}
	// Counters and policy flag are Computed-only: informational, no drift.
	for _, n := range []string{"record_count", "file_size_bytes", "log_type", "is_classic_log", "policy_override"} {
		a := s.Attributes[n]
		if isOptionalAttr(a) {
			t.Errorf("%s must be Computed-only (informational), not Optional", n)
		}
		if !isComputedAttr(a) {
			t.Errorf("%s must be Computed", n)
		}
	}
	restoreAttr, ok := s.Attributes["restore_on_destroy"].(schema.BoolAttribute)
	if !ok {
		t.Fatalf("expected schema.BoolAttribute, got %T", restoreAttr)
	}
	if !restoreAttr.Optional || !restoreAttr.Computed {
		t.Error("restore_on_destroy must be Optional+Computed (default false)")
	}
	idAttr, ok := s.Attributes["id"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", idAttr)
	}
	if !idAttr.Computed || idAttr.Optional || idAttr.Required {
		t.Error("id must be computed only")
	}
}

func isOptionalAttr(a any) bool {
	type optionalChecker interface{ IsOptional() bool }
	oc, ok := a.(optionalChecker)
	return ok && oc.IsOptional()
}

func isComputedAttr(a any) bool {
	type computedChecker interface{ IsComputed() bool }
	cc, ok := a.(computedChecker)
	return ok && cc.IsComputed()
}

// ---------------------------------------------------------------------------
// Validators
// ---------------------------------------------------------------------------

func TestEventLogNameValidator(t *testing.T) {
	s := windowsEventLogSchemaDefinition(context.Background())
	nameAttr, ok := s.Attributes["name"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", nameAttr)
	}
	if len(nameAttr.Validators) == 0 {
		t.Fatal("name must carry a LengthAtLeast validator")
	}
	for _, tc := range []struct {
		val     types.String
		wantErr bool
	}{
		{types.StringValue("Application"), false},
		{types.StringValue("Security"), false},
		// Modern channel names containing "/" are valid literal names.
		{types.StringValue("Microsoft-Windows-PowerShell/Operational"), false},
		{types.StringValue(""), true},
		{types.StringNull(), false},
		{types.StringUnknown(), false},
	} {
		resp := &validator.StringResponse{}
		nameAttr.Validators[0].ValidateString(context.Background(), validator.StringRequest{
			Path: path.Root("name"), ConfigValue: tc.val,
		}, resp)
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("name %v: wantErr=%v, got %v", tc.val, tc.wantErr, resp.Diagnostics)
		}
	}
}

func TestEventLogSizeValidator(t *testing.T) {
	s := windowsEventLogSchemaDefinition(context.Background())
	sizeAttr, ok := s.Attributes["maximum_size_bytes"].(schema.Int64Attribute)
	if !ok {
		t.Fatalf("expected schema.Int64Attribute, got %T", sizeAttr)
	}
	if len(sizeAttr.Validators) == 0 {
		t.Fatal("maximum_size_bytes must carry the 1 MiB / 64 KiB validator")
	}
	ctx := context.Background()
	for _, tc := range []struct {
		val     types.Int64
		wantErr bool
	}{
		{types.Int64Value(1048576), false},
		{types.Int64Value(20971520), false},
		{types.Int64Value(1073741824), false},
		{types.Int64Value(0), true},
		{types.Int64Value(1048575), true},
		{types.Int64Value(1048577), true},
		{types.Int64Value(1000000), true},
		{types.Int64Null(), false},
		{types.Int64Unknown(), false},
	} {
		resp := &validator.Int64Response{}
		sizeAttr.Validators[0].ValidateInt64(ctx, validator.Int64Request{
			Path: path.Root("maximum_size_bytes"), ConfigValue: tc.val,
		}, resp)
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("size %v: wantErr=%v, got %v", tc.val, tc.wantErr, resp.Diagnostics)
		}
	}
}

func TestEventLogSizeRoundingModifier(t *testing.T) {
	ctx := context.Background()
	// The schema must carry the rounding modifier: without it a host-rounded
	// state (F01: 1052672 for a configured 1048576) would diff forever.
	s := windowsEventLogSchemaDefinition(ctx)
	sizeAttr, ok := s.Attributes["maximum_size_bytes"].(schema.Int64Attribute)
	if !ok {
		t.Fatalf("expected schema.Int64Attribute, got %T", s.Attributes["maximum_size_bytes"])
	}
	found := false
	for _, pm := range sizeAttr.PlanModifiers {
		if _, ok := pm.(eventLogSizeRoundingModifier); ok {
			found = true
		}
	}
	if !found {
		t.Fatal("maximum_size_bytes must carry eventLogSizeRoundingModifier")
	}

	var m eventLogSizeRoundingModifier
	if got := m.Description(ctx); got == "" {
		t.Error("modifier Description must not be empty")
	}
	for _, tc := range []struct {
		name   string
		config types.Int64
		state  types.Int64
		keep   bool // expect the plan to keep the observed state value
	}{
		{"F01 rounded state kept", types.Int64Value(1048576), types.Int64Value(1052672), true},
		{"adjacent valid step plans change", types.Int64Value(1114112), types.Int64Value(1052672), false},
		{"exact state kept", types.Int64Value(20971520), types.Int64Value(20971520), true},
		{"full step away plans change", types.Int64Value(1048576), types.Int64Value(1114112), false},
		{"null config no-op", types.Int64Null(), types.Int64Value(1052672), false},
		{"unknown config no-op", types.Int64Unknown(), types.Int64Value(1052672), false},
		{"null state no-op", types.Int64Value(1048576), types.Int64Null(), false},
		{"unknown state no-op", types.Int64Value(1048576), types.Int64Unknown(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := planmodifier.Int64Request{
				Path:        path.Root("maximum_size_bytes"),
				ConfigValue: tc.config,
				PlanValue:   tc.config,
				StateValue:  tc.state,
			}
			resp := &planmodifier.Int64Response{PlanValue: req.PlanValue}
			m.PlanModifyInt64(ctx, req, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected diagnostics: %v", resp.Diagnostics)
			}
			want := req.PlanValue
			if tc.keep {
				want = tc.state
			}
			if !resp.PlanValue.Equal(want) {
				t.Errorf("PlanValue = %v, want %v", resp.PlanValue, want)
			}
		})
	}
}

func TestEventLogRetentionValidator(t *testing.T) {
	s := windowsEventLogSchemaDefinition(context.Background())
	retAttr, ok := s.Attributes["retention"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("expected schema.StringAttribute, got %T", retAttr)
	}
	if len(retAttr.Validators) == 0 {
		t.Fatal("retention must carry a OneOf validator")
	}
	for _, tc := range []struct {
		val     types.String
		wantErr bool
	}{
		{types.StringValue("overwrite"), false},
		{types.StringValue("archive"), false},
		{types.StringValue("retain"), false},
		{types.StringValue("Circular"), true},
		{types.StringValue("overwrite "), true},
		{types.StringNull(), false},
		{types.StringUnknown(), false},
	} {
		resp := &validator.StringResponse{}
		retAttr.Validators[0].ValidateString(context.Background(), validator.StringRequest{
			Path: path.Root("retention"), ConfigValue: tc.val,
		}, resp)
		if resp.Diagnostics.HasError() != tc.wantErr {
			t.Errorf("retention %v: wantErr=%v, got %v", tc.val, tc.wantErr, resp.Diagnostics)
		}
	}
}

func TestEventLogRetainOnSecurityValidator(t *testing.T) {
	r, ok := NewWindowsEventLogResource().(*windowsEventLogResource)
	if !ok {
		t.Fatalf("expected *windowsEventLogResource, got %T", r)
	}
	var v eventLogRetentionValidator
	for _, cv := range r.ConfigValidators(context.Background()) {
		if ev, ok := cv.(eventLogRetentionValidator); ok {
			v = ev
		}
	}
	cases := []struct {
		name      string
		overrides map[string]tftypes.Value
		wantWarn  bool
	}{
		{"retain on Security warns", map[string]tftypes.Value{
			"name":      tftypes.NewValue(tftypes.String, "Security"),
			"retention": tftypes.NewValue(tftypes.String, "retain"),
		}, true},
		{"retain on security warns (case-insensitive)", map[string]tftypes.Value{
			"name":      tftypes.NewValue(tftypes.String, "security"),
			"retention": tftypes.NewValue(tftypes.String, "retain"),
		}, true},
		{"overwrite on Security clean", map[string]tftypes.Value{
			"name":      tftypes.NewValue(tftypes.String, "Security"),
			"retention": tftypes.NewValue(tftypes.String, "overwrite"),
		}, false},
		{"retain on Application clean", map[string]tftypes.Value{
			"name":      tftypes.NewValue(tftypes.String, "Application"),
			"retention": tftypes.NewValue(tftypes.String, "retain"),
		}, false},
		{"unset clean", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := &resource.ValidateConfigResponse{}
			v.ValidateResource(context.Background(), resource.ValidateConfigRequest{
				Config: elConfig(t, tc.overrides),
			}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("validator must warn, never error: %v", resp.Diagnostics)
			}
			gotWarn := false
			for _, d := range resp.Diagnostics {
				if d.Severity() == diag.SeverityWarning {
					gotWarn = true
				}
			}
			if gotWarn != tc.wantWarn {
				t.Errorf("wantWarn=%v, diagnostics: %v", tc.wantWarn, elDiagSummaries(resp.Diagnostics))
			}
			if tc.wantWarn {
				joined := strings.Join(elDiagSummaries(resp.Diagnostics), "\n")
				if !strings.Contains(joined, "CrashOnAuditFail") {
					t.Errorf("retain-on-Security warning must name CrashOnAuditFail, got:\n%s", joined)
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Settings projection: only configured attrs sent
// ---------------------------------------------------------------------------

func TestModelToEventLogSettings_OnlyConfigured(t *testing.T) {
	ctx := context.Background()
	var m windowsEventLogModel
	if diags := elPlan(t, nil).Get(ctx, &m); diags.HasError() {
		t.Fatalf("plan.Get: %v", diags)
	}
	s := modelToEventLogSettings(m)
	if s.EventLogConfigured() {
		t.Errorf("all-null plan must produce no configured settings: %+v", s)
	}
}

func TestModelToEventLogSettings_Configured(t *testing.T) {
	m := windowsEventLogModel{
		MaximumSizeBytes: types.Int64Value(1073741824),
		Retention:        types.StringValue("archive"),
		Enabled:          types.BoolValue(true),
		LogFilePath:      types.StringValue(`C:\Logs\app.evtx`),
	}
	s := modelToEventLogSettings(m)
	if s.MaximumSizeBytes == nil || *s.MaximumSizeBytes != 1073741824 {
		t.Error("maximum_size_bytes must be forwarded")
	}
	if s.Retention == nil || *s.Retention != "archive" {
		t.Error("retention must be forwarded")
	}
	if s.Enabled == nil || !*s.Enabled {
		t.Error("enabled must be forwarded")
	}
	if s.LogFilePath == nil || *s.LogFilePath != `C:\Logs\app.evtx` {
		t.Error("log_file_path must be forwarded")
	}
	if s.Retention != nil {
		if mode, err := winclient.EventLogRetentionToLogMode(*s.Retention); err != nil || mode != "AutoBackup" {
			t.Errorf("retention archive must map to AutoBackup, got %q, %v", mode, err)
		}
	}
}

func TestModelToEventLogSettings_UnknownDefers(t *testing.T) {
	m := windowsEventLogModel{
		MaximumSizeBytes: types.Int64Unknown(),
		Retention:        types.StringUnknown(),
		Enabled:          types.BoolUnknown(),
		LogFilePath:      types.StringUnknown(),
	}
	s := modelToEventLogSettings(m)
	if s.MaximumSizeBytes != nil || s.Retention != nil || s.Enabled != nil || s.LogFilePath != nil {
		t.Errorf("unknown attributes must stay unmanaged (nil), got %+v", s)
	}
}

func TestModelToEventLogSettings_UnknownRetentionUnmanaged(t *testing.T) {
	// A future host LogMode passes through eventLogStateToModel verbatim
	// (Computed retention), so it can reappear here without ever being
	// user-configured — the plan OneOf validator guarantees configured
	// values are known. It must be left unmanaged so the next Apply does
	// not fail closed in EventLogRetentionToLogMode.
	m := windowsEventLogModel{
		MaximumSizeBytes: types.Int64Null(),
		Retention:        types.StringValue("FutureMode"),
		Enabled:          types.BoolNull(),
		LogFilePath:      types.StringNull(),
	}
	s := modelToEventLogSettings(m)
	if s.Retention != nil {
		t.Errorf("unknown observed retention must be unmanaged (nil), got %q", *s.Retention)
	}
	if s.EventLogConfigured() {
		t.Errorf("unknown retention alone must leave nothing configured: %+v", s)
	}
}

// ---------------------------------------------------------------------------
// State projection: LogMode mapping, counters verbatim
// ---------------------------------------------------------------------------

func TestEventLogStateToModel(t *testing.T) {
	m := eventLogStateToModel(okModernEventLogState("Microsoft-Windows-PowerShell/Operational"))
	if m.ID.ValueString() != "Microsoft-Windows-PowerShell/Operational" || m.Name.ValueString() != "Microsoft-Windows-PowerShell/Operational" {
		t.Errorf("id/name must be the literal log name, got %q/%q", m.ID.ValueString(), m.Name.ValueString())
	}
	if m.Retention.ValueString() != "overwrite" {
		t.Errorf("Circular must project to overwrite, got %q", m.Retention.ValueString())
	}
	if m.IsClassicLog.ValueBool() {
		t.Error("modern channel must not be classic")
	}
	if m.LogType.ValueString() != "Operational" {
		t.Errorf("log_type = %q, want Operational", m.LogType.ValueString())
	}
	if m.RecordCount.ValueInt64() != 42 || m.FileSizeBytes.ValueInt64() != 69632 {
		t.Errorf("counts must project verbatim, got %d/%d", m.RecordCount.ValueInt64(), m.FileSizeBytes.ValueInt64())
	}
	// Host LogMode spellings map back to Terraform spellings.
	for mode, want := range map[string]string{"Circular": "overwrite", "AutoBackup": "archive", "Retain": "retain"} {
		st := okEventLogState("Application")
		st.LogMode = mode
		if got := eventLogStateToModel(st).Retention.ValueString(); got != want {
			t.Errorf("LogMode %q must project to %q, got %q", mode, want, got)
		}
	}
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

func TestWindowsEventLogResource_Create_HappyPath(t *testing.T) {
	fc := &fakeEventLogClient{
		readOut:  okEventLogState("Application"),
		applyOut: okEventLogState("Application"),
	}
	r := &windowsEventLogResource{el: fc}

	req := resource.CreateRequest{Plan: elPlan(t, nil)}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(context.Background())}}
	r.Create(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", elDiagSummaries(resp.Diagnostics))
	}
	if fc.applyName != "Application" {
		t.Errorf("apply name = %q, want Application", fc.applyName)
	}
	if fc.applyIn.EventLogConfigured() {
		t.Errorf("all-null plan must Apply no settings, got %+v", fc.applyIn)
	}
	var model windowsEventLogModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.ID.ValueString() != "Application" {
		t.Errorf("id = %q, want Application", model.ID.ValueString())
	}
	// No warnings on a clean apply.
	for _, d := range resp.Diagnostics {
		if d.Severity() == diag.SeverityWarning {
			t.Errorf("clean apply must not warn, got: %s", d.Detail())
		}
	}
}

func TestWindowsEventLogResource_Create_SnapshotOnlyWhenRestore(t *testing.T) {
	// restore_on_destroy = true: pre-existing values are captured.
	fc := &fakeEventLogClient{
		readOut:  okEventLogState("Application"),
		applyOut: okEventLogState("Application"),
	}
	r := &windowsEventLogResource{el: fc}
	req := resource.CreateRequest{Plan: elPlan(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(context.Background())}}
	allocEventLogPrivate(t, resp)
	r.Create(context.Background(), req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", elDiagSummaries(resp.Diagnostics))
	}
	if fc.readName != "Application" {
		t.Errorf("expected a pre-existing Read for the snapshot, got readName=%q", fc.readName)
	}
	raw, diags := resp.Private.GetKey(context.Background(), eventLogPrivateKey)
	if diags.HasError() {
		t.Fatalf("GetKey: %v", diags)
	}
	if len(raw) == 0 {
		t.Fatal("expected a snapshot in private state")
	}
	var snap winclient.EventLogState
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("snapshot is not valid JSON: %v", err)
	}
	if snap.Name != "Application" || snap.MaximumSizeBytes != 20971520 {
		t.Errorf("snapshot content wrong: %+v", snap)
	}

	// Default (false): no pre-read, no snapshot.
	fc2 := &fakeEventLogClient{applyOut: okEventLogState("Application")}
	r2 := &windowsEventLogResource{el: fc2}
	resp2 := &resource.CreateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(context.Background())}}
	r2.Create(context.Background(), resource.CreateRequest{Plan: elPlan(t, nil)}, resp2)
	if resp2.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", elDiagSummaries(resp2.Diagnostics))
	}
	if fc2.readName != "" {
		t.Errorf("restore disabled: no pre-read expected, got %q", fc2.readName)
	}
	if raw, _ := resp2.Private.GetKey(context.Background(), eventLogPrivateKey); len(raw) != 0 {
		t.Error("restore disabled: no snapshot expected in private state")
	}
}

func TestWindowsEventLogResource_Create_NotFound(t *testing.T) {
	fc := &fakeEventLogClient{
		readErr: winclient.NewEventLogError(winclient.EventLogErrorNotFound, "Event log Bogus was not found", nil, nil),
	}
	r := &windowsEventLogResource{el: fc}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(context.Background())}}
	r.Create(context.Background(), resource.CreateRequest{Plan: elPlan(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("missing log must error, not converge")
	}
	joined := strings.Join(elDiagSummaries(resp.Diagnostics), "\n")
	if !strings.Contains(joined, "not_found") {
		t.Errorf("diagnostic must name the kind, got:\n%s", joined)
	}
}

func TestWindowsEventLogResource_Create_Unsupported(t *testing.T) {
	fc := &fakeEventLogClient{
		applyErr: winclient.NewEventLogError(winclient.EventLogErrorUnsupported,
			"Event log Application is a classic log and cannot be disabled.", nil, nil),
	}
	r := &windowsEventLogResource{el: fc}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(context.Background())}}
	r.Create(context.Background(), resource.CreateRequest{Plan: elPlan(t, map[string]tftypes.Value{
		"enabled": tftypes.NewValue(tftypes.Bool, false),
	})}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected an unsupported diagnostic")
	}
	joined := strings.Join(elDiagSummaries(resp.Diagnostics), "\n")
	if !strings.Contains(joined, "unsupported") {
		t.Errorf("diagnostic must name the kind, got:\n%s", joined)
	}
}

func TestWindowsEventLogResource_Create_Warnings(t *testing.T) {
	// Shrink + GPO + 4 GiB classic all warn on the same apply.
	// want (5 GiB) sits below the observed file size (6 GiB) for the
	// shrink warning and above 4 GiB on a classic log for the large-size
	// warning.
	observed := okEventLogState("Application")
	observed.FileSizeBytes = 6442450944
	observed.PolicyOverride = true
	observed.MaximumSizeBytes = 6442450944 // > 4 GiB, still re-read verbatim
	fc := &fakeEventLogClient{applyOut: observed}
	r := &windowsEventLogResource{el: fc}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(context.Background())}}
	r.Create(context.Background(), resource.CreateRequest{Plan: elPlan(t, map[string]tftypes.Value{
		"maximum_size_bytes": tftypes.NewValue(tftypes.Number, int64(5368709120)),
	})}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("warnings must not error: %v", elDiagSummaries(resp.Diagnostics))
	}
	joined := strings.Join(elDiagSummaries(resp.Diagnostics), "\n")
	for _, want := range []string{"Shrinking", "Large maximum size", "Group Policy"} {
		if !strings.Contains(joined, want) {
			t.Errorf("apply warnings missing %q, got:\n%s", want, joined)
		}
	}
}

func TestWindowsEventLogResource_Create_HostRoundingPersistsPlan(t *testing.T) {
	// F01: plan 1048576 reads back host-rounded as 1052672. The host
	// converged within its own granularity, so the state keeps the planned
	// value (core consistency check passes) with a dedicated warning.
	observed := okEventLogState("Application")
	observed.MaximumSizeBytes = 1052672
	observed.FileSizeBytes = 69632 // below the plan: no shrink warning to confuse the assertion
	fc := &fakeEventLogClient{applyOut: observed}
	r := &windowsEventLogResource{el: fc}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(context.Background())}}
	r.Create(context.Background(), resource.CreateRequest{Plan: elPlan(t, map[string]tftypes.Value{
		"maximum_size_bytes": tftypes.NewValue(tftypes.Number, 1048576),
	})}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", elDiagSummaries(resp.Diagnostics))
	}
	var model windowsEventLogModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.MaximumSizeBytes.ValueInt64() != 1048576 {
		t.Errorf("state maximum_size_bytes = %d, want planned 1048576", model.MaximumSizeBytes.ValueInt64())
	}
	joined := strings.Join(elDiagSummaries(resp.Diagnostics), "\n")
	if !strings.Contains(joined, "Host rounded maximum_size_bytes") {
		t.Errorf("rounding must warn with the dedicated message, got:\n%s", joined)
	}
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

func TestWindowsEventLogResource_Read_HappyPath(t *testing.T) {
	fc := &fakeEventLogClient{readOut: okEventLogState("Application")}
	r := &windowsEventLogResource{el: fc}

	req := resource.ReadRequest{State: elState(t, nil)}
	resp := &resource.ReadResponse{State: elState(t, nil)}
	r.Read(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", elDiagSummaries(resp.Diagnostics))
	}
	var model windowsEventLogModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.ID.ValueString() != "Application" || !model.IsClassicLog.ValueBool() {
		t.Errorf("unexpected state: id=%q classic=%v", model.ID.ValueString(), model.IsClassicLog.ValueBool())
	}
	// Counters refresh verbatim (informational, never diffed).
	if model.RecordCount.ValueInt64() != 1234 || model.FileSizeBytes.ValueInt64() != 2105344 {
		t.Errorf("unexpected counters: %+v", model)
	}
}

func TestWindowsEventLogResource_Read_MissingRemoves(t *testing.T) {
	// Nil result: the log was removed out-of-band.
	fc := &fakeEventLogClient{readOut: nil}
	r := &windowsEventLogResource{el: fc}

	req := resource.ReadRequest{State: elState(t, nil)}
	resp := &resource.ReadResponse{State: elState(t, nil)}
	r.Read(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("missing log must RemoveResource, not error: %v", elDiagSummaries(resp.Diagnostics))
	}
	if !resp.State.Raw.IsNull() {
		t.Error("state should be null (RemoveResource) when the log is gone")
	}
}

func TestWindowsEventLogResource_Read_NotFoundRemoves(t *testing.T) {
	// Typed not_found: same outcome as nil.
	fc := &fakeEventLogClient{
		readErr: winclient.NewEventLogError(winclient.EventLogErrorNotFound, "gone", nil, nil),
	}
	r := &windowsEventLogResource{el: fc}

	req := resource.ReadRequest{State: elState(t, nil)}
	resp := &resource.ReadResponse{State: elState(t, nil)}
	r.Read(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("not_found must RemoveResource, not error: %v", elDiagSummaries(resp.Diagnostics))
	}
	if !resp.State.Raw.IsNull() {
		t.Error("state should be null (RemoveResource) on not_found")
	}
}

func TestWindowsEventLogResource_Read_OtherErrorIsDiagnostic(t *testing.T) {
	fc := &fakeEventLogClient{
		readErr: winclient.NewEventLogError(winclient.EventLogErrorAccessDenied, "denied", nil, nil),
	}
	r := &windowsEventLogResource{el: fc}

	req := resource.ReadRequest{State: elState(t, nil)}
	resp := &resource.ReadResponse{State: elState(t, nil)}
	r.Read(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("access_denied must surface a diagnostic, not RemoveResource")
	}
}

func TestWindowsEventLogResource_Read_HostRoundingKeepsPrior(t *testing.T) {
	// F01 residual R01: prior 1048576 (conforming), host reads back 1052672
	// (rounded). Refresh must keep the prior value with an informative
	// warning so the plan stays empty instead of flipping to the raw value.
	observed := okEventLogState("Application")
	observed.MaximumSizeBytes = 1052672
	fc := &fakeEventLogClient{readOut: observed}
	r := &windowsEventLogResource{el: fc}

	prior := elState(t, map[string]tftypes.Value{
		"maximum_size_bytes": tftypes.NewValue(tftypes.Number, 1048576),
	})
	resp := &resource.ReadResponse{State: elState(t, nil)}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", elDiagSummaries(resp.Diagnostics))
	}
	var model windowsEventLogModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.MaximumSizeBytes.ValueInt64() != 1048576 {
		t.Errorf("state maximum_size_bytes = %d, want prior 1048576", model.MaximumSizeBytes.ValueInt64())
	}
	joined := strings.Join(elDiagSummaries(resp.Diagnostics), "\n")
	if !strings.Contains(joined, "normalized to prior state") {
		t.Errorf("rounding must warn with the prior-state message, got:\n%s", joined)
	}
}

func TestWindowsEventLogResource_Read_HostRoundingNoPriorNormalizesToNearest(t *testing.T) {
	// No prior anchor (unmanaged/null): a rounded read-back still maps to
	// the nearest valid multiple so the state never holds a non-conforming
	// size that Update would reject with invalid_size.
	observed := okEventLogState("Application")
	observed.MaximumSizeBytes = 1052672
	fc := &fakeEventLogClient{readOut: observed}
	r := &windowsEventLogResource{el: fc}

	resp := &resource.ReadResponse{State: elState(t, nil)}
	r.Read(context.Background(), resource.ReadRequest{State: elState(t, nil)}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", elDiagSummaries(resp.Diagnostics))
	}
	var model windowsEventLogModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.MaximumSizeBytes.ValueInt64() != 1048576 {
		t.Errorf("state maximum_size_bytes = %d, want nearest 1048576", model.MaximumSizeBytes.ValueInt64())
	}
	joined := strings.Join(elDiagSummaries(resp.Diagnostics), "\n")
	if !strings.Contains(joined, "nearest valid multiple") {
		t.Errorf("normalization must warn, got:\n%s", joined)
	}
}

func TestWindowsEventLogResource_Read_StalePoisonedStateSelfHeals(t *testing.T) {
	// A stale state already holding the raw rounded value (1052672, from
	// before the fix) self-heals on the next refresh: the prior is
	// non-conforming, so the fallback maps to the nearest multiple.
	observed := okEventLogState("Application")
	observed.MaximumSizeBytes = 1052672
	fc := &fakeEventLogClient{readOut: observed}
	r := &windowsEventLogResource{el: fc}

	prior := elState(t, map[string]tftypes.Value{
		"maximum_size_bytes": tftypes.NewValue(tftypes.Number, 1052672),
	})
	resp := &resource.ReadResponse{State: elState(t, nil)}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", elDiagSummaries(resp.Diagnostics))
	}
	var model windowsEventLogModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.MaximumSizeBytes.ValueInt64() != 1048576 {
		t.Errorf("stale rounded state must heal to 1048576, got %d", model.MaximumSizeBytes.ValueInt64())
	}
}

func TestWindowsEventLogResource_Read_NonConformingFarFromPriorNormalizes(t *testing.T) {
	// A rounded read-back far from the prior (not within host granularity)
	// is a genuine host value, not the converged request: it still maps to
	// the nearest valid multiple rather than propagating the raw value.
	observed := okEventLogState("Application")
	observed.MaximumSizeBytes = 20971520 - 4096 // 20967424, non-conforming
	fc := &fakeEventLogClient{readOut: observed}
	r := &windowsEventLogResource{el: fc}

	prior := elState(t, map[string]tftypes.Value{
		"maximum_size_bytes": tftypes.NewValue(tftypes.Number, 1048576),
	})
	resp := &resource.ReadResponse{State: elState(t, nil)}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", elDiagSummaries(resp.Diagnostics))
	}
	var model windowsEventLogModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.MaximumSizeBytes.ValueInt64() != 20971520 {
		t.Errorf("state maximum_size_bytes = %d, want nearest 20971520", model.MaximumSizeBytes.ValueInt64())
	}
}

func TestWindowsEventLogResource_Read_ConformingAndBelowFloorUntouched(t *testing.T) {
	// Exact and below-floor read-backs pass through with no normalization
	// warning: only host-rounded (>= floor, non-conforming) values map.
	for _, tc := range []struct {
		name     string
		observed int64
	}{
		{"exact", 20971520},
		{"below floor", 512},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observed := okEventLogState("Application")
			observed.MaximumSizeBytes = tc.observed
			fc := &fakeEventLogClient{readOut: observed}
			r := &windowsEventLogResource{el: fc}

			resp := &resource.ReadResponse{State: elState(t, nil)}
			r.Read(context.Background(), resource.ReadRequest{State: elState(t, nil)}, resp)

			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected diagnostics: %v", elDiagSummaries(resp.Diagnostics))
			}
			var model windowsEventLogModel
			resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
			if model.MaximumSizeBytes.ValueInt64() != tc.observed {
				t.Errorf("state maximum_size_bytes = %d, want untouched %d",
					model.MaximumSizeBytes.ValueInt64(), tc.observed)
			}
			for _, d := range resp.Diagnostics {
				if d.Severity() == diag.SeverityWarning && strings.Contains(d.Detail(), "normalized") {
					t.Errorf("untouched read-back must not warn about normalization, got: %s", d.Detail())
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Update / Delete
// ---------------------------------------------------------------------------

func TestWindowsEventLogResource_Update_HappyPath(t *testing.T) {
	st := okEventLogState("Application")
	st.MaximumSizeBytes = 1073741824
	st.LogMode = "AutoBackup"
	fc := &fakeEventLogClient{applyOut: st}
	r := &windowsEventLogResource{el: fc}

	req := resource.UpdateRequest{
		Plan: elPlan(t, map[string]tftypes.Value{
			"maximum_size_bytes": tftypes.NewValue(tftypes.Number, 1073741824),
			"retention":          tftypes.NewValue(tftypes.String, "archive"),
		}),
		State: elState(t, nil),
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(context.Background())}}
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", elDiagSummaries(resp.Diagnostics))
	}
	if fc.applyIn.MaximumSizeBytes == nil || *fc.applyIn.MaximumSizeBytes != 1073741824 {
		t.Errorf("update must forward the size delta, got %+v", fc.applyIn)
	}
	if fc.applyIn.Retention == nil || *fc.applyIn.Retention != "archive" {
		t.Errorf("update must forward the retention delta, got %+v", fc.applyIn)
	}
	if fc.applyIn.Enabled != nil || fc.applyIn.LogFilePath != nil {
		t.Errorf("update must not forward unmanaged attrs, got %+v", fc.applyIn)
	}
	var model windowsEventLogModel
	resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
	if model.Retention.ValueString() != "archive" {
		t.Errorf("state retention = %q, want archive", model.Retention.ValueString())
	}
}

func TestWindowsEventLogResource_Update_CapturesSnapshotWhenRestoreEnabledWithoutOne(t *testing.T) {
	// restore_on_destroy flipped false -> true on Update: no snapshot was
	// captured at Create, so the live pre-update state must be captured
	// before Apply (otherwise a later destroy would have nothing to restore).
	pre := okEventLogState("Application")
	live := okEventLogState("Application")
	live.MaximumSizeBytes = 1073741824
	live.LogMode = "AutoBackup"
	fc := &fakeEventLogClient{readOut: pre, applyOut: live}
	r := &windowsEventLogResource{el: fc}

	req := resource.UpdateRequest{
		Plan: elPlan(t, map[string]tftypes.Value{
			"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
		}),
		State: elState(t, nil),
	}
	allocEventLogPrivate(t, &req)
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(context.Background())}}
	allocEventLogPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", elDiagSummaries(resp.Diagnostics))
	}
	if fc.readCalls != 1 {
		t.Errorf("snapshot capture must read the live pre-update state once, reads=%d", fc.readCalls)
	}
	if fc.applyCalls != 1 {
		t.Fatalf("Apply calls = %d, want 1", fc.applyCalls)
	}
	snap, ok := getEventLogSnapshot(context.Background(), resp.Private.GetKey)
	if !ok || snap == nil {
		t.Fatal("expected a captured snapshot in private state")
	}
	if snap.MaximumSizeBytes != pre.MaximumSizeBytes || snap.LogMode != pre.LogMode {
		t.Errorf("captured snapshot = %+v, want the pre-update live state (%d/%s)", snap, pre.MaximumSizeBytes, pre.LogMode)
	}
}

func TestWindowsEventLogResource_Update_NeverOverwritesExistingSnapshot(t *testing.T) {
	// A snapshot captured at Create must survive Update verbatim: Update
	// must not re-read/replace it with the pre-update state.
	existing := okEventLogState("Application")
	existing.MaximumSizeBytes = 1048576
	existing.LogMode = "Retain"
	fc := &fakeEventLogClient{readOut: okEventLogState("Application"), applyOut: okEventLogState("Application")}
	r := &windowsEventLogResource{el: fc}

	req := resource.UpdateRequest{
		Plan: elPlan(t, map[string]tftypes.Value{
			"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
		}),
		State: elState(t, nil),
	}
	allocEventLogPrivate(t, &req)
	snapRaw, _ := json.Marshal(existing)
	if diags := req.Private.SetKey(context.Background(), eventLogPrivateKey, snapRaw); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(context.Background())}}
	allocEventLogPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", elDiagSummaries(resp.Diagnostics))
	}
	if fc.readCalls != 0 {
		t.Errorf("existing snapshot must not trigger a pre-update read, reads=%d", fc.readCalls)
	}
	if fc.applyCalls != 1 {
		t.Errorf("Apply calls = %d, want 1", fc.applyCalls)
	}
	snap, ok := getEventLogSnapshot(context.Background(), resp.Private.GetKey)
	if !ok || snap == nil {
		t.Fatal("expected the existing snapshot carried forward")
	}
	if snap.MaximumSizeBytes != 1048576 || snap.LogMode != "Retain" {
		t.Errorf("snapshot after Update = %+v, want the original Create-time snapshot verbatim", snap)
	}
}

func TestWindowsEventLogResource_Update_SnapshotCaptureFailureAbortsBeforeApply(t *testing.T) {
	fc := &fakeEventLogClient{
		readErr:  winclient.NewEventLogError(winclient.EventLogErrorAccessDenied, "denied", nil, nil),
		applyOut: okEventLogState("Application"),
	}
	r := &windowsEventLogResource{el: fc}

	req := resource.UpdateRequest{
		Plan: elPlan(t, map[string]tftypes.Value{
			"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
		}),
		State: elState(t, nil),
	}
	allocEventLogPrivate(t, &req)
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(context.Background())}}
	allocEventLogPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("snapshot capture read failure must error")
	}
	if fc.applyCalls != 0 {
		t.Error("host must not be changed when the restore snapshot cannot be captured")
	}
}

func TestWindowsEventLogResource_Update_NilPreStateAbortsBeforeApply(t *testing.T) {
	// A nil pre-update read (log vanished) must abort like Create does.
	fc := &fakeEventLogClient{applyOut: okEventLogState("Application")}
	r := &windowsEventLogResource{el: fc}

	req := resource.UpdateRequest{
		Plan: elPlan(t, map[string]tftypes.Value{
			"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
		}),
		State: elState(t, nil),
	}
	allocEventLogPrivate(t, &req)
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(context.Background())}}
	allocEventLogPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("nil pre-update state must error")
	}
	if fc.applyCalls != 0 {
		t.Error("host must not be changed when the restore snapshot cannot be captured")
	}
}

func TestWindowsEventLogResource_Update_RestoreDisabledDropsSnapshot(t *testing.T) {
	// restore_on_destroy flipped true -> false: the snapshot captured
	// earlier is not carried forward and no pre-update read happens, so
	// a later destroy is a plain state removal.
	fc := &fakeEventLogClient{readOut: okEventLogState("Application"), applyOut: okEventLogState("Application")}
	r := &windowsEventLogResource{el: fc}

	req := resource.UpdateRequest{
		Plan:  elPlan(t, nil), // restore_on_destroy defaults to false
		State: elState(t, nil),
	}
	allocEventLogPrivate(t, &req)
	snapRaw, _ := json.Marshal(okEventLogState("Application"))
	if diags := req.Private.SetKey(context.Background(), eventLogPrivateKey, snapRaw); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(context.Background())}}
	allocEventLogPrivate(t, resp)
	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", elDiagSummaries(resp.Diagnostics))
	}
	if fc.readCalls != 0 || fc.applyCalls != 1 {
		t.Errorf("restore disabled: reads=%d applies=%d, want 0/1", fc.readCalls, fc.applyCalls)
	}
	if raw, _ := resp.Private.GetKey(context.Background(), eventLogPrivateKey); len(raw) != 0 {
		t.Error("restore_on_destroy=false must drop the snapshot from private state")
	}
}

func TestWindowsEventLogResource_Update_LateEnableSequenceRecaptures(t *testing.T) {
	// false -> true captures the then-live state, true -> false drops it,
	// and a second false -> true re-captures the state live at that
	// moment (not the dropped snapshot from the first enablement).
	pre1 := okEventLogState("Application")
	pre2 := okEventLogState("Application")
	pre2.MaximumSizeBytes = 33554432
	fc := &fakeEventLogClient{readOut: pre1, applyOut: okEventLogState("Application")}
	r := &windowsEventLogResource{el: fc}
	ctx := context.Background()
	restoreTrue := map[string]tftypes.Value{"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true)}

	// Step 1: late enablement captures pre1.
	req1 := resource.UpdateRequest{Plan: elPlan(t, restoreTrue), State: elState(t, nil)}
	allocEventLogPrivate(t, &req1)
	resp1 := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(ctx)}}
	allocEventLogPrivate(t, resp1)
	r.Update(ctx, req1, resp1)
	if resp1.Diagnostics.HasError() {
		t.Fatalf("step 1 diags: %v", elDiagSummaries(resp1.Diagnostics))
	}
	snap1, ok := getEventLogSnapshot(ctx, resp1.Private.GetKey)
	if !ok || snap1 == nil || snap1.MaximumSizeBytes != pre1.MaximumSizeBytes {
		t.Fatalf("step 1 snapshot = %+v, want pre1", snap1)
	}
	raw1, _ := resp1.Private.GetKey(ctx, eventLogPrivateKey)

	// Step 2: disabling drops the snapshot without reading.
	fc.readOut = pre2
	req2 := resource.UpdateRequest{Plan: elPlan(t, nil), State: elState(t, nil)}
	allocEventLogPrivate(t, &req2)
	if diags := req2.Private.SetKey(ctx, eventLogPrivateKey, raw1); diags.HasError() {
		t.Fatalf("seed step 2 snapshot: %v", diags)
	}
	resp2 := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(ctx)}}
	allocEventLogPrivate(t, resp2)
	r.Update(ctx, req2, resp2)
	if resp2.Diagnostics.HasError() {
		t.Fatalf("step 2 diags: %v", elDiagSummaries(resp2.Diagnostics))
	}
	if fc.readCalls != 1 {
		t.Errorf("step 2 must not read, reads=%d", fc.readCalls)
	}
	if raw, _ := resp2.Private.GetKey(ctx, eventLogPrivateKey); len(raw) != 0 {
		t.Fatal("step 2 must drop the snapshot")
	}

	// Step 3: re-enabling re-captures the now-live state (pre2).
	req3 := resource.UpdateRequest{Plan: elPlan(t, restoreTrue), State: elState(t, nil)}
	allocEventLogPrivate(t, &req3)
	resp3 := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(ctx)}}
	allocEventLogPrivate(t, resp3)
	r.Update(ctx, req3, resp3)
	if resp3.Diagnostics.HasError() {
		t.Fatalf("step 3 diags: %v", elDiagSummaries(resp3.Diagnostics))
	}
	if fc.readCalls != 2 {
		t.Errorf("step 3 must re-capture with one more read, reads=%d", fc.readCalls)
	}
	snap3, ok := getEventLogSnapshot(ctx, resp3.Private.GetKey)
	if !ok || snap3 == nil || snap3.MaximumSizeBytes != pre2.MaximumSizeBytes {
		t.Errorf("step 3 snapshot = %+v, want the state live at the second enablement (pre2)", snap3)
	}
}

func TestWindowsEventLogResource_Delete_DefaultNoRemoteChange(t *testing.T) {
	fc := &fakeEventLogClient{restoreOut: okEventLogState("Application")}
	r := &windowsEventLogResource{el: fc}

	req := resource.DeleteRequest{State: elState(t, nil)}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", elDiagSummaries(resp.Diagnostics))
	}
	if fc.restoreIn.Name != "" {
		t.Errorf("default delete must make no remote change, got restore of %+v", fc.restoreIn)
	}
}

func TestWindowsEventLogResource_Delete_Restore(t *testing.T) {
	fc := &fakeEventLogClient{restoreOut: okEventLogState("Application")}
	r := &windowsEventLogResource{el: fc}

	want := okEventLogState("Application")
	want.MaximumSizeBytes = 1073741824
	want.LogMode = "Retain"
	snap, _ := json.Marshal(want)

	state := elState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})
	req := resource.DeleteRequest{State: state}
	allocEventLogPrivate(t, &req)
	if diags := req.Private.SetKey(context.Background(), eventLogPrivateKey, snap); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", elDiagSummaries(resp.Diagnostics))
	}
	if fc.restoreIn.Name != "Application" || fc.restoreIn.MaximumSizeBytes != 1073741824 || fc.restoreIn.LogMode != "Retain" {
		t.Errorf("restore must re-apply the captured snapshot verbatim, got %+v", fc.restoreIn)
	}
}

func TestWindowsEventLogResource_Delete_RestoreRoundedSnapshotWarns(t *testing.T) {
	// F01: a host-rounded snapshot (1052672) is replayed normalized to the
	// nearest valid multiple with a dedicated warning; the provider keeps
	// passing the captured snapshot through (normalization happens in the
	// client).
	fc := &fakeEventLogClient{restoreOut: okEventLogState("Application")}
	r := &windowsEventLogResource{el: fc}

	want := okEventLogState("Application")
	want.MaximumSizeBytes = 1052672
	snap, _ := json.Marshal(want)

	state := elState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})
	req := resource.DeleteRequest{State: state}
	allocEventLogPrivate(t, &req)
	if diags := req.Private.SetKey(context.Background(), eventLogPrivateKey, snap); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", elDiagSummaries(resp.Diagnostics))
	}
	if fc.restoreIn.MaximumSizeBytes != 1052672 {
		t.Errorf("provider must pass the captured snapshot through, got %+v", fc.restoreIn)
	}
	joined := strings.Join(elDiagSummaries(resp.Diagnostics), "\n")
	if !strings.Contains(joined, "rounded to nearest valid multiple") {
		t.Errorf("rounded snapshot must warn, got:\n%s", joined)
	}
}

func TestWindowsEventLogResource_Delete_RestoreWarnsOnPolicyOverride(t *testing.T) {
	restored := okEventLogState("Application")
	restored.PolicyOverride = true
	fc := &fakeEventLogClient{restoreOut: restored}
	r := &windowsEventLogResource{el: fc}

	want := okEventLogState("Application")
	snap, _ := json.Marshal(want)

	state := elState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})
	req := resource.DeleteRequest{State: state}
	allocEventLogPrivate(t, &req)
	if diags := req.Private.SetKey(context.Background(), eventLogPrivateKey, snap); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", elDiagSummaries(resp.Diagnostics))
	}
	foundWarn := false
	for _, d := range resp.Diagnostics {
		if d.Severity() == diag.SeverityWarning {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Error("restore readback with policy_override must warn on Delete")
	}
}

func TestWindowsEventLogResource_Delete_RestoreMissingSnapshotWarns(t *testing.T) {
	fc := &fakeEventLogClient{restoreOut: okEventLogState("Application")}
	r := &windowsEventLogResource{el: fc}

	state := elState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})
	// No snapshot seeded on this DeleteRequest (Private is nil, which
	// GetKey tolerates as "no snapshot"): warn, don't error or restore.
	req := resource.DeleteRequest{State: state}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("missing snapshot must warn, not error: %v", elDiagSummaries(resp.Diagnostics))
	}
	if fc.restoreIn.Name != "" {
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

func TestWindowsEventLogResource_Delete_CorruptSnapshotWarns(t *testing.T) {
	fc := &fakeEventLogClient{restoreOut: okEventLogState("Application")}
	r := &windowsEventLogResource{el: fc}

	state := elState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})
	req := resource.DeleteRequest{State: state}
	allocEventLogPrivate(t, &req)
	// Unreadable snapshot: valid JSON that cannot unmarshal into
	// EventLogState reports !ok via getEventLogSnapshot — Delete must warn
	// (same as the missing-snapshot path) and leave the host untouched.
	if diags := req.Private.SetKey(context.Background(), eventLogPrivateKey, []byte(`"corrupt"`)); diags.HasError() {
		t.Fatalf("seed corrupt snapshot: %v", diags)
	}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("corrupt snapshot must warn, not error: %v", elDiagSummaries(resp.Diagnostics))
	}
	if fc.restoreIn.Name != "" {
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

// TestWindowsEventLogResource_Delete_RestoreVerifyFailureKeepsStateForRetry621
// covers C3 at handler level: with restore_on_destroy, a Restore that fails
// verification (the new #621 unknown error) must surface an error diagnostic
// and leave state and the private snapshot untouched so a retry is possible.
//
// Limitation (honest scope): this harness calls the Delete handler directly,
// without the framework server, so it cannot observe the framework's own
// decision to retain prior state/private on an error diagnostic. What it
// proves is the handler-level contract the framework retention builds on:
// the error diagnostic is raised, the handler does not remove or mutate the
// (pre-seeded) response state, the request private snapshot is byte-identical
// afterwards, and a second Delete with the same request snapshot succeeds
// once Restore converges. Live-host/framework retention remains lab proof.
func TestWindowsEventLogResource_Delete_RestoreVerifyFailureKeepsStateForRetry621(t *testing.T) {
	ctx := context.Background()
	verifyErr := winclient.NewEventLogError(
		winclient.EventLogErrorUnknown,
		"event log change did not take effect: requested maximum_size_bytes 20971520, host reports 1048576",
		nil,
		map[string]string{"log": "Application", "policy_override": "true"},
	)
	fc := &fakeEventLogClient{restoreErr: verifyErr}
	r := &windowsEventLogResource{el: fc}

	wantSnap := okEventLogState("Application")
	snapRaw, _ := json.Marshal(wantSnap)

	state := elState(t, map[string]tftypes.Value{
		"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true),
	})
	req := resource.DeleteRequest{State: state}
	allocEventLogPrivate(t, &req)
	if diags := req.Private.SetKey(ctx, eventLogPrivateKey, snapRaw); diags.HasError() {
		t.Fatalf("seed snapshot: %v", diags)
	}
	// Pre-seed the response state with the prior state so a handler-level
	// RemoveResource (or any mutation) would be observable.
	resp := &resource.DeleteResponse{State: state}
	beforeRaw := state.Raw

	r.Delete(ctx, req, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatalf("Restore verification failure must error Delete, got diagnostics: %v", elDiagSummaries(resp.Diagnostics))
	}
	joined := strings.Join(elDiagSummaries(resp.Diagnostics), "\n")
	for _, want := range []string{
		"Error restoring Windows event log",
		"unknown",
		"did not take effect",
		"requested maximum_size_bytes 20971520",
		"host reports 1048576",
		"policy_override=true",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("diagnostic missing %q, got:\n%s", want, joined)
		}
	}
	if fc.restoreIn.Name != "Application" || fc.restoreIn.MaximumSizeBytes != wantSnap.MaximumSizeBytes ||
		fc.restoreIn.LogMode != wantSnap.LogMode {
		t.Errorf("Restore must be attempted with the captured snapshot, got %+v", fc.restoreIn)
	}
	// Handler must not have removed/mutated state: pre-seeded response state
	// is still the non-null prior state, unchanged.
	if resp.State.Raw.IsNull() {
		t.Error("handler removed state on Restore failure (RemoveResource effect)")
	}
	if !resp.State.Raw.Equal(beforeRaw) {
		t.Error("handler mutated response state on Restore failure")
	}
	// Request private snapshot untouched, byte-for-byte and semantically.
	rawAfter, diags := req.Private.GetKey(ctx, eventLogPrivateKey)
	if diags.HasError() {
		t.Fatalf("GetKey after failed Delete: %v", diags)
	}
	if string(rawAfter) != string(snapRaw) {
		t.Errorf("private snapshot changed after failed Delete:\n got %s\nwant %s", rawAfter, snapRaw)
	}
	snapAfter, ok := getEventLogSnapshot(ctx, req.Private.GetKey)
	if !ok || snapAfter == nil || snapAfter.MaximumSizeBytes != wantSnap.MaximumSizeBytes || snapAfter.LogMode != wantSnap.LogMode {
		t.Errorf("snapshot after failed Delete = %+v (ok=%v), want the seeded snapshot", snapAfter, ok)
	}

	// Retry possible: with the same request (state + private snapshot) and a
	// now-converging Restore, a second Delete succeeds and re-applies the
	// snapshot.
	fc.restoreErr = nil
	fc.restoreOut = okEventLogState("Application")
	respRetry := &resource.DeleteResponse{State: state}
	r.Delete(ctx, req, respRetry)
	if respRetry.Diagnostics.HasError() {
		t.Fatalf("retry with converging Restore must succeed: %v", elDiagSummaries(respRetry.Diagnostics))
	}
	if fc.restoreIn.Name != "Application" || fc.restoreIn.MaximumSizeBytes != wantSnap.MaximumSizeBytes {
		t.Errorf("retry must re-apply the retained snapshot, got %+v", fc.restoreIn)
	}
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

func TestWindowsEventLogResource_ImportState_HappyPath(t *testing.T) {
	for _, name := range []string{"Application", "Microsoft-Windows-PowerShell/Operational"} {
		t.Run(name, func(t *testing.T) {
			st := okEventLogState(name)
			if name != "Application" {
				st = okModernEventLogState(name)
			}
			fc := &fakeEventLogClient{readOut: st}
			r := &windowsEventLogResource{el: fc}

			req := resource.ImportStateRequest{ID: name}
			resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(context.Background())}}
			allocEventLogPrivate(t, resp)
			r.ImportState(context.Background(), req, resp)

			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected diagnostics: %v", elDiagSummaries(resp.Diagnostics))
			}
			var model windowsEventLogModel
			resp.Diagnostics.Append(resp.State.Get(context.Background(), &model)...)
			if model.Name.ValueString() != name || model.ID.ValueString() != name {
				t.Errorf("unexpected imported state: name=%q id=%q", model.Name.ValueString(), model.ID.ValueString())
			}
			if model.RestoreOnDestroy.ValueBool() {
				t.Error("imported restore_on_destroy must default to false")
			}
			// The observed values become the restore snapshot.
			raw, diags := resp.Private.GetKey(context.Background(), eventLogPrivateKey)
			if diags.HasError() || len(raw) == 0 {
				t.Fatalf("import must capture the restore snapshot: %v", diags)
			}
		})
	}
}

func TestWindowsEventLogResource_ImportState_InvalidID(t *testing.T) {
	r := &windowsEventLogResource{el: &fakeEventLogClient{readOut: okEventLogState("Application")}}
	req := resource.ImportStateRequest{ID: "   "}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(context.Background())}}
	allocEventLogPrivate(t, resp)
	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected diagnostic error for an empty import ID")
	}
}

func TestWindowsEventLogResource_ImportState_MissingLog(t *testing.T) {
	r := &windowsEventLogResource{el: &fakeEventLogClient{readOut: nil}}
	req := resource.ImportStateRequest{ID: "NoSuchLog"}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(context.Background())}}
	allocEventLogPrivate(t, resp)
	r.ImportState(context.Background(), req, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected diagnostic error for a missing log")
	}
}

// ---------------------------------------------------------------------------
// Timeouts: a stalled remote command must surface a bounded diagnostic
// ---------------------------------------------------------------------------

func TestWindowsEventLogSchema_HasTimeoutsBlock(t *testing.T) {
	s := windowsEventLogSchemaDefinition(context.Background())
	if _, ok := s.Attributes["timeouts"]; !ok {
		t.Fatal("schema missing timeouts block: CRUD must be time-bounded")
	}
}

// hangEventLogClient simulates a stalled transport: Apply blocks until the
// passed context is done, then returns the context error.
type hangEventLogClient struct {
	fakeEventLogClient
}

func (f *hangEventLogClient) Apply(ctx context.Context, _ string, _ winclient.EventLogSettings) (*winclient.EventLogState, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// elTimeoutsRaw builds the raw tftypes value for a timeouts block carrying
// the given per-operation durations.
func elTimeoutsRaw(durations map[string]string) tftypes.Value {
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

func TestWindowsEventLogResource_Create_StalledTransportIsBounded(t *testing.T) {
	r := &windowsEventLogResource{el: &hangEventLogClient{}}

	req := resource.CreateRequest{Plan: elPlan(t, map[string]tftypes.Value{
		"timeouts": elTimeoutsRaw(map[string]string{"create": "200ms"}),
	})}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(context.Background())}}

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

func TestWindowsEventLogModel_PreservesTimeouts(t *testing.T) {
	ctx := context.Background()
	prior := windowsEventLogModel{
		Timeouts: mustEventLogTimeouts(t, map[string]string{"create": "5m"}),
	}
	m := prior
	st := okEventLogState("Application")
	projected := eventLogStateToModel(st)
	projected.Timeouts = m.Timeouts
	got, diags := projected.Timeouts.Create(ctx, eventLogDefaultTimeout)
	if diags.HasError() {
		t.Fatalf("Timeouts.Create: %v", diags)
	}
	if got != 5*time.Minute {
		t.Errorf("Timeouts not preserved through projection: create = %v, want 5m", got)
	}
}

// mustEventLogTimeouts decodes elTimeoutsRaw through the resource schema,
// the same path the framework takes for real plans.
func mustEventLogTimeouts(t *testing.T, durations map[string]string) timeouts.Value {
	t.Helper()
	ctx := context.Background()
	plan := tfsdk.Plan{
		Schema: windowsEventLogSchemaDefinition(ctx),
		Raw: elObj(map[string]tftypes.Value{
			"timeouts": elTimeoutsRaw(durations),
		}),
	}
	var m windowsEventLogModel
	if diags := plan.Get(ctx, &m); diags.HasError() {
		t.Fatalf("plan.Get timeouts: %v", diags)
	}
	return m.Timeouts
}

func TestEventLogErrorDiag_Kinds(t *testing.T) {
	for _, kind := range []winclient.EventLogErrorKind{
		winclient.EventLogErrorNotFound,
		winclient.EventLogErrorAccessDenied,
		winclient.EventLogErrorUnsupported,
		winclient.EventLogErrorInvalidSize,
		winclient.EventLogErrorUnknown,
	} {
		var diags diag.Diagnostics
		addEventLogDiag(&diags, "Error creating Windows event log",
			winclient.NewEventLogError(kind, "boom", nil, map[string]string{"log": "Application"}))
		if !diags.HasError() {
			t.Fatalf("kind %q: expected an error diagnostic", kind)
		}
		joined := strings.Join(elDiagSummaries(diags), "\n")
		if !strings.Contains(joined, string(kind)) {
			t.Errorf("kind %q: diagnostic must name the kind, got:\n%s", kind, joined)
		}
	}
}

func TestEventLogSnapshot_RoundTrip(t *testing.T) {
	ctx := context.Background()
	// setEventLogSnapshot/getEventLogSnapshot round-trip through injectable
	// closures so the JSON private-state format is pinned.
	store := map[string][]byte{}
	setKey := func(_ context.Context, k string, v []byte) diag.Diagnostics {
		store[k] = v
		return nil
	}
	getKey := func(_ context.Context, k string) ([]byte, diag.Diagnostics) {
		return store[k], nil
	}
	want := okEventLogState("Application")
	if err := setEventLogSnapshot(ctx, setKey, want); err != nil {
		t.Fatalf("set: %v", err)
	}
	got, ok := getEventLogSnapshot(ctx, getKey)
	if !ok || got == nil {
		t.Fatal("expected a snapshot back")
	}
	if got.Name != "Application" || got.MaximumSizeBytes != 20971520 || got.LogMode != "Circular" {
		t.Errorf("snapshot round-trip lost data: %+v", got)
	}
	// Empty store: no snapshot, still ok.
	got, ok = getEventLogSnapshot(ctx, func(_ context.Context, _ string) ([]byte, diag.Diagnostics) {
		return nil, nil
	})
	if !ok || got != nil {
		t.Errorf("empty store must be (nil, true), got (%+v, %v)", got, ok)
	}
	// Corrupt JSON: not ok.
	got, ok = getEventLogSnapshot(ctx, func(_ context.Context, _ string) ([]byte, diag.Diagnostics) {
		return []byte("{nope"), nil
	})
	if ok {
		t.Errorf("corrupt snapshot must not be ok, got %+v", got)
	}
}

func TestWindowsEventLogResource_Configure(t *testing.T) {
	r := &windowsEventLogResource{}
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
// Restore snapshot (#658): captured attribute, ModifyPlan detection,
// re-baseline on Update, provenance meta, Delete origin messaging
// ---------------------------------------------------------------------------

func TestWindowsEventLogRestoreSnapshot658(t *testing.T) {
	ctx := context.Background()
	trueVal := map[string]tftypes.Value{"restore_on_destroy": tftypes.NewValue(tftypes.Bool, true)}
	diagJoined := func(d diag.Diagnostics) string { return strings.Join(elDiagSummaries(d), "\n") }

	runModifyPlan := func(t *testing.T, planOver, stateOver map[string]tftypes.Value, seed []byte) (windowsEventLogModel, diag.Diagnostics) {
		t.Helper()
		r := &windowsEventLogResource{}
		plan := elPlan(t, planOver)
		req := resource.ModifyPlanRequest{
			Config: elConfig(t, planOver),
			Plan:   plan,
			State:  elState(t, stateOver),
		}
		allocPrivate(t, &req)
		if seed != nil {
			if diags := req.Private.SetKey(ctx, eventLogPrivateKey, seed); diags.HasError() {
				t.Fatalf("seed snapshot: %v", diags)
			}
		}
		resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: plan.Schema, Raw: plan.Raw.Copy()}}
		r.ModifyPlan(ctx, req, resp)
		var m windowsEventLogModel
		if d := resp.Plan.Get(ctx, &m); d.HasError() {
			t.Fatalf("plan Get: %v", d)
		}
		return m, resp.Diagnostics
	}
	snapRaw, _ := json.Marshal(okEventLogState("Application"))

	t.Run("ModifyPlan true+absent warns and plans unknown", func(t *testing.T) {
		m, diags := runModifyPlan(t, trueVal, trueVal, nil)
		if !m.RestoreSnapshotCaptured.IsUnknown() {
			t.Errorf("captured = %v, want unknown (forces re-baselining Update)", m.RestoreSnapshotCaptured)
		}
		if !strings.Contains(diagJoined(diags), "Destroy will not restore") {
			t.Errorf("missing warning = %q", diagJoined(diags))
		}
	})
	t.Run("ModifyPlan true+present plans true without warning", func(t *testing.T) {
		m, diags := runModifyPlan(t, trueVal, trueVal, snapRaw)
		if !m.RestoreSnapshotCaptured.ValueBool() {
			t.Errorf("captured = %v, want true", m.RestoreSnapshotCaptured)
		}
		if strings.Contains(diagJoined(diags), "Destroy will not restore") {
			t.Errorf("present snapshot must not warn, got %q", diagJoined(diags))
		}
	})
	t.Run("ModifyPlan false plans false without warning", func(t *testing.T) {
		m, diags := runModifyPlan(t, nil, nil, nil)
		if m.RestoreSnapshotCaptured.ValueBool() || m.RestoreSnapshotCaptured.IsUnknown() {
			t.Errorf("captured = %v, want known false", m.RestoreSnapshotCaptured)
		}
		if len(diags) != 0 {
			t.Errorf("false flag must not diagnose, got %v", diags)
		}
	})
	t.Run("ModifyPlan null plan/state is a no-op", func(t *testing.T) {
		r := &windowsEventLogResource{}
		s := windowsEventLogSchemaDefinition(ctx)
		fullPlan := elPlan(t, trueVal)
		nullState := tfsdk.State{Schema: s, Raw: tftypes.NewValue(elObjType(), nil)}
		resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: fullPlan.Raw.Copy()}}
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{Config: elConfig(t, trueVal), Plan: fullPlan, State: nullState}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("null-state ModifyPlan diags: %v", resp.Diagnostics)
		}
		if !resp.Plan.Raw.Equal(fullPlan.Raw) {
			t.Error("null-state ModifyPlan must leave the plan untouched")
		}
		nullPlan := tfsdk.Plan{Schema: s, Raw: tftypes.NewValue(elObjType(), nil)}
		respDestroy := &resource.ModifyPlanResponse{Plan: nullPlan}
		r.ModifyPlan(ctx, resource.ModifyPlanRequest{Plan: nullPlan, State: elState(t, trueVal)}, respDestroy)
		if respDestroy.Diagnostics.HasError() || !respDestroy.Plan.Raw.IsNull() {
			t.Error("null-plan ModifyPlan must be a no-op")
		}
	})
	t.Run("Read true+absent captured false + warning; present true; legacy fills", func(t *testing.T) {
		// Absent: flag true, no private snapshot.
		fc := &fakeEventLogClient{readOut: okEventLogState("Application")}
		r := &windowsEventLogResource{el: fc}
		req := resource.ReadRequest{State: elState(t, trueVal)}
		allocPrivate(t, &req)
		resp := &resource.ReadResponse{State: elState(t, nil)}
		r.Read(ctx, req, resp)
		var m windowsEventLogModel
		resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
		if m.RestoreSnapshotCaptured.ValueBool() {
			t.Error("Read true+absent: captured must be false")
		}
		if !strings.Contains(diagJoined(resp.Diagnostics), "Destroy will not restore") {
			t.Errorf("Read true+absent must warn, got %q", diagJoined(resp.Diagnostics))
		}
		// Present + legacy state (captured attr null in prior state): Read fills true.
		fc2 := &fakeEventLogClient{readOut: okEventLogState("Application")}
		r2 := &windowsEventLogResource{el: fc2}
		legacyOver := map[string]tftypes.Value{
			"restore_on_destroy":        tftypes.NewValue(tftypes.Bool, true),
			"restore_snapshot_captured": tftypes.NewValue(tftypes.Bool, nil),
		}
		req2 := resource.ReadRequest{State: elState(t, legacyOver)}
		allocPrivate(t, &req2)
		if diags := req2.Private.SetKey(ctx, eventLogPrivateKey, snapRaw); diags.HasError() {
			t.Fatalf("seed: %v", diags)
		}
		resp2 := &resource.ReadResponse{State: elState(t, nil)}
		r2.Read(ctx, req2, resp2)
		var m2 windowsEventLogModel
		resp2.Diagnostics.Append(resp2.State.Get(ctx, &m2)...)
		if !m2.RestoreSnapshotCaptured.ValueBool() {
			t.Error("Read present (legacy state): captured must fill true")
		}
		if strings.Contains(diagJoined(resp2.Diagnostics), "Destroy will not restore") {
			t.Errorf("Read present must not warn, got %q", diagJoined(resp2.Diagnostics))
		}
	})
	t.Run("Update re-baseline captures and warns", func(t *testing.T) {
		fc := &fakeEventLogClient{readOut: okEventLogState("Application"), applyOut: okEventLogState("Application")}
		r := &windowsEventLogResource{el: fc}
		req := resource.UpdateRequest{Plan: elPlan(t, trueVal), State: elState(t, trueVal)}
		allocPrivate(t, &req)
		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(ctx)}}
		allocPrivate(t, resp)
		r.Update(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Update diags: %v", elDiagSummaries(resp.Diagnostics))
		}
		if fc.applyCalls != 1 {
			t.Fatalf("Apply calls = %d, want 1", fc.applyCalls)
		}
		var m windowsEventLogModel
		resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
		if !m.RestoreSnapshotCaptured.ValueBool() {
			t.Error("re-baseline Update final captured must be true")
		}
		if !strings.Contains(diagJoined(resp.Diagnostics), "re-baselined") || !strings.Contains(diagJoined(resp.Diagnostics), "pre-Terraform values were never captured") {
			t.Errorf("re-baseline warning missing, got %q", diagJoined(resp.Diagnostics))
		}
		if meta := getRestoreSnapshotMeta(ctx, resp.Private.GetKey); meta.Origin != restoreOriginRebaseline {
			t.Errorf("meta origin = %q, want rebaseline", meta.Origin)
		}
	})
	t.Run("Update re-baseline capture failure aborts before Apply", func(t *testing.T) {
		fc := &fakeEventLogClient{
			readErr:  winclient.NewEventLogError(winclient.EventLogErrorAccessDenied, "denied", nil, nil),
			applyOut: okEventLogState("Application"),
		}
		r := &windowsEventLogResource{el: fc}
		req := resource.UpdateRequest{Plan: elPlan(t, trueVal), State: elState(t, trueVal)}
		allocPrivate(t, &req)
		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(ctx)}}
		allocPrivate(t, resp)
		r.Update(ctx, req, resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("capture failure must error")
		}
		if fc.applyCalls != 0 {
			t.Error("host must not be changed when the re-baseline capture fails")
		}
	})
	t.Run("Update late-enable has no re-baseline warning", func(t *testing.T) {
		fc := &fakeEventLogClient{readOut: okEventLogState("Application"), applyOut: okEventLogState("Application")}
		r := &windowsEventLogResource{el: fc}
		req := resource.UpdateRequest{Plan: elPlan(t, trueVal), State: elState(t, nil)}
		allocPrivate(t, &req)
		resp := &resource.UpdateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(ctx)}}
		allocPrivate(t, resp)
		r.Update(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Update diags: %v", elDiagSummaries(resp.Diagnostics))
		}
		var m windowsEventLogModel
		resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
		if !m.RestoreSnapshotCaptured.ValueBool() {
			t.Error("late-enable final captured must be true")
		}
		if strings.Contains(diagJoined(resp.Diagnostics), "re-baselined") {
			t.Errorf("late-enable must not warn re-baseline, got %q", diagJoined(resp.Diagnostics))
		}
		if meta := getRestoreSnapshotMeta(ctx, resp.Private.GetKey); meta.Origin != restoreOriginLateEnable {
			t.Errorf("meta origin = %q, want late_enable", meta.Origin)
		}
	})
	t.Run("Create captured follows the flag, meta create", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			plan map[string]tftypes.Value
			want bool
		}{
			{"flag false", nil, false},
			{"flag true", trueVal, true},
		} {
			fc := &fakeEventLogClient{readOut: okEventLogState("Application"), applyOut: okEventLogState("Application")}
			r := &windowsEventLogResource{el: fc}
			resp := &resource.CreateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(ctx)}}
			allocPrivate(t, resp)
			r.Create(ctx, resource.CreateRequest{Plan: elPlan(t, tc.plan)}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("%s Create diags: %v", tc.name, elDiagSummaries(resp.Diagnostics))
			}
			var m windowsEventLogModel
			resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
			if m.RestoreSnapshotCaptured.ValueBool() != tc.want {
				t.Errorf("%s: captured = %v, want %v", tc.name, m.RestoreSnapshotCaptured.ValueBool(), tc.want)
			}
			meta := getRestoreSnapshotMeta(ctx, resp.Private.GetKey)
			if tc.want && meta.Origin != restoreOriginCreate {
				t.Errorf("%s: meta origin = %q, want create", tc.name, meta.Origin)
			}
			if !tc.want && meta.Origin != restoreOriginUnknown {
				t.Errorf("%s: meta = %+v, want absent/unknown", tc.name, meta)
			}
		}
	})
	t.Run("Import captured false + meta import", func(t *testing.T) {
		fc := &fakeEventLogClient{readOut: okEventLogState("Application")}
		r := &windowsEventLogResource{el: fc}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: windowsEventLogSchemaDefinition(ctx)}}
		allocPrivate(t, resp)
		r.ImportState(ctx, resource.ImportStateRequest{ID: "Application"}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Import diags: %v", elDiagSummaries(resp.Diagnostics))
		}
		var m windowsEventLogModel
		resp.Diagnostics.Append(resp.State.Get(ctx, &m)...)
		if m.RestoreSnapshotCaptured.ValueBool() {
			t.Error("import captured must be false (model flag is false)")
		}
		if meta := getRestoreSnapshotMeta(ctx, resp.Private.GetKey); meta.Origin != restoreOriginImport {
			t.Errorf("meta origin = %q, want import", meta.Origin)
		}
	})
	t.Run("Delete origin messages rebaseline and legacy", func(t *testing.T) {
		metaRaw, _ := encodeRestoreSnapshotMeta(restoreSnapshotMeta{Origin: restoreOriginRebaseline, CapturedAt: "2026-12-27T01:02:03Z"})
		fc := &fakeEventLogClient{restoreOut: okEventLogState("Application")}
		r := &windowsEventLogResource{el: fc}
		req := resource.DeleteRequest{State: elState(t, trueVal)}
		allocPrivate(t, &req)
		_ = req.Private.SetKey(ctx, eventLogPrivateKey, snapRaw)
		_ = req.Private.SetKey(ctx, restoreSnapshotMetaPrivateKey, metaRaw)
		resp := &resource.DeleteResponse{}
		r.Delete(ctx, req, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("Delete diags: %v", elDiagSummaries(resp.Diagnostics))
		}
		if !strings.Contains(diagJoined(resp.Diagnostics), "re-baselined at 2026-12-27T01:02:03Z") {
			t.Errorf("Delete must carry the re-baseline origin line, got %q", diagJoined(resp.Diagnostics))
		}
		// Legacy: snapshot without meta -> no origin line, restore still runs.
		fc2 := &fakeEventLogClient{restoreOut: okEventLogState("Application")}
		r2 := &windowsEventLogResource{el: fc2}
		req2 := resource.DeleteRequest{State: elState(t, trueVal)}
		allocPrivate(t, &req2)
		_ = req2.Private.SetKey(ctx, eventLogPrivateKey, snapRaw)
		resp2 := &resource.DeleteResponse{}
		r2.Delete(ctx, req2, resp2)
		if resp2.Diagnostics.HasError() {
			t.Fatalf("legacy Delete diags: %v", elDiagSummaries(resp2.Diagnostics))
		}
		if strings.Contains(diagJoined(resp2.Diagnostics), "Restoring values") {
			t.Errorf("legacy Delete must not add an origin line, got %q", diagJoined(resp2.Diagnostics))
		}
	})
	t.Run("schema attr is computed-only", func(t *testing.T) {
		s := windowsEventLogSchemaDefinition(ctx)
		attr, ok := s.Attributes["restore_snapshot_captured"].(schema.BoolAttribute)
		if !ok || !attr.Computed || attr.Optional || attr.Required {
			t.Errorf("restore_snapshot_captured = %+v ok=%v, want Computed-only", attr, ok)
		}
	})
}
