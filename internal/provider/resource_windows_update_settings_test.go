// Package provider — unit tests for windows_update_settings resource.
//
// These tests exercise schema, validators, the cross-attribute
// ConfigValidator, model conversions and CRUD/Import handlers without SSH.
// A fakeUpdateSettingsClient is injected into windowsUpdateSettingsResource.
//
// Singleton tri-state contract under test: null deletes the registry value
// (Not Configured), explicit false/0 writes DWORD 0, Read never removes the
// resource from state (absent keys are a valid all-null configuration), no
// attribute is ForceNew, and the Server 2019 scan-source warning is advisory.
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

// -----------------------------------------------------------------------------
// Fake UpdateSettingsClient
// -----------------------------------------------------------------------------

type fakeUpdateSettingsClient struct {
	getOut     *winclient.UpdateSettingsState
	getErr     error
	setOut     *winclient.UpdateSettingsState
	setErr     error
	pendingOut *winclient.UpdateSettingsPendingUpdates
	pendingErr error

	lastInput    winclient.UpdateSettingsInput
	getCalls     int
	setCalls     int
	pendingCalls int
}

func (f *fakeUpdateSettingsClient) GetConfig(_ context.Context) (*winclient.UpdateSettingsState, error) {
	f.getCalls++
	return f.getOut, f.getErr
}

func (f *fakeUpdateSettingsClient) SetConfig(_ context.Context, in winclient.UpdateSettingsInput) (*winclient.UpdateSettingsState, error) {
	f.setCalls++
	f.lastInput = in
	return f.setOut, f.setErr
}

func (f *fakeUpdateSettingsClient) GetPendingUpdates(_ context.Context) (*winclient.UpdateSettingsPendingUpdates, error) {
	f.pendingCalls++
	return f.pendingOut, f.pendingErr
}

// hangUpdateSettingsClient blocks SetConfig until the context is done,
// simulating a stalled transport for the timeouts test.
type hangUpdateSettingsClient struct {
	fakeUpdateSettingsClient
}

func (f *hangUpdateSettingsClient) SetConfig(ctx context.Context, _ winclient.UpdateSettingsInput) (*winclient.UpdateSettingsState, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// -----------------------------------------------------------------------------
// Pointer helpers (winclient tri-state)
// -----------------------------------------------------------------------------

func usBoolP(v bool) *bool    { return &v }
func usStrP(v string) *string { return &v }
func usIntP(v int64) *int64   { return &v }
func usScanP(v winclient.UpdateSettingsScanSource) *winclient.UpdateSettingsScanSource {
	return &v
}

// usFullState returns a rich observed state: mixed present/absent values,
// explicit false/0 values, and a Server 2022 build with a pending reboot.
func usFullState() *winclient.UpdateSettingsState {
	return &winclient.UpdateSettingsState{
		UseWSUSServer:                  usBoolP(true),
		WSUSServerURL:                  usStrP("http://wsus.corp:8530"),
		WSUSStatusServerURL:            usStrP("http://wsus.corp:8530/status"),
		AlternateDownloadServerURL:     nil,
		TargetGroupEnabled:             usBoolP(false),
		TargetGroup:                    usStrP("Servers;WSUS"),
		AllowSignedUpdatesFromIntranet: nil,
		DoNotConnectToWindowsUpdateInternetLocations: usBoolP(false),
		UseUpdateClassPolicySource:                   usBoolP(true),
		ScanSourceForFeatureUpdates:                  usScanP(winclient.UpdateSettingsScanSourceWSUS),
		ScanSourceForQualityUpdates:                  usScanP(winclient.UpdateSettingsScanSourceWindowsUpdate),
		ScanSourceForDriverUpdates:                   nil,
		ScanSourceForOtherUpdates:                    usScanP(winclient.UpdateSettingsScanSourceWSUS),
		NoAutoUpdate:                                 usBoolP(false),
		AUOptions:                                    usIntP(4),
		ScheduledInstallDay:                          usIntP(0),
		ScheduledInstallTime:                         usIntP(3),
		ScheduledInstallEveryWeek:                    usBoolP(true),
		SetActiveHours:                               usBoolP(true),
		ActiveHoursStart:                             usIntP(8),
		ActiveHoursEnd:                               usIntP(17),
		DeferQualityUpdatesEnabled:                   usBoolP(true),
		DeferQualityUpdatesPeriodInDays:              usIntP(7),
		PauseQualityUpdatesStartTime:                 usStrP("2026-12-24"),
		AllowOptionalContent:                         usIntP(2),
		SetComplianceDeadlineForQualityUpdates:       usBoolP(true),
		DeadlineForQualityUpdatesDays:                usIntP(14),
		DeadlineGracePeriodDays:                      usIntP(3),
		RebootRequired:                               true,
		OSBuild:                                      20348,
	}
}

// -----------------------------------------------------------------------------
// Schema-shaped tftypes helpers (built from the live schema type)
// -----------------------------------------------------------------------------

func usTestSchema(t *testing.T) rschema.Schema {
	t.Helper()
	r := &windowsUpdateSettingsResource{}
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Schema diags: %v", resp.Diagnostics)
	}
	return resp.Schema
}

func usObjType(t *testing.T) tftypes.Object {
	t.Helper()
	typ := usTestSchema(t).Type().TerraformType(context.Background())
	objTyp, ok := typ.(tftypes.Object)
	if !ok {
		t.Fatalf("schema terraform type = %T, want tftypes.Object", typ)
	}
	return objTyp
}

func usObj(t *testing.T, overrides map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	objTyp := usObjType(t)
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

func usState(t *testing.T, overrides map[string]tftypes.Value) tfsdk.State {
	t.Helper()
	return tfsdk.State{Schema: usTestSchema(t), Raw: usObj(t, overrides)}
}

func usPlan(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Plan {
	t.Helper()
	return tfsdk.Plan{Schema: usTestSchema(t), Raw: usObj(t, overrides)}
}

func usConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	return tfsdk.Config{Schema: usTestSchema(t), Raw: usObj(t, overrides)}
}

func usStrVal(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
func usBoolVal(b bool) tftypes.Value  { return tftypes.NewValue(tftypes.Bool, b) }
func usIntVal(n int64) tftypes.Value  { return tftypes.NewValue(tftypes.Number, n) }

// usTimeoutsVal builds a timeouts {} value with one operation set, rest null.
func usTimeoutsVal(t *testing.T, op, d string) tftypes.Value {
	t.Helper()
	objTyp := usObjType(t)
	toTyp, ok := objTyp.AttributeTypes["timeouts"].(tftypes.Object)
	if !ok {
		t.Fatalf("timeouts type = %T, want tftypes.Object", objTyp.AttributeTypes["timeouts"])
	}
	vals := make(map[string]tftypes.Value, len(toTyp.AttributeTypes))
	for name, typ := range toTyp.AttributeTypes {
		vals[name] = tftypes.NewValue(typ, nil)
	}
	if _, ok := vals[op]; !ok {
		t.Fatalf("timeouts attributes = %v, want a %q key", vals, op)
	}
	vals[op] = tftypes.NewValue(tftypes.String, d)
	return tftypes.NewValue(toTyp, vals)
}

func usDiagText(d diag.Diagnostics) string {
	parts := make([]string, 0, len(d))
	for _, x := range d {
		parts = append(parts, x.Summary()+": "+x.Detail())
	}
	return strings.Join(parts, "\n")
}

func usModelFromState(t *testing.T, st tfsdk.State) windowsUpdateSettingsModel {
	t.Helper()
	var m windowsUpdateSettingsModel
	if d := st.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v (%s)", d, usDiagText(d))
	}
	return m
}

func usWarnings(d diag.Diagnostics) []diag.Diagnostic {
	var out []diag.Diagnostic
	for _, x := range d {
		if x.Severity() == diag.SeverityWarning {
			out = append(out, x)
		}
	}
	return out
}

// -----------------------------------------------------------------------------
// Metadata + Schema
// -----------------------------------------------------------------------------

func TestUpdateSettingsMetadata(t *testing.T) {
	r := &windowsUpdateSettingsResource{}
	resp := &resource.MetadataResponse{}
	r.Metadata(context.Background(), resource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_update_settings" {
		t.Errorf("TypeName = %q, want windows_update_settings", resp.TypeName)
	}
}

var usConfigurableAttrs = []string{
	// Intranet update service
	"use_wsus_server", "wsus_server_url", "wsus_status_server_url",
	"alternate_download_server_url", "target_group_enabled", "target_group",
	"allow_signed_updates_from_intranet", "do_not_connect_to_windows_update_internet_locations",
	// Scan sources
	"use_update_class_policy_source", "scan_source_for_feature_updates",
	"scan_source_for_quality_updates", "scan_source_for_driver_updates",
	"scan_source_for_other_updates",
	// Automatic Updates
	"no_auto_update", "au_options", "scheduled_install_day", "scheduled_install_time",
	"scheduled_install_every_week", "detection_frequency_enabled",
	"detection_frequency_hours", "reschedule_wait_time_enabled",
	"reschedule_wait_time_minutes", "auto_install_minor_updates",
	// Restart behavior
	"no_auto_reboot_with_logged_on_users", "always_auto_reboot_at_scheduled_time",
	"always_auto_reboot_at_scheduled_time_minutes", "reboot_relaunch_timeout_enabled",
	"reboot_relaunch_timeout_minutes", "reboot_warning_timeout_enabled",
	"reboot_warning_timeout_minutes",
	// Active hours
	"set_active_hours", "active_hours_start", "active_hours_end",
	"set_active_hours_max_range", "active_hours_max_range",
	// Quality updates
	"defer_quality_updates_enabled", "defer_quality_updates_period_in_days",
	"pause_quality_updates_start_time", "exclude_drivers_from_quality_updates",
	"allow_optional_content", "allow_mu_update_service", "disable_dual_scan",
	// Compliance deadline + end-user access
	"set_compliance_deadline_for_quality_updates", "deadline_for_quality_updates_days",
	"deadline_grace_period_days", "deadline_no_auto_reboot_for_quality_updates",
	"disable_windows_update_access",
}

func TestUpdateSettingsSchema_AttributesAndTriStateFlags(t *testing.T) {
	if len(usConfigurableAttrs) != 47 {
		t.Fatalf("test fixture list has %d attrs, want 47", len(usConfigurableAttrs))
	}
	s := usTestSchema(t)
	for _, k := range append([]string{"id", "reboot_required", "timeouts"}, usConfigurableAttrs...) {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
	// 47 configurable + id + reboot_required + timeouts.
	if len(s.Attributes) != 50 {
		t.Errorf("schema has %d attributes, want 50", len(s.Attributes))
	}

	// Every configurable attribute is Optional-only (never Computed, never
	// Required) with no plan modifiers at all — i.e. no ForceNew anywhere.
	for _, name := range usConfigurableAttrs {
		a := s.Attributes[name]
		optional, computed, mods := usAttrFlags(t, name, a)
		if !optional || computed {
			t.Errorf("%s: optional=%v computed=%v, want optional-only", name, optional, computed)
		}
		if mods != 0 {
			t.Errorf("%s: %d plan modifiers, want 0 (no ForceNew)", name, mods)
		}
	}

	idAttr, ok := s.Attributes["id"].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("id attr type = %T", s.Attributes["id"])
	}
	if !idAttr.Computed || idAttr.Optional || idAttr.Required {
		t.Error("id must be computed only")
	}
	rrAttr, ok := s.Attributes["reboot_required"].(rschema.BoolAttribute)
	if !ok {
		t.Fatalf("reboot_required attr type = %T", s.Attributes["reboot_required"])
	}
	if !rrAttr.Computed || rrAttr.Optional || rrAttr.Required {
		t.Error("reboot_required must be computed only")
	}

	// timeouts block exposes all four operations.
	toTyp, ok := usObjType(t).AttributeTypes["timeouts"].(tftypes.Object)
	if !ok {
		t.Fatalf("timeouts terraform type = %T", usObjType(t).AttributeTypes["timeouts"])
	}
	for _, op := range []string{"create", "read", "update", "delete"} {
		if _, ok := toTyp.AttributeTypes[op]; !ok {
			t.Errorf("timeouts missing %q operation", op)
		}
	}
	if updateSettingsDefaultTimeout != 10*time.Minute {
		t.Errorf("default timeout = %v, want 10m", updateSettingsDefaultTimeout)
	}
}

func usAttrFlags(t *testing.T, name string, a rschema.Attribute) (optional, computed bool, planMods int) {
	t.Helper()
	switch attr := a.(type) {
	case rschema.StringAttribute:
		return attr.Optional, attr.Computed, len(attr.PlanModifiers)
	case rschema.BoolAttribute:
		return attr.Optional, attr.Computed, len(attr.PlanModifiers)
	case rschema.Int64Attribute:
		return attr.Optional, attr.Computed, len(attr.PlanModifiers)
	default:
		t.Fatalf("%s attr type = %T, want String/Bool/Int64Attribute", name, a)
		return false, false, 0
	}
}

func TestUpdateSettingsSchema_ResourceLevelCall(t *testing.T) {
	r := &windowsUpdateSettingsResource{}
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	if len(resp.Schema.Attributes) == 0 {
		t.Error("Schema() produced empty schema")
	}
}

func TestUpdateSettingsConfigValidators_CountAndDescription(t *testing.T) {
	r := &windowsUpdateSettingsResource{}
	vs := r.ConfigValidators(context.Background())
	if len(vs) != 1 {
		t.Fatalf("ConfigValidators len = %d, want 1", len(vs))
	}
	if vs[0].Description(context.Background()) == "" {
		t.Error("ConfigValidator Description is empty")
	}
	if vs[0].MarkdownDescription(context.Background()) == "" {
		t.Error("ConfigValidator MarkdownDescription is empty")
	}
}

// -----------------------------------------------------------------------------
// Attribute validators (string): URL, scan source enum, target group, date
// -----------------------------------------------------------------------------

func usInvokeStringValidator(t *testing.T, attrName string, val types.String) diag.Diagnostics {
	t.Helper()
	s := usTestSchema(t)
	attr, ok := s.Attributes[attrName].(rschema.StringAttribute)
	if !ok {
		t.Fatalf("%s attr type = %T", attrName, s.Attributes[attrName])
	}
	if len(attr.Validators) == 0 {
		t.Fatalf("%s has no string validators", attrName)
	}
	resp := &validator.StringResponse{}
	attr.Validators[0].ValidateString(context.Background(), validator.StringRequest{
		Path:        path.Root(attrName),
		ConfigValue: val,
	}, resp)
	return resp.Diagnostics
}

func usInvokeInt64Validator(t *testing.T, attrName string, val types.Int64) diag.Diagnostics {
	t.Helper()
	s := usTestSchema(t)
	attr, ok := s.Attributes[attrName].(rschema.Int64Attribute)
	if !ok {
		t.Fatalf("%s attr type = %T", attrName, s.Attributes[attrName])
	}
	if len(attr.Validators) == 0 {
		t.Fatalf("%s has no int64 validators", attrName)
	}
	resp := &validator.Int64Response{}
	attr.Validators[0].ValidateInt64(context.Background(), validator.Int64Request{
		Path:        path.Root(attrName),
		ConfigValue: val,
	}, resp)
	return resp.Diagnostics
}

func TestUpdateSettingsURLValidator(t *testing.T) {
	for _, attr := range []string{"wsus_server_url", "wsus_status_server_url", "alternate_download_server_url"} {
		for _, good := range []string{"http://wsus.corp:8530", "https://example.com/path?x=1", "http://127.0.0.1:8530"} {
			if d := usInvokeStringValidator(t, attr, types.StringValue(good)); d.HasError() {
				t.Errorf("%s %q should be valid: %s", attr, good, usDiagText(d))
			}
		}
		for _, bad := range []string{"ftp://wsus.corp", "wsus.corp:8530", "http://has space", "://missing"} {
			if d := usInvokeStringValidator(t, attr, types.StringValue(bad)); !d.HasError() {
				t.Errorf("%s %q should be rejected", attr, bad)
			}
		}
		// Null (Not Configured) skips validation.
		if d := usInvokeStringValidator(t, attr, types.StringNull()); d.HasError() {
			t.Errorf("%s null should skip validation: %s", attr, usDiagText(d))
		}
	}
}

func TestUpdateSettingsScanSourceEnumValidator(t *testing.T) {
	for _, attr := range []string{
		"scan_source_for_feature_updates", "scan_source_for_quality_updates",
		"scan_source_for_driver_updates", "scan_source_for_other_updates",
	} {
		for _, good := range []string{"wsus", "windows_update"} {
			if d := usInvokeStringValidator(t, attr, types.StringValue(good)); d.HasError() {
				t.Errorf("%s %q should be valid: %s", attr, good, usDiagText(d))
			}
		}
		for _, bad := range []string{"microsoft", "WSUS", "wu", ""} {
			if d := usInvokeStringValidator(t, attr, types.StringValue(bad)); !d.HasError() {
				t.Errorf("%s %q should be rejected", attr, bad)
			}
		}
		if d := usInvokeStringValidator(t, attr, types.StringNull()); d.HasError() {
			t.Errorf("%s null should skip validation", attr)
		}
	}
}

func TestUpdateSettingsIntValidators(t *testing.T) {
	cases := []struct {
		attr string
		good []int64
		bad  []int64
	}{
		{"au_options", []int64{2, 3, 4, 7}, []int64{0, 1, 5, 6, 8}},
		{"allow_optional_content", []int64{1, 2, 3}, []int64{0, 4}},
		{"scheduled_install_day", []int64{0, 7}, []int64{-1, 8}},
		{"scheduled_install_time", []int64{0, 23}, []int64{-1, 24}},
		{"detection_frequency_hours", []int64{1, 22}, []int64{0, 23}},
		{"reschedule_wait_time_minutes", []int64{1, 60}, []int64{0, 61}},
		{"always_auto_reboot_at_scheduled_time_minutes", []int64{15, 180}, []int64{14, 181}},
		{"reboot_relaunch_timeout_minutes", []int64{1, 1440}, []int64{0, 1441}},
		{"reboot_warning_timeout_minutes", []int64{1, 30}, []int64{0, 31}},
		{"active_hours_start", []int64{0, 23}, []int64{-1, 24}},
		{"active_hours_max_range", []int64{8, 18}, []int64{7, 19}},
		{"defer_quality_updates_period_in_days", []int64{0, 30}, []int64{-1, 31}},
		{"deadline_for_quality_updates_days", []int64{0, 30}, []int64{-1, 31}},
		{"deadline_grace_period_days", []int64{0, 7}, []int64{-1, 8}},
	}
	for _, tc := range cases {
		for _, v := range tc.good {
			if d := usInvokeInt64Validator(t, tc.attr, types.Int64Value(v)); d.HasError() {
				t.Errorf("%s=%d should be valid: %s", tc.attr, v, usDiagText(d))
			}
		}
		for _, v := range tc.bad {
			if d := usInvokeInt64Validator(t, tc.attr, types.Int64Value(v)); !d.HasError() {
				t.Errorf("%s=%d should be rejected", tc.attr, v)
			}
		}
	}
}

func TestUpdateSettingsTargetGroupValidator(t *testing.T) {
	v := updateSettingsTargetGroupValidator{}
	if v.Description(context.Background()) == "" || v.MarkdownDescription(context.Background()) == "" {
		t.Error("validator descriptions must be non-empty")
	}
	for _, good := range []string{"Servers", "Servers;WSUS", "Group A;Group B;Group C"} {
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), validator.StringRequest{
			Path: path.Root("target_group"), ConfigValue: types.StringValue(good),
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("target_group %q should be valid: %s", good, usDiagText(resp.Diagnostics))
		}
	}
	for _, bad := range []string{"", ";Servers", "Servers;", "Servers;;WSUS", "Servers; ;WSUS", ";"} {
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), validator.StringRequest{
			Path: path.Root("target_group"), ConfigValue: types.StringValue(bad),
		}, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("target_group %q should be rejected (empty segment)", bad)
		}
	}
	for _, skip := range []types.String{types.StringNull(), types.StringUnknown()} {
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), validator.StringRequest{
			Path: path.Root("target_group"), ConfigValue: skip,
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Error("null/unknown target_group should skip validation")
		}
	}
}

func TestUpdateSettingsPauseDateValidator(t *testing.T) {
	v := updateSettingsPauseDateValidator{}
	if v.Description(context.Background()) == "" || v.MarkdownDescription(context.Background()) == "" {
		t.Error("validator descriptions must be non-empty")
	}
	for _, good := range []string{"2026-12-24", "2024-02-29", "2000-01-01"} {
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), validator.StringRequest{
			Path: path.Root("pause_quality_updates_start_time"), ConfigValue: types.StringValue(good),
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("pause date %q should be valid: %s", good, usDiagText(resp.Diagnostics))
		}
	}
	for _, bad := range []string{
		"2026-02-29", // 2026 is not a leap year
		"2026-13-01", // no month 13
		"2026-00-10",
		"2026-12-32",
		"24-12-2026",
		"2026/12/24",
		"2026-1-1",
		"tomorrow",
		"",
	} {
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), validator.StringRequest{
			Path: path.Root("pause_quality_updates_start_time"), ConfigValue: types.StringValue(bad),
		}, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("pause date %q should be rejected", bad)
		}
	}
	for _, skip := range []types.String{types.StringNull(), types.StringUnknown()} {
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), validator.StringRequest{
			Path: path.Root("pause_quality_updates_start_time"), ConfigValue: skip,
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Error("null/unknown pause date should skip validation")
		}
	}
}

// -----------------------------------------------------------------------------
// ConfigValidator — companion requirements + au_options=4 rule
// -----------------------------------------------------------------------------

func usValidateConfig(t *testing.T, overrides map[string]tftypes.Value) diag.Diagnostics {
	t.Helper()
	v := windowsUpdateSettingsConfigValidator{}
	resp := &resource.ValidateConfigResponse{}
	v.ValidateResource(context.Background(), resource.ValidateConfigRequest{
		Config: usConfig(t, overrides),
	}, resp)
	return resp.Diagnostics
}

func TestUpdateSettingsConfigValidator_EmptyConfigOK(t *testing.T) {
	if d := usValidateConfig(t, nil); d.HasError() {
		t.Errorf("empty config should validate: %s", usDiagText(d))
	}
}

func TestUpdateSettingsConfigValidator_CompanionPairs(t *testing.T) {
	// Each (trigger=true) alone must fail mentioning a missing companion;
	// with the companion(s) set it must pass.
	cases := []struct {
		name             string
		trigger          map[string]tftypes.Value
		companions       map[string]tftypes.Value
		wantErrSubstring string
	}{
		{
			"use_wsus_server requires both urls",
			map[string]tftypes.Value{"use_wsus_server": usBoolVal(true)},
			map[string]tftypes.Value{
				"wsus_server_url":        usStrVal("http://wsus:8530"),
				"wsus_status_server_url": usStrVal("http://wsus:8530"),
			},
			"wsus_server_url must be configured",
		},
		{
			"target_group_enabled requires target_group",
			map[string]tftypes.Value{"target_group_enabled": usBoolVal(true)},
			map[string]tftypes.Value{"target_group": usStrVal("Servers")},
			"target_group must be configured",
		},
		{
			"use_update_class_policy_source requires all four scan sources",
			map[string]tftypes.Value{"use_update_class_policy_source": usBoolVal(true)},
			map[string]tftypes.Value{
				"scan_source_for_feature_updates": usStrVal("wsus"),
				"scan_source_for_quality_updates": usStrVal("wsus"),
				"scan_source_for_driver_updates":  usStrVal("windows_update"),
				"scan_source_for_other_updates":   usStrVal("wsus"),
			},
			"scan_source_for_feature_updates must be configured",
		},
		{
			"detection_frequency_enabled requires hours",
			map[string]tftypes.Value{"detection_frequency_enabled": usBoolVal(true)},
			map[string]tftypes.Value{"detection_frequency_hours": usIntVal(12)},
			"detection_frequency_hours must be configured",
		},
		{
			"reschedule_wait_time_enabled requires minutes",
			map[string]tftypes.Value{"reschedule_wait_time_enabled": usBoolVal(true)},
			map[string]tftypes.Value{"reschedule_wait_time_minutes": usIntVal(30)},
			"reschedule_wait_time_minutes must be configured",
		},
		{
			"always_auto_reboot requires minutes",
			map[string]tftypes.Value{"always_auto_reboot_at_scheduled_time": usBoolVal(true)},
			map[string]tftypes.Value{"always_auto_reboot_at_scheduled_time_minutes": usIntVal(60)},
			"always_auto_reboot_at_scheduled_time_minutes must be configured",
		},
		{
			"reboot_relaunch requires minutes",
			map[string]tftypes.Value{"reboot_relaunch_timeout_enabled": usBoolVal(true)},
			map[string]tftypes.Value{"reboot_relaunch_timeout_minutes": usIntVal(120)},
			"reboot_relaunch_timeout_minutes must be configured",
		},
		{
			"reboot_warning requires minutes",
			map[string]tftypes.Value{"reboot_warning_timeout_enabled": usBoolVal(true)},
			map[string]tftypes.Value{"reboot_warning_timeout_minutes": usIntVal(10)},
			"reboot_warning_timeout_minutes must be configured",
		},
		{
			"set_active_hours requires start and end",
			map[string]tftypes.Value{"set_active_hours": usBoolVal(true)},
			map[string]tftypes.Value{"active_hours_start": usIntVal(8), "active_hours_end": usIntVal(17)},
			"active_hours_start must be configured",
		},
		{
			"set_active_hours_max_range requires range",
			map[string]tftypes.Value{"set_active_hours_max_range": usBoolVal(true)},
			map[string]tftypes.Value{"active_hours_max_range": usIntVal(18)},
			"active_hours_max_range must be configured",
		},
		{
			"defer_quality requires period",
			map[string]tftypes.Value{"defer_quality_updates_enabled": usBoolVal(true)},
			map[string]tftypes.Value{"defer_quality_updates_period_in_days": usIntVal(7)},
			"defer_quality_updates_period_in_days must be configured",
		},
		{
			"compliance deadline requires days and grace",
			map[string]tftypes.Value{"set_compliance_deadline_for_quality_updates": usBoolVal(true)},
			map[string]tftypes.Value{
				"deadline_for_quality_updates_days": usIntVal(14),
				"deadline_grace_period_days":        usIntVal(3),
			},
			"deadline_for_quality_updates_days must be configured",
		},
	}
	for _, tc := range cases {
		d := usValidateConfig(t, tc.trigger)
		if !d.HasError() {
			t.Errorf("%s: trigger alone should fail validation", tc.name)
		} else if !strings.Contains(usDiagText(d), tc.wantErrSubstring) {
			t.Errorf("%s: diag %q missing %q", tc.name, usDiagText(d), tc.wantErrSubstring)
		}
		merged := make(map[string]tftypes.Value, len(tc.trigger)+len(tc.companions))
		for k, v := range tc.trigger {
			merged[k] = v
		}
		for k, v := range tc.companions {
			merged[k] = v
		}
		if d := usValidateConfig(t, merged); d.HasError() {
			t.Errorf("%s: with companions should validate: %s", tc.name, usDiagText(d))
		}
	}
}

func TestUpdateSettingsConfigValidator_TriggerFalseOrPartialCompanions(t *testing.T) {
	// Disabled trigger needs no companions (values may still be stored).
	if d := usValidateConfig(t, map[string]tftypes.Value{"use_wsus_server": usBoolVal(false)}); d.HasError() {
		t.Errorf("use_wsus_server=false without urls should validate: %s", usDiagText(d))
	}
	// Only one of the two WSUS urls -> still an error naming the other.
	d := usValidateConfig(t, map[string]tftypes.Value{
		"use_wsus_server": usBoolVal(true),
		"wsus_server_url": usStrVal("http://wsus:8530"),
	})
	if !strings.Contains(usDiagText(d), "wsus_status_server_url must be configured") {
		t.Errorf("partial wsus urls: diag %q should name wsus_status_server_url", usDiagText(d))
	}
	// Active hours with start but no end -> error naming the end.
	d = usValidateConfig(t, map[string]tftypes.Value{
		"set_active_hours":   usBoolVal(true),
		"active_hours_start": usIntVal(8),
	})
	if !strings.Contains(usDiagText(d), "active_hours_end must be configured") {
		t.Errorf("partial active hours: diag %q should name active_hours_end", usDiagText(d))
	}
	// Unknown trigger defers (no error).
	if d := usValidateConfig(t, map[string]tftypes.Value{
		"use_wsus_server":      tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
		"target_group_enabled": tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
	}); d.HasError() {
		t.Errorf("unknown triggers should defer validation: %s", usDiagText(d))
	}
}

// TestUpdateSettingsConfigValidator_UnknownCompanionsDefer is the F04
// regression test: a known-true trigger with an unknown (var/local-derived)
// companion must not be rejected as "missing". Only a known-null companion
// errors, and skipping is per-companion so a known-null sibling in the
// same pair still errors.
func TestUpdateSettingsConfigValidator_UnknownCompanionsDefer(t *testing.T) {
	unknownString := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	unknownInt := tftypes.NewValue(tftypes.Number, tftypes.UnknownValue)

	// Unknown string companions (wsus pair) defer: no diagnostic.
	if d := usValidateConfig(t, map[string]tftypes.Value{
		"use_wsus_server":        usBoolVal(true),
		"wsus_server_url":        unknownString,
		"wsus_status_server_url": unknownString,
	}); d.HasError() {
		t.Errorf("unknown wsus string companions should defer validation: %s", usDiagText(d))
	}

	// Unknown int companion (detection_frequency pair) defers: no diagnostic.
	if d := usValidateConfig(t, map[string]tftypes.Value{
		"detection_frequency_enabled": usBoolVal(true),
		"detection_frequency_hours":   unknownInt,
	}); d.HasError() {
		t.Errorf("unknown detection_frequency_hours companion should defer validation: %s", usDiagText(d))
	}

	// Mixed pair: one unknown + one known-null sibling -> error naming
	// only the known-null companion.
	d := usValidateConfig(t, map[string]tftypes.Value{
		"use_wsus_server": usBoolVal(true),
		"wsus_server_url": unknownString,
		// wsus_status_server_url omitted => known null.
	})
	if !strings.Contains(usDiagText(d), "wsus_status_server_url must be configured") {
		t.Errorf("mixed wsus pair (unknown + known-null): diag %q should name wsus_status_server_url", usDiagText(d))
	}
	if strings.Contains(usDiagText(d), "wsus_server_url must be configured") {
		t.Errorf("mixed wsus pair (unknown + known-null): diag %q must not name the unknown wsus_server_url", usDiagText(d))
	}

	// Mixed int pair: unknown start + known-null end -> error naming the end.
	d = usValidateConfig(t, map[string]tftypes.Value{
		"set_active_hours":   usBoolVal(true),
		"active_hours_start": unknownInt,
		// active_hours_end omitted => known null.
	})
	if !strings.Contains(usDiagText(d), "active_hours_end must be configured") {
		t.Errorf("mixed active-hours pair (unknown + known-null): diag %q should name active_hours_end", usDiagText(d))
	}
	if strings.Contains(usDiagText(d), "active_hours_start must be configured") {
		t.Errorf("mixed active-hours pair (unknown + known-null): diag %q must not name the unknown active_hours_start", usDiagText(d))
	}

	// Known-null companions still error (explicit null, not just omitted).
	d = usValidateConfig(t, map[string]tftypes.Value{
		"use_wsus_server":        usBoolVal(true),
		"wsus_server_url":        tftypes.NewValue(tftypes.String, nil),
		"wsus_status_server_url": usStrVal("http://wsus:8530"),
	})
	if !strings.Contains(usDiagText(d), "wsus_server_url must be configured") {
		t.Errorf("known-null wsus_server_url: diag %q should name wsus_server_url", usDiagText(d))
	}
	d = usValidateConfig(t, map[string]tftypes.Value{
		"detection_frequency_enabled": usBoolVal(true),
		"detection_frequency_hours":   tftypes.NewValue(tftypes.Number, nil),
	})
	if !strings.Contains(usDiagText(d), "detection_frequency_hours must be configured") {
		t.Errorf("known-null detection_frequency_hours: diag %q should name detection_frequency_hours", usDiagText(d))
	}

	// Known-set companions pass (string pair and int companion).
	if d := usValidateConfig(t, map[string]tftypes.Value{
		"use_wsus_server":        usBoolVal(true),
		"wsus_server_url":        usStrVal("http://wsus:8530"),
		"wsus_status_server_url": usStrVal("http://wsus:8530"),
	}); d.HasError() {
		t.Errorf("known wsus urls should validate: %s", usDiagText(d))
	}
	if d := usValidateConfig(t, map[string]tftypes.Value{
		"detection_frequency_enabled": usBoolVal(true),
		"detection_frequency_hours":   usIntVal(12),
	}); d.HasError() {
		t.Errorf("known detection_frequency_hours should validate: %s", usDiagText(d))
	}
}

func TestUpdateSettingsConfigValidator_ScheduledRequiresAU4(t *testing.T) {
	scheduled := []map[string]tftypes.Value{
		{"scheduled_install_day": usIntVal(1)},
		{"scheduled_install_time": usIntVal(3)},
		{"scheduled_install_every_week": usBoolVal(true)},
		{"scheduled_install_every_week": usBoolVal(false)}, // explicit false is still "set"
	}
	for _, sched := range scheduled {
		// au_options null -> error.
		if d := usValidateConfig(t, sched); !d.HasError() || !strings.Contains(usDiagText(d), "au_options = 4 required") {
			t.Errorf("scheduled %v without au_options: diag %q, want au_options=4 error", sched, usDiagText(d))
		}
		// au_options=3 -> error.
		with3 := make(map[string]tftypes.Value, len(sched)+1)
		for k, v := range sched {
			with3[k] = v
		}
		with3["au_options"] = usIntVal(3)
		if d := usValidateConfig(t, with3); !d.HasError() {
			t.Errorf("scheduled %v with au_options=3 should fail", sched)
		}
		// au_options=4 -> ok.
		with4 := make(map[string]tftypes.Value, len(sched)+1)
		for k, v := range sched {
			with4[k] = v
		}
		with4["au_options"] = usIntVal(4)
		if d := usValidateConfig(t, with4); d.HasError() {
			t.Errorf("scheduled %v with au_options=4 should validate: %s", sched, usDiagText(d))
		}
	}
	// Unknown au_options defers the rule.
	if d := usValidateConfig(t, map[string]tftypes.Value{
		"scheduled_install_day": usIntVal(1),
		"au_options":            tftypes.NewValue(tftypes.Number, tftypes.UnknownValue),
	}); d.HasError() {
		t.Errorf("unknown au_options should defer scheduled rule: %s", usDiagText(d))
	}
}

// -----------------------------------------------------------------------------
// Model conversions
// -----------------------------------------------------------------------------

func TestUpdateSettingsTriStatePtrConversions(t *testing.T) {
	if updateSettingsBoolPtr(types.BoolNull()) != nil || updateSettingsBoolPtr(types.BoolUnknown()) != nil {
		t.Error("null/unknown bool must convert to nil")
	}
	if p := updateSettingsBoolPtr(types.BoolValue(false)); p == nil || *p {
		t.Error("explicit false must stay a non-nil false")
	}
	if p := updateSettingsBoolPtr(types.BoolValue(true)); p == nil || !*p {
		t.Error("true must stay a non-nil true")
	}
	if updateSettingsStringPtr(types.StringNull()) != nil || updateSettingsStringPtr(types.StringUnknown()) != nil {
		t.Error("null/unknown string must convert to nil")
	}
	if p := updateSettingsStringPtr(types.StringValue("")); p == nil || *p != "" {
		t.Error("empty string must stay a non-nil pointer")
	}
	if updateSettingsIntPtr(types.Int64Null()) != nil || updateSettingsIntPtr(types.Int64Unknown()) != nil {
		t.Error("null/unknown int must convert to nil")
	}
	if p := updateSettingsIntPtr(types.Int64Value(0)); p == nil || *p != 0 {
		t.Error("explicit 0 must stay a non-nil 0")
	}
	if updateSettingsScanPtr(types.StringNull()) != nil || updateSettingsScanPtr(types.StringUnknown()) != nil {
		t.Error("null/unknown scan source must convert to nil")
	}
	if p := updateSettingsScanPtr(types.StringValue("wsus")); p == nil || *p != winclient.UpdateSettingsScanSourceWSUS {
		t.Error("scan source must convert to the typed enum")
	}
}

func TestUpdateSettingsInputFromModel_TriState(t *testing.T) {
	m := windowsUpdateSettingsModel{
		UseWSUSServer:                   types.BoolValue(false),
		WSUSServerURL:                   types.StringValue("http://wsus:8530"),
		WSUSStatusServerURL:             types.StringNull(),
		TargetGroupEnabled:              types.BoolNull(),
		ScanSourceForQualityUpdates:     types.StringValue("windows_update"),
		AUOptions:                       types.Int64Value(4),
		ScheduledInstallDay:             types.Int64Value(0),
		ScheduledInstallEveryWeek:       types.BoolValue(true),
		DeferQualityUpdatesPeriodInDays: types.Int64Value(0),
	}
	in := updateSettingsInputFromModel(m)
	if in.UseWSUSServer == nil || *in.UseWSUSServer {
		t.Error("UseWSUSServer false must be non-nil false (DWORD 0)")
	}
	if in.WSUSStatusServerURL != nil {
		t.Error("null status url must be nil (value deleted)")
	}
	if in.TargetGroupEnabled != nil {
		t.Error("null target_group_enabled must be nil")
	}
	if in.ScanSourceForQualityUpdates == nil || *in.ScanSourceForQualityUpdates != winclient.UpdateSettingsScanSourceWindowsUpdate {
		t.Error("scan source windows_update must convert")
	}
	if in.AUOptions == nil || *in.AUOptions != 4 {
		t.Error("AUOptions must be 4")
	}
	if in.ScheduledInstallDay == nil || *in.ScheduledInstallDay != 0 {
		t.Error("ScheduledInstallDay explicit 0 must be non-nil 0")
	}
	if in.DeferQualityUpdatesPeriodInDays == nil || *in.DeferQualityUpdatesPeriodInDays != 0 {
		t.Error("DeferQualityUpdatesPeriodInDays explicit 0 must be non-nil 0")
	}
	if in.DisableWindowsUpdateAccess != nil {
		t.Error("unset access lock must be nil")
	}
}

func TestUpdateSettingsModelFromState_TriStateAndNil(t *testing.T) {
	// Nil state is the valid all-null configuration.
	m := updateSettingsModelFromState(nil, updateSettingsNullTimeouts())
	if m.ID.ValueString() != "windows_update_settings" {
		t.Errorf("ID = %q, want singleton marker", m.ID.ValueString())
	}
	if !m.UseWSUSServer.IsNull() || !m.AUOptions.IsNull() || !m.WSUSServerURL.IsNull() || !m.ScanSourceForQualityUpdates.IsNull() {
		t.Error("nil state must map every configurable attribute to null")
	}
	if m.RebootRequired.IsNull() || m.RebootRequired.ValueBool() {
		t.Error("RebootRequired must be a known false for the empty state")
	}
	if !m.Timeouts.IsNull() {
		t.Error("timeouts passed through must stay null")
	}

	full := updateSettingsModelFromState(usFullState(), updateSettingsNullTimeouts())
	if full.TargetGroupEnabled.IsNull() || full.TargetGroupEnabled.ValueBool() {
		t.Error("explicit false state must map to known false, not null")
	}
	if full.NoAutoUpdate.IsNull() || full.NoAutoUpdate.ValueBool() {
		t.Error("NoAutoUpdate explicit false must map to known false")
	}
	if full.ScheduledInstallDay.IsNull() || full.ScheduledInstallDay.ValueInt64() != 0 {
		t.Error("ScheduledInstallDay explicit 0 must map to known 0")
	}
	if !full.AlternateDownloadServerURL.IsNull() {
		t.Error("absent alternate url must map to null")
	}
	if full.ScanSourceForQualityUpdates.ValueString() != "windows_update" {
		t.Errorf("scan source = %q, want windows_update", full.ScanSourceForQualityUpdates.ValueString())
	}
	if !full.ScanSourceForDriverUpdates.IsNull() {
		t.Error("absent scan source must map to null")
	}
	if !full.RebootRequired.ValueBool() {
		t.Error("RebootRequired must map true")
	}
}

func TestUpdateSettingsNullTimeouts_TypedNull(t *testing.T) {
	v := updateSettingsNullTimeouts()
	if !v.IsNull() {
		t.Fatal("updateSettingsNullTimeouts must be null")
	}
	// A full State.Set with this value must be accepted by the framework
	// (exercised end-to-end by the ImportState tests below).
}

func TestUpdateSettingsScanSourceAttrNames(t *testing.T) {
	if got := updateSettingsScanSourceAttrNames(winclient.UpdateSettingsInput{}); len(got) != 0 {
		t.Errorf("empty input names = %v, want none", got)
	}
	only := updateSettingsScanSourceAttrNames(winclient.UpdateSettingsInput{
		UseUpdateClassPolicySource: usBoolP(true),
	})
	if len(only) != 1 || only[0] != "use_update_class_policy_source" {
		t.Errorf("master-only names = %v", only)
	}
	full := updateSettingsScanSourceAttrNames(winclient.UpdateSettingsInput{
		UseUpdateClassPolicySource:  usBoolP(true),
		ScanSourceForFeatureUpdates: usScanP(winclient.UpdateSettingsScanSourceWSUS),
		ScanSourceForQualityUpdates: usScanP(winclient.UpdateSettingsScanSourceWSUS),
		ScanSourceForDriverUpdates:  usScanP(winclient.UpdateSettingsScanSourceWSUS),
		ScanSourceForOtherUpdates:   usScanP(winclient.UpdateSettingsScanSourceWSUS),
	})
	want := []string{
		"use_update_class_policy_source", "scan_source_for_feature_updates",
		"scan_source_for_quality_updates", "scan_source_for_driver_updates",
		"scan_source_for_other_updates",
	}
	if strings.Join(full, ",") != strings.Join(want, ",") {
		t.Errorf("full names = %v, want %v", full, want)
	}
}

// -----------------------------------------------------------------------------
// Apply warnings + diagnostics
// -----------------------------------------------------------------------------

func TestAddUpdateSettingsApplyWarnings(t *testing.T) {
	scanInput := winclient.UpdateSettingsInput{
		UseUpdateClassPolicySource:  usBoolP(true),
		ScanSourceForQualityUpdates: usScanP(winclient.UpdateSettingsScanSourceWSUS),
	}
	cases := []struct {
		name     string
		input    winclient.UpdateSettingsInput
		state    *winclient.UpdateSettingsState
		wantWarn int
		contains []string
	}{
		{"nil state", scanInput, nil, 0, nil},
		{"2019 scan-source warning", scanInput,
			&winclient.UpdateSettingsState{OSBuild: 17763}, 1,
			[]string{"scan_source_for_quality_updates", "Server 2022", "20348", "17763"}},
		{"2022 no warning", scanInput,
			&winclient.UpdateSettingsState{OSBuild: 20348}, 0, nil},
		{"2025 no warning", scanInput,
			&winclient.UpdateSettingsState{OSBuild: 26100}, 0, nil},
		{"unknown build no warning", scanInput,
			&winclient.UpdateSettingsState{OSBuild: 0}, 0, nil},
		{"2019 without scan attrs no warning", winclient.UpdateSettingsInput{NoAutoUpdate: usBoolP(true)},
			&winclient.UpdateSettingsState{OSBuild: 17763}, 0, nil},
		{"reboot advisory", winclient.UpdateSettingsInput{},
			&winclient.UpdateSettingsState{OSBuild: 20348, RebootRequired: true}, 1,
			[]string{"Reboot required", "never reboots"}},
		{"both warnings", scanInput,
			&winclient.UpdateSettingsState{OSBuild: 17763, RebootRequired: true}, 2, nil},
	}
	for _, tc := range cases {
		var d diag.Diagnostics
		addUpdateSettingsApplyWarnings(&d, tc.input, tc.state)
		if d.HasError() {
			t.Errorf("%s: warnings must never be errors: %s", tc.name, usDiagText(d))
		}
		if got := len(usWarnings(d)); got != tc.wantWarn {
			t.Errorf("%s: warnings = %d, want %d (%s)", tc.name, got, tc.wantWarn, usDiagText(d))
		}
		for _, sub := range tc.contains {
			if !strings.Contains(usDiagText(d), sub) {
				t.Errorf("%s: diag %q missing %q", tc.name, usDiagText(d), sub)
			}
		}
	}
}

func TestAddUpdateSettingsDiag_TypedAndPlain(t *testing.T) {
	var d diag.Diagnostics
	err := winclient.NewUpdateSettingsError(winclient.UpdateSettingsErrorRegistryAccessDenied,
		"access denied", errors.New("root cause"),
		map[string]string{"zebra": "z-val", "alpha": "a-val"})
	addUpdateSettingsDiag(&d, "Create windows_update_settings failed", err)
	if !d.HasError() {
		t.Fatal("expected error diagnostic")
	}
	text := usDiagText(d)
	for _, want := range []string{
		"Create windows_update_settings failed", "access denied",
		"Kind: registry_access_denied", "alpha = a-val", "zebra = z-val", "Cause: root cause",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("diag %q missing %q", text, want)
		}
	}
	if strings.Index(text, "alpha =") > strings.Index(text, "zebra =") {
		t.Errorf("context keys must be sorted in diag: %q", text)
	}

	var d2 diag.Diagnostics
	addUpdateSettingsDiag(&d2, "Delete failed", errors.New("plain boom"))
	if !d2.HasError() || !strings.Contains(usDiagText(d2), "plain boom") {
		t.Errorf("plain error diag = %q", usDiagText(d2))
	}
}

// -----------------------------------------------------------------------------
// Create
// -----------------------------------------------------------------------------

func usCreatePlanOverrides() map[string]tftypes.Value {
	return map[string]tftypes.Value{
		"use_wsus_server":                 usBoolVal(true),
		"wsus_server_url":                 usStrVal("http://wsus.corp:8530"),
		"wsus_status_server_url":          usStrVal("http://wsus.corp:8530/status"),
		"target_group_enabled":            usBoolVal(true),
		"target_group":                    usStrVal("Servers;WSUS"),
		"use_update_class_policy_source":  usBoolVal(true),
		"scan_source_for_feature_updates": usStrVal("wsus"),
		"scan_source_for_quality_updates": usStrVal("windows_update"),
		"scan_source_for_driver_updates":  usStrVal("windows_update"),
		"scan_source_for_other_updates":   usStrVal("wsus"),
		"no_auto_update":                  usBoolVal(false),
		"au_options":                      usIntVal(4),
		"scheduled_install_day":           usIntVal(0),
		"scheduled_install_time":          usIntVal(3),
		"scheduled_install_every_week":    usBoolVal(true),
		"allow_optional_content":          usIntVal(2),
	}
}

func TestUpdateSettingsCreate_HappyPath(t *testing.T) {
	fake := &fakeUpdateSettingsClient{setOut: usFullState()}
	r := &windowsUpdateSettingsResource{client: fake}

	resp := &resource.CreateResponse{State: tfsdk.State{Schema: usTestSchema(t)}}
	r.Create(context.Background(), resource.CreateRequest{Plan: usPlan(t, usCreatePlanOverrides())}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create: %s", usDiagText(resp.Diagnostics))
	}
	// usFullState has RebootRequired=true, so exactly the reboot advisory
	// warning is expected — and no error.
	if got := len(usWarnings(resp.Diagnostics)); got != 1 {
		t.Errorf("Create warnings = %d, want 1 reboot advisory (%s)", got, usDiagText(resp.Diagnostics))
	}

	in := fake.lastInput
	if in.UseWSUSServer == nil || !*in.UseWSUSServer {
		t.Error("input UseWSUSServer must be true")
	}
	if in.WSUSServerURL == nil || *in.WSUSServerURL != "http://wsus.corp:8530" {
		t.Error("input WSUSServerURL mismatch")
	}
	if in.NoAutoUpdate == nil || *in.NoAutoUpdate {
		t.Error("input NoAutoUpdate explicit false must be non-nil false")
	}
	if in.ScheduledInstallDay == nil || *in.ScheduledInstallDay != 0 {
		t.Error("input ScheduledInstallDay explicit 0 must be non-nil 0")
	}
	if in.ScanSourceForQualityUpdates == nil || *in.ScanSourceForQualityUpdates != winclient.UpdateSettingsScanSourceWindowsUpdate {
		t.Error("input scan quality must be windows_update")
	}
	if in.AlternateDownloadServerURL != nil {
		t.Error("unset alternate url must be nil (deleted)")
	}
	if fake.setCalls != 1 {
		t.Errorf("SetConfig calls = %d, want 1", fake.setCalls)
	}

	m := usModelFromState(t, resp.State)
	if m.ID.ValueString() != "windows_update_settings" {
		t.Errorf("state ID = %q", m.ID.ValueString())
	}
	if m.WSUSServerURL.ValueString() != "http://wsus.corp:8530" {
		t.Errorf("state wsus_server_url = %q", m.WSUSServerURL.ValueString())
	}
	if m.TargetGroupEnabled.IsNull() || m.TargetGroupEnabled.ValueBool() {
		t.Error("state target_group_enabled must be known false from observed state")
	}
	if !m.RebootRequired.ValueBool() {
		t.Error("state reboot_required must be true from observed state")
	}
}

func TestUpdateSettingsCreate_ClientErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"registry denied",
			winclient.NewUpdateSettingsError(winclient.UpdateSettingsErrorRegistryAccessDenied, "denied", nil,
				map[string]string{"current_value": "UseWUServer"}),
			"registry_access_denied"},
		{"plain error", errors.New("boom"), "boom"},
	} {
		fake := &fakeUpdateSettingsClient{setErr: tc.err}
		r := &windowsUpdateSettingsResource{client: fake}
		resp := &resource.CreateResponse{State: tfsdk.State{Schema: usTestSchema(t)}}
		r.Create(context.Background(), resource.CreateRequest{Plan: usPlan(t, usCreatePlanOverrides())}, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("%s: expected error diagnostic", tc.name)
		}
		if !strings.Contains(usDiagText(resp.Diagnostics), tc.want) {
			t.Errorf("%s: diag %q missing %q", tc.name, usDiagText(resp.Diagnostics), tc.want)
		}
	}
}

func TestUpdateSettingsCreate_ScanWarningOn2019(t *testing.T) {
	st := usFullState()
	st.OSBuild = 17763
	st.RebootRequired = false
	fake := &fakeUpdateSettingsClient{setOut: st}
	r := &windowsUpdateSettingsResource{client: fake}

	resp := &resource.CreateResponse{State: tfsdk.State{Schema: usTestSchema(t)}}
	r.Create(context.Background(), resource.CreateRequest{Plan: usPlan(t, usCreatePlanOverrides())}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("2019 scan warning must not error: %s", usDiagText(resp.Diagnostics))
	}
	warns := usWarnings(resp.Diagnostics)
	if len(warns) != 1 {
		t.Fatalf("warnings = %d, want 1 scan-source warning (%s)", len(warns), usDiagText(resp.Diagnostics))
	}
	if !strings.Contains(warns[0].Detail(), "scan_source_for_feature_updates") ||
		!strings.Contains(warns[0].Detail(), "Server 2022") {
		t.Errorf("warning detail = %q", warns[0].Detail())
	}
}

func TestUpdateSettingsCreate_PreservesTimeouts(t *testing.T) {
	fake := &fakeUpdateSettingsClient{setOut: usFullState()}
	r := &windowsUpdateSettingsResource{client: fake}
	overrides := usCreatePlanOverrides()
	overrides["timeouts"] = usTimeoutsVal(t, "create", "5m")

	resp := &resource.CreateResponse{State: tfsdk.State{Schema: usTestSchema(t)}}
	r.Create(context.Background(), resource.CreateRequest{Plan: usPlan(t, overrides)}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create: %s", usDiagText(resp.Diagnostics))
	}
	m := usModelFromState(t, resp.State)
	got, d := m.Timeouts.Create(context.Background(), updateSettingsDefaultTimeout)
	if d.HasError() {
		t.Fatalf("Timeouts.Create: %v", d)
	}
	if got != 5*time.Minute {
		t.Errorf("create timeout = %v, want 5m (plan timeouts must survive state projection)", got)
	}
}

// -----------------------------------------------------------------------------
// Read
// -----------------------------------------------------------------------------

func TestUpdateSettingsRead_HappyPath(t *testing.T) {
	fake := &fakeUpdateSettingsClient{getOut: usFullState()}
	r := &windowsUpdateSettingsResource{client: fake}

	prior := usState(t, map[string]tftypes.Value{
		"id":       usStrVal("windows_update_settings"),
		"timeouts": usTimeoutsVal(t, "read", "7m"),
	})
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: usTestSchema(t)}}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read: %s", usDiagText(resp.Diagnostics))
	}
	if fake.getCalls != 1 || fake.setCalls != 0 || fake.pendingCalls != 0 {
		t.Errorf("calls get/set/pending = %d/%d/%d, want 1/0/0 (Read is registry-only, never COM)",
			fake.getCalls, fake.setCalls, fake.pendingCalls)
	}
	m := usModelFromState(t, resp.State)
	if m.ID.ValueString() != "windows_update_settings" {
		t.Errorf("ID = %q", m.ID.ValueString())
	}
	if m.AUOptions.IsNull() || m.AUOptions.ValueInt64() != 4 {
		t.Errorf("AUOptions = %v, want 4", m.AUOptions)
	}
	if m.UseWSUSServer.IsNull() || !m.UseWSUSServer.ValueBool() {
		t.Error("UseWSUSServer must map true")
	}
	if !m.AlternateDownloadServerURL.IsNull() {
		t.Error("absent alternate url must stay null after Read")
	}
	if !m.ScanSourceForDriverUpdates.IsNull() {
		t.Error("absent scan source must stay null after Read")
	}
	got, d := m.Timeouts.Read(context.Background(), updateSettingsDefaultTimeout)
	if d.HasError() || got != 7*time.Minute {
		t.Errorf("read timeout = %v (diags %v), want 7m preserved from prior state", got, d)
	}
}

func TestUpdateSettingsRead_AllNullAndNilStateKeepResource(t *testing.T) {
	// Singleton semantics: an absent/empty configuration is a valid
	// all-null state — Read must never remove the resource from state.
	for _, tc := range []struct {
		name string
		out  *winclient.UpdateSettingsState
	}{
		{"empty state", &winclient.UpdateSettingsState{OSBuild: 20348}},
		{"nil state", nil},
	} {
		fake := &fakeUpdateSettingsClient{getOut: tc.out}
		r := &windowsUpdateSettingsResource{client: fake}
		resp := &resource.ReadResponse{State: tfsdk.State{Schema: usTestSchema(t)}}
		r.Read(context.Background(), resource.ReadRequest{
			State: usState(t, map[string]tftypes.Value{"id": usStrVal("windows_update_settings")}),
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Errorf("%s: Read: %s", tc.name, usDiagText(resp.Diagnostics))
		}
		if resp.State.Raw.IsNull() {
			t.Errorf("%s: state must not be removed (singleton, not_found never applies)", tc.name)
		}
		m := usModelFromState(t, resp.State)
		if m.ID.ValueString() != "windows_update_settings" {
			t.Errorf("%s: ID = %q", tc.name, m.ID.ValueString())
		}
		if !m.UseWSUSServer.IsNull() || !m.AUOptions.IsNull() {
			t.Errorf("%s: configurable attrs must be null", tc.name)
		}
	}
}

func TestUpdateSettingsRead_ClientError(t *testing.T) {
	fake := &fakeUpdateSettingsClient{getErr: winclient.NewUpdateSettingsError(
		winclient.UpdateSettingsErrorUnknown, "transport failed", nil, nil)}
	r := &windowsUpdateSettingsResource{client: fake}
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: usTestSchema(t)}}
	r.Read(context.Background(), resource.ReadRequest{
		State: usState(t, map[string]tftypes.Value{"id": usStrVal("windows_update_settings")}),
	}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error diagnostic from client GetConfig error")
	}
}

// -----------------------------------------------------------------------------
// Update
// -----------------------------------------------------------------------------

func TestUpdateSettingsUpdate_InPlaceConvergence(t *testing.T) {
	updated := usFullState()
	updated.WSUSServerURL = usStrP("http://wsus2.corp:8530")
	updated.AUOptions = usIntP(2)
	updated.ScheduledInstallDay = nil // removed in the new plan
	updated.RebootRequired = false
	fake := &fakeUpdateSettingsClient{setOut: updated}
	r := &windowsUpdateSettingsResource{client: fake}

	planOverrides := usCreatePlanOverrides()
	planOverrides["wsus_server_url"] = usStrVal("http://wsus2.corp:8530")
	planOverrides["au_options"] = usIntVal(2)
	delete(planOverrides, "scheduled_install_day")
	delete(planOverrides, "scheduled_install_time")
	delete(planOverrides, "scheduled_install_every_week")

	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: usTestSchema(t)}}
	r.Update(context.Background(), resource.UpdateRequest{
		Plan:  usPlan(t, planOverrides),
		State: usState(t, map[string]tftypes.Value{"id": usStrVal("windows_update_settings")}),
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Update: %s", usDiagText(resp.Diagnostics))
	}
	// Changing wsus_server_url / au_options updated in place via a single
	// full-set SetConfig (no ForceNew replacement semantics anywhere).
	if fake.setCalls != 1 {
		t.Errorf("SetConfig calls = %d, want 1", fake.setCalls)
	}
	if fake.lastInput.WSUSServerURL == nil || *fake.lastInput.WSUSServerURL != "http://wsus2.corp:8530" {
		t.Error("updated url must reach the client")
	}
	if fake.lastInput.ScheduledInstallDay != nil {
		t.Error("removed scheduled_install_day must be nil in input (registry value deleted)")
	}
	m := usModelFromState(t, resp.State)
	if m.WSUSServerURL.ValueString() != "http://wsus2.corp:8530" || m.AUOptions.ValueInt64() != 2 {
		t.Errorf("state url/au_options = %q/%v, want new values", m.WSUSServerURL.ValueString(), m.AUOptions)
	}
	if m.ID.ValueString() != "windows_update_settings" {
		t.Errorf("ID = %q (singleton id must be stable across updates)", m.ID.ValueString())
	}
}

func TestUpdateSettingsUpdate_ClientError(t *testing.T) {
	fake := &fakeUpdateSettingsClient{setErr: winclient.NewUpdateSettingsError(
		winclient.UpdateSettingsErrorInvalidConfiguration, "invalid", nil, nil)}
	r := &windowsUpdateSettingsResource{client: fake}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: usTestSchema(t)}}
	r.Update(context.Background(), resource.UpdateRequest{
		Plan:  usPlan(t, usCreatePlanOverrides()),
		State: usState(t, map[string]tftypes.Value{"id": usStrVal("windows_update_settings")}),
	}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error diagnostic from client SetConfig error")
	}
}

// -----------------------------------------------------------------------------
// Delete
// -----------------------------------------------------------------------------

func TestUpdateSettingsDelete_AllNullInput(t *testing.T) {
	fake := &fakeUpdateSettingsClient{setOut: &winclient.UpdateSettingsState{}}
	r := &windowsUpdateSettingsResource{client: fake}

	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{
		State: usState(t, map[string]tftypes.Value{"id": usStrVal("windows_update_settings")}),
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete: %s", usDiagText(resp.Diagnostics))
	}
	if fake.setCalls != 1 {
		t.Fatalf("Delete must call SetConfig once, got %d", fake.setCalls)
	}
	in := fake.lastInput
	nils := map[string]bool{
		"UseWSUSServer":                                in.UseWSUSServer == nil,
		"WSUSServerURL":                                in.WSUSServerURL == nil,
		"WSUSStatusServerURL":                          in.WSUSStatusServerURL == nil,
		"AlternateDownloadServerURL":                   in.AlternateDownloadServerURL == nil,
		"TargetGroupEnabled":                           in.TargetGroupEnabled == nil,
		"TargetGroup":                                  in.TargetGroup == nil,
		"AllowSignedUpdatesFromIntranet":               in.AllowSignedUpdatesFromIntranet == nil,
		"DoNotConnectToWindowsUpdateInternetLocations": in.DoNotConnectToWindowsUpdateInternetLocations == nil,
		"UseUpdateClassPolicySource":                   in.UseUpdateClassPolicySource == nil,
		"ScanSourceForFeatureUpdates":                  in.ScanSourceForFeatureUpdates == nil,
		"ScanSourceForQualityUpdates":                  in.ScanSourceForQualityUpdates == nil,
		"ScanSourceForDriverUpdates":                   in.ScanSourceForDriverUpdates == nil,
		"ScanSourceForOtherUpdates":                    in.ScanSourceForOtherUpdates == nil,
		"NoAutoUpdate":                                 in.NoAutoUpdate == nil,
		"AUOptions":                                    in.AUOptions == nil,
		"ScheduledInstallDay":                          in.ScheduledInstallDay == nil,
		"ScheduledInstallTime":                         in.ScheduledInstallTime == nil,
		"ScheduledInstallEveryWeek":                    in.ScheduledInstallEveryWeek == nil,
		"DetectionFrequencyEnabled":                    in.DetectionFrequencyEnabled == nil,
		"DetectionFrequencyHours":                      in.DetectionFrequencyHours == nil,
		"RescheduleWaitTimeEnabled":                    in.RescheduleWaitTimeEnabled == nil,
		"RescheduleWaitTimeMinutes":                    in.RescheduleWaitTimeMinutes == nil,
		"AutoInstallMinorUpdates":                      in.AutoInstallMinorUpdates == nil,
		"NoAutoRebootWithLoggedOnUsers":                in.NoAutoRebootWithLoggedOnUsers == nil,
		"AlwaysAutoRebootAtScheduledTime":              in.AlwaysAutoRebootAtScheduledTime == nil,
		"AlwaysAutoRebootAtScheduledTimeMinutes":       in.AlwaysAutoRebootAtScheduledTimeMinutes == nil,
		"RebootRelaunchTimeoutEnabled":                 in.RebootRelaunchTimeoutEnabled == nil,
		"RebootRelaunchTimeoutMinutes":                 in.RebootRelaunchTimeoutMinutes == nil,
		"RebootWarningTimeoutEnabled":                  in.RebootWarningTimeoutEnabled == nil,
		"RebootWarningTimeoutMinutes":                  in.RebootWarningTimeoutMinutes == nil,
		"SetActiveHours":                               in.SetActiveHours == nil,
		"ActiveHoursStart":                             in.ActiveHoursStart == nil,
		"ActiveHoursEnd":                               in.ActiveHoursEnd == nil,
		"SetActiveHoursMaxRange":                       in.SetActiveHoursMaxRange == nil,
		"ActiveHoursMaxRange":                          in.ActiveHoursMaxRange == nil,
		"DeferQualityUpdatesEnabled":                   in.DeferQualityUpdatesEnabled == nil,
		"DeferQualityUpdatesPeriodInDays":              in.DeferQualityUpdatesPeriodInDays == nil,
		"PauseQualityUpdatesStartTime":                 in.PauseQualityUpdatesStartTime == nil,
		"ExcludeDriversFromQualityUpdates":             in.ExcludeDriversFromQualityUpdates == nil,
		"AllowOptionalContent":                         in.AllowOptionalContent == nil,
		"AllowMUUpdateService":                         in.AllowMUUpdateService == nil,
		"DisableDualScan":                              in.DisableDualScan == nil,
		"SetComplianceDeadlineForQualityUpdates":       in.SetComplianceDeadlineForQualityUpdates == nil,
		"DeadlineForQualityUpdatesDays":                in.DeadlineForQualityUpdatesDays == nil,
		"DeadlineGracePeriodDays":                      in.DeadlineGracePeriodDays == nil,
		"DeadlineNoAutoRebootForQualityUpdates":        in.DeadlineNoAutoRebootForQualityUpdates == nil,
		"DisableWindowsUpdateAccess":                   in.DisableWindowsUpdateAccess == nil,
	}
	for field, isNil := range nils {
		if !isNil {
			t.Errorf("Delete input field %s must be nil (Not Configured, never a written zero)", field)
		}
	}
}

func TestUpdateSettingsDelete_ClientError(t *testing.T) {
	fake := &fakeUpdateSettingsClient{setErr: winclient.NewUpdateSettingsError(
		winclient.UpdateSettingsErrorRegistryAccessDenied, "denied", nil, nil)}
	r := &windowsUpdateSettingsResource{client: fake}
	resp := &resource.DeleteResponse{}
	r.Delete(context.Background(), resource.DeleteRequest{
		State: usState(t, map[string]tftypes.Value{"id": usStrVal("windows_update_settings")}),
	}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error diagnostic from client SetConfig error on Delete")
	}
}

// -----------------------------------------------------------------------------
// ImportState
// -----------------------------------------------------------------------------

func TestUpdateSettingsImport_HappyPathAndWhitespace(t *testing.T) {
	for _, id := range []string{"windows_update_settings", "  windows_update_settings  ", "\twindows_update_settings\n"} {
		fake := &fakeUpdateSettingsClient{getOut: usFullState()}
		r := &windowsUpdateSettingsResource{client: fake}
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: usTestSchema(t)}}
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: id}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("ImportState(%q): %s", id, usDiagText(resp.Diagnostics))
		}
		if fake.getCalls != 1 {
			t.Errorf("ImportState(%q): GetConfig calls = %d, want 1", id, fake.getCalls)
		}
		m := usModelFromState(t, resp.State)
		if m.ID.ValueString() != "windows_update_settings" {
			t.Errorf("ImportState(%q): ID = %q", id, m.ID.ValueString())
		}
		// Tri-state fidelity survives import: explicit false/0 known,
		// absent values null.
		if m.NoAutoUpdate.IsNull() || m.NoAutoUpdate.ValueBool() {
			t.Error("imported NoAutoUpdate must be known false")
		}
		if m.ScheduledInstallDay.IsNull() || m.ScheduledInstallDay.ValueInt64() != 0 {
			t.Error("imported ScheduledInstallDay must be known 0")
		}
		if !m.AlternateDownloadServerURL.IsNull() {
			t.Error("imported absent alternate url must be null")
		}
		if !m.Timeouts.IsNull() {
			t.Error("imported timeouts must be the typed null value")
		}
	}
}

// TestUpdateSettingsImport_UnconfiguredClient_NoPanicDiagnostic is the
// direct regression test for the review fix: with a nil client (Configure
// never ran) and a valid singleton ID, ImportState must fail closed with a
// "Provider not configured" diagnostic instead of dereferencing the nil
// client. The trimmed ID also passes validation, so it hits the same guard.
func TestUpdateSettingsImport_UnconfiguredClient_NoPanicDiagnostic(t *testing.T) {
	defer func() {
		if rec := recover(); rec != nil {
			t.Fatalf("ImportState with nil client panicked: %v", rec)
		}
	}()
	r := &windowsUpdateSettingsResource{}
	if r.client != nil {
		t.Fatal("zero-value resource must start with a nil client")
	}
	for _, id := range []string{"windows_update_settings", "  windows_update_settings  "} {
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: usTestSchema(t)}}
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: id}, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("ImportState(%q) with nil client must fail, got success", id)
			continue
		}
		found := false
		for _, d := range resp.Diagnostics.Errors() {
			if strings.Contains(d.Summary(), "Provider not configured") {
				found = true
			}
			if strings.Contains(d.Summary(), "Invalid import ID") {
				t.Errorf("ImportState(%q) valid ID must not be rejected as invalid: %s", id, usDiagText(resp.Diagnostics))
			}
		}
		if !found {
			t.Errorf("ImportState(%q) must report 'Provider not configured', got: %s", id, usDiagText(resp.Diagnostics))
		}
	}
}

func TestUpdateSettingsImport_InvalidIDsRejected(t *testing.T) {
	fake := &fakeUpdateSettingsClient{getOut: usFullState()}
	r := &windowsUpdateSettingsResource{client: fake}
	for _, bad := range []string{
		"", "foo", "windows_update_setting", "windows_update_settings2",
		"WINDOWS_UPDATE_SETTINGS", "windows_update_settings:extra",
		"windows update settings",
	} {
		resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: usTestSchema(t)}}
		r.ImportState(context.Background(), resource.ImportStateRequest{ID: bad}, resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("ImportState(%q) should be rejected", bad)
			continue
		}
		if !strings.Contains(resp.Diagnostics[0].Summary(), "Invalid import ID") {
			t.Errorf("ImportState(%q) summary = %q, want Invalid import ID", bad, resp.Diagnostics[0].Summary())
		}
	}
	if fake.getCalls != 0 {
		t.Errorf("GetConfig must not be called for invalid import IDs, got %d calls", fake.getCalls)
	}
}

func TestUpdateSettingsImport_ClientError(t *testing.T) {
	fake := &fakeUpdateSettingsClient{getErr: winclient.NewUpdateSettingsError(
		winclient.UpdateSettingsErrorUnknown, "transport failed", nil, nil)}
	r := &windowsUpdateSettingsResource{client: fake}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: usTestSchema(t)}}
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "windows_update_settings"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Error("expected error diagnostic from client GetConfig error on import")
	}
	if !strings.Contains(resp.Diagnostics[0].Summary(), "importing") {
		t.Errorf("summary = %q, want import context", resp.Diagnostics[0].Summary())
	}
}

func TestUpdateSettingsImport_AllNullState(t *testing.T) {
	// Importing a host with no configured values yields a valid all-null
	// singleton state (never not_found).
	fake := &fakeUpdateSettingsClient{getOut: &winclient.UpdateSettingsState{OSBuild: 26100}}
	r := &windowsUpdateSettingsResource{client: fake}
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: usTestSchema(t)}}
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "windows_update_settings"}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("ImportState empty host: %s", usDiagText(resp.Diagnostics))
	}
	m := usModelFromState(t, resp.State)
	if m.ID.ValueString() != "windows_update_settings" || !m.UseWSUSServer.IsNull() {
		t.Errorf("imported empty model = id %q use_wsus null=%v", m.ID.ValueString(), m.UseWSUSServer.IsNull())
	}
}

// -----------------------------------------------------------------------------
// Configure + timeouts bound
// -----------------------------------------------------------------------------

func TestUpdateSettingsConfigure_NilAndWrongType(t *testing.T) {
	r := &windowsUpdateSettingsResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData should be a no-op: %s", usDiagText(resp.Diagnostics))
	}
	if r.client != nil {
		t.Error("nil ProviderData must leave client unset")
	}

	r2 := &windowsUpdateSettingsResource{}
	resp2 := &resource.ConfigureResponse{}
	r2.Configure(context.Background(), resource.ConfigureRequest{ProviderData: "not-a-client"}, resp2)
	if !resp2.Diagnostics.HasError() {
		t.Error("wrong-type ProviderData should error")
	}
}

func TestUpdateSettingsConfigure_ValidClient(t *testing.T) {
	c, err := winclient.New(winclient.Config{
		Host:                  "winus01",
		Username:              "u",
		Password:              "p",
		Timeout:               30 * time.Second,
		InsecureIgnoreHostKey: winclient.BoolPtr(true),
	})
	if err != nil {
		t.Fatalf("winclient.New: %v", err)
	}
	r := &windowsUpdateSettingsResource{}
	resp := &resource.ConfigureResponse{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: c}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Configure: %s", usDiagText(resp.Diagnostics))
	}
	if r.client == nil {
		t.Error("Configure must construct the UpdateSettingsClient")
	}
}

func TestUpdateSettingsCreate_StalledTransportIsBounded(t *testing.T) {
	r := &windowsUpdateSettingsResource{client: &hangUpdateSettingsClient{}}
	overrides := usCreatePlanOverrides()
	overrides["timeouts"] = usTimeoutsVal(t, "create", "200ms")

	start := time.Now()
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: usTestSchema(t)}}
	r.Create(context.Background(), resource.CreateRequest{Plan: usPlan(t, overrides)}, resp)
	elapsed := time.Since(start)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diag when the transport stalls past the create timeout")
	}
	if elapsed > 15*time.Second {
		t.Errorf("Create blocked for %v with a 200ms timeout; the stalled-transport hang is back", elapsed)
	}
}

// -----------------------------------------------------------------------------
// Model round-trip through tfsdk config
// -----------------------------------------------------------------------------

func TestUpdateSettingsModel_RoundTripFromConfig(t *testing.T) {
	cfg := usConfig(t, usCreatePlanOverrides())
	var m windowsUpdateSettingsModel
	if d := cfg.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("Config.Get: %s", usDiagText(d))
	}
	if m.WSUSServerURL.ValueString() != "http://wsus.corp:8530" {
		t.Errorf("WSUSServerURL = %q", m.WSUSServerURL.ValueString())
	}
	if m.NoAutoUpdate.IsNull() || m.NoAutoUpdate.ValueBool() {
		t.Error("NoAutoUpdate must round-trip as known false")
	}
	if m.ScheduledInstallDay.IsNull() || m.ScheduledInstallDay.ValueInt64() != 0 {
		t.Error("ScheduledInstallDay must round-trip as known 0")
	}
	if !m.AlternateDownloadServerURL.IsNull() {
		t.Error("unset AlternateDownloadServerURL must round-trip as null")
	}
	if m.ScanSourceForQualityUpdates.ValueString() != "windows_update" {
		t.Errorf("scan quality = %q", m.ScanSourceForQualityUpdates.ValueString())
	}
}
