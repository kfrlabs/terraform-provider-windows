// Package provider — unit tests for the windows_update_settings data source.
//
// Singleton contract under test (spec issue #489, twin of the resource):
// no lookup keys, every spec attribute Computed, id synthesizes to the
// fixed marker "windows_update_settings", tri-state mapping is exact
// (absent -> null, explicit false/0 -> known false/0), an absent
// configuration is a successful all-null read (not_found never applies),
// and the COM pending-update enumeration is fail-closed: a COM/service/
// scan error (or a nil result, or a count/titles mismatch) is an error
// diagnostic and pending_update_count is never fabricated as 0. History
// timestamps are best-effort in deliberate contrast: empty -> null
// without failing.
//
// The twin resource's fakeUpdateSettingsClient (resource test file, same
// package) is reused — the data source shares the resource client/Read
// path (ADR-0009), so no second fake is defined here. Read-only: no
// Create/Update/Delete paths exist on a data source.
package provider

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	dstimeouts "github.com/hashicorp/terraform-plugin-framework-timeouts/datasource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	datasourceschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// -----------------------------------------------------------------------------
// Schema-shaped helpers (built from the live data source schema type)
// -----------------------------------------------------------------------------

func usDSLiveSchema(t *testing.T) datasourceschema.Schema {
	t.Helper()
	d := &windowsUpdateSettingsDataSource{}
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Schema diags: %v", resp.Diagnostics)
	}
	return resp.Schema
}

func usDSObjType(t *testing.T) tftypes.Object {
	t.Helper()
	typ := usDSLiveSchema(t).Type().TerraformType(context.Background())
	objTyp, ok := typ.(tftypes.Object)
	if !ok {
		t.Fatalf("schema terraform type = %T, want tftypes.Object", typ)
	}
	return objTyp
}

func usDSConfig(t *testing.T, overrides map[string]tftypes.Value) tfsdk.Config {
	t.Helper()
	objTyp := usDSObjType(t)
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
	return tfsdk.Config{Schema: usDSLiveSchema(t), Raw: tftypes.NewValue(objTyp, vals)}
}

// usDSTimeoutsVal builds a timeouts {} value whose read operation is set.
func usDSTimeoutsVal(t *testing.T, read string) tftypes.Value {
	t.Helper()
	objTyp := usDSObjType(t)
	toTyp, ok := objTyp.AttributeTypes["timeouts"].(tftypes.Object)
	if !ok {
		t.Fatalf("timeouts type = %T, want tftypes.Object", objTyp.AttributeTypes["timeouts"])
	}
	vals := make(map[string]tftypes.Value, len(toTyp.AttributeTypes))
	for name, typ := range toTyp.AttributeTypes {
		vals[name] = tftypes.NewValue(typ, nil)
	}
	if _, ok := vals["read"]; !ok {
		t.Fatalf("timeouts attributes = %v, want a \"read\" key", vals)
	}
	vals["read"] = tftypes.NewValue(tftypes.String, read)
	return tftypes.NewValue(toTyp, vals)
}

// usDSReadResponse returns a ReadResponse whose state starts as a typed
// null object, so error paths can assert nothing was fabricated into
// state (Raw must stay null).
func usDSReadResponse(t *testing.T) *datasource.ReadResponse {
	t.Helper()
	return &datasource.ReadResponse{State: tfsdk.State{
		Schema: usDSLiveSchema(t),
		Raw:    tftypes.NewValue(usDSObjType(t), nil),
	}}
}

func usDSRunRead(t *testing.T, client winclient.UpdateSettingsClient, overrides map[string]tftypes.Value) *datasource.ReadResponse {
	t.Helper()
	d := &windowsUpdateSettingsDataSource{client: client}
	resp := usDSReadResponse(t)
	d.Read(context.Background(), datasource.ReadRequest{Config: usDSConfig(t, overrides)}, resp)
	return resp
}

func usDSModelFromState(t *testing.T, st tfsdk.State) windowsUpdateSettingsDataSourceModel {
	t.Helper()
	var m windowsUpdateSettingsDataSourceModel
	if d := st.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v (%s)", d, usDiagText(d))
	}
	return m
}

func usDSTitles(t *testing.T, m windowsUpdateSettingsDataSourceModel) []string {
	t.Helper()
	if m.PendingUpdateTitles.IsNull() || m.PendingUpdateTitles.IsUnknown() {
		t.Fatalf("pending_update_titles must be a known list, got %v", m.PendingUpdateTitles)
	}
	var titles []string
	if d := m.PendingUpdateTitles.ElementsAs(context.Background(), &titles, false); d.HasError() {
		t.Fatalf("pending_update_titles ElementsAs: %v", d)
	}
	return titles
}

// usDSPendingProblem asserts a failed Read fabricated nothing: state Raw
// must still be the initial typed null object.
func usDSPendingNotFabricated(t *testing.T, resp *datasource.ReadResponse) {
	t.Helper()
	if !resp.State.Raw.IsNull() {
		t.Error("failed Read must not fabricate state (pending_update_count=0 on error is forbidden)")
	}
}

// dstimeoutsZeroForDS is the zero timeouts value handed to the direct
// projection tests (the projection only preserves it verbatim).
func dstimeoutsZeroForDS() dstimeouts.Value { return dstimeouts.Value{} }

// -----------------------------------------------------------------------------
// Metadata, constructor, schema
// -----------------------------------------------------------------------------

func TestUpdateSettingsDataSourceMetadata(t *testing.T) {
	d := &windowsUpdateSettingsDataSource{}
	resp := &datasource.MetadataResponse{}
	d.Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "windows"}, resp)
	if resp.TypeName != "windows_update_settings" {
		t.Errorf("TypeName = %q, want windows_update_settings", resp.TypeName)
	}
}

func TestNewWindowsUpdateSettingsDataSource_NotNilAndInterfaces(t *testing.T) {
	if NewWindowsUpdateSettingsDataSource() == nil {
		t.Fatal("constructor must not return nil")
	}
	var _ datasource.DataSource = (*windowsUpdateSettingsDataSource)(nil)
	var _ datasource.DataSourceWithConfigure = (*windowsUpdateSettingsDataSource)(nil)
}

// usDSOnlyAttrs are the data-source-only computed status attributes on
// top of the 47 configurable attributes shared with the twin resource.
var usDSOnlyAttrs = []string{
	"reboot_required", "pending_update_count", "pending_update_titles",
	"last_scan_time", "last_install_time",
}

func usDSAttrFlags(t *testing.T, name string, a datasourceschema.Attribute) (required, optional, computed bool) {
	t.Helper()
	switch attr := a.(type) {
	case datasourceschema.StringAttribute:
		return attr.Required, attr.Optional, attr.Computed
	case datasourceschema.BoolAttribute:
		return attr.Required, attr.Optional, attr.Computed
	case datasourceschema.Int64Attribute:
		return attr.Required, attr.Optional, attr.Computed
	case datasourceschema.ListAttribute:
		return attr.Required, attr.Optional, attr.Computed
	default:
		t.Fatalf("%s attr type = %T, want String/Bool/Int64/ListAttribute", name, a)
		return false, false, false
	}
}

func TestUpdateSettingsDataSourceSchema_AllComputed52(t *testing.T) {
	// 47 shared configurable attributes + 5 DS-only status attributes =
	// 52 spec attributes, every one Computed-only (singleton: no lookup
	// keys, nothing Required or Optional).
	if len(usConfigurableAttrs) != 47 {
		t.Fatalf("fixture list has %d attrs, want 47", len(usConfigurableAttrs))
	}
	specAttrs := append(append([]string{}, usConfigurableAttrs...), usDSOnlyAttrs...)
	if len(specAttrs) != 52 {
		t.Fatalf("spec attribute list has %d attrs, want 52", len(specAttrs))
	}

	s := usDSLiveSchema(t)
	for _, k := range specAttrs {
		if _, ok := s.Attributes[k]; !ok {
			t.Errorf("schema missing attribute %q", k)
		}
	}
	// 52 spec attributes + framework id + timeouts block.
	if len(s.Attributes) != 54 {
		t.Errorf("schema has %d attributes, want 54 (52 spec + id + timeouts)", len(s.Attributes))
	}

	computed := 0
	for name, a := range s.Attributes {
		if name == "timeouts" {
			continue
		}
		_, _, c := usDSAttrFlags(t, name, a)
		if c {
			computed++
		}
	}
	// id is Computed too: 52 spec computed + id = 53 computed attributes.
	if computed != 53 {
		t.Errorf("computed attributes = %d, want 53 (52 spec + id)", computed)
	}

	for _, name := range append(specAttrs, "id") {
		req, opt, comp := usDSAttrFlags(t, name, s.Attributes[name])
		if req || opt || !comp {
			t.Errorf("%s: required=%v optional=%v computed=%v, want computed-only (singleton, no lookup keys)", name, req, opt, comp)
		}
	}

	// pending_update_titles is a computed list of strings.
	titlesAttr, ok := s.Attributes["pending_update_titles"].(datasourceschema.ListAttribute)
	if !ok {
		t.Fatalf("pending_update_titles attr type = %T", s.Attributes["pending_update_titles"])
	}
	if !titlesAttr.ElementType.Equal(types.StringType) {
		t.Errorf("pending_update_titles element type = %v, want string", titlesAttr.ElementType)
	}

	// timeouts exposes exactly the read operation on a data source.
	toTyp, ok := usDSObjType(t).AttributeTypes["timeouts"].(tftypes.Object)
	if !ok {
		t.Fatalf("timeouts terraform type = %T", usDSObjType(t).AttributeTypes["timeouts"])
	}
	if len(toTyp.AttributeTypes) != 1 {
		t.Errorf("timeouts has %d operations, want 1 (read)", len(toTyp.AttributeTypes))
	}
	if _, ok := toTyp.AttributeTypes["read"]; !ok {
		t.Error("timeouts missing \"read\" operation")
	}
	if updateSettingsDefaultTimeout != 10*time.Minute {
		t.Errorf("default timeout = %v, want 10m", updateSettingsDefaultTimeout)
	}
}

// -----------------------------------------------------------------------------
// Configure
// -----------------------------------------------------------------------------

func TestUpdateSettingsDataSourceConfigure_NilWrongAndValid(t *testing.T) {
	d := &windowsUpdateSettingsDataSource{}
	resp := &datasource.ConfigureResponse{}
	d.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: nil}, resp)
	if resp.Diagnostics.HasError() {
		t.Errorf("nil ProviderData should be a no-op: %s", usDiagText(resp.Diagnostics))
	}
	if d.client != nil {
		t.Error("nil ProviderData must leave client unset")
	}

	d2 := &windowsUpdateSettingsDataSource{}
	resp2 := &datasource.ConfigureResponse{}
	d2.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: "not-a-client"}, resp2)
	if !resp2.Diagnostics.HasError() {
		t.Error("wrong-type ProviderData should error")
	} else if !strings.Contains(usDiagText(resp2.Diagnostics), "winclient.Client") {
		t.Errorf("wrong-type diag should name the expected type: %s", usDiagText(resp2.Diagnostics))
	}

	d3 := &windowsUpdateSettingsDataSource{}
	resp3 := &datasource.ConfigureResponse{}
	d3.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: &winclient.Client{}}, resp3)
	if resp3.Diagnostics.HasError() {
		t.Errorf("valid client should configure cleanly: %s", usDiagText(resp3.Diagnostics))
	}
	if d3.client == nil {
		t.Error("valid ProviderData must construct the shared UpdateSettingsClient")
	}
}

// -----------------------------------------------------------------------------
// Read — happy path, tri-state mapping, singleton id
// -----------------------------------------------------------------------------

func TestUpdateSettingsDataSourceRead_HappyPathTriState(t *testing.T) {
	fake := &fakeUpdateSettingsClient{
		getOut: usFullState(),
		pendingOut: &winclient.UpdateSettingsPendingUpdates{
			Count: 2,
			Titles: []string{
				"2026-12 Security Update (KB5049999)",
				"Sécurité — Cumulative Update for Windows Server (KB5050000)",
			},
			LastScanTime:         "2026-12-24T03:15:00Z",
			LastInstallationTime: "2026-12-20T22:41:00Z",
		},
	}
	resp := usDSRunRead(t, fake, nil)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read: %s", usDiagText(resp.Diagnostics))
	}
	// Registry read first, then the DS-only COM enumeration; a data
	// source never writes.
	if fake.getCalls != 1 || fake.pendingCalls != 1 || fake.setCalls != 0 {
		t.Errorf("calls get/pending/set = %d/%d/%d, want 1/1/0", fake.getCalls, fake.pendingCalls, fake.setCalls)
	}

	m := usDSModelFromState(t, resp.State)
	if m.ID.ValueString() != "windows_update_settings" {
		t.Errorf("ID = %q, want fixed singleton marker windows_update_settings", m.ID.ValueString())
	}
	// Tri-state fidelity: explicit false/0 stay known, absent stay null.
	if m.UseWSUSServer.IsNull() || !m.UseWSUSServer.ValueBool() {
		t.Error("use_wsus_server must map known true")
	}
	if m.TargetGroupEnabled.IsNull() || m.TargetGroupEnabled.ValueBool() {
		t.Error("target_group_enabled explicit false must map to known false, not null")
	}
	if m.NoAutoUpdate.IsNull() || m.NoAutoUpdate.ValueBool() {
		t.Error("no_auto_update explicit false must map to known false")
	}
	if m.ScheduledInstallDay.IsNull() || m.ScheduledInstallDay.ValueInt64() != 0 {
		t.Error("scheduled_install_day explicit 0 must map to known 0")
	}
	if !m.AlternateDownloadServerURL.IsNull() {
		t.Error("absent alternate_download_server_url must map to null")
	}
	if !m.AllowSignedUpdatesFromIntranet.IsNull() {
		t.Error("absent allow_signed_updates_from_intranet must map to null")
	}
	if m.WSUSServerURL.ValueString() != "http://wsus.corp:8530" {
		t.Errorf("wsus_server_url = %q", m.WSUSServerURL.ValueString())
	}
	if m.ScanSourceForFeatureUpdates.ValueString() != "wsus" {
		t.Errorf("scan_source_for_feature_updates = %q, want wsus", m.ScanSourceForFeatureUpdates.ValueString())
	}
	if m.ScanSourceForQualityUpdates.IsNull() || m.ScanSourceForQualityUpdates.ValueString() != "windows_update" {
		t.Errorf("scan_source_for_quality_updates = %v, want known windows_update", m.ScanSourceForQualityUpdates)
	}
	if !m.ScanSourceForDriverUpdates.IsNull() {
		t.Error("absent scan_source_for_driver_updates must map to null")
	}
	if m.AUOptions.IsNull() || m.AUOptions.ValueInt64() != 4 {
		t.Errorf("au_options = %v, want 4", m.AUOptions)
	}
	if !m.RebootRequired.ValueBool() {
		t.Error("reboot_required must map true from the shared probe")
	}

	// COM enumeration: count invariant, titles in searcher order
	// (Unicode verbatim), history passed through verbatim.
	if m.PendingUpdateCount.IsNull() || m.PendingUpdateCount.ValueInt64() != 2 {
		t.Errorf("pending_update_count = %v, want known 2", m.PendingUpdateCount)
	}
	titles := usDSTitles(t, m)
	wantTitles := []string{
		"2026-12 Security Update (KB5049999)",
		"Sécurité — Cumulative Update for Windows Server (KB5050000)",
	}
	if len(titles) != len(wantTitles) {
		t.Fatalf("pending_update_titles len = %d, want %d (%v)", len(titles), len(wantTitles), titles)
	}
	for i, want := range wantTitles {
		if titles[i] != want {
			t.Errorf("pending_update_titles[%d] = %q, want %q (searcher order)", i, titles[i], want)
		}
	}
	if m.PendingUpdateCount.ValueInt64() != int64(len(titles)) {
		t.Error("pending_update_count must equal len(pending_update_titles)")
	}
	if m.LastScanTime.ValueString() != "2026-12-24T03:15:00Z" {
		t.Errorf("last_scan_time = %q", m.LastScanTime.ValueString())
	}
	if m.LastInstallTime.ValueString() != "2026-12-20T22:41:00Z" {
		t.Errorf("last_install_time = %q", m.LastInstallTime.ValueString())
	}
	if !m.Timeouts.IsNull() {
		t.Error("absent configured timeouts must stay null in state")
	}
}

// -----------------------------------------------------------------------------
// Read — all 47 configurable attributes with distinct sentinels + parity
// with the twin resource projection
// -----------------------------------------------------------------------------

// usDSAllSentinelState returns an observed state in which every one of the
// 47 configurable attributes is present (non-nil) with a distinct sentinel
// value: bools alternate true/false in field order (so a swapped mapping
// between neighbouring bool fields is observable), every int is unique,
// every string differs, and the four scan sources alternate
// wsus/windows_update. Values stay inside the documented managed ranges
// where the spec defines them. RebootRequired (the computed status probe)
// is true.
func usDSAllSentinelState() *winclient.UpdateSettingsState {
	return &winclient.UpdateSettingsState{
		UseWSUSServer:                  usBoolP(true),
		WSUSServerURL:                  usStrP("http://wsus-ds-sentinel-02.example:8530"),
		WSUSStatusServerURL:            usStrP("https://wsus-ds-sentinel-03.example:8530/status"),
		AlternateDownloadServerURL:     usStrP("http://alt-ds-sentinel-04.example:8530/download"),
		TargetGroupEnabled:             usBoolP(false),
		TargetGroup:                    usStrP("DS-Sentinel-Group-06;WSUS-06"),
		AllowSignedUpdatesFromIntranet: usBoolP(true),
		DoNotConnectToWindowsUpdateInternetLocations: usBoolP(false),
		UseUpdateClassPolicySource:                   usBoolP(true),
		ScanSourceForFeatureUpdates:                  usScanP(winclient.UpdateSettingsScanSourceWSUS),
		ScanSourceForQualityUpdates:                  usScanP(winclient.UpdateSettingsScanSourceWindowsUpdate),
		ScanSourceForDriverUpdates:                   usScanP(winclient.UpdateSettingsScanSourceWSUS),
		ScanSourceForOtherUpdates:                    usScanP(winclient.UpdateSettingsScanSourceWindowsUpdate),
		NoAutoUpdate:                                 usBoolP(false),
		AUOptions:                                    usIntP(7),
		ScheduledInstallDay:                          usIntP(6),
		ScheduledInstallTime:                         usIntP(19),
		ScheduledInstallEveryWeek:                    usBoolP(true),
		DetectionFrequencyEnabled:                    usBoolP(false),
		DetectionFrequencyHours:                      usIntP(11),
		RescheduleWaitTimeEnabled:                    usBoolP(true),
		RescheduleWaitTimeMinutes:                    usIntP(47),
		AutoInstallMinorUpdates:                      usBoolP(false),
		NoAutoRebootWithLoggedOnUsers:                usBoolP(true),
		AlwaysAutoRebootAtScheduledTime:              usBoolP(false),
		AlwaysAutoRebootAtScheduledTimeMinutes:       usIntP(123),
		RebootRelaunchTimeoutEnabled:                 usBoolP(true),
		RebootRelaunchTimeoutMinutes:                 usIntP(987),
		RebootWarningTimeoutEnabled:                  usBoolP(false),
		RebootWarningTimeoutMinutes:                  usIntP(23),
		SetActiveHours:                               usBoolP(true),
		ActiveHoursStart:                             usIntP(5),
		ActiveHoursEnd:                               usIntP(21),
		SetActiveHoursMaxRange:                       usBoolP(false),
		ActiveHoursMaxRange:                          usIntP(16),
		DeferQualityUpdatesEnabled:                   usBoolP(true),
		DeferQualityUpdatesPeriodInDays:              usIntP(27),
		PauseQualityUpdatesStartTime:                 usStrP("2026-11-27"),
		ExcludeDriversFromQualityUpdates:             usBoolP(false),
		AllowOptionalContent:                         usIntP(3),
		AllowMUUpdateService:                         usBoolP(true),
		DisableDualScan:                              usBoolP(false),
		SetComplianceDeadlineForQualityUpdates:       usBoolP(true),
		DeadlineForQualityUpdatesDays:                usIntP(29),
		DeadlineGracePeriodDays:                      usIntP(2),
		DeadlineNoAutoRebootForQualityUpdates:        usBoolP(false),
		DisableWindowsUpdateAccess:                   usBoolP(true),
		RebootRequired:                               true,
		OSBuild:                                      20348,
	}
}

// TestUpdateSettingsDataSourceRead_All47SentinelsAndResourceParity drives a
// full Read with the all-present sentinel fixture and asserts (a) every one
// of the 47 configurable attributes maps to its exact distinct sentinel on
// the data source model, and (b) each shared field is identical to the twin
// resource projection (updateSettingsModelFromState) of the same state —
// the data source and resource must never drift apart. Timeouts are the
// one field not compared: the models use different timeouts value types.
func TestUpdateSettingsDataSourceRead_All47SentinelsAndResourceParity(t *testing.T) {
	state := usDSAllSentinelState()

	// Fixture completeness guard: UpdateSettingsState carries exactly the
	// 47 configurable pointer fields (plus the two non-pointer fields
	// RebootRequired/OSBuild), and the sentinel fixture sets every one.
	{
		v := reflect.ValueOf(state).Elem()
		pointers := 0
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).Type.Kind() != reflect.Pointer {
				continue
			}
			pointers++
			if v.Field(i).IsNil() {
				t.Errorf("sentinel fixture leaves %s nil; all 47 configurable attributes must carry a distinct sentinel", v.Type().Field(i).Name)
			}
		}
		if pointers != 47 {
			t.Fatalf("UpdateSettingsState has %d pointer fields, want 47 configurable attributes", pointers)
		}
		if len(usConfigurableAttrs) != 47 {
			t.Fatalf("fixture attribute list has %d attrs, want 47", len(usConfigurableAttrs))
		}
	}

	fake := &fakeUpdateSettingsClient{
		getOut: state,
		pendingOut: &winclient.UpdateSettingsPendingUpdates{
			Count:                2,
			Titles:               []string{"Sentinel Pending KB0000001", "Sentinel Pending KB0000002"},
			LastScanTime:         "2026-12-24T03:15:00Z",
			LastInstallationTime: "2026-12-20T22:41:00Z",
		},
	}
	resp := usDSRunRead(t, fake, nil)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read: %s", usDiagText(resp.Diagnostics))
	}
	if fake.getCalls != 1 || fake.pendingCalls != 1 || fake.setCalls != 0 {
		t.Errorf("calls get/pending/set = %d/%d/%d, want 1/1/0", fake.getCalls, fake.pendingCalls, fake.setCalls)
	}

	m := usDSModelFromState(t, resp.State)
	if m.ID.ValueString() != updateSettingsID {
		t.Errorf("ID = %q, want fixed singleton marker %q", m.ID.ValueString(), updateSettingsID)
	}

	// (a) Exact distinct sentinels for all 47 configurable attributes.
	wantBool := func(name string, got types.Bool, want bool) {
		if got.IsNull() || got.IsUnknown() || got.ValueBool() != want {
			t.Errorf("%s = %v, want known %v (sentinel)", name, got, want)
		}
	}
	wantStr := func(name string, got types.String, want string) {
		if got.IsNull() || got.IsUnknown() || got.ValueString() != want {
			t.Errorf("%s = %v, want known %q (sentinel)", name, got, want)
		}
	}
	wantInt := func(name string, got types.Int64, want int64) {
		if got.IsNull() || got.IsUnknown() || got.ValueInt64() != want {
			t.Errorf("%s = %v, want known %d (sentinel)", name, got, want)
		}
	}
	wantBool("use_wsus_server", m.UseWSUSServer, true)
	wantStr("wsus_server_url", m.WSUSServerURL, "http://wsus-ds-sentinel-02.example:8530")
	wantStr("wsus_status_server_url", m.WSUSStatusServerURL, "https://wsus-ds-sentinel-03.example:8530/status")
	wantStr("alternate_download_server_url", m.AlternateDownloadServerURL, "http://alt-ds-sentinel-04.example:8530/download")
	wantBool("target_group_enabled", m.TargetGroupEnabled, false)
	wantStr("target_group", m.TargetGroup, "DS-Sentinel-Group-06;WSUS-06")
	wantBool("allow_signed_updates_from_intranet", m.AllowSignedUpdatesFromIntranet, true)
	wantBool("do_not_connect_to_windows_update_internet_locations", m.DoNotConnectToWindowsUpdateInternetLocations, false)
	wantBool("use_update_class_policy_source", m.UseUpdateClassPolicySource, true)
	wantStr("scan_source_for_feature_updates", m.ScanSourceForFeatureUpdates, "wsus")
	wantStr("scan_source_for_quality_updates", m.ScanSourceForQualityUpdates, "windows_update")
	wantStr("scan_source_for_driver_updates", m.ScanSourceForDriverUpdates, "wsus")
	wantStr("scan_source_for_other_updates", m.ScanSourceForOtherUpdates, "windows_update")
	wantBool("no_auto_update", m.NoAutoUpdate, false)
	wantInt("au_options", m.AUOptions, 7)
	wantInt("scheduled_install_day", m.ScheduledInstallDay, 6)
	wantInt("scheduled_install_time", m.ScheduledInstallTime, 19)
	wantBool("scheduled_install_every_week", m.ScheduledInstallEveryWeek, true)
	wantBool("detection_frequency_enabled", m.DetectionFrequencyEnabled, false)
	wantInt("detection_frequency_hours", m.DetectionFrequencyHours, 11)
	wantBool("reschedule_wait_time_enabled", m.RescheduleWaitTimeEnabled, true)
	wantInt("reschedule_wait_time_minutes", m.RescheduleWaitTimeMinutes, 47)
	wantBool("auto_install_minor_updates", m.AutoInstallMinorUpdates, false)
	wantBool("no_auto_reboot_with_logged_on_users", m.NoAutoRebootWithLoggedOnUsers, true)
	wantBool("always_auto_reboot_at_scheduled_time", m.AlwaysAutoRebootAtScheduledTime, false)
	wantInt("always_auto_reboot_at_scheduled_time_minutes", m.AlwaysAutoRebootAtScheduledTimeMinutes, 123)
	wantBool("reboot_relaunch_timeout_enabled", m.RebootRelaunchTimeoutEnabled, true)
	wantInt("reboot_relaunch_timeout_minutes", m.RebootRelaunchTimeoutMinutes, 987)
	wantBool("reboot_warning_timeout_enabled", m.RebootWarningTimeoutEnabled, false)
	wantInt("reboot_warning_timeout_minutes", m.RebootWarningTimeoutMinutes, 23)
	wantBool("set_active_hours", m.SetActiveHours, true)
	wantInt("active_hours_start", m.ActiveHoursStart, 5)
	wantInt("active_hours_end", m.ActiveHoursEnd, 21)
	wantBool("set_active_hours_max_range", m.SetActiveHoursMaxRange, false)
	wantInt("active_hours_max_range", m.ActiveHoursMaxRange, 16)
	wantBool("defer_quality_updates_enabled", m.DeferQualityUpdatesEnabled, true)
	wantInt("defer_quality_updates_period_in_days", m.DeferQualityUpdatesPeriodInDays, 27)
	wantStr("pause_quality_updates_start_time", m.PauseQualityUpdatesStartTime, "2026-11-27")
	wantBool("exclude_drivers_from_quality_updates", m.ExcludeDriversFromQualityUpdates, false)
	wantInt("allow_optional_content", m.AllowOptionalContent, 3)
	wantBool("allow_mu_update_service", m.AllowMUUpdateService, true)
	wantBool("disable_dual_scan", m.DisableDualScan, false)
	wantBool("set_compliance_deadline_for_quality_updates", m.SetComplianceDeadlineForQualityUpdates, true)
	wantInt("deadline_for_quality_updates_days", m.DeadlineForQualityUpdatesDays, 29)
	wantInt("deadline_grace_period_days", m.DeadlineGracePeriodDays, 2)
	wantBool("deadline_no_auto_reboot_for_quality_updates", m.DeadlineNoAutoRebootForQualityUpdates, false)
	wantBool("disable_windows_update_access", m.DisableWindowsUpdateAccess, true)
	wantBool("reboot_required", m.RebootRequired, true)

	// (b) Parity with the twin resource projection of the same state.
	res := updateSettingsModelFromState(state, updateSettingsNullTimeouts())
	parityStr := func(name string, ds, r types.String) {
		if !ds.Equal(r) {
			t.Errorf("parity %s: data source %v != resource %v", name, ds, r)
		}
	}
	parityBool := func(name string, ds, r types.Bool) {
		if !ds.Equal(r) {
			t.Errorf("parity %s: data source %v != resource %v", name, ds, r)
		}
	}
	parityInt := func(name string, ds, r types.Int64) {
		if !ds.Equal(r) {
			t.Errorf("parity %s: data source %v != resource %v", name, ds, r)
		}
	}
	parityStr("id", m.ID, res.ID)
	parityBool("use_wsus_server", m.UseWSUSServer, res.UseWSUSServer)
	parityStr("wsus_server_url", m.WSUSServerURL, res.WSUSServerURL)
	parityStr("wsus_status_server_url", m.WSUSStatusServerURL, res.WSUSStatusServerURL)
	parityStr("alternate_download_server_url", m.AlternateDownloadServerURL, res.AlternateDownloadServerURL)
	parityBool("target_group_enabled", m.TargetGroupEnabled, res.TargetGroupEnabled)
	parityStr("target_group", m.TargetGroup, res.TargetGroup)
	parityBool("allow_signed_updates_from_intranet", m.AllowSignedUpdatesFromIntranet, res.AllowSignedUpdatesFromIntranet)
	parityBool("do_not_connect_to_windows_update_internet_locations", m.DoNotConnectToWindowsUpdateInternetLocations, res.DoNotConnectToWindowsUpdateInternetLocations)
	parityBool("use_update_class_policy_source", m.UseUpdateClassPolicySource, res.UseUpdateClassPolicySource)
	parityStr("scan_source_for_feature_updates", m.ScanSourceForFeatureUpdates, res.ScanSourceForFeatureUpdates)
	parityStr("scan_source_for_quality_updates", m.ScanSourceForQualityUpdates, res.ScanSourceForQualityUpdates)
	parityStr("scan_source_for_driver_updates", m.ScanSourceForDriverUpdates, res.ScanSourceForDriverUpdates)
	parityStr("scan_source_for_other_updates", m.ScanSourceForOtherUpdates, res.ScanSourceForOtherUpdates)
	parityBool("no_auto_update", m.NoAutoUpdate, res.NoAutoUpdate)
	parityInt("au_options", m.AUOptions, res.AUOptions)
	parityInt("scheduled_install_day", m.ScheduledInstallDay, res.ScheduledInstallDay)
	parityInt("scheduled_install_time", m.ScheduledInstallTime, res.ScheduledInstallTime)
	parityBool("scheduled_install_every_week", m.ScheduledInstallEveryWeek, res.ScheduledInstallEveryWeek)
	parityBool("detection_frequency_enabled", m.DetectionFrequencyEnabled, res.DetectionFrequencyEnabled)
	parityInt("detection_frequency_hours", m.DetectionFrequencyHours, res.DetectionFrequencyHours)
	parityBool("reschedule_wait_time_enabled", m.RescheduleWaitTimeEnabled, res.RescheduleWaitTimeEnabled)
	parityInt("reschedule_wait_time_minutes", m.RescheduleWaitTimeMinutes, res.RescheduleWaitTimeMinutes)
	parityBool("auto_install_minor_updates", m.AutoInstallMinorUpdates, res.AutoInstallMinorUpdates)
	parityBool("no_auto_reboot_with_logged_on_users", m.NoAutoRebootWithLoggedOnUsers, res.NoAutoRebootWithLoggedOnUsers)
	parityBool("always_auto_reboot_at_scheduled_time", m.AlwaysAutoRebootAtScheduledTime, res.AlwaysAutoRebootAtScheduledTime)
	parityInt("always_auto_reboot_at_scheduled_time_minutes", m.AlwaysAutoRebootAtScheduledTimeMinutes, res.AlwaysAutoRebootAtScheduledTimeMinutes)
	parityBool("reboot_relaunch_timeout_enabled", m.RebootRelaunchTimeoutEnabled, res.RebootRelaunchTimeoutEnabled)
	parityInt("reboot_relaunch_timeout_minutes", m.RebootRelaunchTimeoutMinutes, res.RebootRelaunchTimeoutMinutes)
	parityBool("reboot_warning_timeout_enabled", m.RebootWarningTimeoutEnabled, res.RebootWarningTimeoutEnabled)
	parityInt("reboot_warning_timeout_minutes", m.RebootWarningTimeoutMinutes, res.RebootWarningTimeoutMinutes)
	parityBool("set_active_hours", m.SetActiveHours, res.SetActiveHours)
	parityInt("active_hours_start", m.ActiveHoursStart, res.ActiveHoursStart)
	parityInt("active_hours_end", m.ActiveHoursEnd, res.ActiveHoursEnd)
	parityBool("set_active_hours_max_range", m.SetActiveHoursMaxRange, res.SetActiveHoursMaxRange)
	parityInt("active_hours_max_range", m.ActiveHoursMaxRange, res.ActiveHoursMaxRange)
	parityBool("defer_quality_updates_enabled", m.DeferQualityUpdatesEnabled, res.DeferQualityUpdatesEnabled)
	parityInt("defer_quality_updates_period_in_days", m.DeferQualityUpdatesPeriodInDays, res.DeferQualityUpdatesPeriodInDays)
	parityStr("pause_quality_updates_start_time", m.PauseQualityUpdatesStartTime, res.PauseQualityUpdatesStartTime)
	parityBool("exclude_drivers_from_quality_updates", m.ExcludeDriversFromQualityUpdates, res.ExcludeDriversFromQualityUpdates)
	parityInt("allow_optional_content", m.AllowOptionalContent, res.AllowOptionalContent)
	parityBool("allow_mu_update_service", m.AllowMUUpdateService, res.AllowMUUpdateService)
	parityBool("disable_dual_scan", m.DisableDualScan, res.DisableDualScan)
	parityBool("set_compliance_deadline_for_quality_updates", m.SetComplianceDeadlineForQualityUpdates, res.SetComplianceDeadlineForQualityUpdates)
	parityInt("deadline_for_quality_updates_days", m.DeadlineForQualityUpdatesDays, res.DeadlineForQualityUpdatesDays)
	parityInt("deadline_grace_period_days", m.DeadlineGracePeriodDays, res.DeadlineGracePeriodDays)
	parityBool("deadline_no_auto_reboot_for_quality_updates", m.DeadlineNoAutoRebootForQualityUpdates, res.DeadlineNoAutoRebootForQualityUpdates)
	parityBool("disable_windows_update_access", m.DisableWindowsUpdateAccess, res.DisableWindowsUpdateAccess)
	parityBool("reboot_required", m.RebootRequired, res.RebootRequired)
}

// TestUpdateSettingsDataSourceRead_AllNullSingletonNeverNotFound locks
// the singleton contract: an absent ROOT/AU configuration (or a nil
// client result) is a successful all-null read — never a not_found
// error — and a successfully searched machine with no pending updates
// legitimately reports count 0 with an empty (non-null) titles list.
// Empty history timestamps (best-effort) map to null.
func TestUpdateSettingsDataSourceRead_AllNullSingletonNeverNotFound(t *testing.T) {
	for _, tc := range []struct {
		name    string
		getOut  *winclient.UpdateSettingsState
		pending *winclient.UpdateSettingsPendingUpdates
	}{
		{"empty state, nil titles", &winclient.UpdateSettingsState{OSBuild: 20348},
			&winclient.UpdateSettingsPendingUpdates{Count: 0}},
		{"nil state, empty titles", nil,
			&winclient.UpdateSettingsPendingUpdates{Count: 0, Titles: []string{}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeUpdateSettingsClient{getOut: tc.getOut, pendingOut: tc.pending}
			resp := usDSRunRead(t, fake, nil)
			if resp.Diagnostics.HasError() {
				t.Fatalf("all-null singleton Read must succeed (not_found never applies): %s", usDiagText(resp.Diagnostics))
			}
			if fake.getCalls != 1 || fake.pendingCalls != 1 {
				t.Errorf("calls get/pending = %d/%d, want 1/1", fake.getCalls, fake.pendingCalls)
			}
			m := usDSModelFromState(t, resp.State)
			if m.ID.ValueString() != "windows_update_settings" {
				t.Errorf("ID = %q, want singleton marker", m.ID.ValueString())
			}
			if !m.UseWSUSServer.IsNull() || !m.WSUSServerURL.IsNull() || !m.AUOptions.IsNull() || !m.ScanSourceForQualityUpdates.IsNull() {
				t.Error("every configurable attribute must be null (Not Configured)")
			}
			if m.RebootRequired.IsNull() || m.RebootRequired.ValueBool() {
				t.Error("reboot_required must be known false for the empty state")
			}
			// Legitimate zero: the COM search succeeded and found nothing.
			if m.PendingUpdateCount.IsNull() || m.PendingUpdateCount.ValueInt64() != 0 {
				t.Errorf("pending_update_count = %v, want known 0 on a successful empty search", m.PendingUpdateCount)
			}
			if titles := usDSTitles(t, m); len(titles) != 0 {
				t.Errorf("pending_update_titles = %v, want empty (non-null) list", titles)
			}
			// History is best-effort: empty means unavailable -> null,
			// without failing the read.
			if !m.LastScanTime.IsNull() {
				t.Errorf("last_scan_time = %v, want null when history is empty", m.LastScanTime)
			}
			if !m.LastInstallTime.IsNull() {
				t.Errorf("last_install_time = %v, want null when history is empty", m.LastInstallTime)
			}
		})
	}
}

// -----------------------------------------------------------------------------
// Read — fail-closed pending enumeration (never a fabricated 0)
// -----------------------------------------------------------------------------

func TestUpdateSettingsDataSourceRead_GetConfigErrorFailClosed(t *testing.T) {
	fake := &fakeUpdateSettingsClient{
		getErr: winclient.NewUpdateSettingsError(
			winclient.UpdateSettingsErrorUnknown, "transport failed", errors.New("ssh dial"), nil),
		pendingOut: &winclient.UpdateSettingsPendingUpdates{Count: 0},
	}
	resp := usDSRunRead(t, fake, nil)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic from GetConfig failure")
	}
	text := usDiagText(resp.Diagnostics)
	for _, want := range []string{"Read windows_update_settings data source failed", "transport failed", "unknown"} {
		if !strings.Contains(text, want) {
			t.Errorf("diag %q missing %q", text, want)
		}
	}
	if fake.pendingCalls != 0 {
		t.Errorf("GetPendingUpdates calls = %d, want 0 (registry failure short-circuits)", fake.pendingCalls)
	}
	usDSPendingNotFabricated(t, resp)
}

func TestUpdateSettingsDataSourceRead_PendingErrorsFailClosed(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want []string
	}{
		{"COM error",
			winclient.NewUpdateSettingsError(winclient.UpdateSettingsErrorCOMError,
				"Microsoft.Update.Session COM error", errors.New("0x80244022"), nil),
			[]string{"com_error", "Microsoft.Update.Session COM error"}},
		{"service not running",
			winclient.NewUpdateSettingsError(winclient.UpdateSettingsErrorServiceNotRunning,
				"Windows Update service (wuauserv) is not running", nil, nil),
			[]string{"service_not_running", "wuauserv"}},
		{"scan failed",
			winclient.NewUpdateSettingsError(winclient.UpdateSettingsErrorScanFailed,
				"search failed", nil, nil),
			[]string{"scan_failed", "search failed"}},
		{"plain error", errors.New("boom"), []string{"boom"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Registry portion succeeds with a rich config — it must NOT
			// rescue the failed COM search.
			fake := &fakeUpdateSettingsClient{getOut: usFullState(), pendingErr: tc.err}
			resp := usDSRunRead(t, fake, nil)
			if !resp.Diagnostics.HasError() {
				t.Fatal("a failed pending search must fail the read (fail-closed), never report pending_update_count=0")
			}
			text := usDiagText(resp.Diagnostics)
			for _, want := range tc.want {
				if !strings.Contains(text, want) {
					t.Errorf("diag %q missing %q", text, want)
				}
			}
			if fake.getCalls != 1 || fake.pendingCalls != 1 {
				t.Errorf("calls get/pending = %d/%d, want 1/1", fake.getCalls, fake.pendingCalls)
			}
			usDSPendingNotFabricated(t, resp)
		})
	}
}

func TestUpdateSettingsDataSourceRead_PendingNilResultFailClosed(t *testing.T) {
	fake := &fakeUpdateSettingsClient{getOut: usFullState()} // pendingOut nil, pendingErr nil
	resp := usDSRunRead(t, fake, nil)
	if !resp.Diagnostics.HasError() {
		t.Fatal("a nil pending result must fail closed, never fabricate pending_update_count=0")
	}
	text := usDiagText(resp.Diagnostics)
	for _, want := range []string{"pending_update_count cannot be determined", "wuauserv"} {
		if !strings.Contains(text, want) {
			t.Errorf("diag %q missing %q", text, want)
		}
	}
	if fake.pendingCalls != 1 {
		t.Errorf("GetPendingUpdates calls = %d, want 1", fake.pendingCalls)
	}
	usDSPendingNotFabricated(t, resp)
}

// TestUpdateSettingsDataSourceRead_PendingCountTitlesMismatchFailClosed
// locks the documented pending_update_count == len(pending_update_titles)
// invariant at the Read surface: when the COM enumeration result is
// internally inconsistent (Count != len(Titles), in either direction, or
// titles missing entirely), the read fails with an error diagnostic and
// state is left null — the verbatim Count is never trusted and a pending
// count is never fabricated to reconcile the mismatch.
func TestUpdateSettingsDataSourceRead_PendingCountTitlesMismatchFailClosed(t *testing.T) {
	cases := []struct {
		name    string
		pending *winclient.UpdateSettingsPendingUpdates
		want    []string
	}{
		{"count greater than titles",
			&winclient.UpdateSettingsPendingUpdates{Count: 3, Titles: []string{"KB0000001", "KB0000002"}},
			[]string{"inconsistent result", "pending_update_count (3) does not equal the number of pending update titles (2)", "pending_update_count cannot be determined"}},
		{"count less than titles",
			&winclient.UpdateSettingsPendingUpdates{Count: 1, Titles: []string{"KB0000001", "KB0000002"}},
			[]string{"inconsistent result", "pending_update_count (1) does not equal the number of pending update titles (2)", "pending_update_count cannot be determined"}},
		{"nil titles with nonzero count",
			&winclient.UpdateSettingsPendingUpdates{Count: 2},
			[]string{"inconsistent result", "pending_update_count (2) does not equal the number of pending update titles (0)", "pending_update_count cannot be determined"}},
		{"zero count with titles",
			&winclient.UpdateSettingsPendingUpdates{Count: 0, Titles: []string{"KB0000001"}},
			[]string{"inconsistent result", "pending_update_count (0) does not equal the number of pending update titles (1)", "pending_update_count cannot be determined"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Registry portion succeeds with a rich config — it must NOT
			// rescue the inconsistent COM enumeration.
			fake := &fakeUpdateSettingsClient{getOut: usFullState(), pendingOut: tc.pending}
			resp := usDSRunRead(t, fake, nil)
			if !resp.Diagnostics.HasError() {
				t.Fatal("a count/titles mismatch must fail the read (fail-closed), never trust Count verbatim or fabricate titles")
			}
			text := usDiagText(resp.Diagnostics)
			for _, want := range tc.want {
				if !strings.Contains(text, want) {
					t.Errorf("diag %q missing %q", text, want)
				}
			}
			if fake.getCalls != 1 || fake.pendingCalls != 1 || fake.setCalls != 0 {
				t.Errorf("calls get/pending/set = %d/%d/%d, want 1/1/0", fake.getCalls, fake.pendingCalls, fake.setCalls)
			}
			// State left null: nothing (least of all a reconciled
			// pending_update_count) was fabricated into state.
			usDSPendingNotFabricated(t, resp)
		})
	}
}

// TestUpdateSettingsDataSourceModelFromState_NilPendingAndHistory
// exercises the projection directly: the nil-pending guard (unreachable
// through Read, which checks first) and the best-effort history mapping
// (one timestamp present, the other empty -> value / null).
func TestUpdateSettingsDataSourceModelFromState_NilPendingAndHistory(t *testing.T) {
	_, diags := updateSettingsDataSourceModelFromState(context.Background(), usFullState(), nil, dstimeoutsZeroForDS())
	if !diags.HasError() {
		t.Fatal("nil pending enumeration must be an error diagnostic in the projection")
	}
	if !strings.Contains(usDiagText(diags), "pending_update_count cannot be determined") {
		t.Errorf("diag %q missing the fail-closed explanation", usDiagText(diags))
	}

	m, diags := updateSettingsDataSourceModelFromState(
		context.Background(), nil,
		&winclient.UpdateSettingsPendingUpdates{
			Count:                1,
			Titles:               []string{"KB1"},
			LastScanTime:         "2026-12-24T03:15:00Z",
			LastInstallationTime: "", // unavailable: best-effort null
		},
		dstimeoutsZeroForDS())
	if diags.HasError() {
		t.Fatalf("projection with nil state must succeed (all-null singleton): %s", usDiagText(diags))
	}
	if m.ID.ValueString() != "windows_update_settings" {
		t.Errorf("ID = %q, want singleton marker", m.ID.ValueString())
	}
	if !m.UseWSUSServer.IsNull() || !m.AUOptions.IsNull() {
		t.Error("nil state must project every configurable attribute to null")
	}
	if m.LastScanTime.IsNull() || m.LastScanTime.ValueString() != "2026-12-24T03:15:00Z" {
		t.Errorf("last_scan_time = %v, want verbatim ISO-8601-style value", m.LastScanTime)
	}
	if !m.LastInstallTime.IsNull() {
		t.Errorf("last_install_time = %v, want null for empty history", m.LastInstallTime)
	}
	if m.PendingUpdateCount.ValueInt64() != 1 {
		t.Errorf("pending_update_count = %v, want 1", m.PendingUpdateCount)
	}
}

// -----------------------------------------------------------------------------
// Read — nil-client guard (no panic)
// -----------------------------------------------------------------------------

func TestUpdateSettingsDataSourceRead_NilClientNoPanic(t *testing.T) {
	defer func() {
		if rec := recover(); rec != nil {
			t.Fatalf("Read with nil client panicked: %v", rec)
		}
	}()

	// Zero-value data source: Configure never ran.
	d := &windowsUpdateSettingsDataSource{}
	if d.client != nil {
		t.Fatal("zero-value data source must start with a nil client")
	}
	resp := usDSReadResponse(t)
	d.Read(context.Background(), datasource.ReadRequest{Config: usDSConfig(t, nil)}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("nil-client Read must fail closed with a diagnostic")
	}
	if !strings.Contains(usDiagText(resp.Diagnostics), "Provider not configured") {
		t.Errorf("diag %q must report 'Provider not configured'", usDiagText(resp.Diagnostics))
	}
	usDSPendingNotFabricated(t, resp)

	// Same guard after an explicit nil Configure (provider unconfigured).
	d2 := &windowsUpdateSettingsDataSource{}
	confResp := &datasource.ConfigureResponse{}
	d2.Configure(context.Background(), datasource.ConfigureRequest{ProviderData: nil}, confResp)
	resp2 := usDSReadResponse(t)
	d2.Read(context.Background(), datasource.ReadRequest{Config: usDSConfig(t, nil)}, resp2)
	if !resp2.Diagnostics.HasError() || !strings.Contains(usDiagText(resp2.Diagnostics), "Provider not configured") {
		t.Errorf("Read after nil Configure must report 'Provider not configured', got: %s", usDiagText(resp2.Diagnostics))
	}
}

// -----------------------------------------------------------------------------
// Read — timeouts bound (default 10m, configured value, stalled COM)
// -----------------------------------------------------------------------------

// usDSDeadlineClient captures the context deadlines of both client calls.
type usDSDeadlineClient struct {
	*fakeUpdateSettingsClient
	getDeadline     time.Time
	getOK           bool
	pendingDeadline time.Time
	pendingOK       bool
}

func (f *usDSDeadlineClient) GetConfig(ctx context.Context) (*winclient.UpdateSettingsState, error) {
	f.getDeadline, f.getOK = ctx.Deadline()
	return f.fakeUpdateSettingsClient.GetConfig(ctx)
}

func (f *usDSDeadlineClient) GetPendingUpdates(ctx context.Context) (*winclient.UpdateSettingsPendingUpdates, error) {
	f.pendingDeadline, f.pendingOK = ctx.Deadline()
	return f.fakeUpdateSettingsClient.GetPendingUpdates(ctx)
}

func TestUpdateSettingsDataSourceRead_BoundedByTimeouts(t *testing.T) {
	cases := []struct {
		name       string
		customRead string // empty = absent timeouts block (default)
		want       time.Duration
	}{
		{"default", "", updateSettingsDefaultTimeout},
		{"custom", "8s", 8 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &usDSDeadlineClient{fakeUpdateSettingsClient: &fakeUpdateSettingsClient{
				getOut:     usFullState(),
				pendingOut: &winclient.UpdateSettingsPendingUpdates{Count: 0, Titles: []string{}},
			}}
			var overrides map[string]tftypes.Value
			if tc.customRead != "" {
				overrides = map[string]tftypes.Value{"timeouts": usDSTimeoutsVal(t, tc.customRead)}
			}
			resp := usDSRunRead(t, fake, overrides)
			if resp.Diagnostics.HasError() {
				t.Fatalf("Read: %s", usDiagText(resp.Diagnostics))
			}
			// Both calls — registry read AND the slow COM search — run
			// under the same timeouts.read deadline.
			for _, call := range []struct {
				name     string
				deadline time.Time
				ok       bool
			}{
				{"GetConfig", fake.getDeadline, fake.getOK},
				{"GetPendingUpdates", fake.pendingDeadline, fake.pendingOK},
			} {
				if !call.ok {
					t.Errorf("%s ran without a context deadline; timeouts.read is not bound", call.name)
					continue
				}
				if remaining := time.Until(call.deadline); remaining <= 0 || remaining > tc.want {
					t.Errorf("%s deadline in %v, want (0, %v]", call.name, remaining, tc.want)
				}
			}
			if tc.customRead != "" {
				// The configured timeouts value survives into state verbatim.
				m := usDSModelFromState(t, resp.State)
				got, d := m.Timeouts.Read(context.Background(), updateSettingsDefaultTimeout)
				if d.HasError() || got != tc.want {
					t.Errorf("state read timeout = %v (diags %v), want %v preserved from config", got, d, tc.want)
				}
			}
		})
	}
}

// usDSStalledPendingClient blocks the COM enumeration until the context
// is done, simulating a stalled wuauserv search.
type usDSStalledPendingClient struct {
	*fakeUpdateSettingsClient
}

func (f *usDSStalledPendingClient) GetPendingUpdates(ctx context.Context) (*winclient.UpdateSettingsPendingUpdates, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestUpdateSettingsDataSourceRead_StalledPendingBoundedByTimeout(t *testing.T) {
	fake := &usDSStalledPendingClient{fakeUpdateSettingsClient: &fakeUpdateSettingsClient{getOut: usFullState()}}
	start := time.Now()
	resp := usDSRunRead(t, fake, map[string]tftypes.Value{"timeouts": usDSTimeoutsVal(t, "300ms")})
	elapsed := time.Since(start)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic when the COM search stalls past timeouts.read")
	}
	if elapsed > 15*time.Second {
		t.Errorf("Read blocked for %v with a 300ms read timeout; the stalled-search hang is back", elapsed)
	}
	if fake.getCalls != 1 {
		t.Errorf("GetConfig calls = %d, want 1 (registry read completed before the stalled search)", fake.getCalls)
	}
	usDSPendingNotFabricated(t, resp)
}

func TestUpdateSettingsDataSourceRead_InvalidTimeoutFailsClosed(t *testing.T) {
	fake := &fakeUpdateSettingsClient{getOut: usFullState()}
	resp := usDSRunRead(t, fake, map[string]tftypes.Value{"timeouts": usDSTimeoutsVal(t, "not-a-duration")})
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected error diagnostic for an unparsable timeouts.read")
	}
	if fake.getCalls != 0 || fake.pendingCalls != 0 {
		t.Errorf("calls get/pending = %d/%d, want 0/0 (bad timeout must fail before any client call)", fake.getCalls, fake.pendingCalls)
	}
	usDSPendingNotFabricated(t, resp)
}
