// Package winclient — unit tests for UpdateSettingsClientImpl.
//
// Tests stub the package-level runUpdateSettingsPowerShell hook so no real
// SSH connection is required. Covered:
//
//	UpdateSettingsError    — Error()/Unwrap()/Is(), sentinels, IsUpdateSettingsError
//	mapUpdateSettingsErrorKind — every branch incl. unknown fallback
//	updateSettingsRawInt   — int/float/string/bool/junk payloads
//	parseUpdateSettingsState — full tri-state mapping (absent -> nil,
//	                           0 -> false/0, nonzero -> true/wsus), verbatim
//	                           non-canonical ints, empty/null registry maps,
//	                           malformed payloads, case-insensitive registry
//	                           value names (lower-case payload keys fold onto
//	                           canonical fields; duplicate case variants:
//	                           last in document order wins)
//	GetConfig              — happy path + script invariants (registry only,
//	                           no COM), all-null missing keys, remote kinds,
//	                           transport, timeout, malformed envelope/data
//	SetConfig              — tri-state script rendering (write true=1,
//	                           false/0=0, nil=Remove-ItemProperty, scan
//	                           sources 1/0, AllowOptionalContent master
//	                           switch), all-nil delete (no writes), psQuote
//	                           injection safety, invalid scan source rejected
//	                           before any run, remote/transport errors,
//	                           ctx-aware lock-wait cancellation
//	GetPendingUpdates      — happy path, nil titles -> empty slice, empty
//	                           data, service_not_running/scan_failed/com_error
//	                           kinds, malformed data, transport errors
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func newUSTestClient(t *testing.T) *UpdateSettingsClientImpl {
	t.Helper()
	c, err := New(Config{
		Host:                  "winus01",
		Username:              "u",
		Password:              "p",
		Timeout:               30 * time.Second,
		InsecureIgnoreHostKey: BoolPtr(true),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return NewUpdateSettingsClient(c)
}

// stubUSRun replaces runUpdateSettingsPowerShell for the duration of a test.
func stubUSRun(fn func(ctx context.Context, c *Client, script string) (string, string, error)) func() {
	prev := runUpdateSettingsPowerShell
	runUpdateSettingsPowerShell = fn
	return func() { runUpdateSettingsPowerShell = prev }
}

func usOKEnvelope(t *testing.T, data any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		t.Fatalf("usOKEnvelope marshal: %v", err)
	}
	return string(b) + "\n"
}

func usErrEnvelope(t *testing.T, kind, msg string, ctx map[string]string) string {
	t.Helper()
	if ctx == nil {
		ctx = map[string]string{}
	}
	b, err := json.Marshal(map[string]any{
		"ok":      false,
		"kind":    kind,
		"message": msg,
		"context": ctx,
	})
	if err != nil {
		t.Fatalf("usErrEnvelope marshal: %v", err)
	}
	return string(b) + "\n"
}

// usStatePayload builds a GetConfig/SetConfig read-snippet payload.
func usStatePayload(root, au map[string]any, osBuild int, reboot bool) map[string]any {
	if root == nil {
		root = map[string]any{}
	}
	if au == nil {
		au = map[string]any{}
	}
	return map[string]any{
		"root":            root,
		"au":              au,
		"os_build":        osBuild,
		"reboot_required": reboot,
	}
}

func usBPtr(v bool) *bool     { return &v }
func usSPtr(v string) *string { return &v }
func usIPtr(v int64) *int64   { return &v }
func usScanPtr(v UpdateSettingsScanSource) *UpdateSettingsScanSource {
	return &v
}

var usExitRe = regexp.MustCompile(`(?m)^\s*exit(\s|;|$)`)

// usFullPayload returns a registry payload exercising every mapped field.
func usFullPayload() map[string]any {
	root := map[string]any{
		"UseWUServer":                 1,
		"WUServer":                    "http://wsus.corp:8530",
		"WUStatusServer":              "http://wsus.corp:8530/status",
		"UpdateServiceUrlAlternate":   "https://alt.example.com",
		"TargetGroupEnabled":          0,
		"TargetGroup":                 "Servers;WSUS",
		"AcceptTrustedPublisherCerts": 2, // any nonzero -> true
		"DoNotConnectToWindowsUpdateInternetLocations": 0,
		"SetActiveHours":                                 1,
		"ActiveHoursStart":                               8,
		"ActiveHoursEnd":                                 17,
		"SetActiveHoursMaxRange":                         1,
		"ActiveHoursMaxRange":                            18,
		"DeferQualityUpdates":                            1,
		"DeferQualityUpdatesPeriodInDays":                7,
		"PauseQualityUpdatesStartTime":                   "2026-12-24",
		"ExcludeWUDriversInQualityUpdate":                0,
		"AllowOptionalContent":                           2,
		"SetAllowOptionalContent":                        1, // ignored on read
		"AllowMUUpdateService":                           1,
		"DisableDualScan":                                0,
		"SetComplianceDeadlineForQU":                     1,
		"ConfigureDeadlineForQualityUpdates":             14,
		"ConfigureDeadlineGracePeriod":                   3,
		"ConfigureDeadlineNoAutoRebootForQualityUpdates": 0,
		"SetDisableUXWUAccess":                           1,
		"SomeUnmanagedValue":                             "ignored",
	}
	au := map[string]any{
		"UseUpdateClassPolicySource":                   1,
		"SetPolicyDrivenUpdateSourceForFeatureUpdates": 0,
		"SetPolicyDrivenUpdateSourceForQualityUpdates": 1,
		"SetPolicyDrivenUpdateSourceForDriverUpdates":  5, // any nonzero -> wsus
		"SetPolicyDrivenUpdateSourceForOtherUpdates":   0,
		"NoAutoUpdate":                           0,
		"AUOptions":                              5, // non-canonical, verbatim
		"ScheduledInstallDay":                    0,
		"ScheduledInstallTime":                   3,
		"ScheduledInstallEveryWeek":              1,
		"DetectionFrequencyEnabled":              1,
		"DetectionFrequency":                     12,
		"RescheduleWaitTimeEnabled":              0,
		"RescheduleWaitTime":                     30,
		"AutoInstallMinorUpdates":                1,
		"NoAutoRebootWithLoggedOnUsers":          1,
		"AlwaysAutoRebootAtScheduledTime":        0,
		"AlwaysAutoRebootAtScheduledTimeMinutes": 60,
		"RebootRelaunchTimeoutEnabled":           1,
		"RebootRelaunchTimeout":                  120,
		"RebootWarningTimeoutEnabled":            0,
		"RebootWarningTimeout":                   10,
	}
	return usStatePayload(root, au, 20348, true)
}

// ---------------------------------------------------------------------------
// Error type + kind mapping
// ---------------------------------------------------------------------------

func TestUpdateSettingsError_TypesAndSentinels(t *testing.T) {
	cause := errors.New("transport-fail")
	e := NewUpdateSettingsError(UpdateSettingsErrorRegistryAccessDenied, "access denied", cause,
		map[string]string{"host": "winus01", "current_value": "UseWUServer"})
	if !errors.Is(e, cause) {
		t.Error("Unwrap() must return underlying cause")
	}
	msg := e.Error()
	for _, want := range []string{"windows_update_settings", "registry_access_denied", "access denied", "transport-fail"} {
		if !strings.Contains(msg, want) {
			t.Errorf("Error() missing %q: %q", want, msg)
		}
	}
	if !errors.Is(e, ErrUpdateSettingsRegistryAccessDenied) {
		t.Error("errors.Is(ErrUpdateSettingsRegistryAccessDenied) must be true")
	}
	if errors.Is(e, ErrUpdateSettingsScanFailed) {
		t.Error("errors.Is across different kinds must be false")
	}
	if !IsUpdateSettingsError(e, UpdateSettingsErrorRegistryAccessDenied) {
		t.Error("IsUpdateSettingsError must be true for matching kind")
	}
	if IsUpdateSettingsError(e, UpdateSettingsErrorUnknown) {
		t.Error("IsUpdateSettingsError must be false for different kind")
	}
	if IsUpdateSettingsError(errors.New("plain"), UpdateSettingsErrorUnknown) {
		t.Error("IsUpdateSettingsError on plain error must be false")
	}

	noCause := NewUpdateSettingsError(UpdateSettingsErrorUnknown, "oops", nil, nil)
	if strings.Contains(noCause.Error(), "<nil>") {
		t.Errorf("no-cause Error() leaks <nil>: %q", noCause.Error())
	}
	if noCause.Unwrap() != nil {
		t.Error("Unwrap() should be nil when no cause")
	}
	if noCause.Context != nil {
		t.Error("nil ctx should result in nil Context")
	}

	sentinels := []struct {
		s    *UpdateSettingsError
		kind UpdateSettingsErrorKind
	}{
		{ErrUpdateSettingsRegistryAccessDenied, UpdateSettingsErrorRegistryAccessDenied},
		{ErrUpdateSettingsInvalidConfiguration, UpdateSettingsErrorInvalidConfiguration},
		{ErrUpdateSettingsServiceNotRunning, UpdateSettingsErrorServiceNotRunning},
		{ErrUpdateSettingsCOMError, UpdateSettingsErrorCOMError},
		{ErrUpdateSettingsScanFailed, UpdateSettingsErrorScanFailed},
		{ErrUpdateSettingsUnknown, UpdateSettingsErrorUnknown},
	}
	for _, p := range sentinels {
		if p.s.Resource != "windows_update_settings" || p.s.Kind != string(p.kind) {
			t.Errorf("sentinel = %q/%q, want windows_update_settings/%q", p.s.Resource, p.s.Kind, p.kind)
		}
	}
}

func TestMapUpdateSettingsErrorKind(t *testing.T) {
	cases := map[string]UpdateSettingsErrorKind{
		"registry_access_denied": UpdateSettingsErrorRegistryAccessDenied,
		"invalid_configuration":  UpdateSettingsErrorInvalidConfiguration,
		"service_not_running":    UpdateSettingsErrorServiceNotRunning,
		"com_error":              UpdateSettingsErrorCOMError,
		"scan_failed":            UpdateSettingsErrorScanFailed,
		"unknown":                UpdateSettingsErrorUnknown,
		"":                       UpdateSettingsErrorUnknown,
		"not_found":              UpdateSettingsErrorUnknown, // never a valid kind here
		"totally_unknown":        UpdateSettingsErrorUnknown,
	}
	for in, want := range cases {
		if got := mapUpdateSettingsErrorKind(in); got != want {
			t.Errorf("mapUpdateSettingsErrorKind(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestUpdateSettingsScanDWORD(t *testing.T) {
	if dword, ok, err := updateSettingsScanDWORD(nil); ok || err != nil || dword != "" {
		t.Errorf("nil scan = %q/%v/%v, want empty/false/nil", dword, ok, err)
	}
	if dword, ok, err := updateSettingsScanDWORD(usScanPtr(UpdateSettingsScanSourceWSUS)); !ok || err != nil || dword != "1" {
		t.Errorf("wsus scan = %q/%v/%v, want 1/true/nil", dword, ok, err)
	}
	if dword, ok, err := updateSettingsScanDWORD(usScanPtr(UpdateSettingsScanSourceWindowsUpdate)); !ok || err != nil || dword != "0" {
		t.Errorf("windows_update scan = %q/%v/%v, want 0/true/nil", dword, ok, err)
	}
	_, ok, err := updateSettingsScanDWORD(usScanPtr(UpdateSettingsScanSource("bogus")))
	if ok || !errors.Is(err, ErrUpdateSettingsInvalidConfiguration) {
		t.Errorf("bogus scan = ok=%v err=%v, want invalid_configuration", ok, err)
	}
}

// ---------------------------------------------------------------------------
// Raw value decoding + state parsing
// ---------------------------------------------------------------------------

func TestUpdateSettingsRawInt(t *testing.T) {
	cases := []struct {
		raw       string
		want      int64
		decodable bool
	}{
		{`42`, 42, true},
		{`-3`, -3, true},
		{`4.9`, 4, true},
		{`"42"`, 42, true},
		{`" 42 "`, 42, true},
		{`"4.9"`, 4, true},
		{`true`, 1, true},
		{`false`, 0, true},
		{`"abc"`, 0, false},
		{`"`, 0, false},
		{`{}`, 0, false},
		{`[1,2]`, 0, false},
	}
	for _, tc := range cases {
		got, decodable := updateSettingsRawInt(json.RawMessage(tc.raw))
		if got != tc.want || decodable != tc.decodable {
			t.Errorf("updateSettingsRawInt(%s) = %d/%v, want %d/%v", tc.raw, got, decodable, tc.want, tc.decodable)
		}
	}
}

func TestParseUpdateSettingsState_FullTriStateMapping(t *testing.T) {
	raw, err := json.Marshal(usFullPayload())
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	st, err := parseUpdateSettingsState(raw)
	if err != nil {
		t.Fatalf("parseUpdateSettingsState: %v", err)
	}

	wantBool := map[string]*bool{
		"UseWSUSServer":                                st.UseWSUSServer,
		"TargetGroupEnabled":                           st.TargetGroupEnabled,
		"AllowSignedUpdatesFromIntranet":               st.AllowSignedUpdatesFromIntranet,
		"DoNotConnectToWindowsUpdateInternetLocations": st.DoNotConnectToWindowsUpdateInternetLocations,
		"UseUpdateClassPolicySource":                   st.UseUpdateClassPolicySource,
		"NoAutoUpdate":                                 st.NoAutoUpdate,
		"SetComplianceDeadlineForQualityUpdates":       st.SetComplianceDeadlineForQualityUpdates,
		"DeadlineNoAutoRebootForQualityUpdates":        st.DeadlineNoAutoRebootForQualityUpdates,
		"DisableWindowsUpdateAccess":                   st.DisableWindowsUpdateAccess,
	}
	wantBoolVals := map[string]bool{
		"UseWSUSServer":                                true,
		"TargetGroupEnabled":                           false, // present 0 -> non-nil false
		"AllowSignedUpdatesFromIntranet":               true,  // DWORD 2 -> true
		"DoNotConnectToWindowsUpdateInternetLocations": false,
		"UseUpdateClassPolicySource":                   true,
		"NoAutoUpdate":                                 false,
		"SetComplianceDeadlineForQualityUpdates":       true,
		"DeadlineNoAutoRebootForQualityUpdates":        false,
		"DisableWindowsUpdateAccess":                   true,
	}
	for name, ptr := range wantBool {
		if ptr == nil {
			t.Errorf("%s = nil, want non-nil %v", name, wantBoolVals[name])
		} else if *ptr != wantBoolVals[name] {
			t.Errorf("%s = %v, want %v", name, *ptr, wantBoolVals[name])
		}
	}

	wantStr := map[string]*string{
		"WSUSServerURL":       st.WSUSServerURL,
		"WSUSStatusServerURL": st.WSUSStatusServerURL,
		"TargetGroup":         st.TargetGroup,
		"PauseStartTime":      st.PauseQualityUpdatesStartTime,
	}
	wantStrVals := map[string]string{
		"WSUSServerURL":       "http://wsus.corp:8530",
		"WSUSStatusServerURL": "http://wsus.corp:8530/status",
		"TargetGroup":         "Servers;WSUS",
		"PauseStartTime":      "2026-12-24",
	}
	for name, ptr := range wantStr {
		if ptr == nil || *ptr != wantStrVals[name] {
			t.Errorf("%s = %v, want %q", name, ptr, wantStrVals[name])
		}
	}
	if st.AlternateDownloadServerURL == nil || *st.AlternateDownloadServerURL != "https://alt.example.com" {
		t.Errorf("AlternateDownloadServerURL = %v", st.AlternateDownloadServerURL)
	}

	wantInt := map[string]*int64{
		"AUOptions":        st.AUOptions,
		"ScheduledDay":     st.ScheduledInstallDay,
		"AllowOptional":    st.AllowOptionalContent,
		"GracePeriod":      st.DeadlineGracePeriodDays,
		"DetectionHours":   st.DetectionFrequencyHours,
		"ActiveHoursStart": st.ActiveHoursStart,
	}
	wantIntVals := map[string]int64{
		"AUOptions":        5, // non-canonical verbatim (drift surfaces)
		"ScheduledDay":     0, // present 0 -> non-nil 0
		"AllowOptional":    2,
		"GracePeriod":      3,
		"DetectionHours":   12,
		"ActiveHoursStart": 8,
	}
	for name, ptr := range wantInt {
		if ptr == nil || *ptr != wantIntVals[name] {
			t.Errorf("%s = %v, want %d", name, ptr, wantIntVals[name])
		}
	}

	// Scan sources: 0 -> windows_update, any nonzero -> wsus.
	scans := map[string]*UpdateSettingsScanSource{
		"Feature": st.ScanSourceForFeatureUpdates,
		"Quality": st.ScanSourceForQualityUpdates,
		"Driver":  st.ScanSourceForDriverUpdates,
		"Other":   st.ScanSourceForOtherUpdates,
	}
	wantScans := map[string]UpdateSettingsScanSource{
		"Feature": UpdateSettingsScanSourceWindowsUpdate,
		"Quality": UpdateSettingsScanSourceWSUS,
		"Driver":  UpdateSettingsScanSourceWSUS,
		"Other":   UpdateSettingsScanSourceWindowsUpdate,
	}
	for name, ptr := range scans {
		if ptr == nil || *ptr != wantScans[name] {
			t.Errorf("ScanSource %s = %v, want %q", name, ptr, wantScans[name])
		}
	}

	if !st.RebootRequired {
		t.Error("RebootRequired = false, want true")
	}
	if st.OSBuild != 20348 {
		t.Errorf("OSBuild = %d, want 20348", st.OSBuild)
	}
	// Absent values stay nil (Not Configured) — spot-check a field that is
	// present in the struct but absent from this payload variant would
	// need a second payload; covered by the empty-state test below.
}

func TestParseUpdateSettingsState_EmptyNullAndMalformed(t *testing.T) {
	for _, raw := range []string{"", "null", "{}"} {
		st, err := parseUpdateSettingsState(json.RawMessage(raw))
		if err != nil {
			t.Fatalf("parse(%q): %v", raw, err)
		}
		if st == nil || st.UseWSUSServer != nil || st.AUOptions != nil || st.WSUSServerURL != nil || st.RebootRequired || st.OSBuild != 0 {
			t.Errorf("parse(%q) = %+v, want empty state", raw, st)
		}
	}
	// Null root + PowerShell empty-collection AU quirk -> empty maps, but
	// os_build / reboot_required still surface.
	st, err := parseUpdateSettingsState(json.RawMessage(`{"root":null,"au":[],"os_build":17763,"reboot_required":true}`))
	if err != nil {
		t.Fatalf("parse null/empty-collection payload: %v", err)
	}
	if st.OSBuild != 17763 || !st.RebootRequired || st.NoAutoUpdate != nil {
		t.Errorf("null payload state = %+v, want os_build/reboot only", st)
	}

	for _, raw := range []string{`"not-an-object"`, `{bad json`, `[1,2]`} {
		_, err := parseUpdateSettingsState(json.RawMessage(raw))
		if !errors.Is(err, ErrUpdateSettingsUnknown) {
			t.Errorf("parse(%q) err = %v, want unknown", raw, err)
		}
	}
}

func TestParseUpdateSettingsState_NonCanonicalPayloads(t *testing.T) {
	payload := usStatePayload(map[string]any{
		"UseWUServer":                  "yes", // undecodable -> non-nil false
		"WUServer":                     42,    // numeric REG_SZ -> rendered "42"
		"PauseQualityUpdatesStartTime": true,  // bool -> "1"
		"DoNotConnectToWindowsUpdateInternetLocations": "1", // numeric string -> true
	}, map[string]any{
		"AUOptions": "abc", // undecodable -> nil
		"SetPolicyDrivenUpdateSourceForQualityUpdates": "abc", // undecodable -> windows_update
	}, 0, false)
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	st, err := parseUpdateSettingsState(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if st.UseWSUSServer == nil || *st.UseWSUSServer {
		t.Errorf("UseWSUSServer(undecodable) = %v, want non-nil false", st.UseWSUSServer)
	}
	if st.WSUSServerURL == nil || *st.WSUSServerURL != "42" {
		t.Errorf("WSUSServerURL(numeric) = %v, want \"42\"", st.WSUSServerURL)
	}
	if st.PauseQualityUpdatesStartTime == nil || *st.PauseQualityUpdatesStartTime != "1" {
		t.Errorf("PauseQualityUpdatesStartTime(bool) = %v, want \"1\"", st.PauseQualityUpdatesStartTime)
	}
	if st.DoNotConnectToWindowsUpdateInternetLocations == nil || !*st.DoNotConnectToWindowsUpdateInternetLocations {
		t.Errorf("DoNotConnect(numeric string) = %v, want non-nil true", st.DoNotConnectToWindowsUpdateInternetLocations)
	}
	if st.AUOptions != nil {
		t.Errorf("AUOptions(undecodable) = %v, want nil", st.AUOptions)
	}
	if st.ScanSourceForQualityUpdates == nil || *st.ScanSourceForQualityUpdates != UpdateSettingsScanSourceWindowsUpdate {
		t.Errorf("ScanSource(undecodable) = %v, want windows_update", st.ScanSourceForQualityUpdates)
	}
}

// TestParseUpdateSettingsState_LowerCaseRegistryNames covers the review fix
// for case-insensitive registry value names: Windows value names are
// case-insensitive (case-preserving), so a payload emitted with lower-case
// names (e.g. "auoptions" for AUOptions, "usewuserver" for UseWUServer)
// must map onto the canonical fields exactly like the canonical casing.
func TestParseUpdateSettingsState_LowerCaseRegistryNames(t *testing.T) {
	raw := json.RawMessage(`{
		"root": {
			"usewuserver": 1,
			"wuserver": "http://wsus.corp:8530",
			"wustatusserver": "http://wsus.corp:8530/status",
			"updateserviceurlalternate": "https://alt.example.com",
			"targetgroupenabled": 0,
			"targetgroup": "Servers;WSUS",
			"accepttrustedpublishercerts": 1,
			"donotconnecttowindowsupdateinternetlocations": 0,
			"setactivehours": 1,
			"activehoursstart": 8,
			"activehoursend": 17,
			"setactivehoursmaxrange": 1,
			"activehoursmaxrange": 18,
			"deferqualityupdates": 1,
			"deferqualityupdatesperiodindays": 7,
			"pausequalityupdatesstarttime": "2026-12-24",
			"excludewudriversinqualityupdate": 1,
			"allowoptionalcontent": 2,
			"allowmuupdateservice": 1,
			"disabledualscan": 0,
			"setcompliancedeadlineforqu": 1,
			"configuredeadlineforqualityupdates": 14,
			"configuredeadlinegraceperiod": 3,
			"configuredeadlinenoautorebootforqualityupdates": 0,
			"setdisableuxwuaccess": 1
		},
		"au": {
			"useupdateclasspolicysource": 1,
			"setpolicydrivenupdatesourceforfeatureupdates": 1,
			"setpolicydrivenupdatesourceforqualityupdates": 0,
			"setpolicydrivenupdatesourcefordriverupdates": 1,
			"setpolicydrivenupdatesourceforotherupdates": 0,
			"noautoupdate": 0,
			"auoptions": 4,
			"scheduledinstallday": 0,
			"scheduledinstalltime": 3,
			"scheduledinstalleveryweek": 1,
			"detectionfrequencyenabled": 1,
			"detectionfrequency": 12,
			"reschedulewaittimeenabled": 0,
			"reschedulewaittime": 30,
			"autoinstallminorupdates": 1,
			"noautorebootwithloggedonusers": 1,
			"alwaysautorebootatscheduledtime": 0,
			"alwaysautorebootatscheduledtimeminutes": 60,
			"rebootrelaunchtimeoutenabled": 1,
			"rebootrelaunchtimeout": 120,
			"rebootwarningtimeoutenabled": 0,
			"rebootwarningtimeout": 10
		},
		"os_build": 20348,
		"reboot_required": true
	}`)
	st, err := parseUpdateSettingsState(raw)
	if err != nil {
		t.Fatalf("parseUpdateSettingsState(lower-case): %v", err)
	}
	// Bools: present 1 -> true, present 0 -> non-nil false.
	for name, tc := range map[string]struct {
		ptr  *bool
		want bool
	}{
		"UseWSUSServer(usewuserver)":                       {st.UseWSUSServer, true},
		"TargetGroupEnabled(targetgroupenabled)":           {st.TargetGroupEnabled, false},
		"AllowSignedUpdatesFromIntranet(accept...)":        {st.AllowSignedUpdatesFromIntranet, true},
		"DoNotConnect...(donotconnect...)":                 {st.DoNotConnectToWindowsUpdateInternetLocations, false},
		"NoAutoUpdate(noautoupdate)":                       {st.NoAutoUpdate, false},
		"DeadlineNoAutoReboot(configuredeadline...)":       {st.DeadlineNoAutoRebootForQualityUpdates, false},
		"DisableWindowsUpdateAccess(setdisableuxwuaccess)": {st.DisableWindowsUpdateAccess, true},
	} {
		if tc.ptr == nil || *tc.ptr != tc.want {
			t.Errorf("%s = %v, want non-nil %v", name, tc.ptr, tc.want)
		}
	}
	// Strings map verbatim from lower-case names.
	for name, tc := range map[string]struct {
		ptr  *string
		want string
	}{
		"WSUSServerURL(wuserver)":         {st.WSUSServerURL, "http://wsus.corp:8530"},
		"WSUSStatusServerURL":             {st.WSUSStatusServerURL, "http://wsus.corp:8530/status"},
		"AlternateDownloadServerURL":      {st.AlternateDownloadServerURL, "https://alt.example.com"},
		"TargetGroup(targetgroup)":        {st.TargetGroup, "Servers;WSUS"},
		"PauseStartTime(pausequality...)": {st.PauseQualityUpdatesStartTime, "2026-12-24"},
	} {
		if tc.ptr == nil || *tc.ptr != tc.want {
			t.Errorf("%s = %v, want %q", name, tc.ptr, tc.want)
		}
	}
	// Ints map verbatim (incl. the requested auoptions example), present 0
	// stays a non-nil 0.
	for name, tc := range map[string]struct {
		ptr  *int64
		want int64
	}{
		"AUOptions(auoptions)":                        {st.AUOptions, 4},
		"ScheduledInstallDay":                         {st.ScheduledInstallDay, 0},
		"DetectionFrequencyHours(detectionfrequency)": {st.DetectionFrequencyHours, 12},
		"ActiveHoursStart":                            {st.ActiveHoursStart, 8},
		"AllowOptionalContent":                        {st.AllowOptionalContent, 2},
		"DeadlineGracePeriodDays":                     {st.DeadlineGracePeriodDays, 3},
		"RebootWarningTimeoutMinutes":                 {st.RebootWarningTimeoutMinutes, 10},
	} {
		if tc.ptr == nil || *tc.ptr != tc.want {
			t.Errorf("%s = %v, want %d", name, tc.ptr, tc.want)
		}
	}
	// Scan sources: lower-case 1 -> wsus, 0 -> windows_update.
	for name, tc := range map[string]struct {
		ptr  *UpdateSettingsScanSource
		want UpdateSettingsScanSource
	}{
		"Feature": {st.ScanSourceForFeatureUpdates, UpdateSettingsScanSourceWSUS},
		"Quality": {st.ScanSourceForQualityUpdates, UpdateSettingsScanSourceWindowsUpdate},
		"Driver":  {st.ScanSourceForDriverUpdates, UpdateSettingsScanSourceWSUS},
		"Other":   {st.ScanSourceForOtherUpdates, UpdateSettingsScanSourceWindowsUpdate},
	} {
		if tc.ptr == nil || *tc.ptr != tc.want {
			t.Errorf("ScanSource %s = %v, want %q", name, tc.ptr, tc.want)
		}
	}
	if !st.RebootRequired || st.OSBuild != 20348 {
		t.Errorf("reboot/os = %v/%d, want true/20348", st.RebootRequired, st.OSBuild)
	}
}

// TestParseUpdateSettingsState_LowerCaseDuplicateLastWins pins the
// deterministic tie-break in parseUpdateSettingsRegistryMap: when duplicate
// case variants of one value appear in a payload (impossible in a real
// registry key, but possible in a hand-built payload), keys are folded in
// document order and the last occurrence wins — in both orders.
func TestParseUpdateSettingsState_LowerCaseDuplicateLastWins(t *testing.T) {
	cases := []struct {
		name       string
		raw        string
		wantWSUS   bool
		wantAUOpts int64
	}{
		{
			"canonical then lower-case wins",
			`{"root":{"UseWUServer":0,"usewuserver":1},"au":{"AUOptions":2,"auoptions":4},"os_build":20348,"reboot_required":false}`,
			true, 4,
		},
		{
			"lower-case then canonical wins",
			`{"root":{"usewuserver":1,"USEWUSERVER":0},"au":{"auoptions":4,"AuOptions":2},"os_build":20348,"reboot_required":false}`,
			false, 2,
		},
	}
	for _, tc := range cases {
		st, err := parseUpdateSettingsState(json.RawMessage(tc.raw))
		if err != nil {
			t.Fatalf("%s: parse: %v", tc.name, err)
		}
		if st.UseWSUSServer == nil || *st.UseWSUSServer != tc.wantWSUS {
			t.Errorf("%s: UseWSUSServer = %v, want non-nil %v (last duplicate wins)", tc.name, st.UseWSUSServer, tc.wantWSUS)
		}
		if st.AUOptions == nil || *st.AUOptions != tc.wantAUOpts {
			t.Errorf("%s: AUOptions = %v, want %d (last duplicate wins)", tc.name, st.AUOptions, tc.wantAUOpts)
		}
	}
}

// TestUpdateSettingsLookup_CaseInsensitiveFallback exercises the EqualFold
// fallback on a map that did NOT come from parseUpdateSettingsRegistryMap
// (i.e. keys are not pre-folded), so lookup itself must fold.
func TestUpdateSettingsLookup_CaseInsensitiveFallback(t *testing.T) {
	m := map[string]json.RawMessage{
		"AuOptions":   json.RawMessage(`4`),
		"USEWUSERVER": json.RawMessage(`1`),
		"WuServer":    json.RawMessage(`"http://wsus.corp:8530"`),
	}
	if got := updateSettingsIntField(m, "AUOptions"); got == nil || *got != 4 {
		t.Errorf("AUOptions via EqualFold = %v, want 4", got)
	}
	if got := updateSettingsBoolField(m, "UseWUServer"); got == nil || !*got {
		t.Errorf("UseWSUSServer via EqualFold = %v, want true", got)
	}
	if got := updateSettingsStringField(m, "WUServer"); got == nil || *got != "http://wsus.corp:8530" {
		t.Errorf("WUServer via EqualFold = %v, want http://wsus.corp:8530", got)
	}
	// parseUpdateSettingsRegistryMap folds keys and applies last-wins.
	folded := parseUpdateSettingsRegistryMap(json.RawMessage(`{"AUOptions":2,"auoptions":4,"UseWUServer":1}`))
	if len(folded) != 2 {
		t.Fatalf("folded map = %v, want 2 lower-case keys", folded)
	}
	if got := updateSettingsIntField(folded, "AUOptions"); got == nil || *got != 4 {
		t.Errorf("folded AUOptions = %v, want 4 (last wins)", got)
	}
	if got := updateSettingsBoolField(folded, "UseWUServer"); got == nil || !*got {
		t.Errorf("folded UseWSUSServer = %v, want true", got)
	}
}

// TestGetConfig_LowerCaseRegistryNames proves the lower-case mapping holds
// end-to-end through the envelope/GetConfig path, not just the parser.
func TestGetConfig_LowerCaseRegistryNames(t *testing.T) {
	defer stubUSRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return usOKEnvelope(t, usStatePayload(map[string]any{
			"usewuserver": 1,
			"wuserver":    "http://wsus.corp:8530",
		}, map[string]any{
			"auoptions":    4,
			"noautoupdate": 0,
			"setpolicydrivenupdatesourceforqualityupdates": 1,
		}, 26100, false)), "", nil
	})()
	st, err := newUSTestClient(t).GetConfig(context.Background())
	if err != nil {
		t.Fatalf("GetConfig(lower-case payload): %v", err)
	}
	if st.UseWSUSServer == nil || !*st.UseWSUSServer {
		t.Errorf("UseWSUSServer(usewuserver) = %v, want true", st.UseWSUSServer)
	}
	if st.WSUSServerURL == nil || *st.WSUSServerURL != "http://wsus.corp:8530" {
		t.Errorf("WSUSServerURL(wuserver) = %v", st.WSUSServerURL)
	}
	if st.AUOptions == nil || *st.AUOptions != 4 {
		t.Errorf("AUOptions(auoptions) = %v, want 4", st.AUOptions)
	}
	if st.NoAutoUpdate == nil || *st.NoAutoUpdate {
		t.Errorf("NoAutoUpdate(noautoupdate) = %v, want non-nil false", st.NoAutoUpdate)
	}
	if st.ScanSourceForQualityUpdates == nil || *st.ScanSourceForQualityUpdates != UpdateSettingsScanSourceWSUS {
		t.Errorf("ScanSourceForQualityUpdates(lower-case) = %v, want wsus", st.ScanSourceForQualityUpdates)
	}
}

// ---------------------------------------------------------------------------
// Script builders
// ---------------------------------------------------------------------------

func TestUpdateSettingsScripts_Conventions(t *testing.T) {
	get := buildUpdateSettingsGetScript()
	for _, want := range []string{
		"$ErrorActionPreference = 'Stop'",
		"function Classify-UpdateSettings",
		"function Emit-OK",
		"function Emit-Err",
		"Get-ItemProperty",
		`HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate`,
		"RebootPending",
		"PendingFileRenameOperations",
		"CurrentBuildNumber",
		"registry_access_denied",
		"service_not_running",
		"com_error",
		"invalid_configuration",
	} {
		if !strings.Contains(get, want) {
			t.Errorf("get script missing %q", want)
		}
	}
	// The registry-only read must never touch WUA COM (slow, DS-only).
	for _, unwanted := range []string{"Microsoft.Update.Session", "CreateUpdateSearcher", "Get-Service"} {
		if strings.Contains(get, unwanted) {
			t.Errorf("get script must not contain %q (registry-only read)", unwanted)
		}
	}
	if usExitRe.MatchString(get) {
		t.Error("get script must not contain an exit statement (shared session)")
	}

	pending := buildUpdateSettingsPendingScript()
	for _, want := range []string{"'wuauserv'", "'Microsoft.Update.Session'", "'IsInstalled=0 and IsHidden=0'", "Get-Service", "service_not_running", "scan_failed"} {
		if !strings.Contains(pending, want) {
			t.Errorf("pending script missing %q", want)
		}
	}
	if usExitRe.MatchString(pending) {
		t.Error("pending script must not contain an exit statement (shared session)")
	}
}

// ---------------------------------------------------------------------------
// GetConfig
// ---------------------------------------------------------------------------

func TestGetConfig_HappyPath_MappingAndScript(t *testing.T) {
	var captured string
	defer stubUSRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		captured = script
		// Leading PS warning noise must not shadow the envelope.
		return "WARNING: something noisy\n" + usOKEnvelope(t, usFullPayload()), "", nil
	})()

	st, err := newUSTestClient(t).GetConfig(context.Background())
	if err != nil {
		t.Fatalf("GetConfig: %v", err)
	}
	if st.UseWSUSServer == nil || !*st.UseWSUSServer {
		t.Errorf("UseWSUSServer = %v, want true", st.UseWSUSServer)
	}
	if st.WSUSServerURL == nil || *st.WSUSServerURL != "http://wsus.corp:8530" {
		t.Errorf("WSUSServerURL = %v", st.WSUSServerURL)
	}
	if st.TargetGroupEnabled == nil || *st.TargetGroupEnabled {
		t.Errorf("TargetGroupEnabled = %v, want non-nil false", st.TargetGroupEnabled)
	}
	if st.ScanSourceForQualityUpdates == nil || *st.ScanSourceForQualityUpdates != UpdateSettingsScanSourceWSUS {
		t.Errorf("ScanSourceForQualityUpdates = %v, want wsus", st.ScanSourceForQualityUpdates)
	}
	if !st.RebootRequired || st.OSBuild != 20348 {
		t.Errorf("reboot/os = %v/%d, want true/20348", st.RebootRequired, st.OSBuild)
	}
	for _, want := range []string{`'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'`, "$usAuPath", "Get-UpdateSettingsRegistryData"} {
		if !strings.Contains(captured, want) {
			t.Errorf("get script missing %q", want)
		}
	}
	if usExitRe.MatchString(captured) {
		t.Error("get script must not contain an exit statement")
	}
}

func TestGetConfig_AllNullMissingKeysIsValidState(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload map[string]any
	}{
		{"empty maps", usStatePayload(nil, nil, 0, false)},
		{"null maps", map[string]any{"root": nil, "au": nil, "os_build": 26100, "reboot_required": false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer stubUSRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
				return usOKEnvelope(t, tc.payload), "", nil
			})()
			st, err := newUSTestClient(t).GetConfig(context.Background())
			if err != nil {
				t.Fatalf("GetConfig (missing keys are valid, never not_found): %v", err)
			}
			if st.UseWSUSServer != nil || st.WSUSServerURL != nil || st.AUOptions != nil ||
				st.NoAutoUpdate != nil || st.ScanSourceForQualityUpdates != nil || st.DisableWindowsUpdateAccess != nil {
				t.Errorf("all-null state expected, got %+v", st)
			}
		})
	}
}

func TestGetConfig_RemoteErrorKinds(t *testing.T) {
	cases := []struct {
		kind string
		want *UpdateSettingsError
	}{
		{"registry_access_denied", ErrUpdateSettingsRegistryAccessDenied},
		{"invalid_configuration", ErrUpdateSettingsInvalidConfiguration},
		{"service_not_running", ErrUpdateSettingsServiceNotRunning},
		{"com_error", ErrUpdateSettingsCOMError},
		{"scan_failed", ErrUpdateSettingsScanFailed},
		{"bogus_kind", ErrUpdateSettingsUnknown},
		{"", ErrUpdateSettingsUnknown},
	}
	for _, tc := range cases {
		restore := stubUSRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return usErrEnvelope(t, tc.kind, "remote failure", map[string]string{"root_path": updateSettingsRootPath}), "", nil
		})
		_, err := newUSTestClient(t).GetConfig(context.Background())
		restore()
		if !errors.Is(err, tc.want) {
			t.Errorf("kind %q: expected %v, got %v", tc.kind, tc.want, err)
		}
		var ue *UpdateSettingsError
		if errors.As(err, &ue) {
			if ue.Context["host"] != "winus01" {
				t.Errorf("kind %q: context host = %q, want winus01 (%v)", tc.kind, ue.Context["host"], ue.Context)
			}
			if ue.Context["root_path"] != updateSettingsRootPath {
				t.Errorf("kind %q: context root_path = %q, want script context preserved", tc.kind, ue.Context["root_path"])
			}
		}
	}
}

func TestGetConfig_TransportTimeoutMalformed(t *testing.T) {
	t.Run("transport error", func(t *testing.T) {
		boom := fmt.Errorf("dial tcp: connection refused")
		defer stubUSRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return "", "boom", boom
		})()
		_, err := newUSTestClient(t).GetConfig(context.Background())
		if !errors.Is(err, ErrUpdateSettingsUnknown) || !errors.Is(err, boom) {
			t.Errorf("transport err = %v, want unknown wrapping the cause", err)
		}
	})
	t.Run("envelope wins over transport error", func(t *testing.T) {
		defer stubUSRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return usErrEnvelope(t, "registry_access_denied", "denied", nil), "", fmt.Errorf("channel closed")
		})()
		_, err := newUSTestClient(t).GetConfig(context.Background())
		if !errors.Is(err, ErrUpdateSettingsRegistryAccessDenied) {
			t.Errorf("envelope+transport err = %v, want registry_access_denied", err)
		}
	})
	t.Run("context deadline", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		defer stubUSRun(func(ctx context.Context, _ *Client, _ string) (string, string, error) {
			return "", "", ctx.Err()
		})()
		_, err := newUSTestClient(t).GetConfig(ctx)
		if !errors.Is(err, ErrUpdateSettingsUnknown) {
			t.Errorf("deadline err = %v, want unknown", err)
		}
		if !errors.Is(err, context.Canceled) {
			t.Errorf("deadline err = %v, want cause chain to include context.Canceled", err)
		}
	})
	t.Run("no envelope", func(t *testing.T) {
		defer stubUSRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return "this is not json\n", "", nil
		})()
		_, err := newUSTestClient(t).GetConfig(context.Background())
		if !errors.Is(err, ErrUpdateSettingsUnknown) {
			t.Errorf("no-envelope err = %v, want unknown", err)
		}
	})
	t.Run("truncated json", func(t *testing.T) {
		defer stubUSRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return "{\"ok\": tru\n", "", nil
		})()
		_, err := newUSTestClient(t).GetConfig(context.Background())
		if !errors.Is(err, ErrUpdateSettingsUnknown) {
			t.Errorf("truncated err = %v, want unknown", err)
		}
	})
	t.Run("unparsable data", func(t *testing.T) {
		defer stubUSRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return usOKEnvelope(t, "a-string-not-a-payload"), "", nil
		})()
		_, err := newUSTestClient(t).GetConfig(context.Background())
		if !errors.Is(err, ErrUpdateSettingsUnknown) {
			t.Errorf("unparsable-data err = %v, want unknown", err)
		}
	})
}

// ---------------------------------------------------------------------------
// SetConfig
// ---------------------------------------------------------------------------

func TestSetConfig_HappyPath_ScriptTriState(t *testing.T) {
	var captured string
	defer stubUSRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		captured = script
		return usOKEnvelope(t, usFullPayload()), "", nil
	})()

	input := UpdateSettingsInput{
		UseWSUSServer:                  usBPtr(true),
		WSUSServerURL:                  usSPtr("http://wsus.corp:8530"),
		WSUSStatusServerURL:            nil, // -> Remove-ItemProperty
		AlternateDownloadServerURL:     usSPtr("https://alt.example.com"),
		TargetGroupEnabled:             usBPtr(false), // -> DWORD 0, not removed
		TargetGroup:                    usSPtr("Servers;WSUS"),
		AllowSignedUpdatesFromIntranet: usBPtr(false),
		UseUpdateClassPolicySource:     usBPtr(true),
		ScanSourceForFeatureUpdates:    usScanPtr(UpdateSettingsScanSourceWSUS),
		ScanSourceForQualityUpdates:    usScanPtr(UpdateSettingsScanSourceWindowsUpdate),
		ScanSourceForDriverUpdates:     nil, // -> removed from AU key
		ScanSourceForOtherUpdates:      usScanPtr(UpdateSettingsScanSourceWSUS),
		NoAutoUpdate:                   usBPtr(false),
		AUOptions:                      usIPtr(4),
		ScheduledInstallDay:            usIPtr(0), // explicit 0 -> written, not removed
		ScheduledInstallTime:           usIPtr(3),
		ScheduledInstallEveryWeek:      usBPtr(true),
		AllowOptionalContent:           usIPtr(2),
		PauseQualityUpdatesStartTime:   usSPtr("2026-12-24"),
		DisableWindowsUpdateAccess:     usBPtr(true),
	}
	st, err := newUSTestClient(t).SetConfig(context.Background(), input)
	if err != nil {
		t.Fatalf("SetConfig: %v", err)
	}
	if st.WSUSServerURL == nil || *st.WSUSServerURL != "http://wsus.corp:8530" {
		t.Errorf("returned state WSUSServerURL = %v", st.WSUSServerURL)
	}

	for _, want := range []string{
		// F02: keys are created only when absent — New-Item -Force on an
		// existing registry key would wipe unmanaged values/subkeys.
		"if (-not (Test-Path -LiteralPath $usRootPath)) { New-Item -Path $usRootPath | Out-Null }",
		"if (-not (Test-Path -LiteralPath $usAuPath)) { New-Item -Path $usAuPath | Out-Null }",
		"-Name 'UseWUServer' -Value 1 -PropertyType DWord",
		"-Name 'WUServer' -Value 'http://wsus.corp:8530' -PropertyType String",
		"Remove-ItemProperty -Path $usRootPath -Name 'WUStatusServer'",
		"-Name 'TargetGroupEnabled' -Value 0 -PropertyType DWord",
		"-Name 'TargetGroup' -Value 'Servers;WSUS' -PropertyType String",
		"Remove-ItemProperty -Path $usAuPath -Name 'SetPolicyDrivenUpdateSourceForDriverUpdates'",
		"-Name 'SetPolicyDrivenUpdateSourceForFeatureUpdates' -Value 1 -PropertyType DWord",
		"-Name 'SetPolicyDrivenUpdateSourceForQualityUpdates' -Value 0 -PropertyType DWord",
		"-Name 'AUOptions' -Value 4 -PropertyType DWord",
		"-Path $usAuPath -Name 'AUOptions'",
		"-Name 'ScheduledInstallDay' -Value 0 -PropertyType DWord",
		"-Name 'PauseQualityUpdatesStartTime' -Value '2026-12-24' -PropertyType String",
		// AllowOptionalContent writes its master switch too.
		"-Name 'AllowOptionalContent' -Value 2 -PropertyType DWord",
		"-Name 'SetAllowOptionalContent' -Value 1 -PropertyType DWord",
	} {
		if !strings.Contains(captured, want) {
			t.Errorf("set script missing %q", want)
		}
	}
	// Keys are created before any value write.
	if iRoot, iWrite := strings.Index(captured, "New-Item -Path $usRootPath"), strings.Index(captured, "New-ItemProperty"); iRoot < 0 || iWrite < 0 || iRoot > iWrite {
		t.Errorf("key creation must precede writes (root at %d, first write at %d)", iRoot, iWrite)
	}
	// F02 invariant: no New-Item -Force on either policy key anywhere in
	// the Set script (it would delete/recreate the key and lose every
	// unmanaged value and subkey under it).
	for _, bad := range []string{"New-Item -Path $usRootPath -Force", "New-Item -Path $usAuPath -Force"} {
		if strings.Contains(captured, bad) {
			t.Errorf("set script must not contain %q (wipes unmanaged registry values)", bad)
		}
	}
	if usExitRe.MatchString(captured) {
		t.Error("set script must not contain an exit statement (shared session)")
	}
}

func TestSetConfig_AllNilIsDelete_NoWrites(t *testing.T) {
	var captured string
	defer stubUSRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		captured = script
		return usOKEnvelope(t, usStatePayload(nil, nil, 20348, false)), "", nil
	})()

	if _, err := newUSTestClient(t).SetConfig(context.Background(), UpdateSettingsInput{}); err != nil {
		t.Fatalf("SetConfig(all-nil): %v", err)
	}
	if strings.Contains(captured, "New-ItemProperty") {
		t.Error("all-nil input (Delete) must never write values — including zeros")
	}
	// F02: Delete shares the Set script, so its key creation must stay
	// guarded too — New-Item -Force here would wipe unmanaged values on
	// destroy, not just remove the managed ones.
	for _, bad := range []string{"New-Item -Path $usRootPath -Force", "New-Item -Path $usAuPath -Force"} {
		if strings.Contains(captured, bad) {
			t.Errorf("delete script must not contain %q (wipes unmanaged registry values)", bad)
		}
	}
	// 47 managed fields + the SetAllowOptionalContent companion removal.
	if got := strings.Count(captured, "Remove-ItemProperty"); got != 48 {
		t.Errorf("all-nil remove count = %d, want 48", got)
	}
	for _, want := range []string{"'UseWUServer'", "'AllowOptionalContent'", "'SetAllowOptionalContent'", "'SetDisableUXWUAccess'"} {
		if !strings.Contains(captured, want) {
			t.Errorf("delete script missing removal of %q", want)
		}
	}
}

// TestSetConfig_ConcurrentInstancesSerialized is the F03 regression test:
// two UpdateSettingsClientImpl instances over the same host (as the
// provider builds one per resource Configure) must never run their Set
// scripts concurrently — the package-level per-host lock serialises the
// whole write+read-back unit, so a sibling block cannot interleave its
// writes between this block's writes and its trailing read-back.
func TestSetConfig_ConcurrentInstancesSerialized(t *testing.T) {
	envelope := usOKEnvelope(t, usStatePayload(nil, nil, 20348, false))
	var inFlight, maxInFlight atomic.Int32
	defer stubUSRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		cur := inFlight.Add(1)
		for {
			old := maxInFlight.Load()
			if cur <= old || maxInFlight.CompareAndSwap(old, cur) {
				break
			}
		}
		// Hold the script "open" long enough that an unlocked second
		// caller would inevitably overlap.
		time.Sleep(25 * time.Millisecond)
		inFlight.Add(-1)
		return envelope, "", nil
	})()

	const callers = 4
	// Distinct impl instance per caller, same host (built up front, in
	// the test goroutine) — instance-level state must not matter, only
	// the package-level per-host lock does.
	clients := make([]*UpdateSettingsClientImpl, callers)
	for i := range clients {
		clients[i] = newUSTestClient(t)
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for _, cli := range clients {
		wg.Add(1)
		go func(cli *UpdateSettingsClientImpl) {
			defer wg.Done()
			<-start
			_, err := cli.SetConfig(context.Background(), UpdateSettingsInput{UseWSUSServer: usBPtr(true)})
			errs <- err
		}(cli)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent SetConfig: %v", err)
		}
	}
	if got := maxInFlight.Load(); got != 1 {
		t.Errorf("max concurrent Set scripts = %d, want 1 (SetConfig must be serialised per host)", got)
	}
}

// TestSetConfig_CancelledContextWhileWaitingForLockFailsFast covers the
// ctx-aware branch of updateSettingsLockSet (the TryLock poll loop): a
// SetConfig whose context is already cancelled (or expires) while a sibling
// SetConfig holds the per-host write lock must fail fast with the lock-wait
// UpdateSettingsErrorUnknown instead of blocking past its deadline — the
// update_settings analogue of TestDSCInvokeLock_CancelledContextFailsFast.
// The first SetConfig's script is blocked inside the fake runner so the
// lock is genuinely held by a SetConfig; after the lock is released a
// Background SetConfig must succeed, proving the cancelled attempts did
// not leak the lock.
func TestSetConfig_CancelledContextWhileWaitingForLockFailsFast(t *testing.T) {
	envelope := usOKEnvelope(t, usStatePayload(nil, nil, 20348, false))

	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseFirst := func() { releaseOnce.Do(func() { close(release) }) }
	// Safety net: never leave the first SetConfig blocked in the fake if
	// an assertion fails before the explicit release below.
	defer releaseFirst()

	var calls atomic.Int32
	defer stubUSRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
		return envelope, "", nil
	})()

	first := newUSTestClient(t)
	second := newUSTestClient(t)
	third := newUSTestClient(t)

	firstErr := make(chan error, 1)
	go func() {
		_, err := first.SetConfig(context.Background(), UpdateSettingsInput{UseWSUSServer: usBPtr(true)})
		firstErr <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first SetConfig never entered the fake runner")
	}

	// Already-cancelled context: must fail fast out of the lock-wait poll
	// loop, without ever running a script.
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	_, err := second.SetConfig(cancelledCtx, UpdateSettingsInput{UseWSUSServer: usBPtr(true)})
	elapsed := time.Since(start)
	if err == nil || !errors.Is(err, ErrUpdateSettingsUnknown) {
		t.Fatalf("SetConfig(cancelled ctx, lock held) = %v, want UpdateSettingsErrorUnknown lock-wait error", err)
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled lock-wait err = %v, want wrapped context.Canceled", err)
	}
	if !strings.Contains(err.Error(), "waiting for the windows_update_settings write lock") {
		t.Errorf("cancelled lock-wait err = %v, want the lock-wait message", err)
	}
	if elapsed > 2*time.Second {
		t.Errorf("cancelled lock-wait took %v, want fail-fast (<2s) while the lock is still held", elapsed)
	}

	// Short-deadline context: same lock-wait branch via ctx deadline.
	deadlineCtx, cancelDeadline := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancelDeadline()
	start = time.Now()
	_, err = second.SetConfig(deadlineCtx, UpdateSettingsInput{UseWSUSServer: usBPtr(true)})
	elapsed = time.Since(start)
	if err == nil || !errors.Is(err, ErrUpdateSettingsUnknown) {
		t.Fatalf("SetConfig(short-deadline ctx, lock held) = %v, want UpdateSettingsErrorUnknown lock-wait error", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("deadline lock-wait err = %v, want wrapped context.DeadlineExceeded", err)
	}
	if !strings.Contains(err.Error(), "waiting for the windows_update_settings write lock") {
		t.Errorf("deadline lock-wait err = %v, want the lock-wait message", err)
	}
	if elapsed > 2*time.Second {
		t.Errorf("deadline lock-wait took %v, want fail-fast (<2s) while the lock is still held", elapsed)
	}

	// Neither cancelled attempt may have run a script (both stopped at
	// the lock), and the first SetConfig is still holding it.
	if got := calls.Load(); got != 1 {
		t.Errorf("fake runner calls while lock held = %d, want 1 (lock-waiters must not run scripts)", got)
	}

	// Release the first SetConfig: it must complete cleanly...
	releaseFirst()
	select {
	case err := <-firstErr:
		if err != nil {
			t.Fatalf("first (lock-holding) SetConfig: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first SetConfig did not finish after release")
	}

	// ...and the lock must not have leaked: a fresh Background SetConfig
	// succeeds immediately.
	st, err := third.SetConfig(context.Background(), UpdateSettingsInput{UseWSUSServer: usBPtr(true)})
	if err != nil {
		t.Fatalf("SetConfig after lock release: %v (lock leaked?)", err)
	}
	if st == nil {
		t.Fatal("SetConfig after lock release returned nil state")
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("fake runner calls = %d, want 2 (first + post-release)", got)
	}
}

func TestSetConfig_InvalidScanSourceRejectedBeforeRun(t *testing.T) {
	called := false
	defer stubUSRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		called = true
		return usOKEnvelope(t, usStatePayload(nil, nil, 0, false)), "", nil
	})()

	for _, bad := range []UpdateSettingsScanSource{"bogus", "WSUS", ""} {
		called = false
		input := UpdateSettingsInput{ScanSourceForQualityUpdates: usScanPtr(bad)}
		_, err := newUSTestClient(t).SetConfig(context.Background(), input)
		if !errors.Is(err, ErrUpdateSettingsInvalidConfiguration) {
			t.Errorf("scan %q: err = %v, want invalid_configuration", bad, err)
		}
		if called {
			t.Errorf("scan %q: runner must not be called for invalid enum", bad)
		}
	}
}

func TestSetConfig_ScriptPSQuoteInjection(t *testing.T) {
	var captured string
	defer stubUSRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		captured = script
		return usOKEnvelope(t, usStatePayload(nil, nil, 0, false)), "", nil
	})()

	evilURL := `http://x'; $(Remove-Item 'C:\'); 'evil`
	evilGroup := "a'b; $(calc)"
	_, err := newUSTestClient(t).SetConfig(context.Background(), UpdateSettingsInput{
		WSUSServerURL: usSPtr(evilURL),
		TargetGroup:   usSPtr(evilGroup),
	})
	if err != nil {
		t.Fatalf("SetConfig: %v", err)
	}
	// Values reach the script only as psQuote'd literals (quotes doubled).
	for _, v := range []string{evilURL, evilGroup} {
		if !strings.Contains(captured, psQuote(v)) {
			t.Errorf("set script missing psQuote(%q)", v)
		}
		if strings.Contains(captured, "-Value "+v) {
			t.Errorf("set script interpolates raw value %q unquoted", v)
		}
	}
}

func TestSetConfig_RemoteAndTransportErrors(t *testing.T) {
	t.Run("registry access denied preserves current_value context", func(t *testing.T) {
		defer stubUSRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return usErrEnvelope(t, "registry_access_denied", "access denied", map[string]string{
				"current_value": "UseWUServer",
				"root_path":     updateSettingsRootPath,
			}), "", nil
		})()
		_, err := newUSTestClient(t).SetConfig(context.Background(), UpdateSettingsInput{UseWSUSServer: usBPtr(true)})
		if !errors.Is(err, ErrUpdateSettingsRegistryAccessDenied) {
			t.Fatalf("err = %v, want registry_access_denied", err)
		}
		var ue *UpdateSettingsError
		if !errors.As(err, &ue) || ue.Context["current_value"] != "UseWUServer" {
			t.Errorf("context = %+v, want current_value=UseWUServer", ue)
		}
	})
	t.Run("transport error", func(t *testing.T) {
		boom := fmt.Errorf("connection reset")
		defer stubUSRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return "", "", boom
		})()
		_, err := newUSTestClient(t).SetConfig(context.Background(), UpdateSettingsInput{})
		if !errors.Is(err, ErrUpdateSettingsUnknown) || !errors.Is(err, boom) {
			t.Errorf("err = %v, want unknown wrapping cause", err)
		}
	})
	t.Run("malformed envelope", func(t *testing.T) {
		defer stubUSRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return "garbage\n", "", nil
		})()
		_, err := newUSTestClient(t).SetConfig(context.Background(), UpdateSettingsInput{})
		if !errors.Is(err, ErrUpdateSettingsUnknown) {
			t.Errorf("err = %v, want unknown", err)
		}
	})
	t.Run("unparsable returned data", func(t *testing.T) {
		defer stubUSRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return usOKEnvelope(t, 42), "", nil
		})()
		_, err := newUSTestClient(t).SetConfig(context.Background(), UpdateSettingsInput{})
		if !errors.Is(err, ErrUpdateSettingsUnknown) {
			t.Errorf("err = %v, want unknown", err)
		}
	})
}

// ---------------------------------------------------------------------------
// GetPendingUpdates (data-source-only COM enumeration)
// ---------------------------------------------------------------------------

func TestGetPendingUpdates_HappyPath(t *testing.T) {
	var captured string
	defer stubUSRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		captured = script
		return usOKEnvelope(t, map[string]any{
			"count":                  2,
			"titles":                 []string{"KB5001 security update", "KB5002 cumulative"},
			"last_scan_time":         "2026-12-20T10:00:00.0000000",
			"last_installation_time": "2026-12-21T11:00:00.0000000",
		}), "", nil
	})()

	got, err := newUSTestClient(t).GetPendingUpdates(context.Background())
	if err != nil {
		t.Fatalf("GetPendingUpdates: %v", err)
	}
	if got.Count != 2 || len(got.Titles) != 2 || got.Titles[0] != "KB5001 security update" {
		t.Errorf("pending = %+v, want count 2 with titles", got)
	}
	if got.LastScanTime != "2026-12-20T10:00:00.0000000" || got.LastInstallationTime != "2026-12-21T11:00:00.0000000" {
		t.Errorf("times = %q/%q", got.LastScanTime, got.LastInstallationTime)
	}
	for _, want := range []string{"'wuauserv'", "'Microsoft.Update.Session'", "'IsInstalled=0 and IsHidden=0'"} {
		if !strings.Contains(captured, want) {
			t.Errorf("pending script missing %q", want)
		}
	}
	if usExitRe.MatchString(captured) {
		t.Error("pending script must not contain an exit statement")
	}
}

func TestGetPendingUpdates_NilTitlesAndEmptyData(t *testing.T) {
	t.Run("titles omitted becomes empty slice", func(t *testing.T) {
		defer stubUSRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return usOKEnvelope(t, map[string]any{"count": 0}), "", nil
		})()
		got, err := newUSTestClient(t).GetPendingUpdates(context.Background())
		if err != nil {
			t.Fatalf("GetPendingUpdates: %v", err)
		}
		if got.Titles == nil || len(got.Titles) != 0 {
			t.Errorf("Titles = %v, want non-nil empty slice", got.Titles)
		}
	})
	t.Run("no data payload", func(t *testing.T) {
		defer stubUSRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return "{\"ok\":true}\n", "", nil
		})()
		got, err := newUSTestClient(t).GetPendingUpdates(context.Background())
		if err != nil {
			t.Fatalf("GetPendingUpdates: %v", err)
		}
		if got.Count != 0 || got.Titles == nil || len(got.Titles) != 0 || got.LastScanTime != "" {
			t.Errorf("pending = %+v, want zero value with empty titles", got)
		}
	})
}

func TestGetPendingUpdates_ErrorKinds(t *testing.T) {
	cases := []struct {
		kind string
		want *UpdateSettingsError
	}{
		{"service_not_running", ErrUpdateSettingsServiceNotRunning},
		{"scan_failed", ErrUpdateSettingsScanFailed},
		{"com_error", ErrUpdateSettingsCOMError},
		{"registry_access_denied", ErrUpdateSettingsRegistryAccessDenied},
		{"bogus", ErrUpdateSettingsUnknown},
	}
	for _, tc := range cases {
		restore := stubUSRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return usErrEnvelope(t, tc.kind, "pending failed", nil), "", nil
		})
		_, err := newUSTestClient(t).GetPendingUpdates(context.Background())
		restore()
		if !errors.Is(err, tc.want) {
			t.Errorf("kind %q: err = %v, want %v", tc.kind, err, tc.want)
		}
	}
}

func TestGetPendingUpdates_MalformedAndTransport(t *testing.T) {
	t.Run("unparsable data", func(t *testing.T) {
		defer stubUSRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return usOKEnvelope(t, "not-an-object"), "", nil
		})()
		_, err := newUSTestClient(t).GetPendingUpdates(context.Background())
		if !errors.Is(err, ErrUpdateSettingsUnknown) {
			t.Errorf("err = %v, want unknown", err)
		}
	})
	t.Run("transport error", func(t *testing.T) {
		boom := fmt.Errorf("dial timeout")
		defer stubUSRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			return "", "boom", boom
		})()
		_, err := newUSTestClient(t).GetPendingUpdates(context.Background())
		if !errors.Is(err, ErrUpdateSettingsUnknown) || !errors.Is(err, boom) {
			t.Errorf("err = %v, want unknown wrapping cause", err)
		}
	})
}

// ---------------------------------------------------------------------------
// Constructors
// ---------------------------------------------------------------------------

func TestUpdateSettingsClient_Constructors(t *testing.T) {
	c := newUSTestClient(t)
	if c == nil {
		t.Fatal("NewUpdateSettingsClient must not return nil")
	}
	// Compile-time proof the impl satisfies the UpdateSettingsClient interface.
	var _ UpdateSettingsClient = c
	alias := NewWindowsUpdateSettingsClient(mustUSRawClient(t))
	if alias == nil {
		t.Fatal("NewWindowsUpdateSettingsClient must not return nil")
	}
}

func mustUSRawClient(t *testing.T) *Client {
	t.Helper()
	c, err := New(Config{
		Host:                  "winus01",
		Username:              "u",
		Password:              "p",
		Timeout:               30 * time.Second,
		InsecureIgnoreHostKey: BoolPtr(true),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}
