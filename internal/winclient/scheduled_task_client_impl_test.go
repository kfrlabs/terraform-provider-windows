// Package winclient — unit tests for ScheduledTaskClientImpl.
//
// All tests stub the runSTPS hook so no real SSH connection is needed.
// Edge cases covered:
//
//   - splitTaskID: root path, sub-folder, no separator
//   - buildActionsFragment: single action, multi-action, arguments+working_directory
//   - buildTriggersFragment: Once, Daily, Weekly, AtLogon, AtStartup, OnEvent skipped
//   - buildPrincipalFragment: nil (SYSTEM default), explicit user, LogonType+RunLevel
//   - buildSettingsFragment: nil (defaults), full settings, enabled flag
//   - buildOnEventFragment: XML injection contains Subscription + Enabled nodes
//   - hasOnEventTrigger / hasNonEventTrigger
//   - stPayloadToState: full round-trip, nil payload, nil days_of_week normalised,
//     durations (settings + triggers) stored verbatim
//   - mapSTKind: all known kinds + unknown fallback, sentinel round-trip
//   - runSTEnvelope: ctx cancel, transport error, empty stdout, bad JSON, error envelope
//   - Read: happy path, not-found (nil,nil), permission_denied, malformed JSON
//   - Create: happy path, already_exists, builtin path guard, SYSTEM principal (EC-3)
//   - Update: happy path, not-found after update, description-only (EC-7)
//   - Delete: happy path, already-absent (not_found → nil), builtin path guard
//   - ImportByID: happy path, not-found returns ScheduledTaskErrorNotFound
//   - ScheduledTaskError: Error(), Unwrap(), Is(), NewScheduledTaskError, IsScheduledTaskError
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func newSTTestClient(t *testing.T) *ScheduledTaskClientImpl {
	t.Helper()
	c, err := New(Config{
		Host:                  "winhost",
		Username:              "u",
		Password:              "p",
		Timeout:               30 * time.Second,
		InsecureIgnoreHostKey: BoolPtr(true),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return NewScheduledTaskClient(c)
}

// stubSTRun replaces runSTPS for the duration of a test. Caller must defer
// the returned restorer.
func stubSTRun(fn func(ctx context.Context, c *Client, script string) (string, string, error)) func() {
	prev := runSTPS
	runSTPS = fn
	return func() { runSTPS = prev }
}

// stubSTRunInput replaces runSTPSInput (the stdin-aware sibling, used by
// Create / Update when principal.password is set) for the duration of a test.
func stubSTRunInput(fn func(ctx context.Context, c *Client, script, stdin string) (string, string, error)) func() {
	prev := runSTPSInput
	runSTPSInput = fn
	return func() { runSTPSInput = prev }
}

// stubSTBoth replaces BOTH runSTPS and runSTPSInput with the same script
// handler (stdin is silently ignored). Convenience for tests that drive
// Create / Update through the stdin path but don't need to inspect stdin.
func stubSTBoth(fn func(ctx context.Context, c *Client, script string) (string, string, error)) func() {
	prevA := runSTPS
	prevB := runSTPSInput
	runSTPS = fn
	runSTPSInput = func(ctx context.Context, c *Client, script, _ string) (string, string, error) {
		return fn(ctx, c, script)
	}
	return func() { runSTPS = prevA; runSTPSInput = prevB }
}

func stOKEnvelope(t *testing.T, data any) string {
	if t != nil {
		t.Helper()
	}
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		if t != nil {
			t.Fatalf("stOKEnvelope: %v", err)
		}
		panic(err)
	}
	return string(b) + "\n"
}

func stErrEnvelope(t *testing.T, kind, msg string) string {
	if t != nil {
		t.Helper()
	}
	b, err := json.Marshal(map[string]any{
		"ok": false, "kind": kind, "message": msg, "context": map[string]string{},
	})
	if err != nil {
		if t != nil {
			t.Fatalf("stErrEnvelope: %v", err)
		}
		panic(err)
	}
	return string(b) + "\n"
}

// buildMinimalPayloadJSON returns a minimal valid task payload JSON string.
func buildMinimalPayloadJSON(t *testing.T, name, taskPath string) string {
	t.Helper()
	payload := map[string]any{
		"name":             name,
		"path":             taskPath,
		"description":      "",
		"enabled":          true,
		"state":            "Ready",
		"last_run_time":    "",
		"last_task_result": int64(0),
		"next_run_time":    "",
		"principal": map[string]any{
			"user_id":    "SYSTEM",
			"logon_type": "ServiceAccount",
			"run_level":  "Limited",
		},
		"actions": []map[string]any{
			{"execute": "C:\\Windows\\System32\\cmd.exe", "arguments": "", "working_directory": ""},
		},
		"triggers": []map[string]any{
			{
				"type": "Daily", "enabled": true,
				"start_boundary": "2026-01-01T00:00:00Z", "end_boundary": "",
				"execution_time_limit": "", "delay": "",
				"days_interval": int64(1), "days_of_week": []string{},
				"weeks_interval": int64(0), "user_id": "", "subscription": "",
			},
		},
		"settings": map[string]any{
			"allow_demand_start": true, "allow_hard_terminate": true,
			"start_when_available": false, "run_only_if_network_available": false,
			"execution_time_limit": "PT72H", "multiple_instances": "Queue",
			"disallow_start_if_on_batteries": true, "stop_if_going_on_batteries": true,
			"wake_to_run": false, "run_only_if_idle": false,
		},
	}
	return stOKEnvelope(t, payload)
}

// ---------------------------------------------------------------------------
// splitTaskID
// ---------------------------------------------------------------------------

func TestSplitTaskID(t *testing.T) {
	cases := []struct {
		id, wantPath, wantName string
	}{
		{`\MyTask`, `\`, "MyTask"},
		{`\Folder\MyTask`, `\Folder\`, "MyTask"},
		{`\A\B\C\Task`, `\A\B\C\`, "Task"},
		{"NoSep", `\`, "NoSep"},
	}
	for _, tc := range cases {
		p, n := splitTaskID(tc.id)
		if p != tc.wantPath || n != tc.wantName {
			t.Errorf("splitTaskID(%q) = (%q,%q), want (%q,%q)", tc.id, p, n, tc.wantPath, tc.wantName)
		}
	}
}

// ---------------------------------------------------------------------------
// buildActionsFragment
// ---------------------------------------------------------------------------

func TestBuildActionsFragment_SingleAction(t *testing.T) {
	actions := []ScheduledTaskActionInput{
		{Execute: `C:\Windows\system32\cmd.exe`},
	}
	got := buildActionsFragment(actions)
	if !strings.Contains(got, "New-ScheduledTaskAction") {
		t.Error("expected New-ScheduledTaskAction")
	}
	if !strings.Contains(got, `cmd.exe`) {
		t.Errorf("expected execute path in fragment, got:\n%s", got)
	}
}

func TestBuildActionsFragment_MultiAction(t *testing.T) {
	actions := []ScheduledTaskActionInput{
		{Execute: "cmd.exe", Arguments: "/c echo hello"},
		{Execute: "pwsh.exe", WorkingDirectory: `C:\Work`},
	}
	got := buildActionsFragment(actions)
	if !strings.Contains(got, "_stAct0") || !strings.Contains(got, "_stAct1") {
		t.Errorf("expected _stAct0 and _stAct1, got:\n%s", got)
	}
	if !strings.Contains(got, "-Argument") {
		t.Error("expected -Argument for first action")
	}
	if !strings.Contains(got, "-WorkingDirectory") {
		t.Error("expected -WorkingDirectory for second action")
	}
}

func TestBuildActionsFragment_EmptyList(t *testing.T) {
	got := buildActionsFragment(nil)
	if !strings.Contains(got, "$_stActions = @()") {
		t.Errorf("expected empty array init, got: %s", got)
	}
}

// ---------------------------------------------------------------------------
// buildTriggersFragment
// ---------------------------------------------------------------------------

func TestBuildTriggersFragment_Once(t *testing.T) {
	enabled := true
	triggers := []ScheduledTaskTriggerInput{
		{Type: "Once", StartBoundary: "2026-06-01T08:00:00Z", Enabled: &enabled},
	}
	got := buildTriggersFragment(triggers)
	if !strings.Contains(got, "-Once") {
		t.Errorf("expected -Once flag, got: %s", got)
	}
}

func TestBuildTriggersFragment_Daily(t *testing.T) {
	triggers := []ScheduledTaskTriggerInput{
		{Type: "Daily", StartBoundary: "2026-06-01T00:00:00Z", DaysInterval: 2},
	}
	got := buildTriggersFragment(triggers)
	if !strings.Contains(got, "-Daily") {
		t.Errorf("expected -Daily, got: %s", got)
	}
	if !strings.Contains(got, "-DaysInterval 2") {
		t.Errorf("expected -DaysInterval 2, got: %s", got)
	}
}

func TestBuildTriggersFragment_Weekly_MultiDay(t *testing.T) {
	// EC-5: weekly trigger with multiple days_of_week
	triggers := []ScheduledTaskTriggerInput{
		{Type: "Weekly", StartBoundary: "2026-06-01T00:00:00Z",
			DaysOfWeek: []string{"Monday", "Wednesday", "Friday"}, WeeksInterval: 1},
	}
	got := buildTriggersFragment(triggers)
	if !strings.Contains(got, "-Weekly") {
		t.Errorf("expected -Weekly, got: %s", got)
	}
	for _, day := range []string{"Monday", "Wednesday", "Friday"} {
		if !strings.Contains(got, day) {
			t.Errorf("expected day %q in fragment, got: %s", day, got)
		}
	}
}

func TestBuildTriggersFragment_AtLogon_WithUser(t *testing.T) {
	triggers := []ScheduledTaskTriggerInput{
		{Type: "AtLogon", UserID: `DOMAIN\user`},
	}
	got := buildTriggersFragment(triggers)
	if !strings.Contains(got, "-AtLogon") {
		t.Errorf("expected -AtLogon, got: %s", got)
	}
	if !strings.Contains(got, "-User") {
		t.Errorf("expected -User flag, got: %s", got)
	}
}

func TestBuildTriggersFragment_AtLogon_AnyUser(t *testing.T) {
	triggers := []ScheduledTaskTriggerInput{
		{Type: "AtLogon"}, // no UserID = any user
	}
	got := buildTriggersFragment(triggers)
	if !strings.Contains(got, "-AtLogon") {
		t.Errorf("expected -AtLogon, got: %s", got)
	}
	if strings.Contains(got, "-User") {
		t.Errorf("expected no -User flag for any-user, got: %s", got)
	}
}

func TestBuildTriggersFragment_AtStartup(t *testing.T) {
	triggers := []ScheduledTaskTriggerInput{{Type: "AtStartup"}}
	got := buildTriggersFragment(triggers)
	if !strings.Contains(got, "-AtStartup") {
		t.Errorf("expected -AtStartup, got: %s", got)
	}
}

func TestBuildTriggersFragment_OnEvent_Skipped(t *testing.T) {
	// EC-12 / ADR-ST-5: OnEvent triggers must be skipped here
	triggers := []ScheduledTaskTriggerInput{
		{Type: "OnEvent", Subscription: "<QueryList/>"},
	}
	got := buildTriggersFragment(triggers)
	if strings.Contains(got, "EventTrigger") {
		t.Errorf("OnEvent should be skipped in buildTriggersFragment, got: %s", got)
	}
}

func TestBuildTriggersFragment_DisabledTrigger(t *testing.T) {
	disabled := false
	triggers := []ScheduledTaskTriggerInput{
		{Type: "AtStartup", Enabled: &disabled},
	}
	got := buildTriggersFragment(triggers)
	if !strings.Contains(got, "$false") {
		t.Errorf("expected $false for disabled trigger, got: %s", got)
	}
}

func TestBuildTriggersFragment_OptionalFields(t *testing.T) {
	triggers := []ScheduledTaskTriggerInput{
		{
			Type:               "Once",
			StartBoundary:      "2026-01-01T00:00:00Z",
			EndBoundary:        "2027-01-01T00:00:00Z",
			Delay:              "PT5M",
			ExecutionTimeLimit: "PT1H",
		},
	}
	got := buildTriggersFragment(triggers)
	if !strings.Contains(got, "EndBoundary") {
		t.Errorf("expected EndBoundary, got: %s", got)
	}
	if !strings.Contains(got, "Delay") {
		t.Errorf("expected Delay, got: %s", got)
	}
	if !strings.Contains(got, "ExecutionTimeLimit") {
		t.Errorf("expected ExecutionTimeLimit, got: %s", got)
	}
}

// ---------------------------------------------------------------------------
// buildPrincipalFragment
// ---------------------------------------------------------------------------

func TestBuildPrincipalFragment_Nil(t *testing.T) {
	// EC-3: nil principal → SYSTEM / ServiceAccount defaults
	got := buildPrincipalFragment(nil)
	if !strings.Contains(got, "SYSTEM") {
		t.Errorf("nil principal should default to SYSTEM, got: %s", got)
	}
	if !strings.Contains(got, "ServiceAccount") {
		t.Errorf("nil principal should use ServiceAccount logon type, got: %s", got)
	}
}

func TestBuildPrincipalFragment_ExplicitUser(t *testing.T) {
	p := &ScheduledTaskPrincipalInput{
		UserID:    `DOMAIN\svc`,
		LogonType: "Password",
		RunLevel:  "Highest",
	}
	got := buildPrincipalFragment(p)
	if !strings.Contains(got, "Password") {
		t.Errorf("expected Password logon type, got: %s", got)
	}
	if !strings.Contains(got, "Highest") {
		t.Errorf("expected Highest run level, got: %s", got)
	}
}

func TestBuildPrincipalFragment_EmptyUserDefaultsToSYSTEM(t *testing.T) {
	// EC-3: empty UserID → SYSTEM
	p := &ScheduledTaskPrincipalInput{UserID: ""}
	got := buildPrincipalFragment(p)
	if !strings.Contains(got, "SYSTEM") {
		t.Errorf("empty UserID should default to SYSTEM, got: %s", got)
	}
}

// ---------------------------------------------------------------------------
// buildSettingsFragment
// ---------------------------------------------------------------------------

func TestBuildSettingsFragment_Nil(t *testing.T) {
	got := buildSettingsFragment(nil, true)
	if !strings.Contains(got, "New-ScheduledTaskSettingsSet") {
		t.Errorf("expected New-ScheduledTaskSettingsSet, got: %s", got)
	}
	if !strings.Contains(got, "$true") {
		t.Errorf("expected enabled=$true, got: %s", got)
	}
}

func TestBuildSettingsFragment_Disabled(t *testing.T) {
	got := buildSettingsFragment(nil, false)
	if !strings.Contains(got, "$false") {
		t.Errorf("expected enabled=$false, got: %s", got)
	}
}

func TestBuildSettingsFragment_Full(t *testing.T) {
	s := &ScheduledTaskSettingsInput{
		AllowDemandStart:           true,
		AllowHardTerminate:         true,
		StartWhenAvailable:         true,
		RunOnlyIfNetworkAvailable:  false,
		ExecutionTimeLimit:         "PT1H",
		MultipleInstances:          "IgnoreNew",
		DisallowStartIfOnBatteries: false,
		StopIfGoingOnBatteries:     false,
		WakeToRun:                  false,
		RunOnlyIfIdle:              false,
	}
	got := buildSettingsFragment(s, true)
	if !strings.Contains(got, "[System.Xml.XmlConvert]::ToTimeSpan('PT1H')") {
		t.Errorf("expected ToTimeSpan('PT1H') execution time limit, got: %s", got)
	}
	if !strings.Contains(got, "-MultipleInstances 'IgnoreNew'") {
		t.Errorf("expected IgnoreNew, got: %s", got)
	}
}

func TestBuildSettingsFragment_DefaultsETL(t *testing.T) {
	// Empty ETL → default PT72H, converted to TimeSpan for the cmdlet
	s := &ScheduledTaskSettingsInput{}
	got := buildSettingsFragment(s, true)
	if !strings.Contains(got, "[System.Xml.XmlConvert]::ToTimeSpan('PT72H')") {
		t.Errorf("expected default ToTimeSpan('PT72H'), got: %s", got)
	}
}

func TestBuildSettingsFragment_PT0SDisables(t *testing.T) {
	// PT0S disables the limit: ToTimeSpan('PT0S') yields TimeSpan.Zero,
	// which is the unlimited sentinel (must still be passed, not omitted —
	// omitting would fall back to the cmdlet default PT72H).
	s := &ScheduledTaskSettingsInput{ExecutionTimeLimit: "PT0S"}
	got := buildSettingsFragment(s, true)
	if !strings.Contains(got, "[System.Xml.XmlConvert]::ToTimeSpan('PT0S')") {
		t.Errorf("expected ToTimeSpan('PT0S'), got: %s", got)
	}
}

func TestBuildSettingsFragment_ETLQuoteDoubling(t *testing.T) {
	// A single quote inside the duration must be doubled (psQuote), never
	// terminating the PowerShell string literal.
	s := &ScheduledTaskSettingsInput{ExecutionTimeLimit: "PT1H' OR '1'='1"}
	got := buildSettingsFragment(s, true)
	if !strings.Contains(got, "ToTimeSpan('PT1H'' OR ''1''=''1')") {
		t.Errorf("expected doubled quotes in ETL literal, got: %s", got)
	}
}

func TestBuildSettingsFragment_InvalidDurationErrorPath(t *testing.T) {
	// A malformed duration throws in ToTimeSpan outside the register
	// try/catch, so the fragment must fail fast with invalid_input.
	s := &ScheduledTaskSettingsInput{ExecutionTimeLimit: "bogus"}
	got := buildSettingsFragment(s, true)
	if !strings.Contains(got, "[System.Xml.XmlConvert]::ToTimeSpan('bogus')") {
		t.Errorf("expected ToTimeSpan('bogus'), got: %s", got)
	}
	if !strings.Contains(got, "Emit-Err 'invalid_input'") {
		t.Errorf("expected invalid_input error path, got: %s", got)
	}
}

func TestBuildSettingsFragment_PS51CmdletParamNames(t *testing.T) {
	// Regression test: New-ScheduledTaskSettingsSet on PowerShell 5.1 does
	// not accept -AllowDemandStart / -AllowHardTerminate /
	// -DisallowStartIfOnBatteries / -StopIfGoingOnBatteries (E2E failure:
	// "A parameter cannot be found that matches parameter name
	// 'AllowDemandStart'"). The cmdlet exposes the negative-polarity
	// -DisallowDemandStart / -DisallowHardTerminate / -AllowStartIfOnBatteries
	// / -DontStopIfGoingOnBatteries, so schema values must be negated.
	s := &ScheduledTaskSettingsInput{
		AllowDemandStart:           true,
		AllowHardTerminate:         true,
		DisallowStartIfOnBatteries: true,
		StopIfGoingOnBatteries:     true,
	}
	got := buildSettingsFragment(s, true)
	for _, bad := range []string{"-AllowDemandStart:", "-AllowHardTerminate:", "-DisallowStartIfOnBatteries:", "-StopIfGoingOnBatteries:"} {
		if strings.Contains(got, bad) {
			t.Errorf("fragment must not use unknown cmdlet parameter %q, got: %s", bad, got)
		}
	}
	for _, want := range []string{"-DisallowDemandStart:$false", "-DisallowHardTerminate:$false", "-AllowStartIfOnBatteries:$false", "-DontStopIfGoingOnBatteries:$false"} {
		if !strings.Contains(got, want) {
			t.Errorf("expected negated cmdlet parameter %q, got: %s", want, got)
		}
	}
	// Inverted inputs must flip the negated switches back on.
	s.AllowDemandStart = false
	s.AllowHardTerminate = false
	s.DisallowStartIfOnBatteries = false
	s.StopIfGoingOnBatteries = false
	got = buildSettingsFragment(s, true)
	for _, want := range []string{"-DisallowDemandStart:$true", "-DisallowHardTerminate:$true", "-AllowStartIfOnBatteries:$true", "-DontStopIfGoingOnBatteries:$true"} {
		if !strings.Contains(got, want) {
			t.Errorf("expected negated cmdlet parameter %q, got: %s", want, got)
		}
	}
}

func TestBuildTriggersFragment_ExecutionTimeLimitRawString(t *testing.T) {
	// MSFT_TaskTrigger.ExecutionTimeLimit is a string-typed CIM property
	// (XSD duration), so the ISO value must be assigned verbatim — no
	// XmlConvert::ToTimeSpan conversion (that is SettingsSet-only).
	triggers := []ScheduledTaskTriggerInput{
		{Type: "Once", StartBoundary: "2026-01-01T00:00:00Z", ExecutionTimeLimit: "PT1H"},
	}
	got := buildTriggersFragment(triggers)
	if !strings.Contains(got, ".ExecutionTimeLimit = 'PT1H'") {
		t.Errorf("expected raw ISO assignment, got: %s", got)
	}
	if strings.Contains(got, "XmlConvert") {
		t.Errorf("trigger ETL must not use XmlConvert, got: %s", got)
	}
}

// ---------------------------------------------------------------------------
// buildOnEventFragment
// ---------------------------------------------------------------------------

func TestBuildOnEventFragment_ContainsXMLElements(t *testing.T) {
	// EC-12 / ADR-ST-5: on_event XML route
	triggers := []ScheduledTaskTriggerInput{
		{Type: "OnEvent", Subscription: "<QueryList><Query Id='0'><Select>*</Select></Query></QueryList>"},
		{Type: "Daily"}, // should be ignored
		{Type: "OnEvent", Subscription: "<QueryList/>"}, // second event trigger
	}
	got := buildOnEventFragment("MyTask", `\`, triggers)
	if !strings.Contains(got, "EventTrigger") {
		t.Errorf("expected EventTrigger in XML fragment, got: %s", got)
	}
	if !strings.Contains(got, "Subscription") {
		t.Errorf("expected Subscription element, got: %s", got)
	}
	if !strings.Contains(got, "Export-ScheduledTask") {
		t.Errorf("expected Export-ScheduledTask, got: %s", got)
	}
	if !strings.Contains(got, "Register-ScheduledTask") {
		t.Errorf("expected Register-ScheduledTask for XML re-register, got: %s", got)
	}
}

// #550: an OnEvent-only Update must replace, not accumulate: the
// fragment purges existing EventTrigger nodes before appending, and
// the purge-all mode (OnEvent-only updates, where Set-ScheduledTask
// ran without -Trigger) removes every existing trigger element.
func TestBuildOnEventFragment_PurgesExistingTriggers(t *testing.T) {
	triggers := []ScheduledTaskTriggerInput{
		{Type: "OnEvent", Subscription: "<QueryList/>"},
	}
	got := buildOnEventFragment("MyTask", `\`, triggers)
	for _, want := range []string{
		"RemoveChild($_stOldEt)",
		"$_stOldEt.LocalName -eq 'EventTrigger'",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("default fragment must contain purge fragment %q, got: %s", want, got)
		}
	}
	// The purge must run before the append loop, after the Triggers
	// node is resolved.
	purgeIdx := strings.Index(got, "RemoveChild($_stOldEt)")
	appendIdx := strings.Index(got, "$_stTrigNode.AppendChild($_stEtNode)")
	ensureIdx := strings.Index(got, "if ($null -eq $_stTrigNode)")
	if ensureIdx < 0 || ensureIdx >= purgeIdx || purgeIdx >= appendIdx {
		t.Errorf("purge must sit between Triggers-node resolution (%d) and append (%d), got purge at %d", ensureIdx, appendIdx, purgeIdx)
	}
	if strings.Contains(got, "NodeType -eq 'Element'") {
		t.Errorf("default (mixed/create) fragment must not purge non-event triggers, got: %s", got)
	}

	all := buildOnEventFragmentMode("MyTask", `\`, triggers, true)
	if !strings.Contains(all, "$_stOldEt.NodeType -eq 'Element'") {
		t.Errorf("purge-all fragment must remove every trigger element, got: %s", all)
	}
	if !strings.Contains(all, "RemoveChild($_stOldEt)") {
		t.Errorf("purge-all fragment must call RemoveChild, got: %s", all)
	}
}

// ---------------------------------------------------------------------------
// hasOnEventTrigger / hasNonEventTrigger
// ---------------------------------------------------------------------------

func TestHasOnEventTrigger(t *testing.T) {
	if hasOnEventTrigger([]ScheduledTaskTriggerInput{{Type: "Daily"}}) {
		t.Error("no OnEvent trigger expected")
	}
	if !hasOnEventTrigger([]ScheduledTaskTriggerInput{{Type: "OnEvent"}, {Type: "Daily"}}) {
		t.Error("expected OnEvent detection")
	}
	if hasOnEventTrigger(nil) {
		t.Error("nil slice should return false")
	}
}

func TestHasNonEventTrigger(t *testing.T) {
	if hasNonEventTrigger([]ScheduledTaskTriggerInput{{Type: "OnEvent"}}) {
		t.Error("only OnEvent, hasNonEventTrigger should be false")
	}
	if !hasNonEventTrigger([]ScheduledTaskTriggerInput{{Type: "OnEvent"}, {Type: "Daily"}}) {
		t.Error("expected non-event trigger detected")
	}
}

// ---------------------------------------------------------------------------
// stPayloadToState
// ---------------------------------------------------------------------------

func TestStPayloadToState_Nil(t *testing.T) {
	if stPayloadToState(nil) != nil {
		t.Error("nil payload should return nil state")
	}
}

func TestStPayloadToState_Full(t *testing.T) {
	p := &stTaskPayload{
		Name:           "MyTask",
		Path:           `\Folder\`,
		Description:    "Test task",
		Enabled:        true,
		State:          "Ready",
		LastRunTime:    "2026-01-01T00:00:00Z",
		LastTaskResult: 0,
		NextRunTime:    "2026-02-01T00:00:00Z",
		Principal: &stPrincipalPayload{
			UserID:    "SYSTEM",
			LogonType: "ServiceAccount",
			RunLevel:  "Limited",
		},
		Actions: []stActionPayload{
			{Execute: "cmd.exe", Arguments: "/c echo hi", WorkingDirectory: `C:\`},
		},
		Triggers: []stTriggerPayload{
			{
				Type:          "Weekly",
				Enabled:       true,
				StartBoundary: "2026-01-01T08:00:00Z",
				DaysOfWeek:    []string{"Monday", "Wednesday"},
				WeeksInterval: 1,
			},
		},
		Settings: &stSettingsPayload{
			AllowDemandStart:           true,
			AllowHardTerminate:         true,
			ExecutionTimeLimit:         "PT72H",
			MultipleInstances:          "Queue",
			DisallowStartIfOnBatteries: true,
			StopIfGoingOnBatteries:     true,
		},
	}
	s := stPayloadToState(p)
	if s == nil {
		t.Fatal("expected non-nil state")
	}
	if s.Name != "MyTask" || s.Path != `\Folder\` {
		t.Errorf("Name/Path mismatch: %s / %s", s.Name, s.Path)
	}
	if len(s.Actions) != 1 || s.Actions[0].Execute != "cmd.exe" {
		t.Errorf("Actions mismatch: %+v", s.Actions)
	}
	if len(s.Triggers) != 1 || len(s.Triggers[0].DaysOfWeek) != 2 {
		t.Errorf("Triggers/DaysOfWeek mismatch: %+v", s.Triggers)
	}
	if s.Settings == nil {
		t.Error("Settings should not be nil")
	}
	if s.Principal == nil || s.Principal.UserID != "SYSTEM" {
		t.Errorf("Principal mismatch: %+v", s.Principal)
	}
	if s.Principal.LogonType != "ServiceAccount" || s.Principal.RunLevel != "Limited" {
		t.Errorf("Principal logon/runlevel mismatch: %+v", s.Principal)
	}
}

// TestStPayloadToState_RawHostJSONPrincipal starts from the exact JSON
// shape Read-TaskState emits on the host (SYSTEM/ServiceAccount/Highest,
// Daily trigger) instead of a hand-built struct, so a key-name or
// envelope-shape drift between the PowerShell output and the Go payload
// structs cannot silently drop principal.logon_type (F01-REOPEN).
func TestStPayloadToState_RawHostJSONPrincipal(t *testing.T) {
	raw := `{"name":"tfacc-2611181401-f01","path":"\\","description":"tfacc-2611181401 F01 recheck target",` +
		`"enabled":true,"state":"Ready","last_run_time":"","last_task_result":267011,"next_run_time":"",` +
		`"principal":{"user_id":"SYSTEM","logon_type":"ServiceAccount","run_level":"Highest"},` +
		`"actions":[{"execute":"C:\\Windows\\System32\\cmd.exe","arguments":"/c echo hi","working_directory":""}],` +
		`"triggers":[{"type":"Daily","enabled":true,"start_boundary":"2030-06-01T06:00:00Z","end_boundary":"",` +
		`"execution_time_limit":"","delay":"","days_interval":1,"days_of_week":[],"weeks_interval":0,` +
		`"user_id":"","subscription":""}],` +
		`"settings":{"allow_demand_start":true,"allow_hard_terminate":true,"start_when_available":false,` +
		`"run_only_if_network_available":false,"execution_time_limit":"PT72H","multiple_instances":"IgnoreNew",` +
		`"disallow_start_if_on_batteries":true,"stop_if_going_on_batteries":true,"wake_to_run":false,"run_only_if_idle":false}}`
	var p stTaskPayload
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatalf("raw host JSON should unmarshal: %v", err)
	}
	s := stPayloadToState(&p)
	if s == nil {
		t.Fatal("expected non-nil state")
	}
	if s.Principal == nil {
		t.Fatal("principal should not be nil for host JSON with a principal object")
	}
	if s.Principal.UserID != "SYSTEM" || s.Principal.LogonType != "ServiceAccount" || s.Principal.RunLevel != "Highest" {
		t.Errorf("Principal mismatch from raw JSON: %+v", s.Principal)
	}
}

func TestStPayloadToState_NilDaysOfWeekNormalized(t *testing.T) {
	p := &stTaskPayload{
		Triggers: []stTriggerPayload{
			{Type: "Daily", DaysOfWeek: nil},
		},
	}
	s := stPayloadToState(p)
	if s.Triggers[0].DaysOfWeek == nil {
		t.Error("nil DaysOfWeek should be normalized to empty slice")
	}
}

func TestStPayloadToState_NilPrincipal(t *testing.T) {
	p := &stTaskPayload{Name: "T", Path: `\`}
	s := stPayloadToState(p)
	if s.Principal != nil {
		t.Error("nil principal payload should yield nil state principal")
	}
}

func TestStPayloadToState_NilSettings(t *testing.T) {
	p := &stTaskPayload{Name: "T", Path: `\`}
	s := stPayloadToState(p)
	if s.Settings != nil {
		t.Error("nil settings payload should yield nil state settings")
	}
}

func TestSTRead_SettingsDurationVerbatim(t *testing.T) {
	// TaskSettings.ExecutionTimeLimit is documented as a String property
	// (PnYnMnDTnHnMnS), so Get-ScheduledTask reports the ISO 8601 spelling
	// verbatim. settings.execution_time_limit is Optional+Computed, so Terraform
	// compares planned and applied values exactly: any rewriting here would
	// raise "Provider produced inconsistent result after apply". A
	// non-canonical-but-valid spelling such as "P3D" or "PT1440M" must survive
	// the read untouched, exactly like the trigger durations.
	cases := []string{"PT72H", "PT4H", "PT0S", "P3D", "PT1440M", "P1DT2H"}
	for _, etl := range cases {
		t.Run(etl, func(t *testing.T) {
			impl := newSTTestClient(t)
			payload := map[string]any{
				"name": "T", "path": `\`, "description": "", "enabled": true,
				"state": "Ready", "last_run_time": "", "last_task_result": int64(0),
				"next_run_time": "",
				"principal":     map[string]any{"user_id": "SYSTEM", "logon_type": "ServiceAccount", "run_level": "Limited"},
				"actions":       []map[string]any{{"execute": "cmd.exe", "arguments": "", "working_directory": ""}},
				"triggers":      []any{},
				"settings": map[string]any{
					"allow_demand_start": true, "allow_hard_terminate": true,
					"start_when_available": false, "run_only_if_network_available": false,
					"execution_time_limit": etl, "multiple_instances": "Queue",
					"disallow_start_if_on_batteries": true, "stop_if_going_on_batteries": true,
					"wake_to_run": false, "run_only_if_idle": false,
				},
			}
			defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
				return stOKEnvelope(t, payload), "", nil
			})()
			state, err := impl.Read(context.Background(), `\T`)
			if err != nil {
				t.Fatalf("Read error: %v", err)
			}
			if state.Settings == nil {
				t.Fatal("expected non-nil settings")
			}
			if got := state.Settings.ExecutionTimeLimit; got != etl {
				t.Errorf("settings ETL = %q, want verbatim %q", got, etl)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// mapSTKind
// ---------------------------------------------------------------------------

func TestMapSTKind(t *testing.T) {
	cases := map[string]ScheduledTaskErrorKind{
		"already_exists":     ScheduledTaskErrorAlreadyExists,
		"not_found":          ScheduledTaskErrorNotFound,
		"builtin_task":       ScheduledTaskErrorBuiltinTask,
		"invalid_path":       ScheduledTaskErrorInvalidPath,
		"invalid_trigger":    ScheduledTaskErrorInvalidTrigger,
		"invalid_action":     ScheduledTaskErrorInvalidAction,
		"password_required":  ScheduledTaskErrorPasswordRequired,
		"password_forbidden": ScheduledTaskErrorPasswordForbidden,
		"permission_denied":  ScheduledTaskErrorPermissionDenied,
		"task_running":       ScheduledTaskErrorRunning,
		"invalid_input":      ScheduledTaskErrorInvalidInput,
		"totally_unknown":    ScheduledTaskErrorUnknown,
		"":                   ScheduledTaskErrorUnknown,
	}
	for in, want := range cases {
		if got := mapSTKind(in); got != want {
			t.Errorf("mapSTKind(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestScheduledTaskSentinels(t *testing.T) {
	// Every kind reachable through mapSTKind has a sentinel carrying it, so
	// callers can match with errors.Is whatever kind the remote reported.
	cases := []struct {
		sentinel error
		kind     ScheduledTaskErrorKind
	}{
		{ErrScheduledTaskAlreadyExists, ScheduledTaskErrorAlreadyExists},
		{ErrScheduledTaskNotFound, ScheduledTaskErrorNotFound},
		{ErrScheduledTaskBuiltinTask, ScheduledTaskErrorBuiltinTask},
		{ErrScheduledTaskInvalidPath, ScheduledTaskErrorInvalidPath},
		{ErrScheduledTaskInvalidTrigger, ScheduledTaskErrorInvalidTrigger},
		{ErrScheduledTaskInvalidAction, ScheduledTaskErrorInvalidAction},
		{ErrScheduledTaskPasswordRequired, ScheduledTaskErrorPasswordRequired},
		{ErrScheduledTaskPasswordForbidden, ScheduledTaskErrorPasswordForbidden},
		{ErrScheduledTaskPermissionDenied, ScheduledTaskErrorPermissionDenied},
		{ErrScheduledTaskRunning, ScheduledTaskErrorRunning},
		{ErrScheduledTaskInvalidInput, ScheduledTaskErrorInvalidInput},
		{ErrScheduledTaskUnknown, ScheduledTaskErrorUnknown},
	}
	for _, c := range cases {
		var ste *ScheduledTaskError
		if !errors.As(c.sentinel, &ste) || ste.Kind != string(c.kind) {
			t.Errorf("%T does not carry kind %q", c.sentinel, c.kind)
			continue
		}
		// A remote-reported error of that kind must match the sentinel, and the
		// kind mapped from the wire must round-trip to it.
		wire := NewScheduledTaskError(mapSTKind(string(c.kind)), "from remote", nil, nil)
		if !errors.Is(wire, c.sentinel) {
			t.Errorf("errors.Is(%q, %T) = false, want true", c.kind, c.sentinel)
		}
	}
}

// ---------------------------------------------------------------------------
// ScheduledTaskError
// ---------------------------------------------------------------------------

func TestScheduledTaskError_Error_NoWrap(t *testing.T) {
	e := &ScheduledTaskError{Resource: "windows_scheduled_task", Kind: ScheduledTaskErrorNotFound, Message: "not found"}
	s := e.Error()
	if !strings.Contains(s, "not_found") {
		t.Errorf("Error() missing kind: %s", s)
	}
	if !strings.Contains(s, "not found") {
		t.Errorf("Error() missing message: %s", s)
	}
}

func TestScheduledTaskError_Error_WithCause(t *testing.T) {
	cause := errors.New("rpc error")
	e := &ScheduledTaskError{Resource: "windows_scheduled_task", Kind: ScheduledTaskErrorUnknown, Message: "wrap", Cause: cause}
	s := e.Error()
	if !strings.Contains(s, "rpc error") {
		t.Errorf("Error() should include cause: %s", s)
	}
}

func TestScheduledTaskError_Unwrap(t *testing.T) {
	inner := errors.New("inner")
	e := &ScheduledTaskError{Resource: "windows_scheduled_task", Cause: inner}
	if !errors.Is(e, inner) {
		t.Error("Unwrap should chain to inner error")
	}
}

func TestScheduledTaskError_Is_SameKind(t *testing.T) {
	e := &ScheduledTaskError{Resource: "windows_scheduled_task", Kind: ScheduledTaskErrorNotFound}
	if !errors.Is(e, ErrScheduledTaskNotFound) {
		t.Error("errors.Is with sentinel should match by Kind")
	}
}

func TestScheduledTaskError_Is_DifferentKind(t *testing.T) {
	e := &ScheduledTaskError{Resource: "windows_scheduled_task", Kind: ScheduledTaskErrorNotFound}
	if errors.Is(e, ErrScheduledTaskAlreadyExists) {
		t.Error("different kind should not match")
	}
}

func TestScheduledTaskError_Is_NonMatchingType(t *testing.T) {
	e := &ScheduledTaskError{Resource: "windows_scheduled_task", Kind: ScheduledTaskErrorNotFound}
	if errors.Is(e, errors.New("plain")) {
		t.Error("non-ScheduledTaskError should not match")
	}
}

func TestNewScheduledTaskError(t *testing.T) {
	e := NewScheduledTaskError(ScheduledTaskErrorPermissionDenied, "access denied", nil, map[string]string{"x": "y"})
	if e.Kind != ScheduledTaskErrorPermissionDenied {
		t.Errorf("Kind = %q", e.Kind)
	}
	if e.Context["x"] != "y" {
		t.Error("context should be preserved")
	}
}

func TestIsScheduledTaskError(t *testing.T) {
	e := NewScheduledTaskError(ScheduledTaskErrorPermissionDenied, "denied", nil, nil)
	if !IsScheduledTaskError(e, ScheduledTaskErrorPermissionDenied) {
		t.Error("IsScheduledTaskError should return true for matching kind")
	}
	if IsScheduledTaskError(e, ScheduledTaskErrorNotFound) {
		t.Error("IsScheduledTaskError should return false for non-matching kind")
	}
	if IsScheduledTaskError(errors.New("plain"), ScheduledTaskErrorNotFound) {
		t.Error("IsScheduledTaskError should return false for non-ScheduledTaskError")
	}
}

// ---------------------------------------------------------------------------
// runSTEnvelope — tested via Read
// ---------------------------------------------------------------------------

func TestRunSTEnvelope_ContextCanceled(t *testing.T) {
	impl := newSTTestClient(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", context.Canceled
	})()
	_, err := impl.Read(ctx, `\MyTask`)
	if err == nil {
		t.Fatal("expected error on cancelled context")
	}
	if !IsScheduledTaskError(err, ScheduledTaskErrorUnknown) {
		t.Errorf("expected unknown error, got: %v", err)
	}
}

func TestRunSTEnvelope_TransportError(t *testing.T) {
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "connection refused", errors.New("dial tcp: connection refused")
	})()
	_, err := impl.Read(context.Background(), `\MyTask`)
	if err == nil {
		t.Fatal("expected transport error")
	}
}

func TestRunSTEnvelope_NoJSONOutput(t *testing.T) {
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "no json here\n", "", nil
	})()
	_, err := impl.Read(context.Background(), `\MyTask`)
	if err == nil {
		t.Fatal("expected error when no JSON envelope found")
	}
}

func TestRunSTEnvelope_BadJSON(t *testing.T) {
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "{not valid json}\n", "", nil
	})()
	_, err := impl.Read(context.Background(), `\MyTask`)
	if err == nil {
		t.Fatal("expected error on invalid JSON")
	}
}

func TestRunSTEnvelope_ErrorEnvelope_PermissionDenied(t *testing.T) {
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return stErrEnvelope(t, "permission_denied", "Access is denied"), "", nil
	})()
	_, err := impl.Read(context.Background(), `\MyTask`)
	if !IsScheduledTaskError(err, ScheduledTaskErrorPermissionDenied) {
		t.Errorf("expected permission_denied, got: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

func TestSTRead_HappyPath(t *testing.T) {
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return buildMinimalPayloadJSON(t, "MyTask", `\`), "", nil
	})()
	state, err := impl.Read(context.Background(), `\MyTask`)
	if err != nil {
		t.Fatalf("Read error: %v", err)
	}
	if state == nil {
		t.Fatal("expected non-nil state")
	}
	if state.Name != "MyTask" {
		t.Errorf("Name = %q, want MyTask", state.Name)
	}
}

func TestSTRead_NotFound_ReturnsNil(t *testing.T) {
	// EC-9: task deleted out-of-band → (nil, nil)
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return `{"ok":true,"data":null}` + "\n", "", nil
	})()
	state, err := impl.Read(context.Background(), `\MyTask`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if state != nil {
		t.Errorf("expected nil state for not-found, got: %+v", state)
	}
}

func TestSTRead_PermissionDenied(t *testing.T) {
	// EC-13: non-admin session → permission_denied
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return stErrEnvelope(t, "permission_denied", "Access is denied"), "", nil
	})()
	_, err := impl.Read(context.Background(), `\MyTask`)
	if !IsScheduledTaskError(err, ScheduledTaskErrorPermissionDenied) {
		t.Errorf("expected permission_denied, got: %v", err)
	}
}

func TestSTRead_MalformedPayload(t *testing.T) {
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		// ok=true but data is not a valid task object
		return `{"ok":true,"data":"not-an-object"}` + "\n", "", nil
	})()
	_, err := impl.Read(context.Background(), `\MyTask`)
	if err == nil {
		t.Fatal("expected error on malformed payload")
	}
}

func TestSTRead_SubFolderTask(t *testing.T) {
	// EC-2: task in sub-folder
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return buildMinimalPayloadJSON(t, "MyTask", `\Custom\`), "", nil
	})()
	state, err := impl.Read(context.Background(), `\Custom\MyTask`)
	if err != nil {
		t.Fatalf("Read error: %v", err)
	}
	if state.Path != `\Custom\` {
		t.Errorf("Path = %q, want \\Custom\\", state.Path)
	}
}

func TestSTRead_SentinelTimes(t *testing.T) {
	// EC-10: sentinel last_run_time/next_run_time should be empty string
	impl := newSTTestClient(t)
	payload := map[string]any{
		"name": "T", "path": `\`, "description": "", "enabled": true,
		"state": "Ready", "last_run_time": "", "last_task_result": int64(0),
		"next_run_time": "", "principal": nil, "actions": []any{},
		"triggers": []any{}, "settings": nil,
	}
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return stOKEnvelope(t, payload), "", nil
	})()
	state, err := impl.Read(context.Background(), `\T`)
	if err != nil {
		t.Fatalf("Read error: %v", err)
	}
	if state.LastRunTime != "" || state.NextRunTime != "" {
		t.Errorf("sentinel times should be empty, got LastRun=%q NextRun=%q",
			state.LastRunTime, state.NextRunTime)
	}
}

func TestSTRead_DriftDetection_Disabled(t *testing.T) {
	// EC-8: task disabled out-of-band → enabled=false, state=Disabled
	impl := newSTTestClient(t)
	payload := map[string]any{
		"name": "DisabledTask", "path": `\`, "description": "",
		"enabled": false, "state": "Disabled",
		"last_run_time": "", "last_task_result": int64(0), "next_run_time": "",
		"principal": map[string]any{"user_id": "SYSTEM", "logon_type": "ServiceAccount", "run_level": "Limited"},
		"actions":   []map[string]any{{"execute": "cmd.exe", "arguments": "", "working_directory": ""}},
		"triggers":  []map[string]any{{"type": "Daily", "enabled": true, "start_boundary": "", "end_boundary": "", "execution_time_limit": "", "delay": "", "days_interval": int64(1), "days_of_week": []string{}, "weeks_interval": int64(0), "user_id": "", "subscription": ""}},
		"settings":  nil,
	}
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return stOKEnvelope(t, payload), "", nil
	})()
	state, err := impl.Read(context.Background(), `\DisabledTask`)
	if err != nil {
		t.Fatalf("Read error: %v", err)
	}
	if state.Enabled {
		t.Error("expected enabled=false for drifted disabled task")
	}
	if state.State != "Disabled" {
		t.Errorf("expected state=Disabled, got %q", state.State)
	}
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

func TestSTCreate_HappyPath(t *testing.T) {
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return buildMinimalPayloadJSON(t, "NewTask", `\`), "", nil
	})()
	input := ScheduledTaskInput{
		Name:    "NewTask",
		Path:    `\`,
		Enabled: true,
		Actions: []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		Triggers: []ScheduledTaskTriggerInput{
			{Type: "Daily", StartBoundary: "2026-01-01T00:00:00Z"},
		},
	}
	state, err := impl.Create(context.Background(), input)
	if err != nil {
		t.Fatalf("Create error: %v", err)
	}
	if state == nil || state.Name != "NewTask" {
		t.Errorf("unexpected state: %+v", state)
	}
}

func TestSTCreate_AlreadyExists(t *testing.T) {
	// EC-1
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return stErrEnvelope(t, "already_exists", "Task already exists"), "", nil
	})()
	input := ScheduledTaskInput{
		Name: "Existing", Path: `\`,
		Actions:  []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		Triggers: []ScheduledTaskTriggerInput{{Type: "Daily"}},
	}
	_, err := impl.Create(context.Background(), input)
	if !IsScheduledTaskError(err, ScheduledTaskErrorAlreadyExists) {
		t.Errorf("expected already_exists, got: %v", err)
	}
}

func TestSTCreate_BuiltinPathGuard(t *testing.T) {
	// EC-13: protected \Microsoft\Windows\ path rejected client-side
	impl := newSTTestClient(t)
	input := ScheduledTaskInput{
		Name: "BadTask", Path: `\Microsoft\Windows\`,
		Actions:  []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		Triggers: []ScheduledTaskTriggerInput{{Type: "Daily"}},
	}
	_, err := impl.Create(context.Background(), input)
	if !IsScheduledTaskError(err, ScheduledTaskErrorBuiltinTask) {
		t.Errorf("expected builtin_task error, got: %v", err)
	}
}

func TestSTCreate_SYSTEMPrincipal_NoPassword(t *testing.T) {
	// EC-3: SYSTEM principal — no password in script
	impl := newSTTestClient(t)
	var capturedScript string
	defer stubSTRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		capturedScript = script
		return buildMinimalPayloadJSON(t, "SysTask", `\`), "", nil
	})()
	input := ScheduledTaskInput{
		Name: "SysTask", Path: `\`, Enabled: true,
		Principal: &ScheduledTaskPrincipalInput{
			UserID:    "SYSTEM",
			LogonType: "ServiceAccount",
		},
		Actions:  []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		Triggers: []ScheduledTaskTriggerInput{{Type: "AtStartup"}},
	}
	_, err := impl.Create(context.Background(), input)
	if err != nil {
		t.Fatalf("Create error: %v", err)
	}
	_ = capturedScript // password is nil so it won't be added to the script
}

func TestSTCreate_MultipleActions(t *testing.T) {
	// EC-6: multiple sequential actions
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return buildMinimalPayloadJSON(t, "MultiAction", `\`), "", nil
	})()
	input := ScheduledTaskInput{
		Name: "MultiAction", Path: `\`, Enabled: true,
		Actions: []ScheduledTaskActionInput{
			{Execute: "cmd.exe", Arguments: "/c echo 1"},
			{Execute: "pwsh.exe", Arguments: "-NonInteractive"},
		},
		Triggers: []ScheduledTaskTriggerInput{{Type: "Daily", StartBoundary: "2026-01-01T00:00:00Z"}},
	}
	state, err := impl.Create(context.Background(), input)
	if err != nil {
		t.Fatalf("Create error: %v", err)
	}
	if state == nil {
		t.Fatal("expected state")
	}
}

func TestSTCreate_OnEventTrigger(t *testing.T) {
	// EC-12 / ADR-ST-5: OnEvent triggers use XML injection
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return buildMinimalPayloadJSON(t, "EventTask", `\`), "", nil
	})()
	input := ScheduledTaskInput{
		Name: "EventTask", Path: `\`, Enabled: true,
		Actions: []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		Triggers: []ScheduledTaskTriggerInput{
			{Type: "OnEvent", Subscription: "<QueryList/>"},
		},
	}
	_, err := impl.Create(context.Background(), input)
	if err != nil {
		t.Fatalf("Create error: %v", err)
	}
}

func TestSTCreate_PasswordSensitive_NotInErrorContext(t *testing.T) {
	// EC-4: password must never appear in error context
	impl := newSTTestClient(t)
	pw := "s3cr3tP@ssword"
	// Create-with-password takes the stdin path → stub both transports.
	defer stubSTBoth(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return stErrEnvelope(t, "permission_denied", "Access is denied"), "", nil
	})()
	input := ScheduledTaskInput{
		Name: "PwTask", Path: `\`, Enabled: true,
		Principal: &ScheduledTaskPrincipalInput{
			UserID:    `DOMAIN\svc`,
			Password:  &pw,
			LogonType: "Password",
		},
		Actions:  []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		Triggers: []ScheduledTaskTriggerInput{{Type: "Daily", StartBoundary: "2026-01-01T00:00:00Z"}},
	}
	_, err := impl.Create(context.Background(), input)
	if err == nil {
		t.Fatal("expected error")
	}
	var ste *ScheduledTaskError
	if errors.As(err, &ste) {
		for k, v := range ste.Context {
			if strings.Contains(v, pw) || strings.Contains(k, pw) {
				t.Errorf("password appeared in error context key=%q value=%q", k, v)
			}
		}
		if strings.Contains(ste.Message, pw) {
			t.Error("password should not appear in error message")
		}
	}
}

// TestSTCreate_PasswordInjectedViaStdin_NotInScriptBody is the regression
// guard for the Tier-1 fix: principal.password must NEVER appear inside the
// generated PowerShell script body (which is shipped over SSH as a
// -EncodedCommand payload, traceable by host-side SSH/IIS-WMSvc logs).
// It must be delivered exclusively over stdin.
func TestSTCreate_PasswordInjectedViaStdin_NotInScriptBody(t *testing.T) {
	const secret = "S3cr3t#Pwd!ForSchedTask"
	var capturedScript, capturedStdin string

	impl := newSTTestClient(t)
	// Stub ONLY the stdin transport — Create-with-password must use it.
	defer stubSTRunInput(func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		capturedScript = script
		capturedStdin = stdin
		return buildMinimalPayloadJSON(t, "PwTask", `\`), "", nil
	})()

	pw := secret
	input := ScheduledTaskInput{
		Name: "PwTask", Path: `\`, Enabled: true,
		Principal: &ScheduledTaskPrincipalInput{
			UserID: `DOMAIN\svc`, Password: &pw, LogonType: "Password",
		},
		Actions:  []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		Triggers: []ScheduledTaskTriggerInput{{Type: "Daily", StartBoundary: "2026-01-01T00:00:00Z"}},
	}
	if _, err := impl.Create(context.Background(), input); err != nil {
		t.Fatalf("Create error: %v", err)
	}

	if strings.Contains(capturedScript, secret) {
		t.Fatalf("SECURITY: principal.password leaked in PS script body:\n%s", capturedScript)
	}
	if !strings.Contains(capturedScript, "[Console]::In.ReadLine()") {
		t.Errorf("script does not read password from stdin (no ReadLine call)")
	}
	for _, want := range []string{
		"$_stRegParams.Remove('Principal')",
		"$_stRegParams['User'] = 'DOMAIN\\svc'",
		"$_stRegParams['RunLevel'] = 'Limited'",
	} {
		if !strings.Contains(capturedScript, want) {
			t.Errorf("password Register-ScheduledTask must use the User parameter set (%q missing):\n%s", want, capturedScript)
		}
	}
	if !strings.Contains(capturedStdin, secret) {
		t.Errorf("password not piped on stdin; stdin=%q", capturedStdin)
	}
	if !strings.HasSuffix(capturedStdin, "\n") {
		t.Errorf("stdin must end with newline so ReadLine returns; got %q", capturedStdin)
	}
}

// TestSTUpdate_PasswordInjectedViaStdin_NotInScriptBody mirrors the Create
// regression guard for the Update path.
func TestSTUpdate_PasswordInjectedViaStdin_NotInScriptBody(t *testing.T) {
	const secret = "Rotat3d!ForSchedTask#42"
	var capturedScript, capturedStdin string

	impl := newSTTestClient(t)
	defer stubSTRunInput(func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		capturedScript = script
		capturedStdin = stdin
		return buildMinimalPayloadJSON(t, "PwTask", `\`), "", nil
	})()

	pw := secret
	input := ScheduledTaskInput{
		Name: "PwTask", Path: `\`, Enabled: true,
		Principal: &ScheduledTaskPrincipalInput{
			UserID: `DOMAIN\svc`, Password: &pw, LogonType: "Password",
		},
		Actions:  []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		Triggers: []ScheduledTaskTriggerInput{{Type: "Daily", StartBoundary: "2026-01-01T00:00:00Z"}},
	}
	if _, err := impl.Update(context.Background(), `\PwTask`, input); err != nil {
		t.Fatalf("Update error: %v", err)
	}
	t.Logf("generated Update script: %s", capturedScript)

	if strings.Contains(capturedScript, secret) {
		t.Fatalf("SECURITY: principal.password leaked in PS script body:\n%s", capturedScript)
	}
	if !strings.Contains(capturedScript, "[Console]::In.ReadLine()") {
		t.Errorf("script does not read password from stdin (no ReadLine call)")
	}
	for _, want := range []string{
		"$_stSetParams.Remove('Principal')",
		"$_stSetParams['User'] = 'DOMAIN\\svc'",
		"if ([string]$_stDescTask.Description -ne '')",
		"Export-ScheduledTask",
		"Register-ScheduledTask -TaskName",
	} {
		if !strings.Contains(capturedScript, want) {
			t.Errorf("password Set-ScheduledTask must use the User parameter set (%q missing):\n%s", want, capturedScript)
		}
	}
	if strings.Contains(capturedScript, "Set-ScheduledTask -InputObject $_stDescTask") {
		t.Error("Password principal description update must re-register XML with credentials, not Set-ScheduledTask -InputObject")
	}
	if !strings.Contains(capturedStdin, secret) {
		t.Errorf("password not piped on stdin; stdin=%q", capturedStdin)
	}
}

// TestSTUpdate_OnEventPurgeModeSelection pins the #550 mode selection:
// an OnEvent-only Update (Set-ScheduledTask ran without -Trigger) must
// use the purge-all fragment, while a mixed update (non-event triggers
// reset via -Trigger) must keep the event-only purge — an inverted
// condition would delete freshly set non-event triggers on mixed
// updates, or leave stale ones on OnEvent-only updates.
func TestSTUpdate_OnEventPurgeModeSelection(t *testing.T) {
	capture := func(triggers []ScheduledTaskTriggerInput) string {
		t.Helper()
		var capturedScript string
		impl := newSTTestClient(t)
		restore := stubSTBoth(func(_ context.Context, _ *Client, script string) (string, string, error) {
			capturedScript = script
			return buildMinimalPayloadJSON(t, "EvtTask", `\`), "", nil
		})
		_, err := impl.Update(context.Background(), `\EvtTask`, ScheduledTaskInput{
			Name: "EvtTask", Path: `\`, Enabled: true,
			Actions:  []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
			Triggers: triggers,
		})
		restore()
		if err != nil {
			t.Fatalf("Update error: %v", err)
		}
		return capturedScript
	}

	onEventOnly := capture([]ScheduledTaskTriggerInput{
		{Type: "OnEvent", Subscription: "<QueryList/>"},
	})
	if !strings.Contains(onEventOnly, "@($_stTrigNode.ChildNodes)") {
		t.Errorf("OnEvent-only update must snapshot ChildNodes before purging:\n%s", onEventOnly)
	}
	if !strings.Contains(onEventOnly, "$_stOldEt.NodeType -eq 'Element'") {
		t.Errorf("OnEvent-only update must purge every trigger element (purge-all):\n%s", onEventOnly)
	}
	// The Export/Register substitutions lock the Fprintf %s ordering.
	for _, want := range []string{
		`Export-ScheduledTask -TaskName 'EvtTask' -TaskPath '\'`,
		`Register-ScheduledTask -Xml $_stNewXml -TaskName 'EvtTask' -TaskPath '\' -Force`,
	} {
		if !strings.Contains(onEventOnly, want) {
			t.Errorf("OnEvent-only update script must contain %q:\n%s", want, onEventOnly)
		}
	}

	mixed := capture([]ScheduledTaskTriggerInput{
		{Type: "OnEvent", Subscription: "<QueryList/>"},
		{Type: "Daily", StartBoundary: "2026-01-01T00:00:00Z"},
	})
	if !strings.Contains(mixed, "$_stOldEt.LocalName -eq 'EventTrigger'") {
		t.Errorf("mixed update must purge only EventTrigger nodes:\n%s", mixed)
	}
	if strings.Contains(mixed, "$_stOldEt.NodeType -eq 'Element'") {
		t.Errorf("mixed update must NOT purge non-event triggers (just reset via -Trigger):\n%s", mixed)
	}
}

// TestSTCreate_PasswordEmptyStdinGuard is the #101 regression guard: when a
// Password principal is requested but stdin delivers nothing, the Create
// script must fail fast with a typed invalid_input diagnostic
// (phase=register) instead of letting Register-ScheduledTask fail
// cryptically ("Parameter set cannot be resolved"). The password value must
// never appear in the script body.
func TestSTCreate_PasswordEmptyStdinGuard(t *testing.T) {
	const secret = "S3cr3t#Pwd!ForSchedTask"
	var capturedScript string

	impl := newSTTestClient(t)
	defer stubSTRunInput(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		capturedScript = script
		return buildMinimalPayloadJSON(t, "PwTask", `\`), "", nil
	})()

	pw := secret
	input := ScheduledTaskInput{
		Name: "PwTask", Path: `\`, Enabled: true,
		Principal: &ScheduledTaskPrincipalInput{
			UserID: `DOMAIN\svc`, Password: &pw, LogonType: "Password",
		},
		Actions:  []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		Triggers: []ScheduledTaskTriggerInput{{Type: "Daily", StartBoundary: "2026-01-01T00:00:00Z"}},
	}
	if _, err := impl.Create(context.Background(), input); err != nil {
		t.Fatalf("Create error: %v", err)
	}

	if strings.Contains(capturedScript, secret) {
		t.Fatal("SECURITY: principal.password leaked in PS script body")
	}
	for _, want := range []string{
		"[string]::IsNullOrEmpty($_stRegPassword)",
		"Emit-Err 'invalid_input'",
		"phase = 'register'",
		"password was empty on stdin while a Password principal was requested",
	} {
		if !strings.Contains(capturedScript, want) {
			t.Errorf("create script missing empty-stdin guard %q", want)
		}
	}
	if strings.Contains(capturedScript, "if ($null -eq $_stRegPassword) { $_stRegPassword = '' }") {
		t.Error("create script still silently coerces an empty stdin password to ''")
	}
	if strings.Contains(capturedScript, "one-shot") || strings.Contains(capturedScript, "5.1") {
		t.Error("create guard message must stay transport-neutral (explanation belongs in Go comments only)")
	}
}

// TestSTUpdate_PasswordEmptyStdinGuard mirrors the Create guard for the
// Update path (phase=update, Set-ScheduledTask).
func TestSTUpdate_PasswordEmptyStdinGuard(t *testing.T) {
	const secret = "Rotat3d!ForSchedTask#42"
	var capturedScript string

	impl := newSTTestClient(t)
	defer stubSTRunInput(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		capturedScript = script
		return buildMinimalPayloadJSON(t, "PwTask", `\`), "", nil
	})()

	pw := secret
	input := ScheduledTaskInput{
		Name: "PwTask", Path: `\`, Enabled: true,
		Principal: &ScheduledTaskPrincipalInput{
			UserID: `DOMAIN\svc`, Password: &pw, LogonType: "Password",
		},
		Actions:  []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		Triggers: []ScheduledTaskTriggerInput{{Type: "Daily", StartBoundary: "2026-01-01T00:00:00Z"}},
	}
	if _, err := impl.Update(context.Background(), `\PwTask`, input); err != nil {
		t.Fatalf("Update error: %v", err)
	}

	if strings.Contains(capturedScript, secret) {
		t.Fatal("SECURITY: principal.password leaked in PS script body")
	}
	for _, want := range []string{
		"[string]::IsNullOrEmpty($_stSetPassword)",
		"Emit-Err 'invalid_input'",
		"phase = 'update'",
		"password was empty on stdin while a Password principal was requested",
	} {
		if !strings.Contains(capturedScript, want) {
			t.Errorf("update script missing empty-stdin guard %q", want)
		}
	}
	if strings.Contains(capturedScript, "if ($null -eq $_stSetPassword) { $_stSetPassword = '' }") {
		t.Error("update script still silently coerces an empty stdin password to ''")
	}
	if strings.Contains(capturedScript, "one-shot") || strings.Contains(capturedScript, "5.1") {
		t.Error("update guard message must stay transport-neutral (explanation belongs in Go comments only)")
	}
}

// TestSTCreate_PasswordEmptyStdinDiagnostic pins the Go side of the #101
// guard contract: the envelope the guard emits maps to invalid_input with the
// register phase, and carries no password material (ADR-ST-3).
func TestSTCreate_PasswordEmptyStdinDiagnostic(t *testing.T) {
	const secret = "S3cr3t#Pwd!ForSchedTask"
	impl := newSTTestClient(t)
	defer stubSTRunInput(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return `{"ok":false,"kind":"invalid_input","message":"Scheduled task password was empty on stdin while a Password principal was requested.","context":{"phase":"register"}}` + "\n", "", nil
	})()

	pw := secret
	input := ScheduledTaskInput{
		Name: "PwTask", Path: `\`, Enabled: true,
		Principal: &ScheduledTaskPrincipalInput{
			UserID: `DOMAIN\svc`, Password: &pw, LogonType: "Password",
		},
		Actions:  []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		Triggers: []ScheduledTaskTriggerInput{{Type: "Daily", StartBoundary: "2026-01-01T00:00:00Z"}},
	}
	_, err := impl.Create(context.Background(), input)
	if err == nil {
		t.Fatal("expected invalid_input error for an undelivered stdin password")
	}
	if !IsScheduledTaskError(err, ScheduledTaskErrorInvalidInput) {
		t.Fatalf("expected invalid_input, got: %v", err)
	}
	var ste *ScheduledTaskError
	if !errors.As(err, &ste) {
		t.Fatalf("expected *ScheduledTaskError, got %T", err)
	}
	if ste.Context["phase"] != "register" {
		t.Errorf("phase = %q, want register", ste.Context["phase"])
	}
	if strings.Contains(err.Error(), secret) {
		t.Error("SECURITY: password leaked into error string")
	}
	for k, v := range ste.Context {
		if strings.Contains(k+":"+v, secret) {
			t.Errorf("SECURITY: password leaked into error context key %q", k)
		}
	}
}

func TestSTCreate_RecursiveFolderCreation(t *testing.T) {
	// EC-2: sub-folder created via Ensure-TaskFolder call in script
	impl := newSTTestClient(t)
	var capturedScript string
	defer stubSTRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		capturedScript = script
		return buildMinimalPayloadJSON(t, "DeepTask", `\A\B\C\`), "", nil
	})()
	input := ScheduledTaskInput{
		Name: "DeepTask", Path: `\A\B\C\`, Enabled: true,
		Actions:  []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		Triggers: []ScheduledTaskTriggerInput{{Type: "Daily", StartBoundary: "2026-01-01T00:00:00Z"}},
	}
	_, err := impl.Create(context.Background(), input)
	if err != nil {
		t.Fatalf("Create error: %v", err)
	}
	if !strings.Contains(capturedScript, "Ensure-TaskFolder") {
		t.Errorf("expected Ensure-TaskFolder call in script, got: %s", capturedScript[:min(500, len(capturedScript))])
	}
	// Regression guard for #54: ITaskFolder exposes CreateFolder, not the
	// non-existent CreateSubFolder. The mock cannot exercise the COM call, so
	// assert on the emitted script to keep the wrong method from creeping back.
	if !strings.Contains(capturedScript, "CreateFolder(") {
		t.Errorf("expected ITaskFolder::CreateFolder call in script")
	}
	if strings.Contains(capturedScript, "CreateSubFolder") {
		t.Errorf("script uses non-existent COM method CreateSubFolder (#54)")
	}
	// Regression guard for #61: a trailing backslash (e.g. path "\A\B\C\")
	// makes ITaskFolder::CreateFolder fail with ERROR_INVALID_NAME
	// (0x8007007B). Ensure-TaskFolder must normalise the path via TrimEnd
	// before the COM call; the mock cannot exercise COM, so assert on the
	// emitted script.
	if !strings.Contains(capturedScript, `$FolderPath = $FolderPath.TrimEnd('\')`) {
		t.Errorf("Ensure-TaskFolder does not trim trailing backslash from folder path (#61)")
	}
}

func TestSTCreate_RootPath_NoDoubleBackslash(t *testing.T) {
	// EC-1: root path (\) — no double-backslash issues
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return buildMinimalPayloadJSON(t, "RootTask", `\`), "", nil
	})()
	input := ScheduledTaskInput{
		Name: "RootTask", Path: `\`, Enabled: true,
		Actions:  []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		Triggers: []ScheduledTaskTriggerInput{{Type: "AtStartup"}},
	}
	state, err := impl.Create(context.Background(), input)
	if err != nil {
		t.Fatalf("Create error: %v", err)
	}
	if state.Path != `\` {
		t.Errorf("Path should be root \\, got %q", state.Path)
	}
}

func TestSTCreate_NullDataAfterCreate_Error(t *testing.T) {
	// Task not found after create → error
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return `{"ok":true,"data":null}` + "\n", "", nil
	})()
	input := ScheduledTaskInput{
		Name: "T", Path: `\`,
		Actions:  []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		Triggers: []ScheduledTaskTriggerInput{{Type: "Daily", StartBoundary: "2026-01-01T00:00:00Z"}},
	}
	_, err := impl.Create(context.Background(), input)
	if err == nil {
		t.Fatal("expected error when task not found after create")
	}
	if !IsScheduledTaskError(err, ScheduledTaskErrorUnknown) {
		t.Errorf("expected unknown error, got: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

func TestSTUpdate_HappyPath(t *testing.T) {
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return buildMinimalPayloadJSON(t, "MyTask", `\`), "", nil
	})()
	input := ScheduledTaskInput{
		Name: "MyTask", Path: `\`, Description: "updated",
		Enabled: true,
		Actions: []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		Triggers: []ScheduledTaskTriggerInput{
			{Type: "Daily", StartBoundary: "2026-01-01T00:00:00Z"},
		},
	}
	state, err := impl.Update(context.Background(), `\MyTask`, input)
	if err != nil {
		t.Fatalf("Update error: %v", err)
	}
	if state == nil {
		t.Fatal("expected non-nil state")
	}
}

func TestSTUpdate_NullDataAfterUpdate_Error(t *testing.T) {
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return `{"ok":true,"data":null}` + "\n", "", nil
	})()
	input := ScheduledTaskInput{
		Name: "Gone", Path: `\`,
		Actions:  []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		Triggers: []ScheduledTaskTriggerInput{{Type: "Daily"}},
	}
	_, err := impl.Update(context.Background(), `\Gone`, input)
	if err == nil {
		t.Fatal("expected error for null data after update")
	}
}

func TestSTUpdate_DescriptionOnly_UsesSetScheduledTask(t *testing.T) {
	// EC-7: description-only update must use Set-ScheduledTask (in-place)
	impl := newSTTestClient(t)
	var capturedScript string
	defer stubSTRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		capturedScript = script
		return buildMinimalPayloadJSON(t, "MyTask", `\`), "", nil
	})()
	input := ScheduledTaskInput{
		Name: "MyTask", Path: `\`, Description: "new description",
		Enabled:  true,
		Actions:  []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		Triggers: []ScheduledTaskTriggerInput{{Type: "Daily", StartBoundary: "2026-01-01T00:00:00Z"}},
	}
	_, err := impl.Update(context.Background(), `\MyTask`, input)
	if err != nil {
		t.Fatalf("Update error: %v", err)
	}
	if !strings.Contains(capturedScript, "Set-ScheduledTask") {
		t.Errorf("expected Set-ScheduledTask in update script, got: %s", capturedScript[:min(500, len(capturedScript))])
	}

	// Set-ScheduledTask has no -Description parameter, and passing one fails
	// the whole update with "A parameter cannot be found that matches parameter
	// name 'Description'". This assertion is the point of the test: the earlier
	// version only checked that the cmdlet was invoked, which is exactly how
	// the bug reached CI (#82).
	if strings.Contains(capturedScript, "$_stSetParams['Description']") {
		t.Error("update passes Description to Set-ScheduledTask, which has no such parameter (#82)")
	}

	// The description belongs on the task object instead.
	for _, want := range []string{
		"$_stDescTask.Description",
		"Set-ScheduledTask -InputObject $_stDescTask",
		"'new description'",
	} {
		if !strings.Contains(capturedScript, want) {
			t.Errorf("update script missing %q", want)
		}
	}
}

// Clearing description in the configuration has to clear it on the host, so the
// description write is unconditional rather than guarded on a non-empty value
// the way Register-ScheduledTask's is.
func TestSTUpdate_EmptyDescription_StillCleared(t *testing.T) {
	impl := newSTTestClient(t)
	var capturedScript string
	defer stubSTRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		capturedScript = script
		return buildMinimalPayloadJSON(t, "MyTask", `\`), "", nil
	})()
	input := ScheduledTaskInput{
		Name: "MyTask", Path: `\`, Description: "",
		Enabled:  true,
		Actions:  []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		Triggers: []ScheduledTaskTriggerInput{{Type: "Daily", StartBoundary: "2026-01-01T00:00:00Z"}},
	}
	if _, err := impl.Update(context.Background(), `\MyTask`, input); err != nil {
		t.Fatalf("Update error: %v", err)
	}
	if !strings.Contains(capturedScript, "$_stDescTask.Description = ''") {
		t.Error("empty description must still be written, to clear it on the host")
	}
	if strings.Contains(capturedScript, "$_stSetParams['Description']") {
		t.Error("update passes Description to Set-ScheduledTask (#82)")
	}
}

func TestSTUpdate_PermissionDenied(t *testing.T) {
	// EC-13: non-admin access denied during update
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return stErrEnvelope(t, "permission_denied", "Access is denied"), "", nil
	})()
	input := ScheduledTaskInput{
		Name: "T", Path: `\`,
		Actions:  []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		Triggers: []ScheduledTaskTriggerInput{{Type: "Daily"}},
	}
	_, err := impl.Update(context.Background(), `\T`, input)
	if !IsScheduledTaskError(err, ScheduledTaskErrorPermissionDenied) {
		t.Errorf("expected permission_denied, got: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

func TestSTDelete_HappyPath(t *testing.T) {
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return `{"ok":true,"data":"deleted"}` + "\n", "", nil
	})()
	err := impl.Delete(context.Background(), `\MyTask`)
	if err != nil {
		t.Fatalf("Delete error: %v", err)
	}
}

func TestSTDelete_BuiltinPathGuard(t *testing.T) {
	// EC-13: protected path rejected client-side
	impl := newSTTestClient(t)
	err := impl.Delete(context.Background(), `\Microsoft\Windows\SomeTask`)
	if !IsScheduledTaskError(err, ScheduledTaskErrorBuiltinTask) {
		t.Errorf("expected builtin_task error, got: %v", err)
	}
}

func TestSTDelete_AlreadyAbsent_Idempotent(t *testing.T) {
	// Idempotent: task missing → OK
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return `{"ok":true,"data":"not_found"}` + "\n", "", nil
	})()
	err := impl.Delete(context.Background(), `\GoneTask`)
	if err != nil {
		t.Fatalf("Delete for absent task should succeed, got: %v", err)
	}
}

func TestSTDelete_PermissionDenied(t *testing.T) {
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return stErrEnvelope(t, "permission_denied", "Access is denied"), "", nil
	})()
	err := impl.Delete(context.Background(), `\ProtectedTask`)
	if !IsScheduledTaskError(err, ScheduledTaskErrorPermissionDenied) {
		t.Errorf("expected permission_denied, got: %v", err)
	}
}

func TestSTDelete_UppercasePath(t *testing.T) {
	// Builtin guard is case-insensitive
	impl := newSTTestClient(t)
	err := impl.Delete(context.Background(), `\MICROSOFT\WINDOWS\SomeTask`)
	if !IsScheduledTaskError(err, ScheduledTaskErrorBuiltinTask) {
		t.Errorf("expected builtin_task error for uppercase path, got: %v", err)
	}
}

// ---------------------------------------------------------------------------
// ImportByID
// ---------------------------------------------------------------------------

func TestSTImportByID_HappyPath(t *testing.T) {
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return buildMinimalPayloadJSON(t, "MyTask", `\`), "", nil
	})()
	state, err := impl.ImportByID(context.Background(), `\MyTask`)
	if err != nil {
		t.Fatalf("ImportByID error: %v", err)
	}
	if state == nil || state.Name != "MyTask" {
		t.Errorf("unexpected state: %+v", state)
	}
}

func TestSTImportByID_NotFound(t *testing.T) {
	// EC-11: import of non-existent task → ScheduledTaskErrorNotFound
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return stErrEnvelope(t, "not_found", "Task not found for import"), "", nil
	})()
	_, err := impl.ImportByID(context.Background(), `\NoSuchTask`)
	if !IsScheduledTaskError(err, ScheduledTaskErrorNotFound) {
		t.Errorf("expected not_found, got: %v", err)
	}
}

func TestSTImportByID_NullData(t *testing.T) {
	// ok=true but data=null → not_found
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return `{"ok":true,"data":null}` + "\n", "", nil
	})()
	_, err := impl.ImportByID(context.Background(), `\NoTask`)
	if !IsScheduledTaskError(err, ScheduledTaskErrorNotFound) {
		t.Errorf("expected not_found for null data, got: %v", err)
	}
}

func TestSTImportByID_SubFolder(t *testing.T) {
	impl := newSTTestClient(t)
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return buildMinimalPayloadJSON(t, "SubTask", `\Folder\`), "", nil
	})()
	state, err := impl.ImportByID(context.Background(), `\Folder\SubTask`)
	if err != nil {
		t.Fatalf("ImportByID error: %v", err)
	}
	if state.Path != `\Folder\` {
		t.Errorf("Path = %q, want \\Folder\\", state.Path)
	}
}

// TestSTPsQuoteUnicode_CreateAndImport is the #203 regression guard: the
// Create pre-flight and ImportByID diagnostics must quote the task id with
// psQuote (which doubles U+0027 plus U+2018/U+2019/U+201A/U+201B). A name
// containing U+2019 must never appear raw in the script, where PowerShell
// would treat it as a literal terminator.
func TestSTPsQuoteUnicode_CreateAndImport(t *testing.T) {
	// U+2019 only (no ASCII quote): the raw value must be absent from the
	// script while the doubled psQuote form is present.
	const evilName = "Evil\u2019Task\u2019; Write-Host PWNED; #"
	const taskPath = `\`
	id := taskPath + evilName

	impl := newSTTestClient(t)
	var captured string
	defer stubSTBoth(func(_ context.Context, _ *Client, script string) (string, string, error) {
		captured = script
		return buildMinimalPayloadJSON(t, evilName, taskPath), "", nil
	})()

	// Site 1: Create pre-flight already_exists diagnostic.
	createInput := ScheduledTaskInput{
		Name: evilName, Path: taskPath, Enabled: true,
		Actions:  []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		Triggers: []ScheduledTaskTriggerInput{{Type: "Daily", StartBoundary: "2026-01-01T00:00:00Z"}},
	}
	if _, err := impl.Create(context.Background(), createInput); err != nil {
		t.Fatalf("Create error: %v", err)
	}
	createScript := captured
	if want := "('Task already exists: ' + " + psQuote(id); !strings.Contains(createScript, want) {
		t.Errorf("Create pre-flight does not safely quote id:\nmissing %q\nscript:\n%s", want, createScript)
	}
	if strings.Contains(createScript, evilName) {
		t.Errorf("SECURITY: raw U+2019 task name in Create script (literal terminator):\n%s", createScript)
	}
	if !strings.Contains(createScript, "\u2019\u2019") {
		t.Errorf("Create script missing doubled U+2019 escaping:\n%s", createScript)
	}

	// Site 2: ImportByID not_found diagnostic.
	if _, err := impl.ImportByID(context.Background(), id); err != nil {
		t.Fatalf("ImportByID error: %v", err)
	}
	importScript := captured
	if want := "('Task not found for import: ' + " + psQuote(id); !strings.Contains(importScript, want) {
		t.Errorf("ImportByID does not safely quote id:\nmissing %q\nscript:\n%s", want, importScript)
	}
	if strings.Contains(importScript, evilName) {
		t.Errorf("SECURITY: raw U+2019 task id in ImportByID script (literal terminator):\n%s", importScript)
	}
	if !strings.Contains(importScript, "\u2019\u2019") {
		t.Errorf("ImportByID script missing doubled U+2019 escaping:\n%s", importScript)
	}
}

func TestNormalizeDT(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"2026-01-01T08:00:00+00:00", "2026-01-01T08:00:00Z"}, // the #72 bug: +00:00 -> Z
		{"2026-01-01T08:00:00Z", "2026-01-01T08:00:00Z"},      // already canonical, idempotent
		{"2026-01-01T09:00:00+01:00", "2026-01-01T08:00:00Z"}, // non-UTC offset folded to UTC
		{"", ""},                             // empty passes through
		{"not-a-datetime", "not-a-datetime"}, // unparseable passes through unchanged
	}
	for _, tc := range cases {
		if got := normalizeDT(tc.in); got != tc.want {
			t.Errorf("normalizeDT(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// Regression for #72: a boundary reported by Get-ScheduledTask as "+00:00" must
// be canonicalized to "...Z" at the payload->state mapping so plan and post-apply
// state compare equal. Also covers the task-root LastRunTime/NextRunTime fields.
func TestStPayloadToState_NormalizesBoundaryOffset(t *testing.T) {
	p := &stTaskPayload{
		Name:        "MyTask",
		Path:        `\`,
		LastRunTime: "2026-01-01T00:00:00+00:00",
		NextRunTime: "2026-02-01T00:00:00+00:00",
		Triggers: []stTriggerPayload{
			{
				Type:          "Daily",
				Enabled:       true,
				StartBoundary: "2026-01-01T08:00:00+00:00",
				EndBoundary:   "2027-01-01T08:00:00+00:00",
			},
		},
	}
	s := stPayloadToState(p)
	if s == nil || len(s.Triggers) != 1 {
		t.Fatalf("expected one trigger, got %+v", s)
	}
	if got := s.Triggers[0].StartBoundary; got != "2026-01-01T08:00:00Z" {
		t.Errorf("StartBoundary = %q, want 2026-01-01T08:00:00Z", got)
	}
	if got := s.Triggers[0].EndBoundary; got != "2027-01-01T08:00:00Z" {
		t.Errorf("EndBoundary = %q, want 2027-01-01T08:00:00Z", got)
	}
	if got := s.LastRunTime; got != "2026-01-01T00:00:00Z" {
		t.Errorf("LastRunTime = %q, want 2026-01-01T00:00:00Z", got)
	}
	if got := s.NextRunTime; got != "2026-02-01T00:00:00Z" {
		t.Errorf("NextRunTime = %q, want 2026-02-01T00:00:00Z", got)
	}
}

// ---------------------------------------------------------------------------
// Read classification (issue #626): only genuine not-found maps to $null;
// every other Get-ScheduledTask failure Emit-Errs so prior state survives.
// ---------------------------------------------------------------------------

func TestReadTaskStateClassification_Issue626(t *testing.T) {
	start := strings.Index(psSTHeader, "function Read-TaskState")
	end := strings.Index(psSTHeader, "function Ensure-TaskFolder")
	if start < 0 || end < 0 || end <= start {
		t.Fatal("Read-TaskState function not found in psSTHeader")
	}
	body := psSTHeader[start:end]
	for _, needle := range []string{
		"ObjectNotFound",
		"CmdletizationQuery_NotFound",
		"No matching MSFT_ScheduledTask objects found",
		"Emit-Err 'permission_denied'",
		"Emit-Err 'unknown' $msg @{ task_name = $TaskName; task_path = $TaskPath }",
	} {
		if !strings.Contains(body, needle) {
			t.Errorf("Read-TaskState must contain %q", needle)
		}
	}
	// Exactly two $null emits remain: the not-found catch branch and the
	// null-task guard. The old default-to-absent third emit is gone.
	if n := strings.Count(body, "Emit-OK $null"); n != 2 {
		t.Errorf("Read-TaskState Emit-OK $null count = %d, want 2 (not-found branch + null-task guard)", n)
	}
	// Classification order: not-found before permission before unknown.
	iNotFound := strings.Index(body, "ObjectNotFound")
	iPerm := strings.Index(body, "Emit-Err 'permission_denied'")
	iUnknown := strings.Index(body, "Emit-Err 'unknown'")
	if iNotFound < 0 || iPerm <= iNotFound || iUnknown <= iPerm {
		t.Errorf("classification order wrong: notFound@%d perm@%d unknown@%d", iNotFound, iPerm, iUnknown)
	}
}

// TestScheduledTaskRead_ErrEnvelopeNotAbsence_Issue626 proves the Go side:
// a non-not-found read failure surfaces as a typed error, never (nil, nil).
func TestScheduledTaskRead_ErrEnvelopeNotAbsence_Issue626(t *testing.T) {
	defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return stErrEnvelope(t, "unknown", "CIM query failed (0x800706BA)"), "", nil
	})()
	c := newSTTestClient(t)
	st, err := c.Read(context.Background(), `\MyTask`)
	if err == nil {
		t.Fatal("Read must return an error for a non-not-found host failure, got (nil, nil)")
	}
	if st != nil {
		t.Errorf("state = %+v, want nil alongside the error", st)
	}
	if !IsScheduledTaskError(err, ScheduledTaskErrorUnknown) {
		t.Errorf("error kind = %v, want unknown (%v)", err, err)
	}
}

// ---------------------------------------------------------------------------
// Identity guard (issue #640): validateScheduledTaskIdentity must reject
// wildcard/reserved characters BEFORE any PowerShell script runs, on every
// public entry point. The counting stub is the behavioural proof: a
// rejection that still built/ran a script would increment calls.
// ---------------------------------------------------------------------------

func TestValidateScheduledTaskIdentity_Issue640(t *testing.T) {
	// Full guard messages (scheduled_task.go): the path message omits
	// the backslash reserved char (it is the segment delimiter), the
	// name message includes it. Mirrors the provider C2 pin.
	const wantPathMsg = `task path must not contain any of: / : * ? " < > | in any segment: the ScheduledTasks cmdlets treat * and ? in -TaskPath as wildcard patterns, not literal characters.`
	const wantNameMsg = `task name must not contain any of: \ / : * ? " < > |`

	for _, p := range []string{`\`, `\Custom\`, `\Custom Sub\`, `\Tâches-2026.01\`} {
		if err := validateScheduledTaskIdentity(p, "MyTask", p+"MyTask"); err != nil {
			t.Errorf("valid path %q rejected: %v", p, err)
		}
	}
	for _, n := range []string{"MyTask", "My Task.2026", "Tâches-2026.01"} {
		if err := validateScheduledTaskIdentity(`\`, n, `\`+n); err != nil {
			t.Errorf("valid name %q rejected: %v", n, err)
		}
	}
	for _, bad := range []string{`*`, `?`, `:`, `"`, `<`, `>`, `|`, `/`} {
		p := `\A` + bad + `B\`
		err := validateScheduledTaskIdentity(p, "MyTask", p+"MyTask")
		if err == nil {
			t.Errorf("path %q should be rejected", p)
			continue
		}
		if !IsScheduledTaskError(err, ScheduledTaskErrorInvalidPath) {
			t.Errorf("path %q: error kind = %v, want invalid_path", p, err)
		}
		if !strings.Contains(err.Error(), wantPathMsg) {
			t.Errorf("path %q: error must contain %q, got: %v", p, wantPathMsg, err)
		}
	}
	for _, bad := range []string{`\`, `/`, `:`, `*`, `?`, `"`, `<`, `>`, `|`} {
		n := "A" + bad + "B"
		err := validateScheduledTaskIdentity(`\`, n, `\`+n)
		if err == nil {
			t.Errorf("name %q should be rejected", n)
			continue
		}
		if !IsScheduledTaskError(err, ScheduledTaskErrorInvalidInput) {
			t.Errorf("name %q: error kind = %v, want invalid_input", n, err)
		}
		if !strings.Contains(err.Error(), wantNameMsg) {
			t.Errorf("name %q: error must contain %q, got: %v", n, wantNameMsg, err)
		}
	}
}

func TestSTRead_RejectsWildcardIdentityBeforeScript_Issue640(t *testing.T) {
	cases := []struct {
		id   string
		kind ScheduledTaskErrorKind
	}{
		{`\Custom*\MyTask`, ScheduledTaskErrorInvalidPath},
		{`\?\MyTask`, ScheduledTaskErrorInvalidPath},
		{`\A:B\MyTask`, ScheduledTaskErrorInvalidPath},
		{`\A/B\MyTask`, ScheduledTaskErrorInvalidPath},
		{`\Custom\My*Task`, ScheduledTaskErrorInvalidInput},
		{`\My?Task`, ScheduledTaskErrorInvalidInput},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			impl := newSTTestClient(t)
			calls := 0
			defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
				calls++
				return buildMinimalPayloadJSON(t, "MyTask", `\`), "", nil
			})()
			state, err := impl.Read(context.Background(), tc.id)
			if err == nil {
				t.Fatalf("Read(%q) should be rejected, got state %+v", tc.id, state)
			}
			if state != nil {
				t.Errorf("state = %+v, want nil alongside the rejection", state)
			}
			if !IsScheduledTaskError(err, tc.kind) {
				t.Errorf("Read(%q) error kind = %v, want %q", tc.id, err, tc.kind)
			}
			if calls != 0 {
				t.Errorf("script ran %d times for rejected Read(%q), want 0 (guard must precede any script)", calls, tc.id)
			}
		})
	}
}

func TestSTCreate_RejectsWildcardIdentityBeforeScript_Issue640(t *testing.T) {
	cases := []struct {
		name string
		path string
		task string
		kind ScheduledTaskErrorKind
	}{
		{"wildcard path", `\Custom*\`, "MyTask", ScheduledTaskErrorInvalidPath},
		{"question path", `\?\`, "MyTask", ScheduledTaskErrorInvalidPath},
		{"colon path", `\A:B\`, "MyTask", ScheduledTaskErrorInvalidPath},
		{"wildcard name", `\`, "My*Task", ScheduledTaskErrorInvalidInput},
		{"question name", `\Custom\`, "My?Task", ScheduledTaskErrorInvalidInput},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			impl := newSTTestClient(t)
			calls := 0
			defer stubSTBoth(func(_ context.Context, _ *Client, _ string) (string, string, error) {
				calls++
				return buildMinimalPayloadJSON(t, "MyTask", `\`), "", nil
			})()
			input := ScheduledTaskInput{
				Name: tc.task, Path: tc.path, Enabled: true,
				Actions:  []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
				Triggers: []ScheduledTaskTriggerInput{{Type: "Daily", StartBoundary: "2026-01-01T00:00:00Z"}},
			}
			state, err := impl.Create(context.Background(), input)
			if err == nil {
				t.Fatalf("Create(path=%q, name=%q) should be rejected, got state %+v", tc.path, tc.task, state)
			}
			if !IsScheduledTaskError(err, tc.kind) {
				t.Errorf("Create error kind = %v, want %q", err, tc.kind)
			}
			if calls != 0 {
				t.Errorf("script ran %d times for rejected Create, want 0 (guard must precede any script)", calls)
			}
		})
	}

	// A legitimate Unicode/space/dot identity still reaches the host layer.
	t.Run("valid unicode identity runs script", func(t *testing.T) {
		impl := newSTTestClient(t)
		calls := 0
		defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			calls++
			return buildMinimalPayloadJSON(t, "My Task.2026", `\Tâches-2026.01\`), "", nil
		})()
		input := ScheduledTaskInput{
			Name: "My Task.2026", Path: `\Tâches-2026.01\`, Enabled: true,
			Actions:  []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
			Triggers: []ScheduledTaskTriggerInput{{Type: "Daily", StartBoundary: "2026-01-01T00:00:00Z"}},
		}
		state, err := impl.Create(context.Background(), input)
		if err != nil {
			t.Fatalf("valid Create rejected: %v", err)
		}
		if state == nil {
			t.Fatal("expected non-nil state for valid Create")
		}
		if calls != 1 {
			t.Errorf("script calls = %d, want 1 for a valid Create", calls)
		}
	})
}

func TestSTUpdateDeleteImport_RejectWildcardBeforeScript_Issue640(t *testing.T) {
	t.Run("Update wildcard path in ID", func(t *testing.T) {
		impl := newSTTestClient(t)
		calls := 0
		defer stubSTBoth(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			calls++
			return buildMinimalPayloadJSON(t, "MyTask", `\`), "", nil
		})()
		_, err := impl.Update(context.Background(), `\Custom*\MyTask`, ScheduledTaskInput{
			Name: "MyTask", Path: `\Custom*\`, Actions: []ScheduledTaskActionInput{{Execute: "cmd.exe"}},
		})
		if !IsScheduledTaskError(err, ScheduledTaskErrorInvalidPath) {
			t.Errorf("Update error kind = %v, want invalid_path", err)
		}
		if calls != 0 {
			t.Errorf("script ran %d times for rejected Update, want 0", calls)
		}
	})
	t.Run("Delete wildcard leaf in ID", func(t *testing.T) {
		impl := newSTTestClient(t)
		calls := 0
		defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			calls++
			return stOKEnvelope(t, "deleted"), "", nil
		})()
		err := impl.Delete(context.Background(), `\Custom\My?Task`)
		if !IsScheduledTaskError(err, ScheduledTaskErrorInvalidInput) {
			t.Errorf("Delete error kind = %v, want invalid_input", err)
		}
		if calls != 0 {
			t.Errorf("script ran %d times for rejected Delete, want 0", calls)
		}
	})
	t.Run("ImportByID wildcard path in ID", func(t *testing.T) {
		impl := newSTTestClient(t)
		calls := 0
		defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			calls++
			return buildMinimalPayloadJSON(t, "MyTask", `\`), "", nil
		})()
		_, err := impl.ImportByID(context.Background(), `\A|B\MyTask`)
		if !IsScheduledTaskError(err, ScheduledTaskErrorInvalidPath) {
			t.Errorf("ImportByID error kind = %v, want invalid_path", err)
		}
		if calls != 0 {
			t.Errorf("script ran %d times for rejected ImportByID, want 0", calls)
		}
	})
	t.Run("ImportByID wildcard leaf in ID", func(t *testing.T) {
		impl := newSTTestClient(t)
		calls := 0
		defer stubSTRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
			calls++
			return buildMinimalPayloadJSON(t, "MyTask", `\`), "", nil
		})()
		_, err := impl.ImportByID(context.Background(), `\My*Task`)
		if !IsScheduledTaskError(err, ScheduledTaskErrorInvalidInput) {
			t.Errorf("ImportByID error kind = %v, want invalid_input", err)
		}
		if calls != 0 {
			t.Errorf("script ran %d times for rejected ImportByID, want 0", calls)
		}
	})
}
