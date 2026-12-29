// Package winclient — unit tests for PowerPlanClient.
//
// These tests stub the package-level seam runPowerPlanPowerShell to inject
// scripted stdout/stderr/err triples and capture the emitted scripts.
// Coverage targets (issue #288):
//
//	PowerPlanError: Error(), Unwrap(), Is(), sentinels, IsPowerPlanError
//	mapPowerPlanKind: all known kinds + unknown fallback
//	Aliases: static table, case-insensitive, GUID passthrough + canonicalisation
//	GUID validation: IsPowerPlanGUID
//	ValidatePowerPlanInput: plan, subgroup/setting, ac/dc matrix, range
//	Header conventions: Classify-PowerPlan, InvariantCulture,
//	  root\cimv2\power, powercfg /aliases cache, $LASTEXITCODE gates,
//	  /setacvalueindex|/setdcvalueindex + /setactive (no Activate()),
//	  no exit, no powercfg /query parsing, GUID-only identity (ElementName
//	  informational)
//	Read: happy-path mapping, unsupported preflight, remote-kind mapping,
//	  timeout, transport, setting_not_found on unknown alias
//	Apply: script shape (alias resolution on host, set AC/DC, setactive),
//	  duplicatescheme when create_if_missing, plan_not_found without it,
//	  invalid_value on set exit-code failure, verify mismatch, client-side
//	  rejection without host traffic
//	List: active + plans mapping, unsupported when no active plan
//	Restore: re-activates snapshot verbatim, never duplicates
//	DeletePlan: idempotent on missing plans
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

// ppCall records one invocation of the stubbed runner.
type ppCall struct {
	script string
}

// stubPpRun replaces runPowerPlanPowerShell with fn and captures every
// script. It returns the captured calls and a restore function.
func stubPpRun(calls *[]ppCall, fn func(script string) (string, string, error)) func() {
	prev := runPowerPlanPowerShell
	runPowerPlanPowerShell = func(_ context.Context, _ *Client, script string) (string, string, error) {
		if calls != nil {
			*calls = append(*calls, ppCall{script: script})
		}
		return fn(script)
	}
	return func() { runPowerPlanPowerShell = prev }
}

func newPpTestClient(t *testing.T) *Client {
	t.Helper()
	c, err := New(Config{
		Host:                  "win01",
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

// ppOK marshals data as an Emit-OK envelope line.
func ppOK(t *testing.T, data any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		t.Fatalf("marshal ok: %v", err)
	}
	return string(b) + "\n"
}

// ppErr marshals an Emit-Err envelope line.
func ppErr(t *testing.T, kind, msg string) string {
	t.Helper()
	ctx := map[string]string{}
	b, err := json.Marshal(map[string]any{
		"ok":      false,
		"kind":    kind,
		"message": msg,
		"context": ctx,
	})
	if err != nil {
		t.Fatalf("marshal err: %v", err)
	}
	return string(b) + "\n"
}

// ppStatePayload builds a Read/Apply state payload with the given overrides.
func ppStatePayload(overrides map[string]any) map[string]any {
	base := map[string]any{
		"machine_id":           "11111111-2222-3333-4444-555555555555",
		"plan_guid":            PowerPlanHighPerformanceGUID,
		"plan_name":            "High performance",
		"duplicated_plan_guid": "",
		"settings": []any{
			map[string]any{
				"subgroup_guid": "238c9fa8-0aad-41ed-83f4-97be242c8f20",
				"setting_guid":  "29f6c1db-86da-48c5-9fdb-f2b67b1f44da",
				"ac_value":      0,
				"dc_value":      0,
			},
		},
	}
	for k, v := range overrides {
		base[k] = v
	}
	return base
}

// ppListPayload builds a List payload with the given overrides.
func ppListPayload(overrides map[string]any) map[string]any {
	base := map[string]any{
		"machine_id":       "11111111-2222-3333-4444-555555555555",
		"active_plan_guid": PowerPlanHighPerformanceGUID,
		"active_plan_name": "High performance",
		"plans": []any{
			map[string]any{"guid": PowerPlanBalancedGUID, "name": "Balanced", "is_active": false},
			map[string]any{"guid": PowerPlanHighPerformanceGUID, "name": "High performance", "is_active": true},
			map[string]any{"guid": PowerPlanPowerSaverGUID, "name": "Power saver", "is_active": false},
		},
	}
	for k, v := range overrides {
		base[k] = v
	}
	return base
}

var ppExitRe = regexp.MustCompile(`(?m)^\s*exit(\s|;|$)`)

// ---------------------------------------------------------------------------
// PowerPlanError
// ---------------------------------------------------------------------------

func TestPowerPlanError_ErrorWithCause(t *testing.T) {
	cause := errors.New("boom")
	e := NewPowerPlanError(PowerPlanErrorAccessDenied, "denied", cause, map[string]string{"host": "win01"})
	msg := e.Error()
	if !strings.Contains(msg, "access_denied") || !strings.Contains(msg, "denied") || !strings.Contains(msg, "boom") {
		t.Errorf("missing kind/message/cause: %q", msg)
	}
	e2 := NewPowerPlanError(PowerPlanErrorUnknown, "gone", nil, nil)
	if strings.Contains(e2.Error(), "<nil>") {
		t.Errorf("no-cause Error leaks <nil>: %q", e2.Error())
	}
}

func TestPowerPlanError_Is(t *testing.T) {
	e := NewPowerPlanError(PowerPlanErrorPlanNotFound, "x", nil, nil)
	if !errors.Is(e, ErrPowerPlanNotFound) {
		t.Error("errors.Is(ErrPowerPlanNotFound) should match by kind")
	}
	if errors.Is(e, ErrPowerPlanAccessDenied) {
		t.Error("errors.Is across kinds should not match")
	}
	if !IsPowerPlanError(e, PowerPlanErrorPlanNotFound) {
		t.Error("IsPowerPlanError should match")
	}
	if IsPowerPlanError(errors.New("plain"), PowerPlanErrorPlanNotFound) {
		t.Error("IsPowerPlanError on plain error must be false")
	}
	if e.Is(errors.New("plain")) {
		t.Error("Is against non-PowerPlanError should be false")
	}
	var pe *PowerPlanError
	if !errors.As(NewPowerPlanError(PowerPlanErrorUnknown, "m", nil, nil), &pe) {
		t.Error("errors.As should extract *PowerPlanError")
	}
}

func TestMapPowerPlanKind(t *testing.T) {
	cases := map[string]PowerPlanErrorKind{
		"plan_not_found":    PowerPlanErrorPlanNotFound,
		"setting_not_found": PowerPlanErrorSettingNotFound,
		"invalid_value":     PowerPlanErrorInvalidValue,
		"unsupported":       PowerPlanErrorUnsupported,
		"access_denied":     PowerPlanErrorAccessDenied,
		"":                  PowerPlanErrorUnknown,
		"weird_kind":        PowerPlanErrorUnknown,
	}
	for in, want := range cases {
		if got := mapPowerPlanKind(in); got != want {
			t.Errorf("mapPowerPlanKind(%q) = %q, want %q", in, got, want)
		}
	}
}

// ---------------------------------------------------------------------------
// Aliases and GUID handling
// ---------------------------------------------------------------------------

func TestPowerPlanAliasTable(t *testing.T) {
	for alias, want := range map[string]string{
		"balanced":             PowerPlanBalancedGUID,
		"high_performance":     PowerPlanHighPerformanceGUID,
		"power_saver":          PowerPlanPowerSaverGUID,
		"ultimate_performance": PowerPlanUltimatePerformanceGUID,
	} {
		got, err := ResolvePowerPlanReference(alias)
		if err != nil {
			t.Errorf("alias %q rejected: %v", alias, err)
			continue
		}
		if got != want {
			t.Errorf("alias %q = %q, want %q", alias, got, want)
		}
	}
}

func TestResolvePowerPlanReference_CaseInsensitive(t *testing.T) {
	for _, ref := range []string{"High_Performance", "HIGH_PERFORMANCE", " Balanced "} {
		if _, err := ResolvePowerPlanReference(ref); err != nil {
			t.Errorf("alias %q should resolve case-insensitively (trimmed), got %v", ref, err)
		}
	}
	got, err := ResolvePowerPlanReference("8C5E7FDA-E8BF-4A96-9A85-A6E23A8C635C")
	if err != nil {
		t.Fatalf("upper-case GUID rejected: %v", err)
	}
	if got != PowerPlanHighPerformanceGUID {
		t.Errorf("GUID not canonicalised to lower-case: %q", got)
	}
}

func TestResolvePowerPlanReference_Rejects(t *testing.T) {
	for _, ref := range []string{"", "High performance", "Balanced (recommended)", "381b4222-f694-41f0-9685", "{381b4222-f694-41f0-9685-ff5bb260df2e}"} {
		if _, err := ResolvePowerPlanReference(ref); !IsPowerPlanError(err, PowerPlanErrorPlanNotFound) {
			t.Errorf("ref %q should yield plan_not_found, got %v", ref, err)
		}
	}
}

func TestIsPowerPlanGUID(t *testing.T) {
	if !IsPowerPlanGUID(PowerPlanBalancedGUID) || !IsPowerPlanGUID(strings.ToUpper(PowerPlanBalancedGUID)) {
		t.Error("canonical GUIDs must validate in either case")
	}
	for _, s := range []string{"", "balanced", "  ", "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz"} {
		if IsPowerPlanGUID(s) {
			t.Errorf("%q must not validate as a GUID", s)
		}
	}
}

// ---------------------------------------------------------------------------
// Input validation
// ---------------------------------------------------------------------------

func ppInt(v int64) *int64 { return &v }

func TestValidatePowerPlanSettingValue(t *testing.T) {
	for _, v := range []int64{0, 1, 3600} {
		if err := ValidatePowerPlanSettingValue(v); err != nil {
			t.Errorf("value %d should be valid, got %v", v, err)
		}
	}
	if err := ValidatePowerPlanSettingValue(-1); !IsPowerPlanError(err, PowerPlanErrorInvalidValue) {
		t.Errorf("negative value should yield invalid_value, got %v", err)
	}
}

func TestValidatePowerPlanInput(t *testing.T) {
	valid := PowerPlanInput{
		Plan:     "high_performance",
		Settings: []PowerPlanSettingInput{{Subgroup: "SUB_DISK", Setting: "DISKIDLE", ACValue: ppInt(0)}},
	}
	if err := ValidatePowerPlanInput(valid); err != nil {
		t.Errorf("valid input rejected: %v", err)
	}
	// DC-only is a valid single-source override; DC values are stored
	// even on hosts without a battery.
	dcOnly := PowerPlanInput{
		Plan:     PowerPlanBalancedGUID,
		Settings: []PowerPlanSettingInput{{Subgroup: "SUB_SLEEP", Setting: "STANDBYIDLE", DCValue: ppInt(0)}},
	}
	if err := ValidatePowerPlanInput(dcOnly); err != nil {
		t.Errorf("DC-only input rejected: %v", err)
	}
	if err := ValidatePowerPlanInput(PowerPlanInput{Plan: "bogus"}); !IsPowerPlanError(err, PowerPlanErrorPlanNotFound) {
		t.Errorf("bogus plan should yield plan_not_found, got %v", err)
	}
	if err := ValidatePowerPlanInput(PowerPlanInput{Plan: "balanced", Settings: []PowerPlanSettingInput{{Subgroup: "", Setting: "DISKIDLE", ACValue: ppInt(0)}}}); !IsPowerPlanError(err, PowerPlanErrorSettingNotFound) {
		t.Errorf("empty subgroup should yield setting_not_found, got %v", err)
	}
	if err := ValidatePowerPlanInput(PowerPlanInput{Plan: "balanced", Settings: []PowerPlanSettingInput{{Subgroup: "SUB_DISK", Setting: "DISKIDLE"}}}); !IsPowerPlanError(err, PowerPlanErrorInvalidValue) {
		t.Errorf("setting with neither AC nor DC should yield invalid_value, got %v", err)
	}
	if err := ValidatePowerPlanInput(PowerPlanInput{Plan: "balanced", Settings: []PowerPlanSettingInput{{Subgroup: "SUB_DISK", Setting: "DISKIDLE", ACValue: ppInt(-5)}}}); !IsPowerPlanError(err, PowerPlanErrorInvalidValue) {
		t.Errorf("negative AC value should yield invalid_value, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Header invariants
// ---------------------------------------------------------------------------

func TestPowerPlanHeader_Conventions(t *testing.T) {
	for _, want := range []string{
		"function Classify-PowerPlan",
		"InvariantCulture",
		"function Get-PowerAliasTable",
		"function Resolve-PowerGuid",
		"function Read-PowerSettingValue",
		"function Get-PowerPlans",
		"root\\cimv2\\power",
		"Win32_PowerPlan",
		"ACSettingIndex",
		"DCSettingIndex",
		"Power\\User\\PowerSchemes",
		"function Emit-OK",
		"function Emit-Err",
	} {
		if !strings.Contains(psPowerPlanHeader, want) {
			t.Errorf("psPowerPlanHeader missing %q", want)
		}
	}
	// MachineGuid lives in the bodies; plan matching keys off the
	// InstanceID regex in Get-PowerPlans (header).
	if !strings.Contains(ppReadBody+ppApplyBody+ppListBody, "MachineGuid") {
		t.Error("power plan bodies missing MachineGuid")
	}
	if !strings.Contains(psPowerPlanHeader, "Microsoft:PowerPlan") {
		t.Error("psPowerPlanHeader missing the plan InstanceID match")
	}
	full := psPowerPlanHeader + ppReadBody + ppApplyBody + ppListBody + ppDeleteBody
	for _, want := range []string{
		"/aliases",
		"/setacvalueindex",
		"/setdcvalueindex",
		"/setactive",
		"/duplicatescheme",
		"/delete",
		"$LASTEXITCODE",
		"System32\\powercfg.exe",
	} {
		if !strings.Contains(full, want) {
			t.Errorf("power plan scripts missing %q", want)
		}
	}
	// Activation uses powercfg /setactive (exit-code gated):
	// Win32_PowerPlan.Activate() is unreliable and never called.
	if strings.Contains(full, "Activate()") || strings.Contains(full, ".Activate(") {
		t.Error("scripts must never call Win32_PowerPlan.Activate()")
	}
	// Identity is GUID-only: ElementName is surfaced informationally but
	// never matched on; powercfg /query text is never parsed.
	if strings.Contains(full, "/query") {
		t.Error("scripts must never parse powercfg /query text")
	}
	if strings.Count(full, "ElementName") != 1 {
		t.Errorf("ElementName must appear exactly once (informational plan_name), got %d", strings.Count(full, "ElementName"))
	}
	if ppExitRe.MatchString(full) {
		t.Error("power plan scripts must not contain an exit statement (shared session)")
	}
	// Unsupported detection: powercfg.exe presence is probed via
	// Test-Path, and the empty-active-plan case emits unsupported.
	for _, want := range []string{"Test-Path -LiteralPath $PowerCfg", "'unsupported'"} {
		if !strings.Contains(full, want) {
			t.Errorf("scripts missing unsupported handling %q", want)
		}
	}
}

func TestPowerPlanAliasTable_GuidFirst(t *testing.T) {
	// Real `powercfg /aliases` output lists the GUID first
	// ("<guid>  SCHEME_MIN"), so the GUID-first match must be primary
	// with the alias-first spelling kept as a fallback.
	guidFirst := `([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\s+([A-Za-z][A-Za-z0-9_]*)`
	aliasFirst := `([A-Za-z][A-Za-z0-9_]*)\s+([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})`
	if !strings.Contains(psPowerPlanHeader, guidFirst) {
		t.Error("Get-PowerAliasTable must match GUID-first powercfg /aliases lines")
	}
	if !strings.Contains(psPowerPlanHeader, aliasFirst) {
		t.Error("Get-PowerAliasTable must keep the alias-first match as a fallback")
	}
	if strings.Index(psPowerPlanHeader, guidFirst) > strings.Index(psPowerPlanHeader, aliasFirst) {
		t.Error("GUID-first match must be primary (appear before the alias-first fallback)")
	}
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

func TestPowerPlanRead_MapsPayload(t *testing.T) {
	restore := stubPpRun(nil, func(_ string) (string, string, error) {
		return ppOK(t, ppStatePayload(nil)), "", nil
	})
	defer restore()

	st, err := NewPowerPlanClient(newPpTestClient(t)).Read(context.Background(), []PowerPlanSettingKey{{Subgroup: "SUB_DISK", Setting: "DISKIDLE"}})
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if st.PlanGUID != PowerPlanHighPerformanceGUID {
		t.Errorf("PlanGUID = %q", st.PlanGUID)
	}
	if st.PlanName == "" {
		t.Error("PlanName must be populated (informational)")
	}
	if st.MachineID == "" {
		t.Error("MachineID must be populated")
	}
	if len(st.Settings) != 1 {
		t.Fatalf("want 1 setting, got %d", len(st.Settings))
	}
	s := st.Settings[0]
	if s.SubgroupGUID != "238c9fa8-0aad-41ed-83f4-97be242c8f20" || s.SettingGUID != "29f6c1db-86da-48c5-9fdb-f2b67b1f44da" {
		t.Errorf("setting GUIDs not normalised: %+v", s)
	}
	if s.ACValue == nil || *s.ACValue != 0 || s.DCValue == nil || *s.DCValue != 0 {
		t.Errorf("setting values = %+v, want AC=0 DC=0", s)
	}
	if st.DuplicatedPlanGUID != "" {
		t.Error("Read must not report a duplicated plan")
	}
}

func TestPowerPlanRead_SettingsRendered(t *testing.T) {
	var got string
	restore := stubPpRun(nil, func(script string) (string, string, error) {
		got = script
		return ppOK(t, ppStatePayload(map[string]any{"settings": []any{}})), "", nil
	})
	defer restore()

	_, err := NewPowerPlanClient(newPpTestClient(t)).Read(context.Background(), []PowerPlanSettingKey{
		{Subgroup: "SUB_DISK", Setting: "DISKIDLE"},
		{Subgroup: "238c9fa8-0aad-41ed-83f4-97be242c8f20", Setting: "29f6c1db-86da-48c5-9fdb-f2b67b1f44da"},
	})
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	for _, want := range []string{
		"@{ Sub = 'SUB_DISK'; Setting = 'DISKIDLE' }",
		"@{ Sub = '238c9fa8-0aad-41ed-83f4-97be242c8f20'; Setting = '29f6c1db-86da-48c5-9fdb-f2b67b1f44da' }",
		"Resolve-PowerGuid",
		"Microsoft:PowerSetting\\{",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("read script missing %q", want)
		}
	}
}

func TestPowerPlanRead_Unsupported(t *testing.T) {
	restore := stubPpRun(nil, func(_ string) (string, string, error) {
		return ppErr(t, "unsupported", "powercfg.exe is not available on the target host"), "", nil
	})
	defer restore()

	_, err := NewPowerPlanClient(newPpTestClient(t)).Read(context.Background(), nil)
	if !errors.Is(err, ErrPowerPlanUnsupported) {
		t.Errorf("expected ErrPowerPlanUnsupported, got %v", err)
	}
}

func TestPowerPlanRead_SettingNotFound(t *testing.T) {
	restore := stubPpRun(nil, func(_ string) (string, string, error) {
		return ppErr(t, "setting_not_found", "subgroup NOSUCH could not be resolved via powercfg /aliases"), "", nil
	})
	defer restore()

	_, err := NewPowerPlanClient(newPpTestClient(t)).Read(context.Background(),
		[]PowerPlanSettingKey{{Subgroup: "NOSUCH", Setting: "DISKIDLE"}})
	if !errors.Is(err, ErrPowerPlanSettingNotFound) {
		t.Errorf("expected ErrPowerPlanSettingNotFound, got %v", err)
	}
}

func TestPowerPlanRead_RemoteKindMapping(t *testing.T) {
	for _, tc := range []struct {
		kind string
		want *PowerPlanError
	}{
		{"plan_not_found", ErrPowerPlanNotFound},
		{"setting_not_found", ErrPowerPlanSettingNotFound},
		{"invalid_value", ErrPowerPlanInvalidValue},
		{"unsupported", ErrPowerPlanUnsupported},
		{"access_denied", ErrPowerPlanAccessDenied},
		{"bogus_kind", ErrPowerPlanUnknown},
	} {
		var calls []ppCall
		restore := stubPpRun(&calls, func(_ string) (string, string, error) {
			return ppErr(t, tc.kind, "remote failure"), "", nil
		})
		_, err := NewPowerPlanClient(newPpTestClient(t)).Read(context.Background(), nil)
		restore()
		if !errors.Is(err, tc.want) {
			t.Errorf("kind %q: expected %v, got %v", tc.kind, tc.want, err)
		}
	}
}

func TestPowerPlanRead_Timeout(t *testing.T) {
	restore := stubPpRun(nil, func(_ string) (string, string, error) {
		return "", "", context.DeadlineExceeded
	})
	defer restore()

	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	_, err := NewPowerPlanClient(newPpTestClient(t)).Read(ctx, nil)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Errorf("expected a timeout error, got %v", err)
	}
}

func TestPowerPlanRead_Transport(t *testing.T) {
	restore := stubPpRun(nil, func(_ string) (string, string, error) {
		return "", "boom", fmt.Errorf("dial tcp: connection refused")
	})
	defer restore()

	_, err := NewPowerPlanClient(newPpTestClient(t)).Read(context.Background(), nil)
	if !errors.Is(err, ErrPowerPlanUnknown) {
		t.Errorf("expected ErrPowerPlanUnknown, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Apply
// ---------------------------------------------------------------------------

func ppApplyInput() PowerPlanInput {
	return PowerPlanInput{
		Plan:     "high_performance",
		Settings: []PowerPlanSettingInput{{Subgroup: "SUB_DISK", Setting: "DISKIDLE", ACValue: ppInt(0), DCValue: ppInt(0)}},
	}
}

func TestPowerPlanApply_ScriptShape(t *testing.T) {
	var got string
	restore := stubPpRun(nil, func(script string) (string, string, error) {
		got = script
		return ppOK(t, ppStatePayload(nil)), "", nil
	})
	defer restore()

	st, err := NewPowerPlanClient(newPpTestClient(t)).Apply(context.Background(), ppApplyInput())
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if st.PlanGUID != PowerPlanHighPerformanceGUID {
		t.Errorf("PlanGUID = %q", st.PlanGUID)
	}
	for _, want := range []string{
		"'" + PowerPlanHighPerformanceGUID + "'",
		"$CreateIfMissing = $false",
		"@{ Sub = 'SUB_DISK'; Setting = 'DISKIDLE'; AC = 0; DC = 0 }",
		"/setacvalueindex $effective",
		"/setdcvalueindex $effective",
		"/setactive $effective",
		"$LASTEXITCODE",
		"Get-PowerAliasTable",
		"Microsoft:PowerSetting\\{",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("apply script missing %q", want)
		}
	}
	if strings.Contains(got, "/duplicatescheme") && !strings.Contains(got, "$CreateIfMissing") {
		t.Error("duplicatescheme must be guarded by $CreateIfMissing")
	}
	if ppExitRe.MatchString(got) {
		t.Error("apply script must not contain an exit statement (shared session)")
	}
}

func TestPowerPlanScripts_NoWQLInstanceIDFilter(t *testing.T) {
	// WQL treats backslash as an escape character, so an InstanceID equality
	// -Filter never matches (and some hosts reject it as "Invalid query").
	// All CIM lookups by InstanceID must enumerate + Where-Object instead.
	var scripts []string
	restore := stubPpRun(nil, func(script string) (string, string, error) {
		scripts = append(scripts, script)
		return ppOK(t, ppStatePayload(nil)), "", nil
	})
	defer restore()

	c := NewPowerPlanClient(newPpTestClient(t))
	if _, err := c.Read(context.Background(), nil); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if _, err := c.Apply(context.Background(), ppApplyInput()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if err := c.DeletePlan(context.Background(), PowerPlanBalancedGUID); err != nil {
		t.Fatalf("DeletePlan: %v", err)
	}
	for _, s := range scripts {
		if strings.Contains(s, "-Filter (\"InstanceID=") {
			t.Errorf("script must not filter InstanceID via WQL (backslash escaping); use Where-Object instead, got:\n%s", s)
		}
	}
	if !strings.Contains(strings.Join(scripts, "\n"), "Where-Object { $_.InstanceID -eq ") {
		t.Error("expected a Where-Object InstanceID comparison in the generated scripts")
	}
}

func TestPowerPlanApply_DCStoredWithoutBattery(t *testing.T) {
	// A DC-only override is a valid single-source apply: Windows stores
	// DC values even on hosts without a battery, so no warning or skip.
	var got string
	restore := stubPpRun(nil, func(script string) (string, string, error) {
		got = script
		p := ppStatePayload(map[string]any{"settings": []any{
			map[string]any{
				"subgroup_guid": "238c9fa8-0aad-41ed-83f4-97be242c8f20",
				"setting_guid":  "29f6c1db-86da-48c5-9fdb-f2b67b1f44da",
				"ac_value":      nil,
				"dc_value":      0,
			},
		}})
		return ppOK(t, p), "", nil
	})
	defer restore()

	in := PowerPlanInput{
		Plan:     "balanced",
		Settings: []PowerPlanSettingInput{{Subgroup: "SUB_SLEEP", Setting: "STANDBYIDLE", DCValue: ppInt(0)}},
	}
	st, err := NewPowerPlanClient(newPpTestClient(t)).Apply(context.Background(), in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !strings.Contains(got, "DC = 0") || !strings.Contains(got, "AC = $null") {
		t.Errorf("DC-only apply must render DC = 0 and AC = $null, got:\n%s", got)
	}
	if st.Settings[0].ACValue != nil || st.Settings[0].DCValue == nil {
		t.Errorf("DC-only state must keep AC nil and DC set: %+v", st.Settings[0])
	}
}

func TestPowerPlanApply_CreateIfMissingDuplicates(t *testing.T) {
	var got string
	restore := stubPpRun(nil, func(script string) (string, string, error) {
		got = script
		return ppOK(t, ppStatePayload(map[string]any{
			"plan_guid":            "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6",
			"duplicated_plan_guid": "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6",
			"settings":             []any{},
		})), "", nil
	})
	defer restore()

	in := ppApplyInput()
	in.Plan = "ultimate_performance"
	in.CreateIfMissing = true
	st, err := NewPowerPlanClient(newPpTestClient(t)).Apply(context.Background(), in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !strings.Contains(got, "$CreateIfMissing = $true") {
		t.Error("create_if_missing must render $CreateIfMissing = $true")
	}
	if !strings.Contains(got, "/duplicatescheme") {
		t.Error("apply script must duplicate the template when create_if_missing")
	}
	if st.DuplicatedPlanGUID != "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6" {
		t.Errorf("DuplicatedPlanGUID = %q", st.DuplicatedPlanGUID)
	}
}

func TestPowerPlanApply_MissingPlanWithoutFlag(t *testing.T) {
	restore := stubPpRun(nil, func(_ string) (string, string, error) {
		return ppErr(t, "plan_not_found", "power plan e9a42b02-d5df-448d-aa00-03f14749eb61 was not found on the target host"), "", nil
	})
	defer restore()

	in := ppApplyInput()
	in.Plan = "ultimate_performance"
	if _, err := NewPowerPlanClient(newPpTestClient(t)).Apply(context.Background(), in); !errors.Is(err, ErrPowerPlanNotFound) {
		t.Errorf("expected ErrPowerPlanNotFound, got %v", err)
	}
}

func TestPowerPlanApply_InvalidValueOnSetFailure(t *testing.T) {
	restore := stubPpRun(nil, func(_ string) (string, string, error) {
		return ppErr(t, "invalid_value", "powercfg /setacvalueindex failed (exit 87): Invalid Parameters"), "", nil
	})
	defer restore()

	if _, err := NewPowerPlanClient(newPpTestClient(t)).Apply(context.Background(), ppApplyInput()); !errors.Is(err, ErrPowerPlanInvalidValue) {
		t.Errorf("expected ErrPowerPlanInvalidValue, got %v", err)
	}
}

func TestPowerPlanApply_VerifyMismatchErrors(t *testing.T) {
	restore := stubPpRun(nil, func(_ string) (string, string, error) {
		return ppErr(t, "unknown", "power plan change did not take effect: active plan is not 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"), "", nil
	})
	defer restore()

	if _, err := NewPowerPlanClient(newPpTestClient(t)).Apply(context.Background(), ppApplyInput()); !errors.Is(err, ErrPowerPlanUnknown) {
		t.Errorf("verify mismatch should yield ErrPowerPlanUnknown, got %v", err)
	}
}

func TestPowerPlanApply_InvalidInputFailsClientSide(t *testing.T) {
	calls := 0
	restore := stubPpRun(nil, func(_ string) (string, string, error) {
		calls++
		return ppOK(t, ppStatePayload(nil)), "", nil
	})
	defer restore()

	in := ppApplyInput()
	in.Plan = "bogus"
	if _, err := NewPowerPlanClient(newPpTestClient(t)).Apply(context.Background(), in); !errors.Is(err, ErrPowerPlanNotFound) {
		t.Errorf("bogus plan should yield ErrPowerPlanNotFound, got %v", err)
	}
	if calls != 0 {
		t.Error("client-side plan rejection must not reach the host")
	}

	in = ppApplyInput()
	in.Settings[0].ACValue = ppInt(-1)
	if _, err := NewPowerPlanClient(newPpTestClient(t)).Apply(context.Background(), in); !errors.Is(err, ErrPowerPlanInvalidValue) {
		t.Errorf("negative value should yield ErrPowerPlanInvalidValue, got %v", err)
	}
	if calls != 0 {
		t.Error("client-side value rejection must not reach the host")
	}
}

// ---------------------------------------------------------------------------
// List
// ---------------------------------------------------------------------------

func TestPowerPlanList_MapsPayload(t *testing.T) {
	restore := stubPpRun(nil, func(_ string) (string, string, error) {
		return ppOK(t, ppListPayload(nil)), "", nil
	})
	defer restore()

	ls, err := NewPowerPlanClient(newPpTestClient(t)).List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if ls.ActivePlanGUID != PowerPlanHighPerformanceGUID {
		t.Errorf("ActivePlanGUID = %q", ls.ActivePlanGUID)
	}
	if ls.ActivePlanName == "" {
		t.Error("ActivePlanName must be populated (informational)")
	}
	if len(ls.Plans) != 3 {
		t.Fatalf("want 3 plans, got %d", len(ls.Plans))
	}
	active := 0
	for _, p := range ls.Plans {
		if p.GUID == "" {
			t.Error("plan GUID must be populated")
		}
		if p.IsActive {
			active++
			if p.GUID != PowerPlanHighPerformanceGUID {
				t.Errorf("active plan = %q", p.GUID)
			}
		}
	}
	if active != 1 {
		t.Errorf("want exactly 1 active plan, got %d", active)
	}
}

func TestPowerPlanList_NoActivePlanUnsupported(t *testing.T) {
	restore := stubPpRun(nil, func(_ string) (string, string, error) {
		return ppErr(t, "unsupported", "No active power plan was found on the target host (power plans are unavailable, e.g. containers)."), "", nil
	})
	defer restore()

	_, err := NewPowerPlanClient(newPpTestClient(t)).List(context.Background())
	if !errors.Is(err, ErrPowerPlanUnsupported) {
		t.Errorf("expected ErrPowerPlanUnsupported, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Restore
// ---------------------------------------------------------------------------

func TestPowerPlanRestore_ReappliesSnapshot(t *testing.T) {
	var got string
	restore := stubPpRun(nil, func(script string) (string, string, error) {
		got = script
		return ppOK(t, ppStatePayload(map[string]any{"plan_guid": PowerPlanBalancedGUID})), "", nil
	})
	defer restore()

	snap := PowerPlanSnapshot{
		PlanGUID: PowerPlanBalancedGUID,
		Settings: []PowerPlanSettingState{{
			SubgroupGUID: "238c9fa8-0aad-41ed-83f4-97be242c8f20",
			SettingGUID:  "29f6c1db-86da-48c5-9fdb-f2b67b1f44da",
			ACValue:      ppInt(0),
			DCValue:      ppInt(0),
		}},
	}
	st, err := NewPowerPlanClient(newPpTestClient(t)).Restore(context.Background(), snap)
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if st.PlanGUID != PowerPlanBalancedGUID {
		t.Errorf("restored PlanGUID = %q", st.PlanGUID)
	}
	for _, want := range []string{
		"'" + PowerPlanBalancedGUID + "'",
		"$CreateIfMissing = $false",
		"/setactive $effective",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("restore script missing %q", want)
		}
	}
	if !strings.Contains(got, "$CreateIfMissing = $false") {
		t.Error("restore must render $CreateIfMissing = $false so a missing snapshot plan fails closed instead of duplicating a template")
	}
	if !strings.Contains(got, "'plan_not_found' ('power plan ' + $PlanGuid + ' was not found on the target host')") {
		t.Error("restore must fail closed with plan_not_found when the snapshot plan is absent")
	}
}

func TestPowerPlanRestore_RemovesNullValuedSettings(t *testing.T) {
	// F01: snapshot-absent (nil) axes are no longer skipped. They render
	// as $null entries in restore mode ($Restore = $true) so the host
	// removes the registry value (powercfg offers no unset) instead of
	// leaving the applied value orphaned after destroy.
	var got string
	restore := stubPpRun(nil, func(script string) (string, string, error) {
		got = script
		return ppOK(t, ppStatePayload(map[string]any{"plan_guid": PowerPlanBalancedGUID, "settings": []any{}})), "", nil
	})
	defer restore()

	snap := PowerPlanSnapshot{
		PlanGUID: PowerPlanBalancedGUID,
		Settings: []PowerPlanSettingState{{
			SubgroupGUID: "238c9fa8-0aad-41ed-83f4-97be242c8f20",
			SettingGUID:  "29f6c1db-86da-48c5-9fdb-f2b67b1f44da",
		}},
	}
	if _, err := NewPowerPlanClient(newPpTestClient(t)).Restore(context.Background(), snap); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	for _, want := range []string{
		"$Restore = $true",
		"@{ Sub = '238c9fa8-0aad-41ed-83f4-97be242c8f20'; Setting = '29f6c1db-86da-48c5-9fdb-f2b67b1f44da'; AC = $null; DC = $null }",
		"Remove-PowerSettingValue $effective",
		"restore_warnings",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("restore script missing %q", want)
		}
	}
	if strings.Contains(got, "$Settings = @()") {
		t.Error("nil snapshot settings must be replayed as $null entries for removal, not dropped into an empty settings array")
	}
}

func TestPowerPlanRestore_GroupsEntriesByPlan(t *testing.T) {
	// F02: entries captured on another plan replay on that plan instead
	// of the snapshot plan; the snapshot plan is applied last so it
	// stays active.
	var scripts []string
	restore := stubPpRun(nil, func(script string) (string, string, error) {
		scripts = append(scripts, script)
		return ppOK(t, ppStatePayload(map[string]any{"plan_guid": PowerPlanBalancedGUID})), "", nil
	})
	defer restore()

	other := "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6"
	snap := PowerPlanSnapshot{
		PlanGUID: PowerPlanBalancedGUID,
		Settings: []PowerPlanSettingState{{
			SubgroupGUID: "238c9fa8-0aad-41ed-83f4-97be242c8f20",
			SettingGUID:  "29f6c1db-86da-48c5-9fdb-f2b67b1f44da",
			ACValue:      ppInt(84600),
			PlanGUID:     other,
		}},
	}
	st, err := NewPowerPlanClient(newPpTestClient(t)).Restore(context.Background(), snap)
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if len(scripts) != 2 {
		t.Fatalf("cross-plan snapshot must replay on both plans, got %d scripts", len(scripts))
	}
	if !strings.Contains(scripts[0], "'"+other+"'") {
		t.Errorf("first replay must target the entry plan %q", other)
	}
	if !strings.Contains(scripts[1], "'"+PowerPlanBalancedGUID+"'") {
		t.Errorf("final replay must target the snapshot plan %q", PowerPlanBalancedGUID)
	}
	if st.PlanGUID != PowerPlanBalancedGUID {
		t.Errorf("restored PlanGUID = %q, want snapshot plan", st.PlanGUID)
	}
}

func TestPowerPlanRestore_SurfacesHostWarnings(t *testing.T) {
	// F01: values that survive the best-effort removal are reported in
	// the state so the provider can warn explicitly instead of exiting
	// 0 silently.
	restore := stubPpRun(nil, func(_ string) (string, string, error) {
		return ppOK(t, ppStatePayload(map[string]any{
			"plan_guid":        PowerPlanBalancedGUID,
			"restore_warnings": []any{"power setting 29f6c1db-86da-48c5-9fdb-f2b67b1f44da still carries a host value"},
		})), "", nil
	})
	defer restore()

	st, err := NewPowerPlanClient(newPpTestClient(t)).Restore(context.Background(), PowerPlanSnapshot{
		PlanGUID: PowerPlanBalancedGUID,
	})
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if len(st.RestoreWarnings) != 1 || !strings.Contains(st.RestoreWarnings[0], "still carries a host value") {
		t.Errorf("RestoreWarnings not surfaced: %+v", st.RestoreWarnings)
	}
}

func TestPowerPlanApply_RestoreModeOff(t *testing.T) {
	// Apply must keep $Restore = $false: a $null axis stays untouched
	// (single-source overrides), only Restore removes host values.
	var got string
	restore := stubPpRun(nil, func(script string) (string, string, error) {
		got = script
		return ppOK(t, ppStatePayload(nil)), "", nil
	})
	defer restore()

	in := PowerPlanInput{
		Plan:     "balanced",
		Settings: []PowerPlanSettingInput{{Subgroup: "SUB_SLEEP", Setting: "STANDBYIDLE", DCValue: ppInt(0)}},
	}
	if _, err := NewPowerPlanClient(newPpTestClient(t)).Apply(context.Background(), in); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !strings.Contains(got, "$Restore = $false") {
		t.Error("apply script must render $Restore = $false")
	}
}

func TestPowerPlanRestore_MissingPlanErrors(t *testing.T) {
	restore := stubPpRun(nil, func(_ string) (string, string, error) {
		return ppErr(t, "plan_not_found", "power plan 381b4222-f694-41f0-9685-ff5bb260df2e was not found on the target host"), "", nil
	})
	defer restore()

	snap := PowerPlanSnapshot{PlanGUID: PowerPlanBalancedGUID}
	if _, err := NewPowerPlanClient(newPpTestClient(t)).Restore(context.Background(), snap); !errors.Is(err, ErrPowerPlanNotFound) {
		t.Errorf("expected ErrPowerPlanNotFound, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// DeletePlan
// ---------------------------------------------------------------------------

func TestPowerPlanDeletePlan_ScriptShape(t *testing.T) {
	var got string
	restore := stubPpRun(nil, func(script string) (string, string, error) {
		got = script
		return ppOK(t, nil), "", nil
	})
	defer restore()

	guid := "A1B2C3D4-E5F6-47A8-9B0C-D1E2F3A4B5C6"
	if err := NewPowerPlanClient(newPpTestClient(t)).DeletePlan(context.Background(), guid); err != nil {
		t.Fatalf("DeletePlan: %v", err)
	}
	for _, want := range []string{
		"'a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6'",
		"/delete $PlanGuid",
		"$LASTEXITCODE",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("delete script missing %q", want)
		}
	}
}

func TestPowerPlanDeletePlan_MissingIsSuccess(t *testing.T) {
	// The script maps a "does not exist" /delete failure to Emit-OK
	// itself (idempotent): the client sees a plain OK envelope.
	restore := stubPpRun(nil, func(_ string) (string, string, error) {
		return ppOK(t, nil), "", nil
	})
	defer restore()

	if err := NewPowerPlanClient(newPpTestClient(t)).DeletePlan(context.Background(), PowerPlanBalancedGUID); err != nil {
		t.Errorf("missing plan must be success, got %v", err)
	}
}

func TestPowerPlanDeleteScript_PreChecksExistence(t *testing.T) {
	// Missing-plan idempotency must not depend on localised powercfg text:
	// the delete script pre-checks existence locale-free via Get-PowerPlans
	// (GUID-parsed WMI) and short-circuits before calling /delete.
	var gotScript string
	restore := stubPpRun(nil, func(script string) (string, string, error) {
		gotScript = script
		return ppOK(t, nil), "", nil
	})
	defer restore()

	if err := NewPowerPlanClient(newPpTestClient(t)).DeletePlan(context.Background(), PowerPlanBalancedGUID); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{"Get-PowerPlans", "Emit-OK $null; return"} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("delete script missing locale-free pre-check %q", want)
		}
	}
}

func TestPowerPlanDeletePlan_PlanNotFoundEnvelopeIsSuccess(t *testing.T) {
	// Any other "not found" phrasing surfaces as a typed plan_not_found
	// envelope (via Classify-PowerPlan); the Go caller treats it as
	// success so idempotency does not depend on English substrings.
	restore := stubPpRun(nil, func(_ string) (string, string, error) {
		return ppErr(t, "plan_not_found", "powercfg /delete failed (exit 1): the specified scheme could not be found"), "", nil
	})
	defer restore()

	if err := NewPowerPlanClient(newPpTestClient(t)).DeletePlan(context.Background(), PowerPlanBalancedGUID); err != nil {
		t.Errorf("plan_not_found envelope must be success, got %v", err)
	}
}

func TestPowerPlanSentinelAlias(t *testing.T) {
	// Deprecated alias stays compatible with the canonical sentinel.
	if ErrPowerPlanSettingFound != ErrPowerPlanSettingNotFound {
		t.Error("ErrPowerPlanSettingFound must alias ErrPowerPlanSettingNotFound")
	}
	if !errors.Is(NewPowerPlanError(PowerPlanErrorSettingNotFound, "x", nil, nil), ErrPowerPlanSettingNotFound) {
		t.Error("errors.Is with ErrPowerPlanSettingNotFound must match by kind")
	}
}

func TestPowerPlanDeletePlan_FailureSurfaces(t *testing.T) {
	restore := stubPpRun(nil, func(_ string) (string, string, error) {
		return ppErr(t, "unknown", "powercfg /delete failed (exit 1): some other failure"), "", nil
	})
	defer restore()

	// A script-side failure still surfaces to the caller.
	if err := NewPowerPlanClient(newPpTestClient(t)).DeletePlan(context.Background(), PowerPlanBalancedGUID); err == nil {
		t.Fatal("a script-side failure must still surface")
	}
}

func TestPowerPlanDeletePlan_RejectsNonGUID(t *testing.T) {
	calls := 0
	restore := stubPpRun(nil, func(_ string) (string, string, error) {
		calls++
		return ppOK(t, nil), "", nil
	})
	defer restore()

	if err := NewPowerPlanClient(newPpTestClient(t)).DeletePlan(context.Background(), "balanced"); !IsPowerPlanError(err, PowerPlanErrorPlanNotFound) {
		t.Errorf("non-GUID delete should yield plan_not_found, got %v", err)
	}
	if calls != 0 {
		t.Error("non-GUID delete must not reach the host")
	}
}

// ---------------------------------------------------------------------------
// ReadPlan (F03: targeted read on the managed plan)
// ---------------------------------------------------------------------------

func TestPowerPlanReadPlan_MapsPayload(t *testing.T) {
	var got string
	restore := stubPpRun(nil, func(script string) (string, string, error) {
		got = script
		return ppOK(t, ppStatePayload(map[string]any{
			"plan_guid": PowerPlanBalancedGUID,
			"plan_name": "Balanced",
			"settings": []any{
				map[string]any{
					"subgroup_guid": "238c9fa8-0aad-41ed-83f4-97be242c8f20",
					"setting_guid":  "29f6c1db-86da-48c5-9fdb-f2b67b1f44da",
					"ac_value":      0,
					"dc_value":      nil,
					"plan_guid":     PowerPlanBalancedGUID,
				},
			},
		})), "", nil
	})
	defer restore()

	st, err := NewPowerPlanClient(newPpTestClient(t)).ReadPlan(context.Background(),
		"balanced", []PowerPlanSettingKey{{Subgroup: "SUB_DISK", Setting: "DISKIDLE"}})
	if err != nil {
		t.Fatalf("ReadPlan: %v", err)
	}
	if st.PlanGUID != PowerPlanBalancedGUID {
		t.Errorf("PlanGUID = %q, want balanced", st.PlanGUID)
	}
	if len(st.Settings) != 1 {
		t.Fatalf("want 1 setting, got %d", len(st.Settings))
	}
	s := st.Settings[0]
	if s.PlanGUID != PowerPlanBalancedGUID {
		t.Errorf("setting PlanGUID = %q, want balanced", s.PlanGUID)
	}
	if s.ACValue == nil || *s.ACValue != 0 || s.DCValue != nil {
		t.Errorf("setting values = %+v, want AC=0 DC=nil", s)
	}
	// Targeted read pins the plan instead of deriving the active plan.
	for _, want := range []string{
		"$PlanGuid = '" + PowerPlanBalancedGUID + "'",
		"Where-Object { $_.guid -eq $PlanGuid.ToLowerInvariant() }",
		"@{ Sub = 'SUB_DISK'; Setting = 'DISKIDLE' }",
		"Read-PowerSettingValue $planGuid",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("read-plan script missing %q", want)
		}
	}
	if strings.Contains(got, "Where-Object { $_.is_active }") {
		t.Error("read-plan script must not derive the active plan")
	}
	if ppExitRe.MatchString(got) {
		t.Error("read-plan script must not contain an exit statement (shared session)")
	}
}

func TestPowerPlanReadPlan_MissingPlanIsNotFound(t *testing.T) {
	restore := stubPpRun(nil, func(_ string) (string, string, error) {
		return ppErr(t, "plan_not_found", "power plan 381b4222-f694-41f0-9685-ff5bb260df2e was not found on the target host"), "", nil
	})
	defer restore()

	_, err := NewPowerPlanClient(newPpTestClient(t)).ReadPlan(context.Background(),
		"balanced", []PowerPlanSettingKey{{Subgroup: "SUB_DISK", Setting: "DISKIDLE"}})
	if !errors.Is(err, ErrPowerPlanNotFound) {
		t.Errorf("expected ErrPowerPlanNotFound, got %v", err)
	}
}

func TestPowerPlanReadPlan_RejectsBadReference(t *testing.T) {
	calls := 0
	restore := stubPpRun(nil, func(_ string) (string, string, error) {
		calls++
		return ppOK(t, ppStatePayload(nil)), "", nil
	})
	defer restore()

	if _, err := NewPowerPlanClient(newPpTestClient(t)).ReadPlan(context.Background(),
		"bogus", nil); !IsPowerPlanError(err, PowerPlanErrorPlanNotFound) {
		t.Errorf("bogus plan should yield plan_not_found, got %v", err)
	}
	if calls != 0 {
		t.Error("client-side plan rejection must not reach the host")
	}
}

// ---------------------------------------------------------------------------
// #620: duplicated plan must not be orphaned when Apply fails after
// /duplicatescheme. These are script-text regression pins (they prove the
// rendered script shape/order, never live-host behaviour; the fake-runner
// envelope test below proves the Go plumbing) — live proof is C2/C3-lab.
// ---------------------------------------------------------------------------

// ppErrCtx marshals an Emit-Err envelope line carrying a script context,
// mirroring the host-shaped post-duplication error envelopes (#620).
func ppErrCtx(t *testing.T, kind, msg string, ctx map[string]string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"ok":      false,
		"kind":    kind,
		"message": msg,
		"context": ctx,
	})
	if err != nil {
		t.Fatalf("marshal err: %v", err)
	}
	return string(b) + "\n"
}

func TestPowerPlanApply_CreateIfMissing620_ScriptCleanupOrderAndContexts(t *testing.T) {
	var got string
	restore := stubPpRun(nil, func(script string) (string, string, error) {
		got = script
		return ppOK(t, ppStatePayload(map[string]any{
			"plan_guid":            "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6",
			"duplicated_plan_guid": "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6",
			"settings":             []any{},
		})), "", nil
	})
	defer restore()

	in := ppApplyInput()
	in.Plan = "ultimate_performance"
	in.CreateIfMissing = true
	if _, err := NewPowerPlanClient(newPpTestClient(t)).Apply(context.Background(), in); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !strings.Contains(got, "$CreateIfMissing = $true") {
		t.Error("create_if_missing must render $CreateIfMissing = $true")
	}
	idx := func(name string) int {
		i := strings.Index(got, name)
		if i < 0 {
			t.Fatalf("apply script missing %q", name)
		}
		return i
	}
	dup := idx("/duplicatescheme $TemplateGuid")
	// Settings resolution precedes duplication: a bad setting must fail
	// before any plan is allocated (#620 root cause).
	for _, marker := range []string{
		"$aliasTable = Get-PowerAliasTable $PowerCfg",
		"Resolve-PowerGuid $aliasTable ([string]$s.Sub) 'subgroup'",
		"$resolved += [ordered]@{ subgroup = $subGuid; setting = $setGuid; ac = $s.AC; dc = $s.DC }",
		"$previousActive = [string]$prevActiveList[0].guid",
		"Emit-Err 'setting_not_found' $_.Exception.Message @{ step = 'resolve'",
	} {
		if i := idx(marker); i > dup {
			t.Errorf("settings resolution marker %q at %d must precede /duplicatescheme at %d", marker, i, dup)
		}
	}
	// Missing plan without create_if_missing is preflighted BEFORE
	// settings resolution (error-kind precedence, F5): only when the plan
	// exists, or duplication is allowed, does resolution run. The same
	// body serves Restore (create_if_missing=false), so the preflight
	// covers it too. The $known snapshot used by the F3 recovery diff is
	// taken before the preflight, and the duplication guard sits after
	// resolution: preflight -> resolution -> duplication.
	const preflightLine = "if (-not $planExists -and -not $CreateIfMissing) { Emit-Err 'plan_not_found' ('power plan ' + $PlanGuid + ' was not found on the target host') @{ step = 'preflight'; plan = $PlanGuid }; return }"
	pre := idx(preflightLine)
	aliasIdx := idx("$aliasTable = Get-PowerAliasTable $PowerCfg")
	resolvedIdx := idx("$resolved += [ordered]@{ subgroup = $subGuid; setting = $setGuid; ac = $s.AC; dc = $s.DC }")
	dupGuardIdx := idx("if (-not $planExists) {")
	if knownIdx := idx("$known[[string]$p.guid] = $p"); knownIdx > pre {
		t.Errorf("$known snapshot (at %d) must precede the plan_not_found preflight (at %d)", knownIdx, pre)
	}
	if !(pre < aliasIdx && aliasIdx < resolvedIdx && resolvedIdx < dupGuardIdx && dupGuardIdx < dup) {
		t.Errorf("F5 ordering preflight (%d) -> resolution (%d/%d) -> duplication guard (%d) -> /duplicatescheme (%d) violated", pre, aliasIdx, resolvedIdx, dupGuardIdx, dup)
	}
	// Cleanup helper: defined once, guarded, restores the previous active
	// plan before deleting the duplicate (#620 C3 script shape). The
	// recovery helper diffs Get-PowerPlans against the $known snapshot
	// taken before /duplicatescheme, for failures of the duplicate step
	// itself that created a plan without reporting its GUID.
	for _, want := range []string{
		"$removeDuplicatedPlan = {",
		"if ([string]::IsNullOrEmpty($duplicated)) { return }",
		"if ($duplicatedActivated -and -not [string]::IsNullOrEmpty($previousActive)) {",
		"$null = & $PowerCfg /setactive $previousActive 2>&1 | Out-String",
		"$null = & $PowerCfg /delete $duplicated 2>&1 | Out-String",
		"$recoverDuplicatedPlan = {",
		"$now = @(Get-PowerPlans)",
		"if (-not $known.ContainsKey($g)) { $found = $g; break }",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("apply script missing cleanup %q", want)
		}
	}
	if idx("/setactive $previousActive") > idx("/delete $duplicated") {
		t.Error("cleanup must restore $previousActive before /delete $duplicated")
	}
	// The activated flag is set after duplication, before activation, so
	// cleanup knows whether it must restore the previous plan.
	if act := idx("$duplicatedActivated = $true"); act < dup || act > idx("/setactive $effective") {
		t.Errorf("$duplicatedActivated = $true (at %d) must sit between /duplicatescheme (%d) and /setactive $effective", act, dup)
	}
	// Every post-duplication failure path invokes the cleanup before its
	// Emit-Err: duplicate non-zero exit, duplicate regex mismatch,
	// duplicate catch, set AC, set DC, activate, verify-active,
	// verify-read (catch), verify-value, and the outer catch (10
	// invocations). At the duplicatescheme/set-AC/set-DC/activate sites
	// the failing exit code is captured into $exitCode BEFORE any
	// cleanup runs, so cleanup cannot clobber $LASTEXITCODE in the
	// formatted message (F6: exactly 4 captures, each message formats
	// $exitCode, never $LASTEXITCODE).
	if n := strings.Count(got, "& $removeDuplicatedPlan"); n != 10 {
		t.Errorf("want 10 & $removeDuplicatedPlan invocations on post-duplication paths, got %d", n)
	}
	if n := strings.Count(got, "$recovered = & $recoverDuplicatedPlan"); n != 3 {
		t.Errorf("want 3 $recoverDuplicatedPlan invocations on duplicate-failure paths, got %d", n)
	}
	if n := strings.Count(got, "$exitCode = $LASTEXITCODE"); n != 4 {
		t.Errorf("want 4 $exitCode = $LASTEXITCODE captures (duplicatescheme, set AC, set DC, activate), got %d", n)
	}
	if dupOutIdx := idx("$dupOut = & $PowerCfg /duplicatescheme $TemplateGuid 2>&1 | Out-String"); !(dupOutIdx < idx("$exitCode = $LASTEXITCODE") && idx("$exitCode = $LASTEXITCODE") < idx("if ($exitCode -ne 0) {")) {
		t.Errorf("duplicatescheme exit code (at %d) must be captured immediately after /duplicatescheme (at %d), before the exit check", idx("$exitCode = $LASTEXITCODE"), dupOutIdx)
	}
	for _, want := range []string{
		"if ($LASTEXITCODE -ne 0) { $exitCode = $LASTEXITCODE; & $removeDuplicatedPlan; Emit-Err 'invalid_value' ('powercfg /setacvalueindex failed (exit {0}): {1}' -f $exitCode, $w.Trim()) @{ step = 'set'; setting = $r.setting; duplicated_plan_guid = $duplicated }; return }",
		"if ($LASTEXITCODE -ne 0) { $exitCode = $LASTEXITCODE; & $removeDuplicatedPlan; Emit-Err 'invalid_value' ('powercfg /setdcvalueindex failed (exit {0}): {1}' -f $exitCode, $w.Trim()) @{ step = 'set'; setting = $r.setting; duplicated_plan_guid = $duplicated }; return }",
		"if ($LASTEXITCODE -ne 0) { $exitCode = $LASTEXITCODE; & $removeDuplicatedPlan; Emit-Err (Classify-PowerPlan $a) ('powercfg /setactive failed (exit {0}): {1}' -f $exitCode, $a.Trim()) @{ step = 'activate'; plan = $effective; duplicated_plan_guid = $duplicated }; return }",
		"& $removeDuplicatedPlan; Emit-Err 'unknown' ('power plan change did not take effect: active plan is not '",
		"catch { & $removeDuplicatedPlan; Emit-Err (Classify-PowerPlan $_) $_.Exception.Message @{ step = 'verify'",
		"Emit-Err 'unknown' ('power setting change did not take effect for ' + $r.setting) @{ step = 'verify'; setting = $r.setting; duplicated_plan_guid = $duplicated }",
		"try { & $removeDuplicatedPlan } catch { }",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("apply script missing cleanup-invocation path %q", want)
		}
	}
	// F3: on each duplicate-step failure (non-zero exit, GUID regex
	// mismatch, thrown error) the created plan is recovered via the
	// $known diff, assigned to $duplicated/$effective, cleaned up, and
	// only then reported with duplicated_plan_guid = $duplicated in the
	// step='duplicate' context. Per path the order must be:
	// recover invocation -> assignment -> cleanup -> Emit-Err.
	if n := strings.Count(got, "{ $duplicated = $recovered; $effective = $recovered }"); n != 3 {
		t.Errorf("want 3 recovered-GUID assignments on duplicate-failure paths, got %d", n)
	}
	nthIndex := func(sub string, n int) int {
		i := -1
		for k := 0; k < n; k++ {
			j := strings.Index(got[i+1:], sub)
			if j < 0 {
				return -1
			}
			i += 1 + j
		}
		return i
	}
	for pathN, emit := range map[int]string{
		1: "Emit-Err 'plan_not_found' ('powercfg /duplicatescheme failed (exit {0}): {1}' -f $exitCode, $dupOut.Trim()) @{ step = 'duplicate'; plan = $PlanGuid; duplicated_plan_guid = $duplicated }",
		2: "Emit-Err 'unknown' ('powercfg /duplicatescheme did not report a new plan GUID: ' + $dupOut.Trim()) @{ step = 'duplicate'; plan = $PlanGuid; duplicated_plan_guid = $duplicated }",
		3: "Emit-Err (Classify-PowerPlan $_) $_.Exception.Message @{ step = 'duplicate'; plan = $PlanGuid; duplicated_plan_guid = $duplicated }",
	} {
		rec, assign, cleanup, emitIdx := nthIndex("$recovered = & $recoverDuplicatedPlan", pathN),
			nthIndex("{ $duplicated = $recovered; $effective = $recovered }", pathN),
			nthIndex("& $removeDuplicatedPlan", pathN), // the 3 duplicate paths are the first 3 cleanup invocations
			idx(emit)
		if !(rec >= 0 && rec < assign && assign < cleanup && cleanup < emitIdx) {
			t.Errorf("duplicate-failure path %d: want recover (%d) < assign (%d) < cleanup (%d) < Emit-Err (%d)", pathN, rec, assign, cleanup, emitIdx)
		}
	}
	// Error contexts carry duplicated_plan_guid = $duplicated on every
	// post-duplication Emit-Err (10) plus the success Emit-OK (1) = 11.
	if n := strings.Count(got, "duplicated_plan_guid = $duplicated"); n != 11 {
		t.Errorf("want 11 duplicated_plan_guid = $duplicated (10 Emit-Err + 1 Emit-OK), got %d", n)
	}
	for _, tc := range []struct {
		want  string
		count int
	}{
		{"step = 'duplicate'; plan = $PlanGuid; duplicated_plan_guid = $duplicated", 3},
		{"step = 'set'; setting = $r.setting; duplicated_plan_guid = $duplicated", 2},
		{"step = 'activate'; plan = $effective; duplicated_plan_guid = $duplicated", 1},
		{"step = 'verify'; plan = $effective; duplicated_plan_guid = $duplicated", 1},
		{"step = 'verify'; setting = $r.setting; duplicated_plan_guid = $duplicated", 2},
		{"step = 'apply'; duplicated_plan_guid = $duplicated", 1},
		{"duplicated_plan_guid = $duplicated; settings = $vals", 1},
	} {
		if n := strings.Count(got, tc.want); n != tc.count {
			t.Errorf("want %d occurrence(s) of %q, got %d", tc.count, tc.want, n)
		}
	}
	if ppExitRe.MatchString(got) {
		t.Error("apply script must not contain an exit statement (shared session)")
	}
}

// TestPowerPlanApply_CreateIfMissing620_ErrorContextSurfacesDuplicatedGUID is
// the behavioural half of the #620 backstop at the winclient layer: a
// host-shaped Emit-Err envelope whose context carries duplicated_plan_guid
// must surface verbatim on the typed PowerPlanError, so the provider helper
// can persist it. (Live-host cleanup itself remains lab proof, C2/C3.)
func TestPowerPlanApply_CreateIfMissing620_ErrorContextSurfacesDuplicatedGUID(t *testing.T) {
	const dupGUIDUpper = "A1B2C3D4-E5F6-47A8-9B0C-D1E2F3A4B5C6"
	restore := stubPpRun(nil, func(_ string) (string, string, error) {
		return ppErrCtx(t, "invalid_value", "powercfg /setacvalueindex failed (exit 87): Invalid Parameters", map[string]string{
			"step":                 "set",
			"setting":              "29f6c1db-86da-48c5-9fdb-f2b67b1f44da",
			"duplicated_plan_guid": dupGUIDUpper,
		}), "", nil
	})
	defer restore()

	in := ppApplyInput()
	in.Plan = "ultimate_performance"
	in.CreateIfMissing = true
	_, err := NewPowerPlanClient(newPpTestClient(t)).Apply(context.Background(), in)
	if !errors.Is(err, ErrPowerPlanInvalidValue) {
		t.Fatalf("expected ErrPowerPlanInvalidValue, got %v", err)
	}
	var pe *PowerPlanError
	if !errors.As(err, &pe) || pe == nil {
		t.Fatalf("expected a *PowerPlanError, got %T (%v)", err, err)
	}
	if got := pe.Context["duplicated_plan_guid"]; got != dupGUIDUpper {
		t.Errorf("duplicated_plan_guid context = %q, want the host value %q preserved verbatim", got, dupGUIDUpper)
	}
	if got := pe.Context["step"]; got != "set" {
		t.Errorf("step context = %q, want set", got)
	}
}

// TestPowerPlanApply_CreateIfMissing620_SuccessDuplicatedGUIDNormalised
// covers the success-path gap next to
// TestPowerPlanApply_CreateIfMissingDuplicates (which pins the lower-case
// mapping): a host reporting upper-case GUIDs must still yield canonical
// lower-case GUIDs, and the Emit-OK payload keeps carrying
// duplicated_plan_guid = $duplicated (#620 C4 script shape).
func TestPowerPlanApply_CreateIfMissing620_SuccessDuplicatedGUIDNormalised(t *testing.T) {
	var got string
	restore := stubPpRun(nil, func(script string) (string, string, error) {
		got = script
		return ppOK(t, ppStatePayload(map[string]any{
			"plan_guid":            "A1B2C3D4-E5F6-47A8-9B0C-D1E2F3A4B5C6",
			"duplicated_plan_guid": "A1B2C3D4-E5F6-47A8-9B0C-D1E2F3A4B5C6",
			"settings":             []any{},
		})), "", nil
	})
	defer restore()

	in := ppApplyInput()
	in.Plan = "ultimate_performance"
	in.CreateIfMissing = true
	st, err := NewPowerPlanClient(newPpTestClient(t)).Apply(context.Background(), in)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	const want = "a1b2c3d4-e5f6-47a8-9b0c-d1e2f3a4b5c6"
	if st.DuplicatedPlanGUID != want {
		t.Errorf("DuplicatedPlanGUID = %q, want canonical lower-case %q", st.DuplicatedPlanGUID, want)
	}
	if st.PlanGUID != want {
		t.Errorf("PlanGUID = %q, want canonical lower-case %q", st.PlanGUID, want)
	}
	if !strings.Contains(got, "duplicated_plan_guid = $duplicated; settings = $vals") {
		t.Error("success Emit-OK must keep carrying duplicated_plan_guid = $duplicated")
	}
}
