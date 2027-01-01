// Package winclient — unit tests for IISAppPoolClient (issue #283 B).
//
// These tests stub the package-level runIISPowerShell seam (one-shot 5.1, shared
// with service.go / local_user.go) so no real SSH connection is needed.
//
// Coverage targets:
//   - IISAppPoolError: Error(), Unwrap(), Is(), sentinels
//   - mapIISAppPoolKind: all known kinds + 0x8007052e fallback + unknown
//   - buildIISAppPoolSetStatements: only-configured-attrs emission, psQuote,
//     password variable reference (never plaintext), schedule clear+add,
//     cpu x1000
//   - Scripts: Ensure-IIS gate, literal Where-Object lookups, no password in
//     script text (password on stdin), partial-failure cleanup on create,
//     in_use refusal on delete, already_exists import hint
//   - Retry: file-has-changed-on-disk and transient NullReference (F08)
//     retried 3x then config_locked; other errors not retried
//   - #615: global IIS write lock — behavioural concurrency tests against a
//     fake transport (same-host app-pool/site writes never overlap inside
//     the transport, different hosts overlap, cancelled lock-wait returns
//     typed config_locked, reads complete while a write holds the lock, the
//     lock is held across flake retries on the stdin variant, and the
//     public Update path takes the lock)
//   - F01/F02 (#615 acceptance): lock-wait budgeting (waiter exec budget is
//     not consumed by queue time, cancelled-vs-deadline waiter distinction)
//     and the idle-watchdog ctx wiring of the IIS envelope runners (the
//     transport-level watchdog behaviour itself is in transport_test.go)
//   - parseIISAppPoolState: null, happy path, bad JSON, schedule quirks
//   - CRUD happy paths + validation short-circuit
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// iisNewClient returns an *IISAppPoolClient for tests.
func iisNewClient(t *testing.T) *IISAppPoolClient {
	t.Helper()
	c, err := New(Config{Host: "winiis01", Username: "u", Password: "p", Timeout: 30 * time.Second, InsecureIgnoreHostKey: BoolPtr(true)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return NewIISAppPoolClient(c)
}

// iisOK returns a JSON ok-envelope whose data field is the supplied value.
func iisOK(t *testing.T, data any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		t.Fatalf("iisOK marshal: %v", err)
	}
	return string(b) + "\n"
}

// iisErr returns a JSON error-envelope for the given kind/message.
func iisErr(t *testing.T, kind, msg string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"ok": false, "kind": kind, "message": msg, "context": map[string]string{},
	})
	if err != nil {
		t.Fatalf("iisErr marshal: %v", err)
	}
	return string(b) + "\n"
}

// testIISAppPoolState is a minimal valid app-pool JSON payload.
func testIISAppPoolState() map[string]any {
	return map[string]any{
		"name": "api", "managed_runtime_version": "v4.0", "managed_pipeline_mode": "Integrated",
		"enable_32bit_app_on_win64": false, "start_mode": "OnDemand", "auto_start": true,
		"queue_length": 1000, "identity_type": "ApplicationPoolIdentity", "identity_username": "",
		"load_user_profile": true, "idle_timeout_minutes": 20, "idle_timeout_action": "Terminate",
		"max_processes": 1, "recycling_periodic_restart_minutes": 1740,
		"recycling_schedule": []any{}, "recycling_private_memory_kb": 0,
		"rapid_fail_protection": true, "cpu_limit_percent": 0, "cpu_action": "NoAction",
		"state": "Started",
	}
}

// iisStubSequence stubs runIISPowerShell with a fixed ordered list of responses.
func iisStubSequence(responses []frResponse) func() {
	i := 0
	return stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		r := responses[i]
		if i < len(responses)-1 {
			i++
		}
		return r.stdout, r.stderr, r.err
	})
}

// ---------------------------------------------------------------------------
// IISAppPoolError
// ---------------------------------------------------------------------------

func TestIISAppPoolError_ErrorWithCause(t *testing.T) {
	cause := errors.New("boom")
	e := NewIISAppPoolError(IISAppPoolErrorAccessDenied, "denied", cause, map[string]string{"host": "win01"})
	msg := e.Error()
	if !strings.Contains(msg, "access_denied") || !strings.Contains(msg, "denied") || !strings.Contains(msg, "boom") {
		t.Errorf("missing kind/message/cause: %q", msg)
	}
	e2 := NewIISAppPoolError(IISAppPoolErrorNotFound, "gone", nil, nil)
	if strings.Contains(e2.Error(), "<nil>") {
		t.Errorf("no-cause Error leaks <nil>: %q", e2.Error())
	}
}

func TestIISAppPoolError_Is(t *testing.T) {
	e := NewIISAppPoolError(IISAppPoolErrorInUse, "x", nil, nil)
	if !errors.Is(e, ErrIISAppPoolInUse) {
		t.Error("errors.Is(ErrIISAppPoolInUse) should match by kind")
	}
	if errors.Is(e, ErrIISAppPoolNotFound) {
		t.Error("errors.Is across kinds should not match")
	}
	if !IsIISAppPoolError(e, IISAppPoolErrorInUse) {
		t.Error("IsIISAppPoolError should match")
	}
	if IsIISAppPoolError(errors.New("plain"), IISAppPoolErrorInUse) {
		t.Error("IsIISAppPoolError on plain error must be false")
	}
	if e.Is(errors.New("plain")) {
		t.Error("Is against non-IISAppPoolError should be false")
	}
}

func TestMapIISAppPoolKind(t *testing.T) {
	cases := map[string]IISAppPoolErrorKind{
		"not_found":         IISAppPoolErrorNotFound,
		"already_exists":    IISAppPoolErrorAlreadyExists,
		"in_use":            IISAppPoolErrorInUse,
		"iis_not_installed": IISAppPoolErrorIISNotInstalled,
		"invalid_identity":  IISAppPoolErrorInvalidIdentity,
		"access_denied":     IISAppPoolErrorAccessDenied,
		"config_locked":     IISAppPoolErrorConfigLocked,
		"":                  IISAppPoolErrorUnknown,
		"weird_kind":        IISAppPoolErrorUnknown,
	}
	for in, want := range cases {
		if got := mapIISAppPoolKind(in, "some message"); got != want {
			t.Errorf("mapIISAppPoolKind(%q) = %q, want %q", in, got, want)
		}
	}
	// Logon failure maps to invalid_identity even when the script-side
	// classifier missed it — without echoing the password.
	if got := mapIISAppPoolKind("unknown", "The user name or password is incorrect. (Exception from HRESULT: 0x8007052E)"); got != IISAppPoolErrorInvalidIdentity {
		t.Errorf("0x8007052e fallback = %q, want invalid_identity", got)
	}
}

// ---------------------------------------------------------------------------
// Set-statement builder: only configured attributes are emitted
// ---------------------------------------------------------------------------

func TestBuildIISAppPoolSetStatements_OnlyConfigured(t *testing.T) {
	script := buildIISAppPoolSetStatements(IISAppPoolSettings{}, false)
	if strings.Contains(script, "Set-ItemProperty") {
		t.Errorf("empty settings must emit no writes, got:\n%s", script)
	}

	v := "v4.0"
	size := int64(8192)
	script = buildIISAppPoolSetStatements(IISAppPoolSettings{
		ManagedRuntimeVersion:    &v,
		RecyclingPrivateMemoryKB: &size,
	}, false)
	for _, want := range []string{
		"managedRuntimeVersion", "'v4.0'",
		"recycling.periodicRestart.privateMemory", "8192",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script missing %q, got:\n%s", want, script)
		}
	}
	for _, absent := range []string{
		"managedPipelineMode", "processModel.identityType", "cpu.limit",
		"recycling.periodicRestart.schedule", "processModel.password",
	} {
		if strings.Contains(script, absent) {
			t.Errorf("script must not emit unconfigured attribute %q, got:\n%s", absent, script)
		}
	}
}

func TestBuildIISAppPoolSetStatements_PasswordNeverPlaintext(t *testing.T) {
	id := "SpecificUser"
	user := `CONTOSO\svc-web`
	script := buildIISAppPoolSetStatements(IISAppPoolSettings{
		IdentityType: &id, IdentityUsername: &user,
	}, true)
	if !strings.Contains(script, "$AppPoolPassword") {
		t.Errorf("password write must reference the stdin variable, got:\n%s", script)
	}
	if strings.Contains(script, "P@ss") {
		t.Errorf("password plaintext must never appear in script text, got:\n%s", script)
	}
	if !strings.Contains(script, psQuote(user)) {
		t.Errorf("username must appear psQuote'd, got:\n%s", script)
	}
	// Without a password the credential line is omitted entirely.
	script = buildIISAppPoolSetStatements(IISAppPoolSettings{IdentityType: &id}, false)
	if strings.Contains(script, "processModel.password") {
		t.Errorf("no password supplied: credential line must be omitted, got:\n%s", script)
	}
}

func TestBuildIISAppPoolSetStatements_ScheduleAndCPU(t *testing.T) {
	script := buildIISAppPoolSetStatements(IISAppPoolSettings{
		RecyclingSchedule: []string{"03:00:00"}, RecyclingScheduleSet: true,
	}, false)
	for _, want := range []string{
		"Clear-ItemProperty", "recycling.periodicRestart.schedule",
		"Add-WebConfigurationProperty", "'03:00:00'",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("schedule write missing %q, got:\n%s", want, script)
		}
	}
	// Configured-but-empty schedule clears the collection authoritatively.
	script = buildIISAppPoolSetStatements(IISAppPoolSettings{
		RecyclingSchedule: []string{}, RecyclingScheduleSet: true,
	}, false)
	if !strings.Contains(script, "Clear-ItemProperty") {
		t.Errorf("empty-but-set schedule must clear the collection, got:\n%s", script)
	}
	if strings.Contains(script, "Add-WebConfigurationProperty") {
		t.Errorf("empty schedule must add no entries, got:\n%s", script)
	}

	cpu := int64(50)
	script = buildIISAppPoolSetStatements(IISAppPoolSettings{CPULimitPercent: &cpu}, false)
	if !strings.Contains(script, "cpu.limit") || !strings.Contains(script, "50000") {
		t.Errorf("cpu_limit_percent must convert x1000, got:\n%s", script)
	}

	idle := int64(20)
	script = buildIISAppPoolSetStatements(IISAppPoolSettings{IdleTimeoutMinutes: &idle}, false)
	if !strings.Contains(script, "New-TimeSpan -Minutes 20") {
		t.Errorf("idle timeout must write a TimeSpan, got:\n%s", script)
	}
	// Assign-then-use: an inline "-Value (New-TimeSpan ...)" throws
	// InvalidCastException on some hosts (aggressive CLI campaign,
	// 2026-11-17); the TimeSpan must flow through a variable.
	if strings.Contains(script, "-Value (New-TimeSpan") {
		t.Errorf("TimeSpan must not be passed inline as -Value, got:\n%s", script)
	}
	if !strings.Contains(script, "-Value $idleTimeoutValue") {
		t.Errorf("idle timeout must flow through $idleTimeoutValue, got:\n%s", script)
	}
	restart := int64(30)
	script = buildIISAppPoolSetStatements(IISAppPoolSettings{RecyclingPeriodicRestartMinutes: &restart}, false)
	if strings.Contains(script, "-Value (New-TimeSpan") {
		t.Errorf("restart time must not be passed inline as -Value, got:\n%s", script)
	}
	if !strings.Contains(script, "-Value $restartTimeValue") {
		t.Errorf("restart time must flow through $restartTimeValue, got:\n%s", script)
	}
}

func TestBuildIISAppPoolSetStatements_UserValueQuoting(t *testing.T) {
	evil := "x'; Write-Host pwned; '"
	script := buildIISAppPoolSetStatements(IISAppPoolSettings{ManagedPipelineMode: &evil}, false)
	if strings.Contains(script, evil) {
		t.Errorf("user value must be quoted, got:\n%s", script)
	}
	if !strings.Contains(script, psQuote(evil)) {
		t.Errorf("user value must appear psQuote'd, got:\n%s", script)
	}
}

// ---------------------------------------------------------------------------
// Script content: gate, literal lookups, cleanup, import hint
// ---------------------------------------------------------------------------

func TestIISAppPoolScripts_ShipPreludeAndGate(t *testing.T) {
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisOK(t, testIISAppPoolState()), "", nil
	})
	defer restore()

	c := iisNewClient(t)
	if _, err := c.Read(context.Background(), "api"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"$ErrorActionPreference = 'Stop'",
		"function Ensure-IIS",
		"if (-not (Ensure-IIS)) { return }",
		"function Classify-IIS",
		"function Get-AppPoolData",
		"function Classify-AppPool",
		"Where-Object { $_.Name -eq $Name }",
		"$Name = 'api'",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("read script missing %q", want)
		}
	}
}

func TestIISAppPoolReadFragment_UsesWebConfigurationForRestart(t *testing.T) {
	// F05/F06/F07: Get-ItemProperty on IIS: returns $null for
	// periodicRestart.time (even at 60 min or the 29 h default) and for
	// privateMemory, collapsing every non-zero value to 0 via [int64]$null.
	// The read path must go through Get-WebConfiguration instead.
	for _, want := range []string{
		"Get-WebConfiguration",
		"recycling/periodicRestart",
		"$restartMinutes",
		"$restartPrivateMemory",
		"TotalMinutes",
	} {
		if !strings.Contains(iisAppPoolReadFragment, want) {
			t.Errorf("read fragment missing %q", want)
		}
	}
	for _, stale := range []string{
		"$p.'recycling.periodicRestart.time'",
		"$p.'recycling.periodicRestart.privateMemory'",
	} {
		if strings.Contains(iisAppPoolReadFragment, stale) {
			t.Errorf("read fragment must not use PSDrive path %q (returns $null)", stale)
		}
	}
}

func TestIISAppPoolCreate_ScriptContent(t *testing.T) {
	var gotScript, gotStdin string
	restoreInput := stubIISRun(func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		gotScript = script
		gotStdin = stdin
		return iisOK(t, testIISAppPoolState()), "", nil
	})
	defer restoreInput()

	c := iisNewClient(t)
	id := "SpecificUser"
	user := `CONTOSO\svc-web`
	if _, err := c.Create(context.Background(), IISAppPoolInput{
		Name:     "svc",
		Settings: IISAppPoolSettings{IdentityType: &id, IdentityUsername: &user},
		Password: "s3cret!",
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"New-WebAppPool", "already_exists", "terraform import",
		"$nowFound", "$createErr", // concurrent-create re-check: existing pool is already_exists, never unknown
		"Remove-WebAppPool", // best-effort cleanup on partial failure
		"[Console]::In.ReadLine()",
		psQuote(user),
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("create script missing %q", want)
		}
	}
	if strings.Contains(gotScript, "s3cret!") {
		t.Error("password plaintext must never appear in script text")
	}
	if gotStdin != "s3cret!\n" {
		t.Errorf("password must travel on stdin, got %q", gotStdin)
	}
}

func TestIISAppPoolUpdate_NoPasswordStdin(t *testing.T) {
	var gotScript, gotStdin string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		gotScript, gotStdin = script, stdin
		return iisOK(t, testIISAppPoolState()), "", nil
	})
	defer restore()

	c := iisNewClient(t)
	mode := "Classic"
	if _, err := c.Update(context.Background(), IISAppPoolInput{
		Name: "api", Settings: IISAppPoolSettings{ManagedPipelineMode: &mode},
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotStdin != "" {
		t.Errorf("update without a password must not use the stdin transport, got stdin %q", gotStdin)
	}
	if strings.Contains(gotScript, "ReadLine") || strings.Contains(gotScript, "processModel.password") {
		t.Errorf("update without a password must not touch the credential, got:\n%s", gotScript)
	}
	if !strings.Contains(gotScript, "'Classic'") {
		t.Errorf("update must set the configured attribute, got:\n%s", gotScript)
	}
}

func TestIISAppPoolDelete_RefusesInUse(t *testing.T) {
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisOK(t, map[string]any{"deleted": true}), "", nil
	})
	defer restore()

	c := iisNewClient(t)
	if err := c.Delete(context.Background(), "api"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"Get-Website", "Get-WebApplication", "'in_use'",
		"Where-Object { $_.applicationPool -eq $Name }",
		"Remove-WebAppPool",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("delete script missing %q", want)
		}
	}
}

// #555: a backtick in a pool name is legal but is the PowerShell wildcard
// escape character. Selection (-Name lookups, Start/Stop, cleanup) must
// receive the doubled spelling so it cannot collapse "a`b" onto "ab";
// creation (New-WebAppPool) is a literal assignment and must receive the
// raw single-backtick name.
func TestBuildIISAppPoolStateStatement_BacktickEscaped(t *testing.T) {
	escaped := psQuote(psEscapeWildcard("a`b"))
	if escaped != "'a``b'" {
		t.Fatalf("escaped backtick name = %q, want %q", escaped, "'a``b'")
	}
	started := "Started"
	if got := buildIISAppPoolStateStatement(&started, escaped); !strings.Contains(got, "Start-WebAppPool -Name 'a``b'") {
		t.Errorf("started statement must use the escaped name, got:\n%s", got)
	}
	stopped := "Stopped"
	if got := buildIISAppPoolStateStatement(&stopped, escaped); !strings.Contains(got, "Stop-WebAppPool -Name 'a``b'") {
		t.Errorf("stopped statement must use the escaped name, got:\n%s", got)
	}
}

func TestIISAppPoolCreate_BacktickNameRawCreation(t *testing.T) {
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisOK(t, testIISAppPoolState()), "", nil
	})
	defer restore()

	c := iisNewClient(t)
	if _, err := c.Create(context.Background(), IISAppPoolInput{Name: "a`b"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"$Name = 'a`b'",                  // literal pre-check variable
		"New-WebAppPool -Name 'a`b'",     // creation is literal: single backtick
		"Remove-WebAppPool -Name 'a``b'", // cleanup is selection: doubled backtick
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("create script missing %q", want)
		}
	}
	if strings.Contains(gotScript, "New-WebAppPool -Name 'a``b'") {
		t.Error("creation must not receive the wildcard-escaped (doubled) name")
	}
}

func TestIISAppPoolDelete_BacktickNameEscapedSelection(t *testing.T) {
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisOK(t, map[string]any{"deleted": true}), "", nil
	})
	defer restore()

	c := iisNewClient(t)
	if err := c.Delete(context.Background(), "a`b"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"$Name = 'a`b'",                  // literal pre-check
		"Remove-WebAppPool -Name 'a``b'", // removal selects the exact pool
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("delete script missing %q", want)
		}
	}
	if strings.Contains(gotScript, "Remove-WebAppPool -Name 'a`b'") {
		t.Error("delete must not pass the raw single-backtick name to Remove-WebAppPool")
	}
}

func TestIISAppPoolUpdate_BacktickStateEscaped(t *testing.T) {
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisOK(t, testIISAppPoolState()), "", nil
	})
	defer restore()

	c := iisNewClient(t)
	started := "Started"
	if _, err := c.Update(context.Background(), IISAppPoolInput{
		Name: "a`b", Settings: IISAppPoolSettings{State: &started},
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(gotScript, "Start-WebAppPool -Name 'a``b'") {
		t.Errorf("update (Started) must start the exact backtick pool, got:\n%s", gotScript)
	}
	stopped := "Stopped"
	if _, err := c.Update(context.Background(), IISAppPoolInput{
		Name: "a`b", Settings: IISAppPoolSettings{State: &stopped},
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(gotScript, "Stop-WebAppPool -Name 'a``b'") {
		t.Errorf("update (Stopped) must stop the exact backtick pool, got:\n%s", gotScript)
	}
}

func TestIISAppPoolRead_MissingIsNil(t *testing.T) {
	restore := iisStubSequence([]frResponse{{stdout: iisOK(t, nil), stderr: "", err: nil}})
	defer restore()

	c := iisNewClient(t)
	st, err := c.Read(context.Background(), "gone")
	if err != nil || st != nil {
		t.Errorf("missing pool should be (nil, nil), got (%+v, %v)", st, err)
	}
}

func TestIISAppPoolValidation_ShortCircuits(t *testing.T) {
	called := false
	restoreInput := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		called = true
		return "", "", nil
	})
	defer restoreInput()

	c := iisNewClient(t)
	if _, err := c.Read(context.Background(), "a/b"); err == nil {
		t.Error("invalid name must fail")
	}
	if _, err := c.Create(context.Background(), IISAppPoolInput{Name: ""}); err == nil {
		t.Error("empty name must fail")
	}
	if _, err := c.Update(context.Background(), IISAppPoolInput{Name: " trailing "}); err == nil {
		t.Error("padded name must fail")
	}
	if err := c.Delete(context.Background(), "a*b"); err == nil {
		t.Error("wildcard name must fail")
	}
	if called {
		t.Error("invalid pool names must not reach the host")
	}
}

// ---------------------------------------------------------------------------
// Retry: only the file-has-changed-on-disk flake retries
// ---------------------------------------------------------------------------

func TestIISAppPoolWrite_RetriesFlakeThenConfigLocked(t *testing.T) {
	oldBackoff := iisRetryBackoff
	iisRetryBackoff = func(int) time.Duration { return 0 }
	defer func() { iisRetryBackoff = oldBackoff }()

	calls := 0
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		calls++
		return iisErr(t, "unknown", "Cannot commit configuration changes because the file has changed on disk."), "", nil
	})
	defer restore()

	c := iisNewClient(t)
	mode := "Classic"
	_, err := c.Update(context.Background(), IISAppPoolInput{
		Name: "api", Settings: IISAppPoolSettings{ManagedPipelineMode: &mode},
	})
	if !IsIISAppPoolError(err, IISAppPoolErrorConfigLocked) {
		t.Errorf("persistent flake must surface as config_locked, got %v", err)
	}
	if calls != 3 {
		t.Errorf("flake must be retried up to 3 attempts, got %d calls", calls)
	}
}

func TestIISAppPoolWrite_FlakeRecovers(t *testing.T) {
	oldBackoff := iisRetryBackoff
	iisRetryBackoff = func(int) time.Duration { return 0 }
	defer func() { iisRetryBackoff = oldBackoff }()

	calls := 0
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		calls++
		if calls == 1 {
			return iisErr(t, "unknown", "Cannot commit configuration changes because the file has changed on disk."), "", nil
		}
		return iisOK(t, testIISAppPoolState()), "", nil
	})
	defer restore()

	c := iisNewClient(t)
	mode := "Classic"
	st, err := c.Update(context.Background(), IISAppPoolInput{
		Name: "api", Settings: IISAppPoolSettings{ManagedPipelineMode: &mode},
	})
	if err != nil || st == nil {
		t.Fatalf("recovered write should succeed, got (%+v, %v)", st, err)
	}
	if calls != 2 {
		t.Errorf("expected 2 calls (flake + success), got %d", calls)
	}
}

func TestIISAppPoolCreate_FlakeThenAlreadyExistsIsConfigLocked(t *testing.T) {
	oldBackoff := iisRetryBackoff
	iisRetryBackoff = func(int) time.Duration { return 0 }
	defer func() { iisRetryBackoff = oldBackoff }()

	flakeMsg := "Cannot commit configuration changes because the file has changed on disk."
	restore := iisStubSequence([]frResponse{
		{stdout: iisErr(t, "unknown", flakeMsg), stderr: "", err: nil},
		{stdout: iisErr(t, "already_exists", "IIS application pool 'api' already exists on this host."), stderr: "", err: nil},
	})
	defer restore()

	c := iisNewClient(t)
	mode := "Classic"
	_, err := c.Create(context.Background(), IISAppPoolInput{
		Name: "api", Settings: IISAppPoolSettings{ManagedPipelineMode: &mode},
	})
	if !IsIISAppPoolError(err, IISAppPoolErrorConfigLocked) {
		t.Fatalf("flake-then-already_exists on create must surface as config_locked, got %v", err)
	}
	if !strings.Contains(err.Error(), flakeMsg) {
		t.Errorf("config_locked error must keep the original flake message, got %v", err)
	}

	// Control: already_exists with no prior flake stays already_exists.
	restoreControl := iisStubSequence([]frResponse{
		{stdout: iisErr(t, "already_exists", "IIS application pool 'api' already exists on this host."), stderr: "", err: nil},
	})
	defer restoreControl()
	if _, err := c.Create(context.Background(), IISAppPoolInput{
		Name: "api", Settings: IISAppPoolSettings{ManagedPipelineMode: &mode},
	}); !IsIISAppPoolError(err, IISAppPoolErrorAlreadyExists) {
		t.Errorf("already_exists without a prior flake must stay already_exists, got %v", err)
	}
}

func TestIISAppPoolWrite_OtherErrorsNotRetried(t *testing.T) {
	calls := 0
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		calls++
		return iisErr(t, "access_denied", "Access is denied"), "", nil
	})
	defer restore()

	c := iisNewClient(t)
	if err := c.Delete(context.Background(), "api"); !IsIISAppPoolError(err, IISAppPoolErrorAccessDenied) {
		t.Errorf("expected access_denied, got %v", err)
	}
	if calls != 1 {
		t.Errorf("non-flake failures must not retry, got %d calls", calls)
	}
}

// ---------------------------------------------------------------------------
// Retry: transient WebAdministration NullReference (F08 concurrent-writer
// race on applicationHost.config) retries like file-has-changed-on-disk
// ---------------------------------------------------------------------------

func TestIISAppPoolWrite_RetriesNullReferenceThenConfigLocked(t *testing.T) {
	oldBackoff := iisRetryBackoff
	iisRetryBackoff = func(int) time.Duration { return 0 }
	defer func() { iisRetryBackoff = oldBackoff }()

	calls := 0
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		calls++
		return iisErr(t, "unknown", "Object reference not set to an instance of an object."), "", nil
	})
	defer restore()

	c := iisNewClient(t)
	mode := "Classic"
	_, err := c.Update(context.Background(), IISAppPoolInput{
		Name: "api", Settings: IISAppPoolSettings{ManagedPipelineMode: &mode},
	})
	if !IsIISAppPoolError(err, IISAppPoolErrorConfigLocked) {
		t.Errorf("persistent NullReference must surface as config_locked, got %v", err)
	}
	if calls != 3 {
		t.Errorf("NullReference must be retried up to 3 attempts, got %d calls", calls)
	}
}

func TestIISAppPoolWrite_NullReferenceRecovers(t *testing.T) {
	oldBackoff := iisRetryBackoff
	iisRetryBackoff = func(int) time.Duration { return 0 }
	defer func() { iisRetryBackoff = oldBackoff }()

	calls := 0
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		calls++
		if calls == 1 {
			return iisErr(t, "unknown", "Object reference not set to an instance of an object."), "", nil
		}
		return iisOK(t, testIISAppPoolState()), "", nil
	})
	defer restore()

	c := iisNewClient(t)
	mode := "Classic"
	st, err := c.Update(context.Background(), IISAppPoolInput{
		Name: "api", Settings: IISAppPoolSettings{ManagedPipelineMode: &mode},
	})
	if err != nil || st == nil {
		t.Fatalf("recovered write should succeed, got (%+v, %v)", st, err)
	}
	if calls != 2 {
		t.Errorf("expected 2 calls (NullReference + success), got %d", calls)
	}
}

func TestIISAppPoolCreate_NullReferenceThenAlreadyExistsIsConfigLocked(t *testing.T) {
	oldBackoff := iisRetryBackoff
	iisRetryBackoff = func(int) time.Duration { return 0 }
	defer func() { iisRetryBackoff = oldBackoff }()

	flakeMsg := "Object reference not set to an instance of an object."
	restore := iisStubSequence([]frResponse{
		{stdout: iisErr(t, "unknown", flakeMsg), stderr: "", err: nil},
		{stdout: iisErr(t, "already_exists", "IIS application pool 'api' already exists on this host."), stderr: "", err: nil},
	})
	defer restore()

	c := iisNewClient(t)
	mode := "Classic"
	_, err := c.Create(context.Background(), IISAppPoolInput{
		Name: "api", Settings: IISAppPoolSettings{ManagedPipelineMode: &mode},
	})
	if !IsIISAppPoolError(err, IISAppPoolErrorConfigLocked) {
		t.Fatalf("NullReference-then-already_exists on create must surface as config_locked, got %v", err)
	}
	if !strings.Contains(err.Error(), flakeMsg) {
		t.Errorf("config_locked error must keep the original NullReference message, got %v", err)
	}
}

func TestIISAppPoolWrite_NullReferencePhraseWithKnownKindNotRetried(t *testing.T) {
	calls := 0
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		calls++
		return iisErr(t, "already_exists", "IIS application pool 'Object reference not set to an instance of an object' already exists on this host."), "", nil
	})
	defer restore()

	c := iisNewClient(t)
	mode := "Classic"
	_, err := c.Create(context.Background(), IISAppPoolInput{
		Name: "api", Settings: IISAppPoolSettings{ManagedPipelineMode: &mode},
	})
	if !IsIISAppPoolError(err, IISAppPoolErrorAlreadyExists) {
		t.Errorf("already_exists carrying the phrase must stay already_exists, got %v", err)
	}
	if calls != 1 {
		t.Errorf("known-kind phrase match must not retry, got %d calls", calls)
	}
}

func TestIISAppPoolRead_NullReferenceNotRetried(t *testing.T) {
	calls := 0
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		calls++
		return iisErr(t, "unknown", "Object reference not set to an instance of an object."), "", nil
	})
	defer restore()

	c := iisNewClient(t)
	_, err := c.Read(context.Background(), "api")
	if !IsIISAppPoolError(err, IISAppPoolErrorUnknown) {
		t.Errorf("read-side NullReference must surface as unknown, got %v", err)
	}
	if calls != 1 {
		t.Errorf("read path must not retry, got %d calls", calls)
	}
}

// ---------------------------------------------------------------------------
// Remote kinds + payload parsing
// ---------------------------------------------------------------------------

func TestIISAppPoolRemoteKinds(t *testing.T) {
	cases := []struct {
		remote string
		want   IISAppPoolErrorKind
	}{
		{"not_found", IISAppPoolErrorNotFound},
		{"already_exists", IISAppPoolErrorAlreadyExists},
		{"in_use", IISAppPoolErrorInUse},
		{"iis_not_installed", IISAppPoolErrorIISNotInstalled},
		{"invalid_identity", IISAppPoolErrorInvalidIdentity},
		{"access_denied", IISAppPoolErrorAccessDenied},
		{"config_locked", IISAppPoolErrorConfigLocked},
	}
	for _, tc := range cases {
		t.Run(tc.remote, func(t *testing.T) {
			restore := iisStubSequence([]frResponse{{stdout: iisErr(t, tc.remote, "boom "+tc.remote), stderr: "", err: nil}})
			defer restore()

			c := iisNewClient(t)
			_, err := c.Read(context.Background(), "api")
			if tc.remote == "not_found" {
				if err != nil {
					t.Errorf("read not_found should be (nil, nil), got %v", err)
				}
				return
			}
			if !IsIISAppPoolError(err, tc.want) {
				t.Errorf("remote kind %q should map to %q, got %v", tc.remote, tc.want, err)
			}
		})
	}
}

func TestParseIISAppPoolState_HappyPath(t *testing.T) {
	raw, _ := json.Marshal(testIISAppPoolState())
	st, err := parseIISAppPoolState("read", "api", raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if st.Name != "api" || st.ManagedRuntimeVersion != "v4.0" || st.QueueLength != 1000 {
		t.Errorf("unexpected state: %+v", st)
	}
	if st.IdleTimeoutMinutes != 20 || st.RecyclingPeriodicRestartMinutes != 1740 {
		t.Errorf("minutes conversion wrong: %+v", st)
	}
	if len(st.RecyclingSchedule) != 0 {
		t.Errorf("empty schedule = %v, want []", st.RecyclingSchedule)
	}
	if st.State != "Started" {
		t.Errorf("state = %q, want Started", st.State)
	}
}

func TestParseIISAppPoolState_Null(t *testing.T) {
	st, err := parseIISAppPoolState("read", "api", json.RawMessage("null"))
	if err != nil || st != nil {
		t.Errorf("null data should be (nil, nil), got (%+v, %v)", st, err)
	}
}

func TestParseIISAppPoolState_BadJSON(t *testing.T) {
	if _, err := parseIISAppPoolState("read", "api", json.RawMessage("{nope")); !IsIISAppPoolError(err, IISAppPoolErrorUnknown) {
		t.Errorf("expected unknown, got %v", err)
	}
}

func TestParseIISAppPoolSchedule_Quirks(t *testing.T) {
	// Bare string: ConvertTo-Json single-element quirk.
	st, err := parseIISAppPoolSchedule(json.RawMessage(`"03:00:00"`))
	if err != nil || len(st) != 1 || st[0] != "03:00:00" {
		t.Errorf("bare string schedule = %v, %v", st, err)
	}
	// Array round-trips.
	st, err = parseIISAppPoolSchedule(json.RawMessage(`["03:00:00","04:00:00"]`))
	if err != nil || len(st) != 2 {
		t.Errorf("array schedule = %v, %v", st, err)
	}
	// Null and empty.
	for _, raw := range []string{"null", ""} {
		st, err = parseIISAppPoolSchedule(json.RawMessage(raw))
		if err != nil || len(st) != 0 {
			t.Errorf("raw %q schedule = %v, %v; want empty", raw, st, err)
		}
	}
}

// ---------------------------------------------------------------------------
// CRUD happy paths
// ---------------------------------------------------------------------------

func TestIISAppPoolCRUD_HappyPaths(t *testing.T) {
	restore := iisStubSequence([]frResponse{{stdout: iisOK(t, testIISAppPoolState()), stderr: "", err: nil}})
	defer restore()

	c := iisNewClient(t)
	mode := "Integrated"
	st, err := c.Create(context.Background(), IISAppPoolInput{
		Name: "api", Settings: IISAppPoolSettings{ManagedPipelineMode: &mode},
	})
	if err != nil || st == nil || st.Name != "api" {
		t.Fatalf("create: (%+v, %v)", st, err)
	}
	st, err = c.Update(context.Background(), IISAppPoolInput{
		Name: "api", Settings: IISAppPoolSettings{ManagedPipelineMode: &mode},
	})
	if err != nil || st == nil {
		t.Fatalf("update: (%+v, %v)", st, err)
	}
	if err := c.Delete(context.Background(), "api"); err != nil {
		t.Fatalf("delete: %v", err)
	}
}

func TestIISAppPoolIISNotInstalled(t *testing.T) {
	restore := iisStubSequence([]frResponse{{stdout: iisErr(t, "iis_not_installed", "IIS is not installed on this host. Install it with the windows_feature resource (Web-Server)."), stderr: "", err: nil}})
	defer restore()

	c := iisNewClient(t)
	_, err := c.Read(context.Background(), "api")
	if !IsIISAppPoolError(err, IISAppPoolErrorIISNotInstalled) {
		t.Errorf("expected iis_not_installed, got %v", err)
	}
	var ae *IISAppPoolError
	if !errors.As(err, &ae) || !strings.Contains(ae.Message, "windows_feature") {
		t.Errorf("missing-IIS error must point at windows_feature, got %v", err)
	}
}

func TestBuildIISAppPoolRestartStabilization(t *testing.T) {
	empty := buildIISAppPoolRestartStabilization(IISAppPoolSettings{})
	if empty != "" {
		t.Errorf("expected no stabilization snippet when restart fields unset, got %q", empty)
	}
	minutes := int64(432000)
	memory := int64(1048576)
	got := buildIISAppPoolRestartStabilization(IISAppPoolSettings{
		RecyclingPeriodicRestartMinutes: &minutes,
		RecyclingPrivateMemoryKB:        &memory,
	})
	for _, want := range []string{
		"$expectedRestartMinutes = 432000",
		"$expectedRestartMemory = 1048576",
		"Get-WebConfiguration",
		"recycling/periodicRestart",
		"Start-Sleep",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("stabilization snippet missing %q", want)
		}
	}
	// Only memory set: minutes expectation stays null-guarded.
	onlyMem := buildIISAppPoolRestartStabilization(IISAppPoolSettings{RecyclingPrivateMemoryKB: &memory})
	if !strings.Contains(onlyMem, "$expectedRestartMinutes = $null") {
		t.Errorf("expected null minutes guard, got %q", onlyMem)
	}
}

// ---------------------------------------------------------------------------
// #615: global IIS write lock — behavioural concurrency tests (C1/C2)
//
// These tests drive the REAL write/read runners (runAppPoolWrite,
// runSiteWrite, Read) against a fake transport installed at the
// runIISPowerShell seam (stubIISRun). The fake records, per normalised
// host, how many calls are simultaneously inside the transport and the
// maximum ever observed, and can park marker-tagged write calls on a
// release channel so the test controls overlap deterministically.
// Assertions are on observed transport concurrency and returned errors —
// never on script text — so they prove the lock is actually held across
// the transport call, not merely mentioned in the code.
// ---------------------------------------------------------------------------

// iis615WriteMarker tags the synthetic scripts used by the #615 write jobs;
// the fake transport parks only calls whose script carries it (reads and
// any un-tagged call pass straight through).
const iis615WriteMarker = "iis615-write-marker"

// iis615Transport is a race-safe fake runIISPowerShell transport.
type iis615Transport struct {
	okResponse  string
	release     chan struct{}
	releaseOnce sync.Once
	entered     chan string // normalised host of every transport entry
	// decide, when set, overrides the response/parking for one transport
	// call (call is the 1-based global entry sequence). handled=false
	// keeps the default behaviour (okResponse, park on marker scripts).
	decide func(call int, script, stdin string) (resp string, park bool, handled bool)

	mu            sync.Mutex
	calls         int
	activeByHost  map[string]int
	maxByHost     map[string]int
	entriesByHost map[string]int
	stdins        []string // stdin payload of every call, in entry order
	activeGlobal  int
	maxGlobal     int
}

func newIIS615Transport(okResponse string, release chan struct{}) *iis615Transport {
	return &iis615Transport{
		okResponse:    okResponse,
		release:       release,
		entered:       make(chan string, 64),
		activeByHost:  map[string]int{},
		maxByHost:     map[string]int{},
		entriesByHost: map[string]int{},
	}
}

// releaseWrites unblocks every parked write (idempotent).
func (f *iis615Transport) releaseWrites() {
	if f.release == nil {
		return
	}
	f.releaseOnce.Do(func() { close(f.release) })
}

// run implements the stubIISRun signature.
func (f *iis615Transport) run(_ context.Context, c *Client, script, stdin string) (string, string, error) {
	host := ""
	if c != nil {
		host = strings.ToLower(strings.TrimSpace(c.cfg.Host))
	}
	f.mu.Lock()
	f.calls++
	call := f.calls
	f.stdins = append(f.stdins, stdin)
	f.activeByHost[host]++
	if f.activeByHost[host] > f.maxByHost[host] {
		f.maxByHost[host] = f.activeByHost[host]
	}
	f.activeGlobal++
	if f.activeGlobal > f.maxGlobal {
		f.maxGlobal = f.activeGlobal
	}
	f.entriesByHost[host]++
	f.mu.Unlock()

	f.entered <- host
	resp := f.okResponse
	park := f.release != nil && strings.Contains(script, iis615WriteMarker)
	if f.decide != nil {
		if r, p, handled := f.decide(call, script, stdin); handled {
			resp, park = r, p
		}
	}
	if park && f.release != nil {
		<-f.release
	}

	f.mu.Lock()
	f.activeByHost[host]--
	f.activeGlobal--
	f.mu.Unlock()
	return resp, "", nil
}

// snapshot returns (entries, maxConcurrentForHost, maxConcurrentGlobal).
func (f *iis615Transport) snapshot(host string) (int, int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.entriesByHost[host], f.maxByHost[host], f.maxGlobal
}

// stdinSnapshot returns the stdin payload of every transport call so far,
// in entry order (empty string for calls on the non-stdin transport).
func (f *iis615Transport) stdinSnapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.stdins))
	copy(out, f.stdins)
	return out
}

func iis615NewAppPoolClient(t *testing.T, host string) *IISAppPoolClient {
	t.Helper()
	c, err := New(Config{Host: host, Username: "u", Password: "p", Timeout: 30 * time.Second, InsecureIgnoreHostKey: BoolPtr(true)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return NewIISAppPoolClient(c)
}

func iis615NewSiteClient(t *testing.T, host string) *IISSiteClient {
	t.Helper()
	c, err := New(Config{Host: host, Username: "u", Password: "p", Timeout: 30 * time.Second, InsecureIgnoreHostKey: BoolPtr(true)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return NewIISSiteClient(c)
}

// iis615AppPoolWriteJob adapts runAppPoolWrite to a plain error func.
func iis615AppPoolWriteJob(c *IISAppPoolClient, label string) func(context.Context) error {
	return func(ctx context.Context) error {
		_, err := c.runAppPoolWrite(ctx, "update", "api", iis615WriteMarker+"-"+label, "")
		return err
	}
}

// iis615SiteWriteJob adapts runSiteWrite to a plain error func.
func iis615SiteWriteJob(c *IISSiteClient, label string) func(context.Context) error {
	return func(ctx context.Context) error {
		_, err := c.runSiteWrite(ctx, "update", "web", iis615WriteMarker+"-"+label)
		return err
	}
}

// iis615WaitEntered consumes one transport-entry signal for wantHost.
func iis615WaitEntered(t *testing.T, f *iis615Transport, wantHost, what string) {
	t.Helper()
	select {
	case h := <-f.entered:
		if h != wantHost {
			t.Fatalf("%s entered transport for host %q, want %q", what, h, wantHost)
		}
	case <-time.After(5 * time.Second):
		f.releaseWrites()
		t.Fatalf("timeout waiting for %s to enter the fake transport", what)
	}
}

// iis615WaitErr receives one job result, failing loudly on timeout.
func iis615WaitErr(t *testing.T, what string, ch <-chan error) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout waiting for %s to return", what)
		return nil
	}
}

// iis615AssertWritesSerialised proves the C1 core: first parks inside the
// transport holding the host lock; second (launched meanwhile) must not
// enter the transport at all until first is released, and the observed
// per-host (and global) transport concurrency must stay at 1.
func iis615AssertWritesSerialised(t *testing.T, host, firstName string, first func(context.Context) error, secondName string, second func(context.Context) error) {
	t.Helper()
	iis615AssertWritesSerialisedOpts(t, host, nil, firstName, first, secondName, second)
}

// iis615AssertWritesSerialisedOpts is iis615AssertWritesSerialised with an
// optional transport hook (configure runs before the fake is installed and
// before either job starts), for jobs whose scripts carry no write marker.
func iis615AssertWritesSerialisedOpts(t *testing.T, host string, configure func(*iis615Transport), firstName string, first func(context.Context) error, secondName string, second func(context.Context) error) {
	t.Helper()
	hostKey := strings.ToLower(strings.TrimSpace(host))
	release := make(chan struct{})
	fake := newIIS615Transport(iisOK(t, testIISAppPoolState()), release)
	if configure != nil {
		configure(fake)
	}
	restore := stubIISRun(fake.run)
	defer restore()
	defer fake.releaseWrites()

	firstDone := make(chan error, 1)
	go func() { firstDone <- first(context.Background()) }()
	iis615WaitEntered(t, fake, hostKey, firstName)

	secondDone := make(chan error, 1)
	go func() { secondDone <- second(context.Background()) }()
	select {
	case h := <-fake.entered:
		fake.releaseWrites()
		<-firstDone
		<-secondDone
		t.Fatalf("%s entered the fake transport (host %q) while %s was still parked inside it: same-host writes overlapped", secondName, h, firstName)
	case <-time.After(500 * time.Millisecond):
		// Expected: second is blocked acquiring the global write lock,
		// before ever reaching the transport.
	}

	fake.releaseWrites()
	iis615WaitEntered(t, fake, hostKey, secondName)
	if err := iis615WaitErr(t, firstName, firstDone); err != nil {
		t.Errorf("%s: unexpected error: %v", firstName, err)
	}
	if err := iis615WaitErr(t, secondName, secondDone); err != nil {
		t.Errorf("%s: unexpected error: %v", secondName, err)
	}
	entries, maxHost, maxGlobal := fake.snapshot(hostKey)
	if entries != 2 {
		t.Errorf("transport entries for host %q = %d, want 2 (both writes eventually ran)", hostKey, entries)
	}
	if maxHost != 1 {
		t.Errorf("max concurrent transport calls for host %q = %d, want 1 (same-host writes must never overlap)", hostKey, maxHost)
	}
	if maxGlobal != 1 {
		t.Errorf("max concurrent transport calls overall = %d, want 1", maxGlobal)
	}
}

func TestIISAppPoolWrite_GlobalLockSerialisesAgainstSiteWrite(t *testing.T) {
	// C1: runAppPoolWrite and runSiteWrite share the one host-keyed global
	// mutex — whichever starts first, the other cannot reach the transport
	// until the first releases.
	t.Run("AppPoolFirstSiteWaits", func(t *testing.T) {
		host := "iis615-xhost-poolfirst"
		pool := iis615NewAppPoolClient(t, host)
		site := iis615NewSiteClient(t, host)
		iis615AssertWritesSerialised(t, host,
			"runAppPoolWrite", iis615AppPoolWriteJob(pool, "pool-first"),
			"runSiteWrite", iis615SiteWriteJob(site, "site-second"))
	})
	t.Run("SiteFirstAppPoolWaits", func(t *testing.T) {
		host := "iis615-xhost-sitefirst"
		pool := iis615NewAppPoolClient(t, host)
		site := iis615NewSiteClient(t, host)
		iis615AssertWritesSerialised(t, host,
			"runSiteWrite", iis615SiteWriteJob(site, "site-first"),
			"runAppPoolWrite", iis615AppPoolWriteJob(pool, "pool-second"))
	})
}

func TestIISAppPoolWrite_GlobalLockSerialisesTwoAppPoolWrites(t *testing.T) {
	// C1: two runAppPoolWrite calls (distinct clients, same host — the
	// lock is keyed by host, not by client instance) never overlap inside
	// the transport.
	host := "iis615-host-two-pools"
	poolA := iis615NewAppPoolClient(t, host)
	poolB := iis615NewAppPoolClient(t, host)
	iis615AssertWritesSerialised(t, host,
		"runAppPoolWrite#A", iis615AppPoolWriteJob(poolA, "pool-a"),
		"runAppPoolWrite#B", iis615AppPoolWriteJob(poolB, "pool-b"))
}

func TestIISAppPoolWrite_GlobalLockDifferentHostsRunInParallel(t *testing.T) {
	// C1: the lock is host-keyed — writes to two different hosts must be
	// inside the transport at the same time. Both park on the release
	// channel, so observing both entries before release is positive proof
	// of overlap (a process-global lock would deadlock this scenario and
	// trip the entry timeout).
	hostA := "iis615-host-parallel-a"
	hostB := "iis615-host-parallel-b"
	release := make(chan struct{})
	fake := newIIS615Transport(iisOK(t, testIISAppPoolState()), release)
	restore := stubIISRun(fake.run)
	defer restore()
	defer fake.releaseWrites()

	poolA := iis615NewAppPoolClient(t, hostA)
	poolB := iis615NewAppPoolClient(t, hostB)
	doneA := make(chan error, 1)
	doneB := make(chan error, 1)
	go func() { doneA <- iis615AppPoolWriteJob(poolA, "host-a")(context.Background()) }()
	go func() { doneB <- iis615AppPoolWriteJob(poolB, "host-b")(context.Background()) }()

	seen := map[string]bool{}
	for i := 0; i < 2; i++ {
		select {
		case h := <-fake.entered:
			seen[h] = true
		case <-time.After(5 * time.Second):
			fake.releaseWrites()
			<-doneA
			<-doneB
			t.Fatalf("writes to different hosts did not overlap inside the transport (seen=%v): lock must be host-keyed, not process-global", seen)
		}
	}
	if !seen[hostA] || !seen[hostB] {
		fake.releaseWrites()
		<-doneA
		<-doneB
		t.Fatalf("both hosts must enter the transport before either is released, seen=%v", seen)
	}
	// Neither write can have returned (both parked on release), so both
	// are concurrently inside the transport right now.
	entriesA, maxA, maxGlobal := fake.snapshot(hostA)
	entriesB, maxB, _ := fake.snapshot(hostB)
	if entriesA != 1 || entriesB != 1 {
		t.Errorf("transport entries: hostA=%d hostB=%d, want 1 each", entriesA, entriesB)
	}
	if maxGlobal != 2 {
		t.Errorf("max concurrent transport calls overall = %d, want 2 (different hosts must run in parallel)", maxGlobal)
	}
	if maxA != 1 || maxB != 1 {
		t.Errorf("per-host max concurrency: hostA=%d hostB=%d, want 1 each", maxA, maxB)
	}

	fake.releaseWrites()
	if err := iis615WaitErr(t, "hostA write", doneA); err != nil {
		t.Errorf("hostA write: unexpected error: %v", err)
	}
	if err := iis615WaitErr(t, "hostB write", doneB); err != nil {
		t.Errorf("hostB write: unexpected error: %v", err)
	}
}

func TestIISAppPoolWrite_GlobalLockCancelledContextWhileWaiting(t *testing.T) {
	// C1: a write whose context is cancelled while it waits for the global
	// lock returns promptly (the 20 ms TryLock poll) with a typed
	// IISAppPoolError of kind config_locked (errors.As + IsIISAppPoolError
	// + sentinel), never reaches the transport, and leaks no lock.
	host := "iis615-host-cancel"
	release := make(chan struct{})
	fake := newIIS615Transport(iisOK(t, testIISAppPoolState()), release)
	restore := stubIISRun(fake.run)
	defer restore()
	defer fake.releaseWrites()

	holder := iis615NewAppPoolClient(t, host)
	waiter := iis615NewAppPoolClient(t, host)

	holderDone := make(chan error, 1)
	go func() { holderDone <- iis615AppPoolWriteJob(holder, "holder")(context.Background()) }()
	iis615WaitEntered(t, fake, host, "holder runAppPoolWrite")

	waitCtx, cancel := context.WithCancel(context.Background())
	waiterDone := make(chan error, 1)
	go func() {
		_, err := waiter.runAppPoolWrite(waitCtx, "update", "api", iis615WriteMarker+"-waiter", "")
		waiterDone <- err
	}()
	// Let the waiter reach the lock wait (several 20 ms polls), then cancel.
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	cancel()

	var werr error
	select {
	case werr = <-waiterDone:
	case <-time.After(5 * time.Second):
		fake.releaseWrites()
		<-holderDone
		<-waiterDone // drain before the deferred stub restore runs
		t.Fatal("cancelled lock waiter did not return within 5s")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("cancelled lock waiter took %v to return after cancel, want prompt (<2s)", elapsed)
	}
	if werr == nil {
		t.Fatal("cancelled lock waiter must return an error, got nil")
	}
	var ae *IISAppPoolError
	if !errors.As(werr, &ae) {
		t.Errorf("cancelled waiter error must unwrap to *IISAppPoolError via errors.As, got %T: %v", werr, werr)
	} else {
		if ae.Kind != string(IISAppPoolErrorConfigLocked) {
			t.Errorf("cancelled waiter kind = %q, want %q", ae.Kind, IISAppPoolErrorConfigLocked)
		}
		if ae.Context["host"] != host {
			t.Errorf("cancelled waiter context host = %q, want %q (context: %v)", ae.Context["host"], host, ae.Context)
		}
	}
	if !IsIISAppPoolError(werr, IISAppPoolErrorConfigLocked) {
		t.Errorf("IsIISAppPoolError(err, config_locked) = false for %v", werr)
	}
	if !errors.Is(werr, ErrIISAppPoolConfigLocked) {
		t.Errorf("errors.Is(err, ErrIISAppPoolConfigLocked) = false for %v", werr)
	}
	if !strings.Contains(werr.Error(), "global IIS write lock") {
		t.Errorf("cancelled waiter error must explain the lock wait, got %q", werr.Error())
	}
	// The waiter never entered the transport: only the holder has.
	if entries, _, _ := fake.snapshot(host); entries != 1 {
		t.Errorf("transport entries while waiter cancelled = %d, want 1 (holder only)", entries)
	}

	fake.releaseWrites()
	if err := iis615WaitErr(t, "holder runAppPoolWrite", holderDone); err != nil {
		t.Errorf("holder: unexpected error: %v", err)
	}
	// Lock is reusable after the cancelled wait: a fresh write (transport
	// release already closed, so it passes straight through) succeeds.
	if _, err := waiter.runAppPoolWrite(context.Background(), "update", "api", iis615WriteMarker+"-after-cancel", ""); err != nil {
		t.Errorf("write after cancelled waiter must succeed (no leaked lock): %v", err)
	}
}

func TestIISAppPoolRead_DoesNotTakeGlobalWriteLock(t *testing.T) {
	// C2: a read completes while a write holds the global mutex parked
	// inside the transport. The read's transport entry overlapping the
	// parked write (max global concurrency 2 on the same host) is the
	// direct observation; the read returns BEFORE the write is released.
	host := "iis615-host-read"
	release := make(chan struct{})
	fake := newIIS615Transport(iisOK(t, testIISAppPoolState()), release)
	restore := stubIISRun(fake.run)
	defer restore()
	defer fake.releaseWrites()

	client := iis615NewAppPoolClient(t, host)
	writerDone := make(chan error, 1)
	go func() { writerDone <- iis615AppPoolWriteJob(client, "writer")(context.Background()) }()
	iis615WaitEntered(t, fake, host, "writer runAppPoolWrite")

	type readResult struct {
		st  *IISAppPoolState
		err error
	}
	readDone := make(chan readResult, 1)
	go func() {
		st, err := client.Read(context.Background(), "api")
		readDone <- readResult{st: st, err: err}
	}()

	var res readResult
	select {
	case res = <-readDone:
	case <-time.After(3 * time.Second):
		fake.releaseWrites()
		<-writerDone
		<-readDone
		t.Fatal("app-pool Read blocked behind the global write lock: reads must stay lock-free")
	}
	if res.err != nil {
		t.Errorf("Read while write holds lock: unexpected error: %v", res.err)
	}
	if res.st == nil || res.st.Name != "api" {
		t.Errorf("Read while write holds lock: state = %+v, want pool api", res.st)
	}
	// The write is STILL parked (release not closed yet), yet the read
	// entered and returned: both were inside the transport concurrently.
	entries, maxHost, maxGlobal := fake.snapshot(host)
	if entries != 2 {
		t.Errorf("transport entries = %d, want 2 (parked write + completed read)", entries)
	}
	if maxGlobal != 2 || maxHost != 2 {
		t.Errorf("max concurrent transport calls = %d global / %d host, want 2/2 (read overlapped the parked write on the same host)", maxGlobal, maxHost)
	}

	fake.releaseWrites()
	if err := iis615WaitErr(t, "writer runAppPoolWrite", writerDone); err != nil {
		t.Errorf("writer: unexpected error: %v", err)
	}
}

func TestIISAppPoolUpdate_GlobalLockSerialisesAgainstSiteWrite(t *testing.T) {
	// C1 (public entry point): IISAppPoolClient.Update must take the same
	// global write lock as runAppPoolWrite — the direct-runner tests alone
	// would keep passing if Update ever bypassed the runner (e.g. called
	// the envelope helper directly). The generated Update script carries
	// no write marker, so the transport parks the first call via decide:
	// the Update is launched first and observed inside the transport
	// before the site write starts, so call 1 is unambiguously the Update.
	host := "iis615-host-update-path"
	pool := iis615NewAppPoolClient(t, host)
	site := iis615NewSiteClient(t, host)
	mode := "Classic"
	update := func(ctx context.Context) error {
		_, err := pool.Update(ctx, IISAppPoolInput{
			Name: "api", Settings: IISAppPoolSettings{ManagedPipelineMode: &mode},
		})
		return err
	}
	iis615AssertWritesSerialisedOpts(t, host, func(f *iis615Transport) {
		ok := f.okResponse
		f.decide = func(call int, _, _ string) (string, bool, bool) {
			if call == 1 {
				return ok, true, true
			}
			return "", false, false
		}
	},
		"IISAppPoolClient.Update", update,
		"runSiteWrite", iis615SiteWriteJob(site, "site-after-update"))
}

func TestIISAppPoolWrite_GlobalLockHeldAcrossRetriesWithStdin(t *testing.T) {
	// C1 (retry loop + stdin variant): the global lock must be held for
	// the WHOLE runAppPoolWrite operation — across the flake-retry backoff
	// and every attempt — on the stdin transport too, not re-acquired per
	// attempt. Attempt 1 returns the file-has-changed-on-disk flake; the
	// writer then parks inside its backoff wait (stubbed backoff func) and
	// attempt 2 parks inside the transport (marker script). A same-host
	// site write launched during the backoff must not enter the transport
	// at either point, and both attempts must carry the stdin payload.
	// Releasing the lock between attempts (or skipping it on the stdin
	// branch) lets the competitor in during the backoff and fails here.
	host := "iis615-host-retry-lock"
	release := make(chan struct{})
	fake := newIIS615Transport(iisOK(t, testIISAppPoolState()), release)
	flake := iisErr(t, "unknown", "Cannot commit configuration changes because the file has changed on disk.")
	fake.decide = func(call int, _, _ string) (string, bool, bool) {
		if call == 1 {
			return flake, false, true
		}
		return "", false, false
	}
	restore := stubIISRun(fake.run)
	defer restore()
	defer fake.releaseWrites()

	// Park the retrying writer inside its backoff wait (still holding the
	// lock) until the test releases it, so the competitor launch below is
	// deterministic rather than racing the production 200ms sleep.
	backoffEntered := make(chan struct{})
	allowRetryCh := make(chan struct{})
	var allowRetryOnce, backoffEnteredOnce sync.Once
	allowRetry := func() { allowRetryOnce.Do(func() { close(allowRetryCh) }) }
	defer allowRetry()
	oldBackoff := iisRetryBackoff
	iisRetryBackoff = func(int) time.Duration {
		backoffEnteredOnce.Do(func() { close(backoffEntered) })
		<-allowRetryCh
		return 0
	}
	defer func() { iisRetryBackoff = oldBackoff }()

	pool := iis615NewAppPoolClient(t, host)
	site := iis615NewSiteClient(t, host)

	writerDone := make(chan error, 1)
	go func() {
		_, err := pool.runAppPoolWrite(context.Background(), "update", "api", iis615WriteMarker+"-retry", "s3cret\n")
		writerDone <- err
	}()
	iis615WaitEntered(t, fake, host, "retrying runAppPoolWrite attempt 1")

	select {
	case <-backoffEntered:
	case <-time.After(5 * time.Second):
		allowRetry()
		fake.releaseWrites()
		<-writerDone
		t.Fatal("retrying writer never reached its backoff wait after the flake")
	}

	competitorDone := make(chan error, 1)
	go func() { competitorDone <- iis615SiteWriteJob(site, "site-during-retry")(context.Background()) }()

	select {
	case h := <-fake.entered:
		allowRetry()
		fake.releaseWrites()
		<-writerDone
		<-competitorDone
		t.Fatalf("runSiteWrite entered the fake transport (host %q) while the retrying stdin writer was parked in its backoff wait: the lock must be held across retries, not released between attempts", h)
	case <-time.After(400 * time.Millisecond):
		// Expected: competitor blocked acquiring the global lock while
		// the writer sits in its retry backoff.
	}

	allowRetry()
	iis615WaitEntered(t, fake, host, "retrying runAppPoolWrite attempt 2")

	// Both attempts have run on the stdin transport and the competitor is
	// still locked out: 2 entries, observed per-host concurrency 1.
	if entries, maxHost, _ := fake.snapshot(host); entries != 2 || maxHost != 1 {
		t.Errorf("during retry: transport entries=%d maxHost=%d, want 2/1 (competitor still locked out)", entries, maxHost)
	}
	if stdins := fake.stdinSnapshot(); len(stdins) != 2 || stdins[0] != "s3cret\n" || stdins[1] != "s3cret\n" {
		t.Errorf("both retry attempts must use the stdin transport, got stdins %q", stdins)
	}

	fake.releaseWrites()
	iis615WaitEntered(t, fake, host, "runSiteWrite after retrying writer released the lock")
	if err := iis615WaitErr(t, "retrying runAppPoolWrite", writerDone); err != nil {
		t.Errorf("retrying writer: unexpected error: %v", err)
	}
	if err := iis615WaitErr(t, "runSiteWrite competitor", competitorDone); err != nil {
		t.Errorf("competitor: unexpected error: %v", err)
	}
	if entries, maxHost, maxGlobal := fake.snapshot(host); entries != 3 || maxHost != 1 || maxGlobal != 1 {
		t.Errorf("final: transport entries=%d maxHost=%d maxGlobal=%d, want 3/1/1 (no same-host overlap at any point of the retry loop)", entries, maxHost, maxGlobal)
	}
	if stdins := fake.stdinSnapshot(); len(stdins) != 3 || stdins[2] != "" {
		t.Errorf("competitor site write must not use the stdin transport, got stdins %q", stdins)
	}
}

// ---------------------------------------------------------------------------
// F01/F02 idle-watchdog wiring + lock-wait budgeting (#615 acceptance)
// ---------------------------------------------------------------------------

// TestIISAppPoolEnvelope_ArmsOneShotIdleWatchdog pins the production wiring
// the short-budget transport tests cannot wait out (the IIS runners pin the
// fixed budget): every IIS envelope runner must arm the idle watchdog by
// putting iisOneShotIdleTimeout into the ctx it hands to runIISPowerShell —
// app-pool (plain + stdin variant), site and binding. The transport abort
// itself is proven behaviourally in transport_test.go
// (TestOneShotIdleWatchdogSilentServerAbortsBeforeCallerDeadline) with a
// short injected budget through the same ctx seam.
func TestIISAppPoolEnvelope_ArmsOneShotIdleWatchdog(t *testing.T) {
	base, err := New(Config{Host: "winiis01", Username: "u", Password: "p", Timeout: 30 * time.Second, InsecureIgnoreHostKey: BoolPtr(true)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	okResp := iisOK(t, map[string]any{})
	cases := []struct {
		name string
		run  func() error
	}{
		{"app-pool envelope", func() error {
			_, err := NewIISAppPoolClient(base).runAppPoolEnvelope(context.Background(), "update", "api", "$x = 1")
			return err
		}},
		{"app-pool envelope with input", func() error {
			_, err := NewIISAppPoolClient(base).runAppPoolEnvelopeWithInput(context.Background(), "update", "api", "$x = 1", "s3cret\n")
			return err
		}},
		{"site envelope", func() error {
			_, err := NewIISSiteClient(base).runSiteEnvelope(context.Background(), "update", "web", "$x = 1")
			return err
		}},
		{"binding envelope", func() error {
			_, err := NewIISBindingClient(base).runBindingEnvelope(context.Background(), "update", "web", "$x = 1")
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var budgets []time.Duration
			restore := stubIISRun(func(ctx context.Context, _ *Client, _, _ string) (string, string, error) {
				budgets = append(budgets, oneShotIdleTimeoutFromContext(ctx))
				return okResp, "", nil
			})
			defer restore()
			if err := tc.run(); err != nil {
				t.Fatalf("envelope run: %v", err)
			}
			if len(budgets) != 1 {
				t.Fatalf("transport calls = %d, want 1", len(budgets))
			}
			if budgets[0] != iisOneShotIdleTimeout {
				t.Errorf("ctx idle budget = %v, want iisOneShotIdleTimeout (%v)", budgets[0], iisOneShotIdleTimeout)
			}
			if budgets[0] != 60*time.Second {
				t.Errorf("ctx idle budget = %v, want the justified 60s F01/F02 budget", budgets[0])
			}
		})
	}
}

// TestIISAppPoolWrite_GlobalLockWaiterBudgetNotConsumedByQueue proves the
// F01/F02 lock budgeting: a waiter that acquires the global lock after
// queueing behind a parked holder gets a FRESH execCtx carrying the full
// captured budget, not the caller's original ctx with queue time already
// charged against it. The fake transport honours ctx the way the real
// one-shot transport does (returns ctx.Err() on expiry), so under the
// pre-fix threading the waiter's 600ms execution would die at its original
// deadline (~300ms after acquisition); with budgeting it completes, at an
// elapsed time past the waiter's original 1s deadline. The remaining
// exec budget observed at transport entry is asserted directly as well.
func TestIISAppPoolWrite_GlobalLockWaiterBudgetNotConsumedByQueue(t *testing.T) {
	host := "iis615-host-budget-queue"
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseHolder := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseHolder()
	okResp := iisOK(t, testIISAppPoolState())

	var mu sync.Mutex
	calls := 0
	var waiterExecRemaining time.Duration
	entered := make(chan int, 4)
	restore := stubIISRun(func(ctx context.Context, _ *Client, _, _ string) (string, string, error) {
		mu.Lock()
		calls++
		call := calls
		mu.Unlock()
		if call == 2 {
			if deadline, ok := ctx.Deadline(); ok {
				mu.Lock()
				waiterExecRemaining = time.Until(deadline)
				mu.Unlock()
			}
		}
		entered <- call
		if call == 1 {
			select {
			case <-release:
				return okResp, "", nil
			case <-ctx.Done():
				return "", "", ctx.Err()
			}
		}
		select {
		case <-ctx.Done():
			return "", "", ctx.Err()
		case <-time.After(600 * time.Millisecond):
			return okResp, "", nil
		}
	})
	defer restore()

	holder := iis615NewAppPoolClient(t, host)
	waiter := iis615NewAppPoolClient(t, host)

	holderDone := make(chan error, 1)
	go func() { holderDone <- iis615AppPoolWriteJob(holder, "budget-holder")(context.Background()) }()
	select {
	case call := <-entered:
		if call != 1 {
			releaseHolder()
			t.Fatalf("first transport entry = call %d, want holder call 1", call)
		}
	case <-time.After(5 * time.Second):
		releaseHolder()
		<-holderDone
		t.Fatal("holder never entered the fake transport")
	}

	const waiterBudget = time.Second
	waiterCtx, cancel := context.WithTimeout(context.Background(), waiterBudget)
	defer cancel()
	waiterDone := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := waiter.runAppPoolWrite(waiterCtx, "update", "api", iis615WriteMarker+"-budget-waiter", "")
		waiterDone <- err
	}()

	// Park the holder for most of the waiter's budget, then release it:
	// the waiter acquires with only ~300ms of its original ctx left, but
	// its 600ms execution must still fit the fresh execCtx budget.
	time.Sleep(700 * time.Millisecond)
	select {
	case call := <-entered:
		releaseHolder()
		<-holderDone
		<-waiterDone
		t.Fatalf("waiter entered the transport (call %d) while the holder was still parked", call)
	default:
	}
	releaseHolder()

	if err := iis615WaitErr(t, "budget holder", holderDone); err != nil {
		t.Errorf("budget holder: unexpected error: %v", err)
	}
	var werr error
	select {
	case werr = <-waiterDone:
	case <-time.After(5 * time.Second):
		t.Fatal("budget waiter did not return within 5s")
	}
	elapsed := time.Since(start)
	if werr != nil {
		t.Fatalf("waiter must complete on its fresh exec budget after queueing, got: %v", werr)
	}
	if elapsed <= waiterBudget {
		t.Errorf("waiter elapsed %v <= its %v budget: completion never spanned past the original deadline, so the fresh-budget claim is unproven", elapsed, waiterBudget)
	}
	select {
	case call := <-entered:
		if call != 2 {
			t.Errorf("second transport entry = call %d, want waiter call 2", call)
		}
	default:
		t.Error("waiter transport entry was never signalled")
	}
	mu.Lock()
	remaining := waiterExecRemaining
	mu.Unlock()
	if remaining <= 0 {
		t.Errorf("waiter exec ctx carried no deadline at transport entry (remaining %v): execCtx must be the fresh budgeted ctx", remaining)
	} else if remaining < 700*time.Millisecond {
		t.Errorf("waiter exec ctx had only %v left at transport entry, want >= 700ms of its %v budget (queue time must not consume it; the pre-fix ctx would show ~300ms)", remaining, waiterBudget)
	}
	t.Logf("budget waiter queued ~700ms then executed 600ms, completing after %v on a %v original budget (exec ctx remaining at entry %v)", elapsed, waiterBudget, remaining)
}

// TestIISAppPoolWrite_GlobalLockCancelledWaiterWithBudget is the budgeted
// sibling of TestIISAppPoolWrite_GlobalLockCancelledContextWhileWaiting
// (which uses a deadline-free WithCancel ctx): with a deadline present the
// wait runs on a WithoutCancel-derived ctx bounded by the captured budget,
// and an explicit cancel must still abort promptly — distinguishable from
// DeadlineExceeded in the typed config_locked error.
func TestIISAppPoolWrite_GlobalLockCancelledWaiterWithBudget(t *testing.T) {
	host := "iis615-host-cancel-budget"
	release := make(chan struct{})
	fake := newIIS615Transport(iisOK(t, testIISAppPoolState()), release)
	restore := stubIISRun(fake.run)
	defer restore()
	defer fake.releaseWrites()

	holder := iis615NewAppPoolClient(t, host)
	waiter := iis615NewAppPoolClient(t, host)
	holderDone := make(chan error, 1)
	go func() { holderDone <- iis615AppPoolWriteJob(holder, "cancel-budget-holder")(context.Background()) }()
	iis615WaitEntered(t, fake, host, "cancel-budget holder runAppPoolWrite")

	waitCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	waiterDone := make(chan error, 1)
	go func() {
		_, err := waiter.runAppPoolWrite(waitCtx, "update", "api", iis615WriteMarker+"-cancel-budget-waiter", "")
		waiterDone <- err
	}()
	// Let the waiter reach the lock wait (several 20 ms polls), then cancel
	// long before its 30s budget expires.
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	cancel()

	var werr error
	select {
	case werr = <-waiterDone:
	case <-time.After(5 * time.Second):
		fake.releaseWrites()
		<-holderDone
		<-waiterDone
		t.Fatal("cancelled budgeted lock waiter did not return within 5s")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("cancelled budgeted waiter took %v to return after cancel, want prompt (<2s)", elapsed)
	}
	if werr == nil {
		t.Fatal("cancelled budgeted waiter must return an error, got nil")
	}
	if !IsIISAppPoolError(werr, IISAppPoolErrorConfigLocked) {
		t.Errorf("cancelled budgeted waiter kind must be config_locked, got %T: %v", werr, werr)
	}
	if !errors.Is(werr, ErrIISAppPoolConfigLocked) {
		t.Errorf("errors.Is(err, ErrIISAppPoolConfigLocked) = false for %v", werr)
	}
	if !errors.Is(werr, context.Canceled) {
		t.Errorf("explicit cancel with budget present must wrap context.Canceled, got %v", werr)
	}
	if errors.Is(werr, context.DeadlineExceeded) {
		t.Errorf("explicit cancel must not surface as context.DeadlineExceeded, got %v", werr)
	}
	if entries, _, _ := fake.snapshot(host); entries != 1 {
		t.Errorf("transport entries = %d, want 1 (holder only; cancelled waiter never ran)", entries)
	}

	fake.releaseWrites()
	if err := iis615WaitErr(t, "cancel-budget holder", holderDone); err != nil {
		t.Errorf("cancel-budget holder: unexpected error: %v", err)
	}
}

// TestIISAppPoolWrite_GlobalLockDeadlineWaiterAbortsAtCapturedBudget proves
// the other half of the budgeting distinction: a waiter whose budget
// expires while it is still queued aborts as typed config_locked at the
// captured budget (not after acquiring with no time left, and not
// instantly), wrapping context.DeadlineExceeded — never Canceled.
func TestIISAppPoolWrite_GlobalLockDeadlineWaiterAbortsAtCapturedBudget(t *testing.T) {
	host := "iis615-host-deadline-wait"
	release := make(chan struct{})
	fake := newIIS615Transport(iisOK(t, testIISAppPoolState()), release)
	restore := stubIISRun(fake.run)
	defer restore()
	defer fake.releaseWrites()

	holder := iis615NewAppPoolClient(t, host)
	waiter := iis615NewAppPoolClient(t, host)
	holderDone := make(chan error, 1)
	go func() { holderDone <- iis615AppPoolWriteJob(holder, "deadline-holder")(context.Background()) }()
	iis615WaitEntered(t, fake, host, "deadline holder runAppPoolWrite")

	const waiterBudget = 300 * time.Millisecond
	waitCtx, cancel := context.WithTimeout(context.Background(), waiterBudget)
	defer cancel()
	waiterDone := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := waiter.runAppPoolWrite(waitCtx, "update", "api", iis615WriteMarker+"-deadline-waiter", "")
		waiterDone <- err
	}()

	var werr error
	select {
	case werr = <-waiterDone:
	case <-time.After(5 * time.Second):
		fake.releaseWrites()
		<-holderDone
		<-waiterDone
		t.Fatal("deadline waiter did not return within 5s")
	}
	elapsed := time.Since(start)
	if werr == nil {
		t.Fatal("deadline waiter must return an error when its captured budget expires in the queue, got nil")
	}
	if elapsed < 200*time.Millisecond {
		t.Errorf("deadline waiter returned after %v, before its %v captured budget expired: the wait must run for the budget, not fail instantly", elapsed, waiterBudget)
	}
	if elapsed > 2*time.Second {
		t.Errorf("deadline waiter took %v, want abort at the ~%v captured budget", elapsed, waiterBudget)
	}
	if !IsIISAppPoolError(werr, IISAppPoolErrorConfigLocked) {
		t.Errorf("deadline waiter kind must be config_locked, got %T: %v", werr, werr)
	}
	if !errors.Is(werr, ErrIISAppPoolConfigLocked) {
		t.Errorf("errors.Is(err, ErrIISAppPoolConfigLocked) = false for %v", werr)
	}
	if !errors.Is(werr, context.DeadlineExceeded) {
		t.Errorf("budget expiry in the queue must wrap context.DeadlineExceeded, got %v", werr)
	}
	if errors.Is(werr, context.Canceled) {
		t.Errorf("budget expiry must not surface as context.Canceled, got %v", werr)
	}
	if entries, _, _ := fake.snapshot(host); entries != 1 {
		t.Errorf("transport entries = %d, want 1 (holder only; deadline waiter never ran)", entries)
	}

	fake.releaseWrites()
	if err := iis615WaitErr(t, "deadline holder", holderDone); err != nil {
		t.Errorf("deadline holder: unexpected error: %v", err)
	}
	// Lock is reusable after the deadline-aborted wait (transport release
	// already closed, so the fresh write passes straight through).
	if _, err := waiter.runAppPoolWrite(context.Background(), "update", "api", iis615WriteMarker+"-after-deadline", ""); err != nil {
		t.Errorf("write after deadline-aborted waiter must succeed (no leaked lock): %v", err)
	}
}

// ---------------------------------------------------------------------------
// #615 amplification fixes: FIFO-fair waiting + cancellation bridge
// ---------------------------------------------------------------------------

// iis615WaitQueueLen polls until host's fair-mutex queue reaches want
// entries (or fails the test), so waiter arrival order is established
// deterministically instead of by sleeps.
func iis615WaitQueueLen(t *testing.T, host string, want int) {
	t.Helper()
	mu := iisGlobalWriteMutex(host)
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.mu.Lock()
		n := len(mu.queue)
		mu.mu.Unlock()
		if n == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("queue for host %q never reached %d waiters (last %d)", host, want, n)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// TestIISGlobalWriteLock_FIFOGrantOrder proves strict FIFO serving: with
// the holder parked, three waiters queue in a known arrival order; each
// unlock grants exactly the longest-waiting waiter. A TryLock race could
// not guarantee this order.
func TestIISGlobalWriteLock_FIFOGrantOrder(t *testing.T) {
	host := "iis615-host-fifo-order"
	unlockHolder, _, err := iisLockGlobalWrite(context.Background(), host)
	if err != nil {
		t.Fatalf("holder acquire: %v", err)
	}

	granted := make(chan int, 3)
	release := make([]chan struct{}, 4)
	for i := range release {
		release[i] = make(chan struct{})
	}
	var wg sync.WaitGroup
	for id := 1; id <= 3; id++ {
		id := id
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock, _, err := iisLockGlobalWrite(context.Background(), host)
			if err != nil {
				t.Errorf("waiter %d acquire: %v", id, err)
				return
			}
			granted <- id
			<-release[id]
			unlock()
		}()
		// Establish arrival order deterministically: waiter id must be
		// queued before the next waiter starts.
		iis615WaitQueueLen(t, host, id)
	}

	unlockHolder()
	for want := 1; want <= 3; want++ {
		select {
		case got := <-granted:
			if got != want {
				t.Fatalf("grant order violated: got waiter %d, want %d (FIFO broken)", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("waiter %d was never granted the lock", want)
		}
		close(release[want])
	}
	wg.Wait()
}

// TestIISGlobalWriteLock_CancelledWaiterLeavesQueue proves a cancelled
// waiter unlinks promptly with the context.Canceled error, never blocks
// or reorders its neighbours, and never acquires the lock afterwards.
func TestIISGlobalWriteLock_CancelledWaiterLeavesQueue(t *testing.T) {
	host := "iis615-host-fifo-cancel"
	unlockHolder, _, err := iisLockGlobalWrite(context.Background(), host)
	if err != nil {
		t.Fatalf("holder acquire: %v", err)
	}
	defer unlockHolder()

	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()

	type result struct {
		id  int
		err error
	}
	results := make(chan result, 2)
	grants := make(chan int, 2)
	startWaiter := func(id int, ctx context.Context) {
		go func() {
			unlock, _, err := iisLockGlobalWrite(ctx, host)
			results <- result{id, err}
			if err == nil {
				grants <- id
				unlock()
			}
		}()
	}
	startWaiter(1, ctx1)
	iis615WaitQueueLen(t, host, 1)
	startWaiter(2, ctx2)
	iis615WaitQueueLen(t, host, 2)

	start := time.Now()
	cancel1()
	select {
	case r := <-results:
		if r.id != 1 || !errors.Is(r.err, context.Canceled) {
			t.Fatalf("cancelled waiter result = %+v, want waiter 1 with context.Canceled", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled FIFO waiter did not return promptly")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("cancelled waiter took %v to leave the queue, want prompt (<2s)", elapsed)
	}
	// Only waiter 2 remains queued; the cancelled slot must be gone.
	iis615WaitQueueLen(t, host, 1)

	unlockHolder()
	select {
	case id := <-grants:
		if id != 2 {
			t.Fatalf("grant after cancel went to waiter %d, want 2 (cancelled waiter must never be granted)", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("surviving waiter was never granted after holder release")
	}
	select {
	case r := <-results:
		if r.id != 2 || r.err != nil {
			t.Fatalf("surviving waiter result = %+v, want waiter 2 nil error", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("surviving waiter never returned")
	}
}

// TestIISAppPoolWrite_GlobalLockParentCancelDuringExecutionAborts proves
// the cancellation bridge (B1): with a budget present, the execCtx is a
// fresh WithTimeout(WithoutCancel(ctx)) — an explicit parent cancel AFTER
// acquisition must still abort execution promptly instead of being
// stripped until the fresh budget expires.
func TestIISAppPoolWrite_GlobalLockParentCancelDuringExecutionAborts(t *testing.T) {
	host := "iis615-host-exec-cancel"
	entered := make(chan struct{}, 1)
	restore := stubIISRun(func(ctx context.Context, _ *Client, script, _ string) (string, string, error) {
		if strings.Contains(script, "$hbProbePath") {
			// F14 probe after the timeout: answer instantly instead of
			// parking on the probe ctx (30s bound) like the real one.
			return "HEARTBEAT:ABSENT\n", "", nil
		}
		select {
		case entered <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return "", "", ctx.Err()
	})
	defer restore()

	c := iis615NewAppPoolClient(t, host)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := c.runAppPoolWrite(ctx, "update", "api", iis615WriteMarker+"-exec-cancel", "")
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("write never entered the fake transport")
	}
	start := time.Now()
	cancel()

	var werr error
	select {
	case werr = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled-during-execution write did not return within 5s (bridge missing?)")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("write took %v to abort after parent cancel, want prompt (<2s)", elapsed)
	}
	if werr == nil {
		t.Fatal("cancelled-during-execution write must return an error, got nil")
	}
	if !errors.Is(werr, context.Canceled) {
		t.Errorf("parent cancel during execution must surface as context.Canceled via the bridge, got %v", werr)
	}
	// Lock released by the aborted write: a fresh write on a fresh
	// stub succeeds and enters the transport.
	entered2 := make(chan struct{}, 1)
	restore2 := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		select {
		case entered2 <- struct{}{}:
		default:
		}
		return iisOK(t, testIISAppPoolState()), "", nil
	})
	defer restore2()
	if _, err := c.runAppPoolWrite(context.Background(), "update", "api", iis615WriteMarker+"-after-exec-cancel", ""); err != nil {
		t.Errorf("write after exec-cancelled write must succeed (no leaked lock): %v", err)
	}
	select {
	case <-entered2:
	default:
		t.Error("post-cancel write never entered the transport")
	}
}

// TestIISAppPoolWrite_GlobalLockSerialisesAgainstBindingWrite completes
// the C1 matrix (pool<->site and pool<->pool already covered): a binding
// write and an app-pool write on the same host never overlap inside the
// transport, in both orders.
func TestIISAppPoolWrite_GlobalLockSerialisesAgainstBindingWrite(t *testing.T) {
	bindingJob := func(c *IISBindingClient, label string) func(context.Context) error {
		return func(ctx context.Context) error {
			_, err := c.runBindingWrite(ctx, "update", "web", iis615WriteMarker+"-"+label)
			return err
		}
	}
	newBinding := func(t *testing.T, host string) *IISBindingClient {
		t.Helper()
		c, err := New(Config{Host: host, Username: "u", Password: "p", Timeout: 30 * time.Second, InsecureIgnoreHostKey: BoolPtr(true)})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return NewIISBindingClient(c)
	}

	t.Run("AppPoolFirstBindingWaits", func(t *testing.T) {
		host := "iis615-xhost-poolbindingfirst"
		pool := iis615NewAppPoolClient(t, host)
		binding := newBinding(t, host)
		iis615AssertWritesSerialised(t, host,
			"runAppPoolWrite", iis615AppPoolWriteJob(pool, "pool-first"),
			"runBindingWrite", bindingJob(binding, "binding-second"))
	})
	t.Run("BindingFirstAppPoolWaits", func(t *testing.T) {
		host := "iis615-xhost-bindingfirst"
		pool := iis615NewAppPoolClient(t, host)
		binding := newBinding(t, host)
		iis615AssertWritesSerialised(t, host,
			"runBindingWrite", bindingJob(binding, "binding-first"),
			"runAppPoolWrite", iis615AppPoolWriteJob(pool, "pool-second"))
	})
}

// TestIISGlobalWriteLock_ExpiredWaiterLeavesQueue is the deadline twin of
// TestIISGlobalWriteLock_CancelledWaiterLeavesQueue: a MIDDLE waiter whose
// captured budget expires while queued must unlink promptly with
// context.DeadlineExceeded (never Canceled), must never be granted the
// lock, and must not block or reorder its neighbours — the surviving
// waiter behind it is granted next, exactly once.
func TestIISGlobalWriteLock_ExpiredWaiterLeavesQueue(t *testing.T) {
	host := "iis615-host-fifo-expire"
	unlockHolder, _, err := iisLockGlobalWrite(context.Background(), host)
	if err != nil {
		t.Fatalf("holder acquire: %v", err)
	}

	ctxExpire, cancelExpire := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancelExpire()

	type result struct {
		id  int
		err error
	}
	results := make(chan result, 2)
	grants := make(chan int, 2)
	startWaiter := func(id int, ctx context.Context) {
		go func() {
			unlock, _, err := iisLockGlobalWrite(ctx, host)
			results <- result{id, err}
			if err == nil {
				grants <- id
				unlock()
			}
		}()
	}
	startWaiter(1, ctxExpire)
	iis615WaitQueueLen(t, host, 1)
	startWaiter(2, context.Background())
	iis615WaitQueueLen(t, host, 2)

	// Waiter 1's budget expires while the holder still owns the lock.
	start := time.Now()
	var expired result
	select {
	case expired = <-results:
	case <-time.After(5 * time.Second):
		unlockHolder()
		t.Fatal("expired FIFO waiter did not return promptly")
	}
	if expired.id != 1 {
		unlockHolder()
		t.Fatalf("first waiter result = %+v, want the expiring waiter 1", expired)
	}
	if !errors.Is(expired.err, context.DeadlineExceeded) {
		t.Errorf("expired waiter must wrap context.DeadlineExceeded, got %v", expired.err)
	}
	if errors.Is(expired.err, context.Canceled) {
		t.Errorf("budget expiry must not surface as context.Canceled, got %v", expired.err)
	}
	if elapsed := time.Since(start); elapsed < 150*time.Millisecond {
		t.Errorf("waiter returned after %v, before its 250ms budget expired: the wait must run for the budget", elapsed)
	} else if elapsed > 2*time.Second {
		t.Errorf("expired waiter took %v to leave the queue, want prompt abort at its budget", elapsed)
	}
	// Only waiter 2 remains queued; the expired slot must be gone.
	iis615WaitQueueLen(t, host, 1)
	select {
	case id := <-grants:
		unlockHolder()
		t.Fatalf("expired waiter was granted the lock (waiter %d): it must never acquire after expiry", id)
	default:
	}

	unlockHolder()
	select {
	case id := <-grants:
		if id != 2 {
			t.Fatalf("grant after expiry went to waiter %d, want 2 (expired waiter must not block or reorder neighbours)", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("surviving waiter was never granted after holder release")
	}
	select {
	case r := <-results:
		if r.id != 2 || r.err != nil {
			t.Fatalf("surviving waiter result = %+v, want waiter 2 nil error", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("surviving waiter never returned")
	}
	// No double grant: nothing further may be granted without a holder.
	select {
	case id := <-grants:
		t.Fatalf("unexpected extra grant to waiter %d (double grant)", id)
	default:
	}
}

// TestIISAppPoolWrite_EnvelopeTimeoutReleasesGlobalLock covers the write
// runner path of a watchdog-style abort: the transport returns
// context.DeadlineExceeded (what runOneShot's idle watchdog surfaces —
// proven for real at the SSH tier in
// TestOneShotIdleWatchdogSilentServerAbortsBeforeCallerDeadline) while
// the parent ctx still has budget. runAppPoolWrite must (a) surface the
// timeout with the heartbeat last_phase attached by the in-lock probe,
// and (b) release the global lock via its deferred unlock, so a
// subsequent same-host write proceeds instead of queueing behind a
// leaked grant until its own budget expires.
func TestIISAppPoolWrite_EnvelopeTimeoutReleasesGlobalLock(t *testing.T) {
	host := "iis615-host-watchdog-lock"
	var mu sync.Mutex
	writes := 0
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		if strings.Contains(script, "$hbProbePath") {
			// F14 probe after the envelope timeout: the script had
			// reached its mutate phase on the host.
			return "phase=mutate ts=2027-01-01T00:00:00Z\n", "", nil
		}
		mu.Lock()
		writes++
		n := writes
		mu.Unlock()
		if n == 1 {
			// Simulate the idle-watchdog abort surfacing at the
			// runner seam: a DeadlineExceeded transport error with
			// the parent ctx nowhere near done.
			return "", "", context.DeadlineExceeded
		}
		return iisOK(t, testIISAppPoolState()), "", nil
	})
	defer restore()

	c := iis615NewAppPoolClient(t, host)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := c.runAppPoolWrite(ctx, "update", "api", iis615WriteMarker+"-watchdog-abort", "")
	if err == nil {
		t.Fatal("watchdog-aborted write must return an error, got nil")
	}
	var ae *IISAppPoolError
	if !errors.As(err, &ae) {
		t.Fatalf("watchdog-aborted write must unwrap to *IISAppPoolError, got %T: %v", err, err)
	}
	if ae.Context["last_phase"] != "mutate" {
		t.Errorf("last_phase = %q, want mutate from the in-lock probe (ctx %v)", ae.Context["last_phase"], ae.Context)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("watchdog-style abort must wrap context.DeadlineExceeded, got %v", err)
	}
	// The parent budget is still alive: the abort came from the
	// transport, not from ctx expiry.
	if ctx.Err() != nil {
		t.Fatalf("parent ctx must still be alive after the simulated watchdog abort, got %v", ctx.Err())
	}

	// No leaked grant: a fresh write on the same host acquires the lock
	// and runs to completion.
	if _, err := c.runAppPoolWrite(context.Background(), "update", "api", iis615WriteMarker+"-after-watchdog", ""); err != nil {
		t.Errorf("write after watchdog-aborted write must succeed (lock leaked otherwise): %v", err)
	}
	mu.Lock()
	gotWrites := writes
	mu.Unlock()
	if gotWrites != 2 {
		t.Errorf("transport write calls = %d, want 2 (aborted write + subsequent write; probe excluded)", gotWrites)
	}
}
