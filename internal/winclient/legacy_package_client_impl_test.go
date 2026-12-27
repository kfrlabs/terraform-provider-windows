// Package winclient — unit tests for LegacyPackageClientImpl.
//
// Tests stub the package-level runPSInput seam (shared with local_user.go) so
// no real SSH connection is needed.
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

func lpNewClient(t *testing.T) *LegacyPackageClientImpl {
	t.Helper()
	c, err := New(Config{Host: "winlp01", Username: "u", Password: "p", Timeout: 30 * time.Second, InsecureIgnoreHostKey: BoolPtr(true)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return NewLegacyPackageClient(c)
}

func TestLegacyPackageMSIProductCodeUsesPowerShellCOMMethods(t *testing.T) {
	for _, want := range []string{
		"$db = $msiInst.OpenDatabase($installerPath, 0)",
		"$view = $db.OpenView(\"SELECT Value FROM Property WHERE Property='ProductCode'\")",
		"$view.Execute()",
		"$rec = $view.Fetch()",
		"$rec.StringData(1)",
	} {
		if !strings.Contains(lpCreateBody, want) {
			t.Errorf("MSI inspection script is missing direct COM call %q", want)
		}
	}
	if strings.Contains(lpCreateBody, "InvokeMember('OpenDatabase'") {
		t.Error("MSI inspection must use direct PowerShell COM invocation; reflection binding fails with DISP_E_TYPEMISMATCH on Windows Server 2025")
	}
}

func TestLegacyPackageReadChecksMsiProductState(t *testing.T) {
	for _, want := range []string{
		"$msiInst.ProductState($id)",
		"if ($productState -notin @(3, 4, 5))",
		"Emit-OK $null",
	} {
		if !strings.Contains(lpReadBody, want) {
			t.Errorf("MSI Read drift detection is missing %q", want)
		}
	}
}

// stubLPInput replaces the package-level runPSInput hook for the duration of
// the test. It returns a restorer the caller MUST defer.
func stubLPInput(fn func(ctx context.Context, c *Client, script, stdin string) (string, string, error)) func() {
	prev := runPSInput
	runPSInput = fn
	return func() { runPSInput = prev }
}

func lpOK(t *testing.T, data any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		t.Fatalf("lpOK marshal: %v", err)
	}
	return string(b) + "\n"
}

func lpOKNull() string { return `{"ok":true,"data":null}` + "\n" }

func lpErr(t *testing.T, kind, msg string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"ok":      false,
		"kind":    kind,
		"message": msg,
		"context": map[string]string{"foo": "bar"},
	})
	if err != nil {
		t.Fatalf("lpErr marshal: %v", err)
	}
	return string(b) + "\n"
}

func lpStateMap(id, version string) map[string]any {
	return map[string]any{
		"id":                id,
		"product_id":        id,
		"installed_version": version,
		"installed":         true,
		"install_date":      "2026-01-15",
		"log_path":          `C:\Windows\TEMP\windows_legacy_package\install.log`,
	}
}

// ---------------------------------------------------------------------------
// LegacyPackageError
// ---------------------------------------------------------------------------

func TestLPError_ErrorWithCause(t *testing.T) {
	cause := errors.New("network down")
	e := &LegacyPackageError{Resource: "windows_legacy_package",
		Kind: "timeout", Message: "ssh cancelled",
		Cause: cause, Context: map[string]string{"host": "winlp01"},
	}
	msg := e.Error()
	for _, want := range []string{"timeout", "ssh cancelled", "network down"} {
		if !strings.Contains(msg, want) {
			t.Errorf("missing %q in Error(): %q", want, msg)
		}
	}
}

func TestLPError_ErrorNoCause(t *testing.T) {
	e := &LegacyPackageError{Resource: "windows_legacy_package", Kind: "checksum_mismatch", Message: "hash differs"}
	msg := e.Error()
	if strings.Contains(msg, "<nil>") {
		t.Errorf("nil cause should not appear: %q", msg)
	}
	if !strings.Contains(msg, "checksum_mismatch") {
		t.Errorf("missing kind: %q", msg)
	}
}

func TestLPError_Unwrap(t *testing.T) {
	cause := errors.New("boom")
	e := &LegacyPackageError{Resource: "windows_legacy_package", Kind: "unknown", Message: "x", Cause: cause}
	if !errors.Is(e, cause) {
		t.Error("Unwrap should return cause")
	}
	e2 := &LegacyPackageError{Resource: "windows_legacy_package", Kind: "unknown", Message: "x"}
	if e2.Unwrap() != nil {
		t.Error("Unwrap with no cause should return nil")
	}
}

func TestIsLegacyPackageError_Match(t *testing.T) {
	e := &LegacyPackageError{Resource: "windows_legacy_package", Kind: "timeout", Message: "x"}
	if !IsLegacyPackageError(e, "timeout") {
		t.Error("should match on kind")
	}
}

func TestIsLegacyPackageError_WrongKind(t *testing.T) {
	e := &LegacyPackageError{Resource: "windows_legacy_package", Kind: "timeout", Message: "x"}
	if IsLegacyPackageError(e, "permission_denied") {
		t.Error("should NOT match different kind")
	}
}

func TestIsLegacyPackageError_PlainAndNil(t *testing.T) {
	if IsLegacyPackageError(errors.New("plain"), "timeout") {
		t.Error("plain error must not match")
	}
	if IsLegacyPackageError(nil, "timeout") {
		t.Error("nil must not match")
	}
}

func TestIsLegacyPackageError_Wrapped(t *testing.T) {
	inner := &LegacyPackageError{Resource: "windows_legacy_package", Kind: "checksum_mismatch", Message: "x"}
	wrapped := fmt.Errorf("outer: %w", inner)
	if !IsLegacyPackageError(wrapped, "checksum_mismatch") {
		t.Error("errors.As traversal must find wrapped *LegacyPackageError")
	}
}

// ---------------------------------------------------------------------------
// parseLPState
// ---------------------------------------------------------------------------

func TestLPParseState_NilData(t *testing.T) {
	st, err := parseLPState(&psResponse{OK: true, Data: nil})
	if err != nil || st != nil {
		t.Errorf("nil data: state=%v err=%v", st, err)
	}
}

func TestLPParseState_LiteralNullData(t *testing.T) {
	st, err := parseLPState(&psResponse{OK: true, Data: json.RawMessage("null")})
	if err != nil || st != nil {
		t.Errorf("null data: state=%v err=%v", st, err)
	}
}

func TestLPParseState_Valid(t *testing.T) {
	raw, _ := json.Marshal(lpStateMap("{ABC}", "1.2.3"))
	st, err := parseLPState(&psResponse{OK: true, Data: raw})
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if st == nil || st.ID != "{ABC}" || st.InstalledVersion != "1.2.3" || !st.Installed {
		t.Errorf("decoded state = %+v", st)
	}
}

func TestLPParseState_MalformedJSON(t *testing.T) {
	st, err := parseLPState(&psResponse{OK: true, Data: json.RawMessage(`{"installed":"not-a-bool"}`)})
	if err == nil || st != nil {
		t.Errorf("expected error on malformed JSON, got state=%v err=%v", st, err)
	}
	if !IsLegacyPackageError(err, "unknown") {
		t.Errorf("kind = %T %v", err, err)
	}
}

// ---------------------------------------------------------------------------
// runEnvelope — error paths
// ---------------------------------------------------------------------------

func TestLPRunEnvelope_TransportError(t *testing.T) {
	lp := lpNewClient(t)
	defer stubLPInput(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return "", "ssh: connection refused", errors.New("dial tcp: refused")
	})()

	_, err := lp.runEnvelope(context.Background(), "Create", LegacyPackageInput{Name: "x"}, "Emit-OK $null")
	if err == nil {
		t.Fatal("expected error")
	}
	if !IsLegacyPackageError(err, "unknown") {
		t.Errorf("kind = %v", err)
	}
}

func TestLPRunEnvelope_CtxCancelled(t *testing.T) {
	lp := lpNewClient(t)
	defer stubLPInput(func(ctx context.Context, _ *Client, _, _ string) (string, string, error) {
		return "", "", ctx.Err()
	})()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := lp.runEnvelope(ctx, "Read", readPayload{ID: "x"}, "Emit-OK $null")
	if !IsLegacyPackageError(err, "timeout") {
		t.Errorf("expected timeout kind, got %v", err)
	}
}

func TestLPRunEnvelope_NoEnvelope(t *testing.T) {
	lp := lpNewClient(t)
	defer stubLPInput(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return "no json here\n", "", nil
	})()

	_, err := lp.runEnvelope(context.Background(), "Delete", deletePayload{ID: "x"}, "Emit-OK $null")
	if !IsLegacyPackageError(err, "unknown") {
		t.Errorf("kind = %v", err)
	}
	if err == nil || !strings.Contains(err.Error(), "no JSON envelope") {
		t.Errorf("missing 'no JSON envelope' in: %v", err)
	}
}

func TestLPRunEnvelope_MalformedJSON(t *testing.T) {
	lp := lpNewClient(t)
	defer stubLPInput(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return `{not valid json` + "\n", "", nil
	})()

	_, err := lp.runEnvelope(context.Background(), "Create", LegacyPackageInput{}, "Emit-OK $null")
	if !IsLegacyPackageError(err, "unknown") {
		t.Errorf("kind = %v", err)
	}
}

func TestLPRunEnvelope_EmitErr(t *testing.T) {
	lp := lpNewClient(t)
	defer stubLPInput(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return lpErr(t, "checksum_mismatch", "hash differs"), "", nil
	})()

	resp, err := lp.runEnvelope(context.Background(), "Create", LegacyPackageInput{}, "Emit-OK $null")
	if !IsLegacyPackageError(err, "checksum_mismatch") {
		t.Fatalf("kind = %v", err)
	}
	if resp == nil || resp.OK {
		t.Errorf("resp should be the parsed envelope with OK=false, got %+v", resp)
	}
	var le *LegacyPackageError
	if !errors.As(err, &le) {
		t.Fatal("expected *LegacyPackageError")
	}
	if le.Context["operation"] != "Create" || le.Context["host"] != "winlp01" {
		t.Errorf("context not enriched: %+v", le.Context)
	}
	if le.Context["foo"] != "bar" {
		t.Errorf("PS-side context not propagated: %+v", le.Context)
	}
}

func TestLPRunEnvelope_Happy(t *testing.T) {
	lp := lpNewClient(t)
	defer stubLPInput(func(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
		// Sanity: header must be prepended and stdin must be valid JSON.
		if !strings.Contains(script, "Emit-OK") {
			t.Errorf("header not prepended (first 64 chars): %s", safeHead(script, 64))
		}
		var decoded map[string]any
		if jerr := json.Unmarshal([]byte(stdin), &decoded); jerr != nil {
			t.Errorf("stdin not JSON: %v (%q)", jerr, stdin)
		}
		return lpOK(t, lpStateMap("{XYZ}", "9.9.9")), "", nil
	})()

	resp, err := lp.runEnvelope(context.Background(), "Create", LegacyPackageInput{Name: "test"}, "Emit-OK $null")
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if !resp.OK {
		t.Errorf("ok = false: %+v", resp)
	}
}

// Marshal-error path: channels are unsupported by encoding/json.
func TestLPRunEnvelope_MarshalError(t *testing.T) {
	lp := lpNewClient(t)
	type bad struct {
		C chan int `json:"c"`
	}
	_, err := lp.runEnvelope(context.Background(), "Create", bad{C: make(chan int)}, "")
	if !IsLegacyPackageError(err, "unknown") {
		t.Fatalf("expected marshal error → unknown, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// CRUD methods
// ---------------------------------------------------------------------------

func TestLPCreate_Happy(t *testing.T) {
	lp := lpNewClient(t)
	defer stubLPInput(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return lpOK(t, lpStateMap("{ABC}", "1.0.0")), "", nil
	})()

	st, err := lp.Create(context.Background(), LegacyPackageInput{
		Name: "demo", InstallerType: "msi", SourcePath: `C:\inst.msi`,
	})
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if st == nil || st.ID != "{ABC}" || st.InstalledVersion != "1.0.0" {
		t.Errorf("state = %+v", st)
	}
}

func TestLPCreate_Transport(t *testing.T) {
	lp := lpNewClient(t)
	defer stubLPInput(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return "", "", errors.New("connection reset")
	})()

	_, err := lp.Create(context.Background(), LegacyPackageInput{Name: "demo"})
	if !IsLegacyPackageError(err, "unknown") {
		t.Errorf("kind = %v", err)
	}
}

func TestLPRead_Happy(t *testing.T) {
	lp := lpNewClient(t)
	defer stubLPInput(func(_ context.Context, _ *Client, _, stdin string) (string, string, error) {
		if !strings.Contains(stdin, `"id":"{ABC}"`) {
			t.Errorf("stdin missing id: %q", stdin)
		}
		return lpOK(t, lpStateMap("{ABC}", "2.0.0")), "", nil
	})()

	st, err := lp.Read(context.Background(), "{ABC}")
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if st == nil || st.InstalledVersion != "2.0.0" {
		t.Errorf("state = %+v", st)
	}
}

func TestLPRead_Absent(t *testing.T) {
	lp := lpNewClient(t)
	defer stubLPInput(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return lpOKNull(), "", nil
	})()

	st, err := lp.Read(context.Background(), "{GONE}")
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if st != nil {
		t.Errorf("expected nil state, got %+v", st)
	}
}

func TestLPRead_EmitErr(t *testing.T) {
	lp := lpNewClient(t)
	defer stubLPInput(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return lpErr(t, "permission_denied", "registry locked"), "", nil
	})()

	_, err := lp.Read(context.Background(), "{ABC}")
	if !IsLegacyPackageError(err, "permission_denied") {
		t.Errorf("kind = %v", err)
	}
}

func TestLPUpdate_DelegatesToRead(t *testing.T) {
	lp := lpNewClient(t)
	calls := 0
	defer stubLPInput(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		calls++
		return lpOK(t, lpStateMap("{ABC}", "1.5.0")), "", nil
	})()

	st, err := lp.Update(context.Background(), "{ABC}", LegacyPackageInput{TimeoutSeconds: 600})
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if st.InstalledVersion != "1.5.0" {
		t.Errorf("state = %+v", st)
	}
	if calls != 1 {
		t.Errorf("expected 1 PS call, got %d", calls)
	}
}

func TestLPUpdate_PropagatesError(t *testing.T) {
	lp := lpNewClient(t)
	defer stubLPInput(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return lpErr(t, "unknown", "boom"), "", nil
	})()

	_, err := lp.Update(context.Background(), "{ABC}", LegacyPackageInput{})
	if !IsLegacyPackageError(err, "unknown") {
		t.Errorf("kind = %v", err)
	}
}

func TestLPDelete_Happy(t *testing.T) {
	lp := lpNewClient(t)
	defer stubLPInput(func(_ context.Context, _ *Client, _, stdin string) (string, string, error) {
		if !strings.Contains(stdin, `"id":"{ABC}"`) {
			t.Errorf("stdin missing id: %q", stdin)
		}
		return lpOK(t, nil), "", nil
	})()

	if err := lp.Delete(context.Background(), "{ABC}", LegacyPackageInput{}); err != nil {
		t.Fatalf("unexpected: %v", err)
	}
}

func TestLPDelete_EmitErr(t *testing.T) {
	lp := lpNewClient(t)
	defer stubLPInput(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return lpErr(t, "exit_code_invalid", "1603"), "", nil
	})()

	err := lp.Delete(context.Background(), "{ABC}", LegacyPackageInput{})
	if !IsLegacyPackageError(err, "exit_code_invalid") {
		t.Errorf("kind = %v", err)
	}
}

// safeHead returns the first n runes (or fewer) of s.
func safeHead(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// ---------------------------------------------------------------------------
// display_name_match (issue #405)
// ---------------------------------------------------------------------------

func TestLPUninstallEntry_MatchModes(t *testing.T) {
	for _, want := range []string{
		"[string]$MatchMode",
		"'wildcard'",
		"'regex'",
		"'exact'",
		"'legacy'",
		"if ($dn -ceq $Pattern)",
		"$mode.ToLowerInvariant()",
	} {
		if !strings.Contains(lpRemainder, want) {
			t.Errorf("Get-LpUninstallEntry is missing match-mode fragment %q", want)
		}
	}
	// Legacy must reproduce the v0 union bit-for-bit: -like, then -match,
	// each under a silent catch.
	legacyIdx := strings.Index(lpRemainder, "default {")
	if legacyIdx < 0 {
		t.Fatal("Get-LpUninstallEntry is missing the legacy default branch")
	}
	legacyBranch := lpRemainder[legacyIdx:]
	for _, want := range []string{
		"if ($dn -like $Pattern) { $matched = $true } } catch {}",
		"if ($dn -match $Pattern) { $matched = $true } } catch {}",
	} {
		if !strings.Contains(legacyBranch, want) {
			t.Errorf("legacy branch changed, missing %q", want)
		}
	}
	// Explicit modes must surface invalid patterns instead of swallowing
	// them: both -like and -match failures rethrow outside legacy.
	if !strings.Contains(lpRemainder, "} catch { throw }") {
		t.Error("wildcard/regex branches must rethrow match errors (invalid_parameter)")
	}
}

// TestLPUninstallEntry_EmptyResultIsBare is the regression test for the
// salvo-6 live finding: returning comma-wrapped ToArray() on an empty
// ArrayList yields a 1-element array containing an empty array, so every
// caller testing entries Count -eq 0 saw a phantom match (empty id,
// installed=true) instead of the not-found path. That phantom froze EXE
// drift detection, broke EXE delete idempotence (no_uninstall_string on a
// missing package) and corrupted fresh state on Create read-back. An empty
// result must be returned bare; the comma form stays for non-empty results
// so a single match is still an array.
func TestLPUninstallEntry_EmptyResultIsBare(t *testing.T) {
	guard := "if ($found.Count -eq 0) { return }"
	comma := "return ,$found.ToArray()"
	guardIdx := strings.Index(lpRemainder, guard)
	if guardIdx < 0 {
		t.Fatalf("Get-LpUninstallEntry is missing the empty-result guard %q", guard)
	}
	// Only the code return counts: the doc comment above the guard names
	// the comma form, so scope the search to the function tail.
	tail := lpRemainder[guardIdx+len(guard):]
	if !strings.Contains(tail, comma) {
		t.Fatalf("Get-LpUninstallEntry is missing %q after the guard", comma)
	}
	if n := strings.Count(tail, comma); n != 1 {
		t.Errorf("expected exactly one comma-wrapped return after the guard, found %d", n)
	}
}

// TestLPDeleteScript_VerifiesExeRemoval is the regression test for the
// salvo-6 live finding: an EXE uninstaller whose parent exits 0 without
// doing the work (NSIS TEMP child dying under the persistent REPL session)
// was reported as success and Terraform dropped a still-installed package
// from state. Delete must confirm the Uninstall entry is really gone
// (bounded poll for self-relocating uninstallers) and fail loud with
// still_installed instead of a silent success. Since #652 the MSI path
// confirms too (via the ProductState-aware Confirm-LpMsiGone -- see
// TestLPDeleteScript_VerifiesMsiRemoval); the EXE branch keeps its
// Confirm-LpGone entry poll unchanged.
func TestLPDeleteScript_VerifiesExeRemoval(t *testing.T) {
	if !strings.Contains(lpRemainder, "function Confirm-LpGone") {
		t.Fatal("lpRemainder is missing the Confirm-LpGone helper")
	}
	for _, want := range []string{
		"Confirm-LpGone -Id $id -Type 'exe'",
		"Emit-Err 'still_installed'",
	} {
		if !strings.Contains(lpDeleteBody, want) {
			t.Errorf("delete script is missing %q", want)
		}
	}
	// The EXE branch keeps the plain entry poll and must not pick up the
	// MSI ProductState probe; the MSI branch now confirms with
	// Confirm-LpMsiGone instead of trusting the exit code (#652). The
	// still_installed/success ordering below is computed within the EXE
	// slice only: searching the whole body would hit the MSI
	// still_installed first and make the EXE assertion vacuous.
	msiIdx := strings.Index(lpDeleteBody, "if ($isMsi)")
	exeIdx := strings.Index(lpDeleteBody, "# EXE branch")
	if msiIdx < 0 || exeIdx < 0 || msiIdx > exeIdx {
		t.Fatal("delete script layout changed (if ($isMsi) / # EXE branch)")
	}
	exeBody := lpDeleteBody[exeIdx:]
	stillIdx := strings.Index(exeBody, "Emit-Err 'still_installed'")
	okIdx := strings.LastIndex(exeBody, "Emit-OK $null")
	if stillIdx < 0 || okIdx < 0 || stillIdx > okIdx {
		t.Error("EXE still_installed must precede the EXE-branch success envelope")
	}
	if !strings.Contains(lpDeleteBody[msiIdx:exeIdx], "Confirm-LpMsiGone") {
		t.Error("MSI delete path must confirm removal via Confirm-LpMsiGone (#652)")
	}
	if strings.Contains(exeBody, "Confirm-LpMsiGone") {
		t.Error("EXE delete path must keep Confirm-LpGone and not use Confirm-LpMsiGone")
	}
	if strings.Contains(exeBody, "ProductState") {
		t.Error("EXE delete path must stay untouched by the MSI ProductState probe")
	}
}

// TestLPDeleteScript_VerifiesMsiRemoval pins the #652 MSI post-condition:
// after an acceptable msiexec exit code, Delete must confirm the product
// is gone (Uninstall entry absent, or ProductState no longer in
// {3,4,5} when an entry key remains -- ProductState authoritative,
// mirroring lpReadBody) before deleting the uninstall log or reporting
// success. Exit 3010 (reboot required) skips the confirm. Exit 1605
// (ERROR_UNKNOWN_PRODUCT, e.g. a retry after still_installed left an
// empty Uninstall key behind) reaches the same confirm instead of being
// rejected as exit_code_invalid, without needing to be in
// valid_exit_codes. A COM probe failure fails closed as
// msi_inspect_failed, a lingering product as still_installed with
// exit_code+log_path context, and both retain the log (they return
// before its deletion).
func TestLPDeleteScript_VerifiesMsiRemoval(t *testing.T) {
	helperIdx := strings.Index(lpRemainder, "function Confirm-LpMsiGone")
	if helperIdx < 0 {
		t.Fatal("lpRemainder is missing the Confirm-LpMsiGone helper (#652)")
	}
	helper := lpRemainder[helperIdx:]
	if next := strings.Index(helper, "function Invoke-LpProcess"); next >= 0 {
		helper = helper[:next]
	}
	for _, want := range []string{
		"Get-LpUninstallEntry -Id $Id -Type 'msi' -Pattern ''",
		"[int]$msiInst.ProductState($Id)",
		"-notin @(3, 4, 5)",
		"for ($i = 0; $i -lt 30; $i++)",
		"Start-Sleep -Seconds 2",
	} {
		if !strings.Contains(helper, want) {
			t.Errorf("Confirm-LpMsiGone is missing %q", want)
		}
	}

	msiIdx := strings.Index(lpDeleteBody, "if ($isMsi)")
	exeIdx := strings.Index(lpDeleteBody, "# EXE branch")
	if msiIdx < 0 || exeIdx < 0 || msiIdx > exeIdx {
		t.Fatal("delete script layout changed (if ($isMsi) / # EXE branch)")
	}
	msiBody := lpDeleteBody[msiIdx:exeIdx]
	for _, want := range []string{
		"Confirm-LpMsiGone -Id $id",
		"Emit-Err 'msi_inspect_failed'",
		"Emit-Err 'still_installed'",
		"log_path = $logPath",
		"exit_code = [string]$exitCode",
		// 1605 retry path: the valid-exit-code rejection must exempt
		// 1605 so it reaches the confirm poll below (gone = success,
		// still present = still_installed) instead of deadlocking as
		// exit_code_invalid on a retry with an empty Uninstall key left.
		"($valid -notcontains $exitCode) -and ($exitCode -ne 1605)",
	} {
		if !strings.Contains(msiBody, want) {
			t.Errorf("MSI delete branch is missing %q (#652)", want)
		}
	}
	// Exit 3010 is the reboot-required exception: the confirm poll is
	// guarded by $exitCode -ne 3010, so 3010 (already required to be in
	// valid_exit_codes by the check above) succeeds without confirming.
	bypassIdx := strings.Index(msiBody, "$exitCode -ne 3010")
	retry1605Idx := strings.Index(msiBody, "$exitCode -ne 1605")
	confirmIdx := strings.Index(msiBody, "Confirm-LpMsiGone -Id $id")
	if bypassIdx < 0 || confirmIdx < 0 || bypassIdx > confirmIdx {
		t.Errorf("3010 bypass must guard the MSI confirm (bypass=%d confirm=%d)", bypassIdx, confirmIdx)
	}
	// 1605 retry path: the valid-code rejection exempts 1605 before the
	// confirm, and a confirmed-gone 1605 then takes the same success
	// path (log deletion, then Emit-OK) as any other confirmed remove.
	if retry1605Idx < 0 || retry1605Idx > confirmIdx {
		t.Errorf("1605 exemption must precede the MSI confirm (retry1605=%d confirm=%d)", retry1605Idx, confirmIdx)
	}
	// Confirm (and its failure emits) must precede the uninstall-log
	// deletion, which must precede the MSI success envelope: on
	// still_installed/msi_inspect_failed the log is retained.
	inspectIdx := strings.Index(msiBody, "Emit-Err 'msi_inspect_failed'")
	stillIdx := strings.Index(msiBody, "Emit-Err 'still_installed'")
	logDelIdx := strings.Index(msiBody, "Remove-Item -LiteralPath $logPath")
	okIdx := strings.LastIndex(msiBody, "Emit-OK $null")
	if retry1605Idx < 0 || inspectIdx < 0 || stillIdx < 0 || logDelIdx < 0 || okIdx < 0 {
		t.Fatalf("MSI delete branch is missing confirm/log-delete/emit markers (retry1605=%d inspect=%d still=%d logdel=%d ok=%d)", retry1605Idx, inspectIdx, stillIdx, logDelIdx, okIdx)
	}
	if retry1605Idx >= confirmIdx || confirmIdx >= inspectIdx || inspectIdx >= logDelIdx || stillIdx >= logDelIdx || logDelIdx >= okIdx {
		t.Errorf("1605 exemption and MSI confirm failures must precede log deletion and the success envelope (retry1605=%d confirm=%d inspect=%d still=%d logdel=%d ok=%d)", retry1605Idx, confirmIdx, inspectIdx, stillIdx, logDelIdx, okIdx)
	}
}

func TestLPCreate_ThreadsDisplayNameMatch(t *testing.T) {
	for _, want := range []string{
		"$lpSearchMode = [string]$cfg.display_name_match",
		"$searchMode = $lpSearchMode",
		"-MatchMode $searchMode",
		"Emit-Err 'invalid_parameter' (\"invalid display_name_pattern '\"",
		"display_name_match = $searchMode",
	} {
		if !strings.Contains(lpCreateBody, want) {
			t.Errorf("lpCreateBody is missing display_name_match fragment %q", want)
		}
	}
	// Read/Delete lookups are exact-Id (-ceq) only and stay untouched: no
	// MatchMode threading there.
	for _, body := range []string{lpReadBody, lpDeleteBody} {
		if strings.Contains(body, "MatchMode") {
			t.Error("read/delete bodies must keep the exact-Id lookup untouched (no MatchMode)")
		}
	}
}

func TestLPCreate_PayloadCarriesDisplayNameMatch(t *testing.T) {
	lp := lpNewClient(t)
	defer stubLPInput(func(_ context.Context, _ *Client, _, stdin string) (string, string, error) {
		if !strings.Contains(stdin, `"display_name_match":"regex"`) {
			t.Errorf("stdin missing display_name_match: %q", stdin)
		}
		if !strings.Contains(stdin, `"display_name_pattern":"^VLC.*$"`) {
			t.Errorf("stdin missing display_name_pattern: %q", stdin)
		}
		return lpOK(t, lpStateMap("VLC media player", "3.0.20")), "", nil
	})()

	st, err := lp.Create(context.Background(), LegacyPackageInput{
		Name: "vlc", InstallerType: "exe", SourcePath: `C:\vlc.exe`,
		DisplayNamePattern: "^VLC.*$", DisplayNameMatch: "regex",
	})
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if st == nil || st.ID != "VLC media player" {
		t.Errorf("state = %+v", st)
	}
}

func TestLPInput_DisplayNameMatchJSONTag(t *testing.T) {
	raw, err := json.Marshal(LegacyPackageInput{DisplayNameMatch: "exact"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(raw), `"display_name_match":"exact"`) {
		t.Errorf("JSON tag wrong: %s", raw)
	}
	// Omitted when empty so MSI payloads (which ignore the mode) stay clean.
	raw, err = json.Marshal(LegacyPackageInput{Name: "x"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(raw), "display_name_match") {
		t.Errorf("empty DisplayNameMatch must be omitted: %s", raw)
	}
}
