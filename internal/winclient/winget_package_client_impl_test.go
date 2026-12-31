// Package winclient — unit tests for WingetPackageClientImpl.
//
// Tests stub the package-level runPowerShell seam (shared with service.go)
// so no real SSH connection is needed. Coverage targets:
//
//   - WingetPackageError: Error(), Unwrap(), Is(), NewWingetPackageError, IsWingetPackageError
//   - wpMapKind: all known kinds + unknown fallback
//   - wpReplace: placeholder substitution
//   - parseWPState: null data → (nil,nil), valid JSON, invalid JSON
//   - runWPEnvelope: transport error, ctx cancelled, missing JSON, bad JSON, Emit-Err
//   - Install: happy path, already_installed, module_missing, reboot_required, transport
//   - Read: happy path, not-found (null), error
//   - Update: happy path, version_not_available, catalog_error, reboot_required
//   - Uninstall: happy path, reboot_required, resource_in_use context cancel
//   - runRetryable: EC-8 retry (network → success), EC-10 retry (resource_in_use → success)
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

// wpNewClient returns a *WingetPackageClientImpl.
func wpNewClient(t *testing.T) *WingetPackageClientImpl {
	t.Helper()
	c, err := New(Config{Host: "winpkg01", Username: "u", Password: "p", Timeout: 30 * time.Second, InsecureIgnoreHostKey: BoolPtr(true)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return NewWingetPackageClient(c)
}

// wpOK returns a JSON ok-envelope with the supplied data value.
func wpOK(t *testing.T, data any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		t.Fatalf("wpOK marshal: %v", err)
	}
	return string(b) + "\n"
}

// wpOKNull returns a JSON ok-envelope with data=null (package absent in Read).
func wpOKNull() string { return `{"ok":true,"data":null}` + "\n" }

// wpStateData returns a minimal valid wpJSONState map for the given package.
func wpStateData(pkgID, src, ver, name string) map[string]any {
	return map[string]any{
		"package_id":        pkgID,
		"source":            src,
		"installed_version": ver,
		"name":              name,
		"reboot_required":   false,
	}
}

// wpStateDataReboot returns a state map with reboot_required=true.
func wpStateDataReboot(pkgID, src, ver, name string) map[string]any {
	return map[string]any{
		"package_id":        pkgID,
		"source":            src,
		"installed_version": ver,
		"name":              name,
		"reboot_required":   true,
	}
}

// wpStateDataAvail returns a state map carrying an available_version
// (track_latest enhancement); wpStateData/wpStateDataReboot stay unchanged so
// existing call sites keep exercising the missing-key path.
func wpStateDataAvail(pkgID, ver, avail, name string) map[string]any {
	return map[string]any{
		"package_id":        pkgID,
		"source":            "winget",
		"installed_version": ver,
		"available_version": avail,
		"name":              name,
		"reboot_required":   false,
	}
}

// wpResponse captures one stubbed PS call.
type wpResponse struct {
	stdout string
	stderr string
	err    error
}

// wpStubSequence stubs runPowerShell with a fixed ordered list of responses.
// After the last one, every subsequent call replays the last entry.
// Returns a restore closure that must be deferred.
func wpStubSequence(responses []wpResponse) func() {
	i := 0
	return stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		r := responses[i]
		if i < len(responses)-1 {
			i++
		}
		return r.stdout, r.stderr, r.err
	})
}

// ---------------------------------------------------------------------------
// WingetPackageError
// ---------------------------------------------------------------------------

func TestWPError_ErrorWithCause(t *testing.T) {
	cause := errors.New("transport failed")
	e := NewWingetPackageError(WingetPackageErrorPermission, "access denied", cause,
		map[string]string{"host": "winpkg01"})
	msg := e.Error()
	if !strings.Contains(msg, "permission_denied") {
		t.Errorf("missing kind in error string: %q", msg)
	}
	if !strings.Contains(msg, "access denied") {
		t.Errorf("missing message in error string: %q", msg)
	}
	if !strings.Contains(msg, "transport failed") {
		t.Errorf("missing cause in error string: %q", msg)
	}
}

func TestWPError_ErrorNoCause(t *testing.T) {
	e := NewWingetPackageError(WingetPackageErrorModuleMissing, "module not found", nil, nil)
	msg := e.Error()
	if strings.Contains(msg, "<nil>") {
		t.Errorf("nil cause should not appear in Error(): %q", msg)
	}
	if !strings.Contains(msg, "module_missing") {
		t.Errorf("missing kind: %q", msg)
	}
}

func TestWPError_Unwrap(t *testing.T) {
	cause := errors.New("net error")
	e := NewWingetPackageError(WingetPackageErrorUnknown, "msg", cause, nil)
	if !errors.Is(e, cause) {
		t.Error("Unwrap should return the cause")
	}
	e2 := NewWingetPackageError(WingetPackageErrorUnknown, "msg", nil, nil)
	if e2.Unwrap() != nil {
		t.Error("Unwrap with no cause should return nil")
	}
}

func TestWPError_Is_SameKind(t *testing.T) {
	e := NewWingetPackageError(WingetPackageErrorAlreadyInstalled, "dup", nil, nil)
	if !errors.Is(e, ErrWingetPackageAlreadyInstalled) {
		t.Error("errors.Is should match on same kind")
	}
}

func TestWPError_Is_DifferentKind(t *testing.T) {
	e := NewWingetPackageError(WingetPackageErrorAlreadyInstalled, "dup", nil, nil)
	if errors.Is(e, ErrWingetPackageModuleMissing) {
		t.Error("errors.Is should NOT match across different kinds")
	}
}

func TestWPError_Is_NotWPError(t *testing.T) {
	e := NewWingetPackageError(WingetPackageErrorUnknown, "x", nil, nil)
	if e.Is(errors.New("plain")) {
		t.Error("Is should return false for non-WingetPackageError targets")
	}
}

func TestWPError_Is_AllSentinels(t *testing.T) {
	cases := []struct {
		kind     WingetPackageErrorKind
		sentinel *WingetPackageError
	}{
		{WingetPackageErrorModuleMissing, ErrWingetPackageModuleMissing},
		{WingetPackageErrorAlreadyInstalled, ErrWingetPackageAlreadyInstalled},
		{WingetPackageErrorVersionNotAvailable, ErrWingetPackageVersionNotAvailable},
		{WingetPackageErrorBlockedByPolicy, ErrWingetPackageBlockedByPolicy},
		{WingetPackageErrorPermission, ErrWingetPackagePermission},
		{WingetPackageErrorSourceUnreachable, ErrWingetPackageSourceUnreachable},
		{WingetPackageErrorCatalogError, ErrWingetPackageCatalogError},
		{WingetPackageErrorResourceInUse, ErrWingetPackageResourceInUse},
		{WingetPackageErrorInstallNotConverged, ErrWingetPackageInstallNotConverged},
		{WingetPackageErrorUninstallNotConverged, ErrWingetPackageUninstallNotConverged},
		{WingetPackageErrorUnknown, ErrWingetPackageUnknown},
	}
	for _, tc := range cases {
		e := NewWingetPackageError(tc.kind, "test", nil, nil)
		if !errors.Is(e, tc.sentinel) {
			t.Errorf("errors.Is(%v, sentinel) should be true", tc.kind)
		}
	}
}

func TestNewWPError_Context(t *testing.T) {
	ctx := map[string]string{"package_id": "Foo.Bar", "host": "winpkg01"}
	e := NewWingetPackageError(WingetPackageErrorVersionNotAvailable, "bad version", nil, ctx)
	if e.Kind != WingetPackageErrorVersionNotAvailable {
		t.Errorf("kind = %q", e.Kind)
	}
	if e.Context["package_id"] != "Foo.Bar" {
		t.Error("context not preserved")
	}
}

func TestIsWPError_Match(t *testing.T) {
	e := NewWingetPackageError(WingetPackageErrorModuleMissing, "no module", nil, nil)
	if !IsWingetPackageError(e, WingetPackageErrorModuleMissing) {
		t.Error("should match on kind")
	}
}

func TestIsWPError_WrongKind(t *testing.T) {
	e := NewWingetPackageError(WingetPackageErrorModuleMissing, "no module", nil, nil)
	if IsWingetPackageError(e, WingetPackageErrorPermission) {
		t.Error("should NOT match on wrong kind")
	}
}

func TestIsWPError_PlainError(t *testing.T) {
	if IsWingetPackageError(errors.New("plain"), WingetPackageErrorModuleMissing) {
		t.Error("plain error should not be a WingetPackageError")
	}
}

func TestIsWPError_NilError(t *testing.T) {
	if IsWingetPackageError(nil, WingetPackageErrorModuleMissing) {
		t.Error("nil error should return false")
	}
}

// ---------------------------------------------------------------------------
// wpMapKind
// ---------------------------------------------------------------------------

func TestWPMapKind_AllKnown(t *testing.T) {
	cases := []struct {
		in   string
		want WingetPackageErrorKind
	}{
		{"module_missing", WingetPackageErrorModuleMissing},
		{"already_installed", WingetPackageErrorAlreadyInstalled},
		{"version_not_available", WingetPackageErrorVersionNotAvailable},
		{"blocked_by_policy", WingetPackageErrorBlockedByPolicy},
		{"permission_denied", WingetPackageErrorPermission},
		{"source_unreachable", WingetPackageErrorSourceUnreachable},
		{"catalog_error", WingetPackageErrorCatalogError},
		{"resource_in_use", WingetPackageErrorResourceInUse},
		{"upgrade_not_converged", WingetPackageErrorUpgradeNotConverged},
		{"install_not_converged", WingetPackageErrorInstallNotConverged},
		{"uninstall_not_converged", WingetPackageErrorUninstallNotConverged},
		{"insufficient_disk_space", WingetPackageErrorInsufficientDiskSpace},
	}
	for _, tc := range cases {
		got := wpMapKind(tc.in)
		if got != tc.want {
			t.Errorf("wpMapKind(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestWPMapKind_UnknownFallback(t *testing.T) {
	for _, bad := range []string{"", "garbage", "UNKNOWN", "foo"} {
		got := wpMapKind(bad)
		if got != WingetPackageErrorUnknown {
			t.Errorf("wpMapKind(%q) = %q, want unknown", bad, got)
		}
	}
}

func TestWPClassifierRecognizesNetworkFailures(t *testing.T) {
	// winget's human-readable output is localized, so failures are classified
	// from process exit codes (HRESULTs), not message text. The $WG_NETWORK
	// set must be non-empty and Classify-WG must map it to source_unreachable.
	if !strings.Contains(wpHeader, "$WG_NETWORK") {
		t.Fatal("wpHeader must define the $WG_NETWORK exit-code set")
	}
	if !strings.Contains(wpHeader, "'source_unreachable'") {
		t.Fatal("Classify-WG must map network failures to 'source_unreachable'")
	}
}

func TestWPClassifierMapsNoApplicationsFoundToCatalogError(t *testing.T) {
	// "winget install/upgrade" resolving an unknown id exits NO_APPLICATIONS_FOUND
	// (0x8A150014). That must surface as catalog_error (actionable), not
	// unknown. The mapping lives in the PowerShell Classify-WG function, so pin
	// the script text.
	found := false
	for _, line := range strings.Split(wpHeader, "\n") {
		if strings.Contains(line, "$WG_NO_APPS") && strings.Contains(line, "catalog_error") {
			found = true
		}
	}
	if !found {
		t.Fatal("Classify-WG must map $WG_NO_APPS to 'catalog_error'")
	}
}

// ---------------------------------------------------------------------------
// wpReplace
// ---------------------------------------------------------------------------

func TestWPReplace_BasicSubstitution(t *testing.T) {
	tmpl := "@@ID@@ @@SRC@@ @@VER@@ @@OVERRIDE@@"
	got := wpReplace(tmpl, "Foo.Bar", "winget", "1.0", "")
	if !strings.Contains(got, "'Foo.Bar'") {
		t.Errorf("missing quoted ID: %q", got)
	}
	if !strings.Contains(got, "'winget'") {
		t.Errorf("missing quoted source: %q", got)
	}
	if !strings.Contains(got, "'1.0'") {
		t.Errorf("missing quoted version: %q", got)
	}
}

func TestWPReplace_EmptyVersion(t *testing.T) {
	tmpl := "@@VER@@"
	got := wpReplace(tmpl, "Foo.Bar", "winget", "", "")
	// psQuote("") = "''"
	if got != "''" {
		t.Errorf("empty version should become '': got %q", got)
	}
}

func TestWPReplace_OverrideWithSingleQuote(t *testing.T) {
	// psQuote escapes single quotes by doubling them
	tmpl := "@@OVERRIDE@@"
	got := wpReplace(tmpl, "Foo", "winget", "", "it's")
	if !strings.Contains(got, "it''s") {
		t.Errorf("single quote should be escaped: %q", got)
	}
}

func TestWPReplace_PlaceholderAbsent(t *testing.T) {
	tmpl := "no placeholders here"
	got := wpReplace(tmpl, "Foo", "winget", "1.0", "")
	if got != tmpl {
		t.Errorf("template without placeholders should be unchanged: %q", got)
	}
}

// ---------------------------------------------------------------------------
// parseWPState
// ---------------------------------------------------------------------------

func TestParseWPState_NullData(t *testing.T) {
	resp := &psResponse{OK: true, Data: json.RawMessage("null")}
	st, err := parseWPState(resp)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if st != nil {
		t.Errorf("expected nil state for null data, got %+v", st)
	}
}

func TestParseWPState_NilData(t *testing.T) {
	resp := &psResponse{OK: true, Data: nil}
	st, err := parseWPState(resp)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if st != nil {
		t.Errorf("expected nil state for nil data, got %+v", st)
	}
}

func TestParseWPState_ValidJSON(t *testing.T) {
	raw := `{
		"package_id": "Microsoft.VisualStudioCode",
		"source": "winget",
		"installed_version": "1.85.2",
		"name": "Visual Studio Code",
		"reboot_required": false
	}`
	resp := &psResponse{OK: true, Data: json.RawMessage(raw)}
	st, err := parseWPState(resp)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if st == nil {
		t.Fatal("expected non-nil state")
	}
	if st.PackageID != "Microsoft.VisualStudioCode" {
		t.Errorf("PackageID = %q", st.PackageID)
	}
	if st.Source != "winget" {
		t.Errorf("Source = %q", st.Source)
	}
	if st.InstalledVersion != "1.85.2" {
		t.Errorf("InstalledVersion = %q", st.InstalledVersion)
	}
	if st.Name != "Visual Studio Code" {
		t.Errorf("Name = %q", st.Name)
	}
	if st.RebootRequired {
		t.Error("RebootRequired should be false")
	}
}

func TestParseWPState_RebootRequired(t *testing.T) {
	raw := `{
		"package_id": "Foo.Bar",
		"source": "winget",
		"installed_version": "2.0",
		"name": "Foo Bar",
		"reboot_required": true
	}`
	resp := &psResponse{OK: true, Data: json.RawMessage(raw)}
	st, err := parseWPState(resp)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if st == nil {
		t.Fatal("expected non-nil state")
	}
	if !st.RebootRequired {
		t.Error("RebootRequired should be true")
	}
}

func TestParseWPState_AvailableVersionMapped(t *testing.T) {
	raw := `{
		"package_id": "Microsoft.PowerShell",
		"source": "winget",
		"installed_version": "7.4.6.0",
		"available_version": "7.7.0",
		"name": "PowerShell 7-x64",
		"reboot_required": true
	}`
	resp := &psResponse{OK: true, Data: json.RawMessage(raw)}
	st, err := parseWPState(resp)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if st == nil {
		t.Fatal("expected non-nil state")
	}
	if st.AvailableVersion != "7.7.0" {
		t.Errorf("AvailableVersion = %q, want 7.7.0", st.AvailableVersion)
	}
	if st.InstalledVersion != "7.4.6.0" {
		t.Errorf("InstalledVersion = %q, want 7.4.6.0", st.InstalledVersion)
	}
	if !st.RebootRequired {
		t.Error("RebootRequired should be preserved as true")
	}
}

func TestParseWPState_MissingAvailableVersionIsEmpty(t *testing.T) {
	// Missing key (legacy maps / degraded probe omitting the field) -> "".
	raw := `{
		"package_id": "Foo.Bar",
		"source": "winget",
		"installed_version": "1.0",
		"name": "Foo Bar",
		"reboot_required": false
	}`
	resp := &psResponse{OK: true, Data: json.RawMessage(raw)}
	st, err := parseWPState(resp)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if st == nil {
		t.Fatal("expected non-nil state")
	}
	if st.AvailableVersion != "" {
		t.Errorf("AvailableVersion = %q, want empty for missing key", st.AvailableVersion)
	}
	if st.RebootRequired {
		t.Error("RebootRequired should be false")
	}
}

func TestParseWPState_InvalidJSON(t *testing.T) {
	resp := &psResponse{OK: true, Data: json.RawMessage(`{not valid json`)}
	st, err := parseWPState(resp)
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
	if st != nil {
		t.Error("state should be nil on error")
	}
	if !IsWingetPackageError(err, WingetPackageErrorUnknown) {
		t.Errorf("expected unknown error kind, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// runWPEnvelope — transport / envelope parsing errors
// ---------------------------------------------------------------------------

func TestWPRunEnvelope_TransportError(t *testing.T) {
	wp := wpNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "connection refused", errors.New("dial error")
	})()

	_, err := wp.runWPEnvelope(context.Background(), "Read", "Foo.Bar", "script")
	if err == nil {
		t.Fatal("expected transport error")
	}
	if !IsWingetPackageError(err, WingetPackageErrorUnknown) {
		t.Errorf("transport error should map to unknown, got %v", err)
	}
}

func TestWPRunEnvelope_ContextCancelled(t *testing.T) {
	wp := wpNewClient(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already cancelled

	defer stubRun(func(innerCtx context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", innerCtx.Err()
	})()

	_, err := wp.runWPEnvelope(ctx, "Install", "Foo.Bar", "script")
	if err == nil {
		t.Fatal("expected error for cancelled context")
	}
	if !IsWingetPackageError(err, WingetPackageErrorUnknown) {
		t.Errorf("cancelled context should map to unknown, got %v", err)
	}
}

func TestWPRunEnvelope_NoJSONInOutput(t *testing.T) {
	wp := wpNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "no json here\n", "", nil
	})()

	_, err := wp.runWPEnvelope(context.Background(), "Read", "Foo.Bar", "script")
	if err == nil {
		t.Fatal("expected error for missing JSON")
	}
	if !IsWingetPackageError(err, WingetPackageErrorUnknown) {
		t.Errorf("missing JSON should map to unknown, got %v", err)
	}
}

func TestWPRunEnvelope_InvalidJSONEnvelope(t *testing.T) {
	wp := wpNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return `{not valid json}` + "\n", "", nil
	})()

	_, err := wp.runWPEnvelope(context.Background(), "Read", "Foo.Bar", "script")
	if err == nil {
		t.Fatal("expected error for invalid JSON envelope")
	}
	if !IsWingetPackageError(err, WingetPackageErrorUnknown) {
		t.Errorf("invalid JSON should map to unknown, got %v", err)
	}
}

func TestWPRunEnvelope_EmitErrResponse(t *testing.T) {
	wp := wpNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return `{"ok":false,"kind":"module_missing","message":"module not available","context":{}}` + "\n", "", nil
	})()

	_, err := wp.runWPEnvelope(context.Background(), "Install", "Foo.Bar", "script")
	if err == nil {
		t.Fatal("expected error from Emit-Err response")
	}
	if !IsWingetPackageError(err, WingetPackageErrorModuleMissing) {
		t.Errorf("expected module_missing, got %v", err)
	}
}

func TestWPRunEnvelope_EmitOK_ReturnsResp(t *testing.T) {
	wp := wpNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return `{"ok":true,"data":null}` + "\n", "", nil
	})()

	resp, err := wp.runWPEnvelope(context.Background(), "Read", "Foo.Bar", "script")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp == nil {
		t.Fatal("expected non-nil response")
	}
	if !resp.OK {
		t.Error("response should be OK")
	}
}

// ---------------------------------------------------------------------------
// Install — happy paths and errors
// ---------------------------------------------------------------------------

func TestWPInstall_HappyPath(t *testing.T) {
	wp := wpNewClient(t)
	data := wpStateData("Microsoft.VisualStudioCode", "winget", "1.85.2", "Visual Studio Code")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	st, err := wp.Install(context.Background(), WingetPackageInput{
		PackageID: "Microsoft.VisualStudioCode",
		Source:    "winget",
		Version:   "1.85.2",
	})
	if err != nil {
		t.Fatalf("Install error: %v", err)
	}
	if st == nil {
		t.Fatal("expected non-nil state")
	}
	if st.PackageID != "Microsoft.VisualStudioCode" {
		t.Errorf("PackageID = %q", st.PackageID)
	}
	if st.InstalledVersion != "1.85.2" {
		t.Errorf("InstalledVersion = %q", st.InstalledVersion)
	}
}

func TestWPInstall_HappyPath_LatestVersion(t *testing.T) {
	wp := wpNewClient(t)
	data := wpStateData("7zip.7zip", "winget", "24.8.0", "7-Zip")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	st, err := wp.Install(context.Background(), WingetPackageInput{
		PackageID: "7zip.7zip",
		Source:    "winget",
		// no version → latest
	})
	if err != nil {
		t.Fatalf("Install error: %v", err)
	}
	if st == nil {
		t.Fatal("expected non-nil state")
	}
	if st.Source != "winget" {
		t.Errorf("Source = %q", st.Source)
	}
}

func TestWPInstall_WithOverride(t *testing.T) {
	wp := wpNewClient(t)
	data := wpStateData("Notepad++.Notepad++", "winget", "8.6.0", "Notepad++")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	st, err := wp.Install(context.Background(), WingetPackageInput{
		PackageID: "Notepad++.Notepad++",
		Source:    "winget",
		Override:  "/S /allusers",
	})
	if err != nil {
		t.Fatalf("Install error: %v", err)
	}
	if st == nil {
		t.Fatal("expected non-nil state")
	}
}

func TestWPInstall_RebootRequired(t *testing.T) {
	wp := wpNewClient(t)
	data := wpStateDataReboot("Some.Pkg", "winget", "1.0", "Some Package")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	st, err := wp.Install(context.Background(), WingetPackageInput{
		PackageID: "Some.Pkg",
		Source:    "winget",
	})
	if err != nil {
		t.Fatalf("Install error: %v", err)
	}
	if st == nil {
		t.Fatal("expected non-nil state")
	}
	if !st.RebootRequired {
		t.Error("expected RebootRequired=true")
	}
}

func TestWPInstall_AlreadyInstalled(t *testing.T) {
	wp := wpNewClient(t)
	defer wpStubSequence([]wpResponse{
		{stdout: `{"ok":false,"kind":"already_installed","message":"already installed","context":{}}` + "\n"},
	})()

	_, err := wp.Install(context.Background(), WingetPackageInput{
		PackageID: "Microsoft.VisualStudioCode",
		Source:    "winget",
	})
	if err == nil {
		t.Fatal("expected already_installed error")
	}
	if !IsWingetPackageError(err, WingetPackageErrorAlreadyInstalled) {
		t.Errorf("expected already_installed, got %v", err)
	}
}

func TestWPInstall_ModuleMissing(t *testing.T) {
	wp := wpNewClient(t)
	defer wpStubSequence([]wpResponse{
		{stdout: `{"ok":false,"kind":"module_missing","message":"module not found","context":{}}` + "\n"},
	})()

	_, err := wp.Install(context.Background(), WingetPackageInput{
		PackageID: "Foo.Bar",
		Source:    "winget",
	})
	if err == nil {
		t.Fatal("expected module_missing error")
	}
	if !IsWingetPackageError(err, WingetPackageErrorModuleMissing) {
		t.Errorf("expected module_missing, got %v", err)
	}
}

func TestWPInstall_VersionNotAvailable(t *testing.T) {
	wp := wpNewClient(t)
	defer wpStubSequence([]wpResponse{
		{stdout: `{"ok":false,"kind":"version_not_available","message":"no installer for this version","context":{}}` + "\n"},
	})()

	_, err := wp.Install(context.Background(), WingetPackageInput{
		PackageID: "Foo.Bar",
		Source:    "winget",
		Version:   "99.0",
	})
	if err == nil {
		t.Fatal("expected version_not_available error")
	}
	if !IsWingetPackageError(err, WingetPackageErrorVersionNotAvailable) {
		t.Errorf("expected version_not_available, got %v", err)
	}
}

func TestWPInstall_BlockedByPolicy(t *testing.T) {
	wp := wpNewClient(t)
	defer wpStubSequence([]wpResponse{
		{stdout: `{"ok":false,"kind":"blocked_by_policy","message":"policy blocked","context":{}}` + "\n"},
	})()

	_, err := wp.Install(context.Background(), WingetPackageInput{
		PackageID: "Store.App",
		Source:    "msstore",
	})
	if err == nil {
		t.Fatal("expected blocked_by_policy error")
	}
	if !IsWingetPackageError(err, WingetPackageErrorBlockedByPolicy) {
		t.Errorf("expected blocked_by_policy, got %v", err)
	}
}

func TestWPInstall_PermissionDenied(t *testing.T) {
	wp := wpNewClient(t)
	defer wpStubSequence([]wpResponse{
		{stdout: `{"ok":false,"kind":"permission_denied","message":"requires elevation","context":{}}` + "\n"},
	})()

	_, err := wp.Install(context.Background(), WingetPackageInput{
		PackageID: "Foo.Bar",
		Source:    "winget",
	})
	if err == nil {
		t.Fatal("expected permission_denied error")
	}
	if !IsWingetPackageError(err, WingetPackageErrorPermission) {
		t.Errorf("expected permission_denied, got %v", err)
	}
}

func TestWPInstall_UnknownStatus(t *testing.T) {
	wp := wpNewClient(t)
	defer wpStubSequence([]wpResponse{
		{stdout: `{"ok":false,"kind":"unknown","message":"unexpected status","context":{}}` + "\n"},
	})()

	_, err := wp.Install(context.Background(), WingetPackageInput{
		PackageID: "Foo.Bar",
		Source:    "winget",
	})
	if err == nil {
		t.Fatal("expected error for unknown status")
	}
	if !IsWingetPackageError(err, WingetPackageErrorUnknown) {
		t.Errorf("expected unknown, got %v", err)
	}
}

func TestWPInstall_TransportError(t *testing.T) {
	wp := wpNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", errors.New("ssh dial")
	})()

	_, err := wp.Install(context.Background(), WingetPackageInput{
		PackageID: "Foo.Bar",
		Source:    "winget",
	})
	if err == nil {
		t.Fatal("expected transport error")
	}
	if !IsWingetPackageError(err, WingetPackageErrorUnknown) {
		t.Errorf("expected unknown, got %v", err)
	}
}

func TestWPInstall_MsStoreSource(t *testing.T) {
	wp := wpNewClient(t)
	data := wpStateData("9NBLGGH4NNS1", "msstore", "1.0.0", "Store App")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	st, err := wp.Install(context.Background(), WingetPackageInput{
		PackageID: "9NBLGGH4NNS1",
		Source:    "msstore",
	})
	if err != nil {
		t.Fatalf("Install error: %v", err)
	}
	if st == nil || st.Source != "msstore" {
		t.Error("expected source=msstore")
	}
}

// ---------------------------------------------------------------------------
// Read — happy paths and errors
// ---------------------------------------------------------------------------

func TestWPRead_HappyPath(t *testing.T) {
	wp := wpNewClient(t)
	data := wpStateData("Microsoft.VisualStudioCode", "winget", "1.85.2", "Visual Studio Code")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	st, err := wp.Read(context.Background(), "Microsoft.VisualStudioCode", "winget")
	if err != nil {
		t.Fatalf("Read error: %v", err)
	}
	if st == nil {
		t.Fatal("expected non-nil state")
	}
	if st.InstalledVersion != "1.85.2" {
		t.Errorf("InstalledVersion = %q", st.InstalledVersion)
	}
	if st.Name != "Visual Studio Code" {
		t.Errorf("Name = %q", st.Name)
	}
}

func TestWPRead_NotFound_NullData(t *testing.T) {
	wp := wpNewClient(t)
	defer wpStubSequence([]wpResponse{{stdout: wpOKNull()}})()

	st, err := wp.Read(context.Background(), "Nonexistent.Package", "winget")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if st != nil {
		t.Errorf("expected nil state for absent package, got %+v", st)
	}
}

func TestWPRead_ModuleMissing(t *testing.T) {
	wp := wpNewClient(t)
	defer wpStubSequence([]wpResponse{
		{stdout: `{"ok":false,"kind":"module_missing","message":"module not found","context":{}}` + "\n"},
	})()

	_, err := wp.Read(context.Background(), "Foo.Bar", "winget")
	if err == nil {
		t.Fatal("expected error")
	}
	if !IsWingetPackageError(err, WingetPackageErrorModuleMissing) {
		t.Errorf("expected module_missing, got %v", err)
	}
}

func TestWPRead_TransportError(t *testing.T) {
	wp := wpNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", errors.New("transport")
	})()

	_, err := wp.Read(context.Background(), "Foo.Bar", "winget")
	if err == nil {
		t.Fatal("expected transport error")
	}
}

func TestWPRead_MsStoreSource(t *testing.T) {
	wp := wpNewClient(t)
	data := wpStateData("9NBLGGH4NNS1", "msstore", "1.0.0", "Store App")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	st, err := wp.Read(context.Background(), "9NBLGGH4NNS1", "msstore")
	if err != nil {
		t.Fatalf("Read error: %v", err)
	}
	if st == nil {
		t.Fatal("expected non-nil state")
	}
	if st.Source != "msstore" {
		t.Errorf("Source = %q", st.Source)
	}
}

func TestWPRead_PermissionDenied(t *testing.T) {
	wp := wpNewClient(t)
	defer wpStubSequence([]wpResponse{
		{stdout: `{"ok":false,"kind":"permission_denied","message":"elevation","context":{}}` + "\n"},
	})()

	_, err := wp.Read(context.Background(), "Foo.Bar", "winget")
	if err == nil {
		t.Fatal("expected error")
	}
	if !IsWingetPackageError(err, WingetPackageErrorPermission) {
		t.Errorf("expected permission_denied, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Update — happy paths and errors
// ---------------------------------------------------------------------------

func TestWPUpdate_HappyPath(t *testing.T) {
	wp := wpNewClient(t)
	data := wpStateData("Microsoft.VisualStudioCode", "winget", "1.86.0", "Visual Studio Code")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	st, err := wp.Update(context.Background(), WingetPackageInput{
		PackageID: "Microsoft.VisualStudioCode",
		Source:    "winget",
		Version:   "1.86.0",
	})
	if err != nil {
		t.Fatalf("Update error: %v", err)
	}
	if st == nil {
		t.Fatal("expected non-nil state")
	}
	if st.InstalledVersion != "1.86.0" {
		t.Errorf("InstalledVersion = %q", st.InstalledVersion)
	}
}

func TestWPUpdate_LatestVersion(t *testing.T) {
	wp := wpNewClient(t)
	data := wpStateData("Foo.Bar", "winget", "3.0.0", "Foo Bar")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	st, err := wp.Update(context.Background(), WingetPackageInput{
		PackageID: "Foo.Bar",
		Source:    "winget",
		// version "" → upgrade to latest
	})
	if err != nil {
		t.Fatalf("Update error: %v", err)
	}
	if st == nil {
		t.Fatal("expected non-nil state")
	}
}

func TestWPUpdate_RebootRequired(t *testing.T) {
	wp := wpNewClient(t)
	data := wpStateDataReboot("Foo.Bar", "winget", "2.0", "Foo Bar")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	st, err := wp.Update(context.Background(), WingetPackageInput{
		PackageID: "Foo.Bar",
		Source:    "winget",
		Version:   "2.0",
	})
	if err != nil {
		t.Fatalf("Update error: %v", err)
	}
	if st == nil || !st.RebootRequired {
		t.Error("expected RebootRequired=true")
	}
}

func TestWPUpdate_VersionNotAvailable(t *testing.T) {
	wp := wpNewClient(t)
	defer wpStubSequence([]wpResponse{
		{stdout: `{"ok":false,"kind":"version_not_available","message":"no installer","context":{}}` + "\n"},
	})()

	_, err := wp.Update(context.Background(), WingetPackageInput{
		PackageID: "Foo.Bar",
		Source:    "winget",
		Version:   "99.0",
	})
	if err == nil {
		t.Fatal("expected version_not_available error")
	}
	if !IsWingetPackageError(err, WingetPackageErrorVersionNotAvailable) {
		t.Errorf("expected version_not_available, got %v", err)
	}
}

func TestWPUpdate_CatalogError(t *testing.T) {
	wp := wpNewClient(t)
	defer wpStubSequence([]wpResponse{
		{stdout: `{"ok":false,"kind":"catalog_error","message":"package renamed","context":{}}` + "\n"},
	})()

	_, err := wp.Update(context.Background(), WingetPackageInput{
		PackageID: "Old.Package",
		Source:    "winget",
	})
	if err == nil {
		t.Fatal("expected catalog_error")
	}
	if !IsWingetPackageError(err, WingetPackageErrorCatalogError) {
		t.Errorf("expected catalog_error, got %v", err)
	}
}

func TestWPUpdate_BlockedByPolicy(t *testing.T) {
	wp := wpNewClient(t)
	defer wpStubSequence([]wpResponse{
		{stdout: `{"ok":false,"kind":"blocked_by_policy","message":"policy","context":{}}` + "\n"},
	})()

	_, err := wp.Update(context.Background(), WingetPackageInput{
		PackageID: "Store.App",
		Source:    "msstore",
	})
	if err == nil {
		t.Fatal("expected blocked_by_policy error")
	}
	if !IsWingetPackageError(err, WingetPackageErrorBlockedByPolicy) {
		t.Errorf("expected blocked_by_policy, got %v", err)
	}
}

func TestWPUpdate_TransportError(t *testing.T) {
	wp := wpNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", errors.New("ssh dial")
	})()

	_, err := wp.Update(context.Background(), WingetPackageInput{
		PackageID: "Foo.Bar",
		Source:    "winget",
	})
	if err == nil {
		t.Fatal("expected transport error")
	}
}

func TestWPUpdate_SourceUnreachable_ContextTimeout(t *testing.T) {
	wp := wpNewClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Millisecond)
	defer cancel()

	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return `{"ok":false,"kind":"source_unreachable","message":"network error","context":{}}` + "\n", "", nil
	})()

	_, err := wp.Update(ctx, WingetPackageInput{
		PackageID: "Foo.Bar",
		Source:    "winget",
	})
	// Either context cancelled or source_unreachable — both are acceptable.
	if err == nil {
		t.Fatal("expected error (context timeout or source_unreachable)")
	}
}

// ---------------------------------------------------------------------------
// Uninstall — happy paths and errors
// ---------------------------------------------------------------------------

func TestWPUninstall_HappyPath(t *testing.T) {
	wp := wpNewClient(t)
	data := map[string]any{
		"package_id": "Microsoft.VisualStudioCode", "source": "winget",
		"installed_version": "", "name": "", "reboot_required": false,
	}
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	st, err := wp.Uninstall(context.Background(), "Microsoft.VisualStudioCode", "winget")
	if err != nil {
		t.Fatalf("Uninstall error: %v", err)
	}
	if st == nil {
		t.Fatal("expected non-nil state")
	}
	if st.InstalledVersion != "" {
		t.Errorf("InstalledVersion should be empty after uninstall, got %q", st.InstalledVersion)
	}
}

func TestWPUninstall_RebootRequired(t *testing.T) {
	wp := wpNewClient(t)
	data := map[string]any{
		"package_id": "Foo.Bar", "source": "winget",
		"installed_version": "", "name": "", "reboot_required": true,
	}
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	st, err := wp.Uninstall(context.Background(), "Foo.Bar", "winget")
	if err != nil {
		t.Fatalf("Uninstall error: %v", err)
	}
	if st == nil || !st.RebootRequired {
		t.Error("expected RebootRequired=true")
	}
}

func TestWPUninstall_PackageNotInstalled(t *testing.T) {
	// The PS script treats PackageNotInstalled as success (Emit-OK with empty state).
	wp := wpNewClient(t)
	data := map[string]any{
		"package_id": "Foo.Bar", "source": "winget",
		"installed_version": "", "name": "", "reboot_required": false,
	}
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	st, err := wp.Uninstall(context.Background(), "Foo.Bar", "winget")
	if err != nil {
		t.Fatalf("Uninstall error for already-absent package: %v", err)
	}
	if st == nil {
		t.Fatal("expected non-nil state")
	}
}

// #652 Go-side post-condition: a success payload that still describes an
// installed package must fail as uninstall_not_converged (defence in depth
// behind the script re-read), with the installed version in context.
func TestWPUninstall_StillDetectedNotConverged652(t *testing.T) {
	wp := wpNewClient(t)
	data := wpStateData("Foo.Bar", "winget", "1.2.3", "Foo")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	_, err := wp.Uninstall(context.Background(), "Foo.Bar", "winget")
	if err == nil {
		t.Fatal("expected uninstall_not_converged for a still-detected package")
	}
	if !IsWingetPackageError(err, WingetPackageErrorUninstallNotConverged) {
		t.Errorf("expected uninstall_not_converged, got %v", err)
	}
	if !errors.Is(err, ErrWingetPackageUninstallNotConverged) {
		t.Errorf("errors.Is(ErrWingetPackageUninstallNotConverged) should match, got %v", err)
	}
	var we *WingetPackageError
	if !errors.As(err, &we) {
		t.Fatalf("expected a WingetPackageError, got %T", err)
	}
	if we.Context["package_id"] != "Foo.Bar" || we.Context["installed_version"] != "1.2.3" {
		t.Errorf("uninstall_not_converged context = %v, want package_id/installed_version", we.Context)
	}
}

// A detected row whose version winget could not report (Name set,
// InstalledVersion empty) is still a detected package: the script's
// non-null re-read fails closed on it, and the Go guard mirrors that
// detected signal instead of trusting the empty version.
func TestWPUninstall_StillDetectedEmptyVersion652(t *testing.T) {
	wp := wpNewClient(t)
	data := wpStateData("Foo.Bar", "winget", "", "Foo")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	_, err := wp.Uninstall(context.Background(), "Foo.Bar", "winget")
	if !IsWingetPackageError(err, WingetPackageErrorUninstallNotConverged) {
		t.Errorf("expected uninstall_not_converged for a detected package with empty version, got %v", err)
	}
}

// Reboot-required results are exempt from the post-condition on both the
// script and Go sides: the package may still be listed until the reboot,
// and RebootRequired already carries the signal.
func TestWPUninstall_RebootRequiredStillDetected652(t *testing.T) {
	wp := wpNewClient(t)
	data := wpStateDataReboot("Foo.Bar", "winget", "1.2.3", "Foo")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	st, err := wp.Uninstall(context.Background(), "Foo.Bar", "winget")
	if err != nil {
		t.Fatalf("reboot-required uninstall must succeed, got %v", err)
	}
	if st == nil || !st.RebootRequired {
		t.Errorf("expected RebootRequired=true, got %+v", st)
	}
}

// The script-side uninstall_not_converged kind must survive wpMapKind as
// itself and must not be retried (runRetryable only retries
// resource_in_use/source_unreachable).
func TestWPUninstall_RemoteNotConvergedNotRetried652(t *testing.T) {
	wp := wpNewClient(t)
	callCount := 0
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		callCount++
		return `{"ok":false,"kind":"uninstall_not_converged","message":"still installed","context":{"package_id":"Foo.Bar","installed_version":"1.2.3"}}` + "\n", "", nil
	})()

	_, err := wp.Uninstall(context.Background(), "Foo.Bar", "winget")
	if !IsWingetPackageError(err, WingetPackageErrorUninstallNotConverged) {
		t.Errorf("expected uninstall_not_converged, got %v", err)
	}
	if !errors.Is(err, ErrWingetPackageUninstallNotConverged) {
		t.Errorf("errors.Is(ErrWingetPackageUninstallNotConverged) should match, got %v", err)
	}
	if callCount != 1 {
		t.Errorf("uninstall_not_converged must not be retried, callCount = %d", callCount)
	}
}

func TestWPUninstallBody_TreatsNoApplicationsFoundAsSuccess(t *testing.T) {
	// "winget uninstall" exits NO_APPLICATIONS_FOUND ($WG_NO_APPS,
	// 0x8A150014) when nothing is installed under the given id. That stays
	// a success for idempotency (EC-3) -- but since #652 only when the
	// re-read confirms the package is really absent: an acceptable exit
	// code (0 or NO_APPLICATIONS_FOUND) with a still-detected package must
	// fail closed as uninstall_not_converged instead of fabricating an
	// empty success state, after a bounded settle poll on that failure
	// path only. Reboot-required codes skip the re-read. Pin the script
	// text since the branches live in PowerShell.
	if !strings.Contains(wpUninstallBody, "$WG_NO_APPS") {
		t.Error("uninstall body must guard on $WG_NO_APPS (NO_APPLICATIONS_FOUND)")
	}
	if !strings.Contains(wpUninstallBody, "Emit-Err 'uninstall_not_converged'") {
		t.Error("uninstall body must Emit-Err uninstall_not_converged when the re-read still detects the package (#652)")
	}
	if !strings.Contains(wpUninstallBody, "installed_version = [string]$state['installed_version']") {
		t.Error("uninstall_not_converged must carry the installed_version context (#652)")
	}
	// Bounded settle poll on the failure path only: while the re-read
	// still detects the package, retry up to five times 2s apart before
	// failing, so an uninstaller still finishing its cleanup does not
	// fail a destroy that is about to converge. The happy path (first
	// re-read absent) never enters the loop.
	for _, want := range []string{
		"while (($null -ne $state) -and ($settleAttempt -lt 5))",
		"Start-Sleep -Seconds 2",
		"$settleAttempt++",
		"$state = Get-WPState $wpId $wpSrc",
	} {
		if !strings.Contains(wpUninstallBody, want) {
			t.Errorf("uninstall body is missing the settle poll fragment %q (#652 review)", want)
		}
	}
	rebootIdx := strings.Index(wpUninstallBody, "$WG_REBOOT_OK")
	guardIdx := strings.Index(wpUninstallBody, "if (-not $reboot)")
	stateIdx := strings.Index(wpUninstallBody, "Get-WPState $wpId $wpSrc")
	pollIdx := strings.Index(wpUninstallBody, "while (($null -ne $state)")
	errIdx := strings.Index(wpUninstallBody, "Emit-Err 'uninstall_not_converged'")
	okIdx := strings.LastIndex(wpUninstallBody, "Emit-OK")
	if rebootIdx < 0 || guardIdx < 0 || stateIdx < 0 || pollIdx < 0 || errIdx < 0 || okIdx < 0 {
		t.Fatalf("uninstall body is missing the reboot bypass, re-read, settle poll or post-condition emit (reboot=%d guard=%d state=%d poll=%d err=%d ok=%d)", rebootIdx, guardIdx, stateIdx, pollIdx, errIdx, okIdx)
	}
	if rebootIdx >= guardIdx || guardIdx >= stateIdx || stateIdx >= pollIdx || pollIdx >= errIdx || errIdx >= okIdx {
		t.Errorf("reboot bypass must wrap the Get-WPState re-read and its settle poll, and uninstall_not_converged must precede the success Emit-OK (reboot=%d guard=%d state=%d poll=%d err=%d ok=%d)", rebootIdx, guardIdx, stateIdx, pollIdx, errIdx, okIdx)
	}
	noAppsIdx := strings.Index(wpUninstallBody, "$WG_NO_APPS")
	if !strings.Contains(wpUninstallBody[noAppsIdx:], "Emit-OK") {
		t.Error("uninstall body must Emit-OK (success) for an absent package")
	}
}

func TestWPInstallBody_TreatsNoUpdateNeededAsSuccess(t *testing.T) {
	// Race: the package can appear (or reach the requested version) between
	// the EC-2 pre-flight and "winget install", which then exits
	// UPDATE_NOT_APPLICABLE / UPGRADE_VERSION_NOT_NEWER ($WG_NO_UPDATE).
	// The install body must treat that as success and re-read state instead
	// of failing with 'unknown'. Pin the script text since the branch lives
	// in PowerShell.
	if !strings.Contains(wpInstallBody, "$WG_NO_UPDATE") {
		t.Error("install body must handle $WG_NO_UPDATE (already at desired state)")
	}
}

func TestWPRunRetryable_CatalogErrorNotRetried(t *testing.T) {
	// catalog_error (e.g. unknown id) is deterministic: no retry, surfaced as-is.
	wp := wpNewClient(t)
	callCount := 0
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		callCount++
		return `{"ok":false,"kind":"catalog_error","message":"No packages matched the given input criteria.","context":{}}` + "\n", "", nil
	})()

	_, err := wp.runRetryable(context.Background(), "Install", "Bogus.NoSuch", "script")
	if err == nil {
		t.Fatal("expected catalog_error")
	}
	if !IsWingetPackageError(err, WingetPackageErrorCatalogError) {
		t.Errorf("expected catalog_error, got %v", err)
	}
	if callCount != 1 {
		t.Errorf("catalog_error must not be retried, callCount = %d", callCount)
	}
}

func TestWPUninstall_ResourceInUse_ContextCancel(t *testing.T) {
	wp := wpNewClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Millisecond)
	defer cancel()

	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return `{"ok":false,"kind":"resource_in_use","message":"mutex held","context":{}}` + "\n", "", nil
	})()

	_, err := wp.Uninstall(ctx, "Foo.Bar", "winget")
	if err == nil {
		t.Fatal("expected error (context cancel or resource_in_use)")
	}
}

func TestWPUninstall_TransportError(t *testing.T) {
	wp := wpNewClient(t)
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", errors.New("transport")
	})()

	_, err := wp.Uninstall(context.Background(), "Foo.Bar", "winget")
	if err == nil {
		t.Fatal("expected transport error")
	}
}

func TestWPUninstall_ModuleMissing(t *testing.T) {
	wp := wpNewClient(t)
	defer wpStubSequence([]wpResponse{
		{stdout: `{"ok":false,"kind":"module_missing","message":"no module","context":{}}` + "\n"},
	})()

	_, err := wp.Uninstall(context.Background(), "Foo.Bar", "winget")
	if err == nil {
		t.Fatal("expected module_missing error")
	}
	if !IsWingetPackageError(err, WingetPackageErrorModuleMissing) {
		t.Errorf("expected module_missing, got %v", err)
	}
}

func TestWPUninstall_SourceUnreachable_ContextTimeout(t *testing.T) {
	wp := wpNewClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Millisecond)
	defer cancel()

	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return `{"ok":false,"kind":"source_unreachable","message":"network","context":{}}` + "\n", "", nil
	})()

	_, err := wp.Uninstall(ctx, "Foo.Bar", "winget")
	if err == nil {
		t.Fatal("expected error (context timeout or source_unreachable)")
	}
}

// ---------------------------------------------------------------------------
// runRetryable — EC-10 and EC-8 retry logic
// ---------------------------------------------------------------------------

func TestWPRunRetryable_ImmediateNonRetryableError(t *testing.T) {
	wp := wpNewClient(t)
	callCount := 0
	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		callCount++
		return `{"ok":false,"kind":"permission_denied","message":"no admin","context":{}}` + "\n", "", nil
	})()

	_, err := wp.runRetryable(context.Background(), "Install", "Foo.Bar", "script")
	if err == nil {
		t.Fatal("expected error for non-retryable kind")
	}
	if callCount != 1 {
		t.Errorf("non-retryable error should not be retried, callCount = %d", callCount)
	}
	if !IsWingetPackageError(err, WingetPackageErrorPermission) {
		t.Errorf("expected permission_denied, got %v", err)
	}
}

func TestWPRunRetryable_ResourceInUse_ContextCancelDuringWait(t *testing.T) {
	wp := wpNewClient(t)
	callCount := 0
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Millisecond)
	defer cancel()

	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		callCount++
		return `{"ok":false,"kind":"resource_in_use","message":"mutex","context":{}}` + "\n", "", nil
	})()

	_, err := wp.runRetryable(ctx, "Install", "Foo.Bar", "script")
	if err == nil {
		t.Fatal("expected error")
	}
	// At least one call should have been made
	if callCount < 1 {
		t.Errorf("expected at least 1 call, got %d", callCount)
	}
}

func TestWPRunRetryable_SourceUnreachable_ContextCancelDuringWait(t *testing.T) {
	wp := wpNewClient(t)
	callCount := 0
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Millisecond)
	defer cancel()

	defer stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		callCount++
		return `{"ok":false,"kind":"source_unreachable","message":"net","context":{}}` + "\n", "", nil
	})()

	_, err := wp.runRetryable(ctx, "Read", "Foo.Bar", "script")
	if err == nil {
		t.Fatal("expected error")
	}
	if callCount < 1 {
		t.Errorf("expected at least 1 call, got %d", callCount)
	}
}

// ---------------------------------------------------------------------------
// Miscellaneous
// ---------------------------------------------------------------------------

func TestWPNewClient_StoredCorrectly(t *testing.T) {
	c, err := New(Config{Host: "h", Username: "u", Password: "p", InsecureIgnoreHostKey: BoolPtr(true)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	wp := NewWingetPackageClient(c)
	if wp == nil {
		t.Fatal("NewWingetPackageClient should return non-nil")
	}
	if wp.c != c {
		t.Error("client not stored correctly")
	}
}

func TestWPError_AllKindStrings(t *testing.T) {
	// Verify all exported kinds have non-empty string values.
	kinds := []WingetPackageErrorKind{
		WingetPackageErrorModuleMissing,
		WingetPackageErrorAlreadyInstalled,
		WingetPackageErrorVersionNotAvailable,
		WingetPackageErrorBlockedByPolicy,
		WingetPackageErrorPermission,
		WingetPackageErrorSourceUnreachable,
		WingetPackageErrorCatalogError,
		WingetPackageErrorResourceInUse,
		WingetPackageErrorUnknown,
	}
	for _, k := range kinds {
		if string(k) == "" {
			t.Errorf("kind %v has empty string value", k)
		}
	}
}

// Aggressive CLI campaign (2026-11-17, LAB 203): winget upgrade reported a
// benign no-op code for Microsoft.PowerShell 7.4.6 -> 7.7.0 (installer
// technology mismatch) and the provider recorded the pin as satisfied,
// yielding perpetual No changes plans against a lying state.

func TestWingetVersionsEqual(t *testing.T) {
	for _, tc := range []struct {
		pin, installed string
		want           bool
	}{
		{"7.7.0", "7.7.0", true},
		{"7.7", "7.7.0", true},
		{"7.7.0", "7.7", true},
		{"24.08.00.0", "24.08.00.0", true},
		{"1.85.2", "1.85.2", true},
		{"7.7.0", "7.4.6.0", false},
		{"7.7.0", "7.7.1", false},
		{"8.9.8", "8.9.8.1", false},
		{"1.2", "1.2-beta", false},
		{"1.2-beta", "1.2-beta", true},
		{"1.2", "1.20", false},
		{"", "", true},
	} {
		if got := WingetVersionsEqual(tc.pin, tc.installed); got != tc.want {
			t.Errorf("WingetVersionsEqual(%q, %q) = %v, want %v", tc.pin, tc.installed, got, tc.want)
		}
	}
}

func TestWingetVersionCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"", "", 0},
		{"7.7.0", "7.7.0", 0},
		{"1.85.2", "1.85.2", 0},
		{"7.7", "7.7.0", 0},
		{"7.7.0", "7.7", 0},
		{"7.7", "7.7.0.1", -1},
		{"7.7.0.1", "7.7", 1},
		{"24.08", "24.8", 0},
		{"24.8", "24.08", 0},
		{"7.7.0", "7.4.6.0", 1},
		{"7.4.6.0", "7.7.0", -1},
		{"2.0", "1.0", 1},
		{"1.0", "2.0", -1},
		{"", "1.0", -1},
		{"1.0", "", 1},
		{"", "0.0", 0},
		{"0.0", "", 0},
		{"1.2", "1.2-beta", -1},
		{"1.2-beta", "1.2", 1},
		{"1.2-beta", "1.2-alpha", 1},
		{"1.2-alpha", "1.2-beta", -1},
		{"1.2.", "1.2", 1},
		{"1.2", "1.2.", -1},
	}
	for _, tc := range cases {
		if got := WingetVersionCompare(tc.a, tc.b); got != tc.want {
			t.Errorf("WingetVersionCompare(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
		// Invariant: Compare==0 iff WingetVersionsEqual, over the whole table.
		if (WingetVersionCompare(tc.a, tc.b) == 0) != WingetVersionsEqual(tc.a, tc.b) {
			t.Errorf("invariant broken for (%q, %q): Compare=%d Equal=%v",
				tc.a, tc.b, WingetVersionCompare(tc.a, tc.b), WingetVersionsEqual(tc.a, tc.b))
		}
		// Antisymmetry spot-check for every row.
		if WingetVersionCompare(tc.b, tc.a) != -tc.want {
			t.Errorf("WingetVersionCompare(%q, %q) = %d, want %d (antisymmetry)",
				tc.b, tc.a, WingetVersionCompare(tc.b, tc.a), -tc.want)
		}
	}
}

func TestWingetVersionIsNewer(t *testing.T) {
	cases := []struct {
		available, installed string
		want                 bool
	}{
		{"7.7.0", "7.4.6.0", true},
		{"7.7", "7.7.0", false},
		{"7.7.0", "7.7", false},
		{"7.4.6.0", "7.7.0", false},
		{"", "1.0", false},
		{"1.0", "", false},
		{"", "", false},
		{"1.2-beta", "1.2", false},
		{"1.2", "1.2-beta", false},
		{"2.0-beta", "1.0", false},
		{"1.2.", "1.2", false},
		{"1.2", "1.2.", false},
		{"2.0", "1.0", true},
		{"1.0.1", "1.0", true},
		{"1.0", "1.0.1", false},
		{"1.2-beta", "1.2-alpha", false},
		{"7.7.0", "7.7.0", false},
	}
	for _, tc := range cases {
		if got := WingetVersionIsNewer(tc.available, tc.installed); got != tc.want {
			t.Errorf("WingetVersionIsNewer(%q, %q) = %v, want %v", tc.available, tc.installed, got, tc.want)
		}
	}
}

func TestWPProbe_ScriptPins(t *testing.T) {
	// Pins derived from the implemented script text in winget_package.go and
	// the spike-chosen probe (work/winget_package/spike.md candidate (a)):
	// "winget upgrade --source <Src> --accept-source-agreements
	// --disable-interactivity", 4-column table, Available = cell index 3.
	pins := []string{
		"function Get-WPAvailableVersion",
		"@('upgrade', '--source', $Src, '--accept-source-agreements', '--disable-interactivity') 120",
		"ConvertFrom-WGTable $r.Output 4",
		"if ($r.ExitCode -in $WG_NO_UPDATE) { return '' }",
		"$kind -eq 'source_unreachable'",
		"$kind -eq 'resource_in_use'",
		"$busyDelays = @(5, 15, 30)",
		"Start-Sleep -Seconds 5",
		"$avail.Contains([string][char]0x2026)",
		"NotePropertyName Available",
		"$cells[3]",
		"([string]$row.Source -ine $Src)",
		"$avail = Get-WPAvailableVersion $Id $Src",
		"available_version = $avail",
		// Generalised table parser, parameterised column count.
		"function ConvertFrom-WGTable([string]$Text, [int]$ColumnCount = 3)",
	}
	for _, pin := range pins {
		if !strings.Contains(wpHeader, pin) {
			t.Errorf("wpHeader must contain probe/parser pin %q", pin)
		}
	}
	// List call site remains the default 3-column mapping (Name/Id/Version).
	listPins := []string{
		"ConvertFrom-WGTable $r.Output | Select-Object -First 1",
		"Name    = $cells[0]",
		"Id      = $cells[1]",
		"Version = ($cells[2] -replace '^[<>~]\\s*', '')",
	}
	for _, pin := range listPins {
		if !strings.Contains(wpHeader, pin) {
			t.Errorf("wpHeader must keep list call-site pin %q", pin)
		}
	}
	// Fallback empty-state maps keep the available_version shape.
	for name, body := range map[string]string{
		"wpInstallBody":   wpInstallBody,
		"wpUpdateBody":    wpUpdateBody,
		"wpUninstallBody": wpUninstallBody,
	} {
		if !strings.Contains(body, "available_version = ''") {
			t.Errorf("%s must contain available_version = '' fallback", name)
		}
	}
}

func TestWPUpdate_NotConvergedIsLoudError(t *testing.T) {
	wp := wpNewClient(t)
	old := wpStateData("Microsoft.PowerShell", "winget", "7.4.6.0", "PowerShell 7-x64")
	defer wpStubSequence([]wpResponse{
		{stdout: wpOK(t, old)}, // pre-check Read: 7.4.6.0 installed
		{stdout: wpOK(t, old)}, // upgrade script: benign no-op, still 7.4.6.0
	})()

	_, err := wp.Update(context.Background(), WingetPackageInput{
		PackageID: "Microsoft.PowerShell",
		Source:    "winget",
		Version:   "7.7.0",
	})
	if err == nil {
		t.Fatal("expected upgrade_not_converged error when the pin stays unmet")
	}
	if !IsWingetPackageError(err, WingetPackageErrorUpgradeNotConverged) {
		t.Errorf("expected upgrade_not_converged, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// #556 Install/Update post-conditions
// ---------------------------------------------------------------------------

func TestWPInstall_EmptyVersionNotConverged556(t *testing.T) {
	wp := wpNewClient(t)
	// Fabricated empty re-read: install script's Get-WPState missed, so
	// installed_version is "" despite a benign winget exit.
	data := wpStateData("Microsoft.PowerShell", "winget", "", "")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	_, err := wp.Install(context.Background(), WingetPackageInput{
		PackageID: "Microsoft.PowerShell", Source: "winget", Version: "7.7.0",
	})
	if !IsWingetPackageError(err, WingetPackageErrorInstallNotConverged) {
		t.Fatalf("expected install_not_converged for empty installed version, got %v", err)
	}
	var we *WingetPackageError
	if !errors.As(err, &we) {
		t.Fatalf("error should be *WingetPackageError, got %T", err)
	}
	if we.Context["detected"] != "false" {
		t.Errorf("fabricated-empty context detected = %q, want false (%v)", we.Context["detected"], we.Context)
	}
	if !strings.Contains(we.Message, "not detected after install") {
		t.Errorf("fabricated-empty message must be the not-detected variant, got %q", we.Message)
	}
}

func TestWPInstall_NullStateNotConverged556(t *testing.T) {
	wp := wpNewClient(t)
	defer wpStubSequence([]wpResponse{{stdout: wpOKNull()}})()

	_, err := wp.Install(context.Background(), WingetPackageInput{
		PackageID: "Microsoft.PowerShell", Source: "winget",
	})
	if !IsWingetPackageError(err, WingetPackageErrorInstallNotConverged) {
		t.Fatalf("expected install_not_converged for null state, got %v", err)
	}
}

// Detected-but-undetectable (#556 LOW7): a present row (Name set) whose
// version winget cannot report must carry detected=true and the
// "could not be determined / will fail every install until detectable"
// remediation, distinct from the fabricated-empty not-detected message.
func TestWPInstall_DetectedUndetectableVersion556(t *testing.T) {
	wp := wpNewClient(t)
	data := wpStateData("Microsoft.PowerShell", "winget", "", "PowerShell 7-x64")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	_, err := wp.Install(context.Background(), WingetPackageInput{
		PackageID: "Microsoft.PowerShell", Source: "winget",
	})
	if !IsWingetPackageError(err, WingetPackageErrorInstallNotConverged) {
		t.Fatalf("expected install_not_converged, got %v", err)
	}
	var we *WingetPackageError
	if !errors.As(err, &we) {
		t.Fatalf("error should be *WingetPackageError, got %T", err)
	}
	if we.Context["detected"] != "true" {
		t.Errorf("detected-undetectable context detected = %q, want true (%v)", we.Context["detected"], we.Context)
	}
	if !strings.Contains(we.Message, "detected but its installed version could not be determined") ||
		!strings.Contains(we.Message, "will fail every install until the version is detectable") {
		t.Errorf("detected-undetectable message mismatch: %q", we.Message)
	}
}

func TestWPUpdate_DetectedUndetectableVersion556(t *testing.T) {
	wp := wpNewClient(t)
	data := wpStateData("Microsoft.PowerShell", "winget", "", "PowerShell 7-x64")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	_, err := wp.Update(context.Background(), WingetPackageInput{
		PackageID: "Microsoft.PowerShell", Source: "winget",
	})
	if !IsWingetPackageError(err, WingetPackageErrorUpgradeNotConverged) {
		t.Fatalf("expected upgrade_not_converged, got %v", err)
	}
	var we *WingetPackageError
	if !errors.As(err, &we) {
		t.Fatalf("error should be *WingetPackageError, got %T", err)
	}
	if we.Context["detected"] != "true" {
		t.Errorf("detected-undetectable context detected = %q, want true (%v)", we.Context["detected"], we.Context)
	}
	if !strings.Contains(we.Message, "will fail every upgrade until the version is detectable") {
		t.Errorf("detected-undetectable message mismatch: %q", we.Message)
	}
}

func TestWPInstall_PinMismatchNotConverged556(t *testing.T) {
	wp := wpNewClient(t)
	data := wpStateData("Microsoft.PowerShell", "winget", "7.4.6.0", "PowerShell 7-x64")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	_, err := wp.Install(context.Background(), WingetPackageInput{
		PackageID: "Microsoft.PowerShell", Source: "winget", Version: "7.7.0",
	})
	if !IsWingetPackageError(err, WingetPackageErrorInstallNotConverged) {
		t.Fatalf("expected install_not_converged for pin mismatch, got %v", err)
	}
	var we *WingetPackageError
	if errors.As(err, &we) {
		if we.Context["desired_version"] != "7.7.0" || we.Context["installed_version"] != "7.4.6.0" {
			t.Errorf("install post-condition context = %v, want desired 7.7.0 / installed 7.4.6.0", we.Context)
		}
	} else {
		t.Errorf("error should be *WingetPackageError, got %T", err)
	}
}

func TestWPInstall_PinMatchNormalizedSucceeds556(t *testing.T) {
	wp := wpNewClient(t)
	// Pin "7.7" vs installed "7.7.0": numerically equal, must succeed.
	data := wpStateData("Microsoft.PowerShell", "winget", "7.7.0", "PowerShell 7-x64")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	st, err := wp.Install(context.Background(), WingetPackageInput{
		PackageID: "Microsoft.PowerShell", Source: "winget", Version: "7.7",
	})
	if err != nil {
		t.Fatalf("pin-match (normalized) Install must succeed, got %v", err)
	}
	if st == nil || st.InstalledVersion != "7.7.0" {
		t.Errorf("expected installed 7.7.0, got %+v", st)
	}
}

func TestWPUpdate_FabricatedEmptyNotConverged556(t *testing.T) {
	// Pinned: empty after upgrade must fail (previously the
	// InstalledVersion != "" guard let it slip through as converged).
	wp := wpNewClient(t)
	empty := wpStateData("Microsoft.PowerShell", "winget", "", "")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, empty)}})()

	_, err := wp.Update(context.Background(), WingetPackageInput{
		PackageID: "Microsoft.PowerShell", Source: "winget", Version: "7.7.0",
	})
	if !IsWingetPackageError(err, WingetPackageErrorUpgradeNotConverged) {
		t.Fatalf("pinned Update with empty installed version must be upgrade_not_converged, got %v", err)
	}

	// Unpinned (deliberately changed #556 semantics): empty after upgrade
	// is also upgrade_not_converged — the upgrade did nothing detectable.
	wp2 := wpNewClient(t)
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, empty)}})()
	_, err = wp2.Update(context.Background(), WingetPackageInput{
		PackageID: "Microsoft.PowerShell", Source: "winget",
	})
	if !IsWingetPackageError(err, WingetPackageErrorUpgradeNotConverged) {
		t.Fatalf("unpinned Update with empty installed version must be upgrade_not_converged, got %v", err)
	}
}

func TestWPUpdate_NumericPrecheckSkipsRedundantUpgrade(t *testing.T) {
	wp := wpNewClient(t)
	// Pin "7.7" with installed "7.7.0": numerically equal, no upgrade call.
	// Single stub response: any second call replays it, but Update must
	// return after the pre-check Read without running the upgrade script.
	installed := wpStateData("Microsoft.PowerShell", "winget", "7.7.0", "PowerShell 7-x64")
	defer wpStubSequence([]wpResponse{
		{stdout: wpOK(t, installed)},
	})()

	st, err := wp.Update(context.Background(), WingetPackageInput{
		PackageID: "Microsoft.PowerShell",
		Source:    "winget",
		Version:   "7.7",
	})
	if err != nil {
		t.Fatalf("Update error: %v", err)
	}
	if st == nil || st.InstalledVersion != "7.7.0" {
		t.Errorf("expected installed 7.7.0 passthrough, got %+v", st)
	}
}

// ---------------------------------------------------------------------------
// Track post-condition (Version=="" && TrackLatest) and install availability
// ---------------------------------------------------------------------------
// The availability probe is in-script, so each Go call still produces exactly
// one envelope: a tracked Update (no pinned pre-check Read) consumes a single
// stub response.

func TestWPUpdate_TrackLatestNotConvergedIsLoudError(t *testing.T) {
	wp := wpNewClient(t)
	behind := wpStateDataAvail("Microsoft.PowerShell", "7.4.6.0", "7.7.0", "PowerShell 7-x64")
	defer wpStubSequence([]wpResponse{
		{stdout: wpOK(t, behind)}, // tracked upgrade script: benign no-op, still behind
	})()

	_, err := wp.Update(context.Background(), WingetPackageInput{
		PackageID:   "Microsoft.PowerShell",
		Source:      "winget",
		Version:     "",
		TrackLatest: true,
	})
	if err == nil {
		t.Fatal("expected upgrade_not_converged error when tracked update stays behind available")
	}
	if !IsWingetPackageError(err, WingetPackageErrorUpgradeNotConverged) {
		t.Errorf("expected upgrade_not_converged, got %v", err)
	}
	var we *WingetPackageError
	if errors.As(err, &we) {
		if we.Context["available_version"] != "7.7.0" || we.Context["desired_version"] != "latest" ||
			we.Context["installed_version"] != "7.4.6.0" {
			t.Errorf("track post-condition context = %v, want installed 7.4.6.0 / available 7.7.0 / desired latest", we.Context)
		}
	} else {
		t.Errorf("error should be *WingetPackageError, got %T", err)
	}
}

func TestWPUpdate_TrackLatestConvergedSucceeds(t *testing.T) {
	wp := wpNewClient(t)
	done := wpStateDataAvail("Microsoft.PowerShell", "7.7.0", "7.7.0", "PowerShell 7-x64")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, done)}})()

	st, err := wp.Update(context.Background(), WingetPackageInput{
		PackageID:   "Microsoft.PowerShell",
		Source:      "winget",
		TrackLatest: true,
	})
	if err != nil {
		t.Fatalf("converged tracked Update error: %v", err)
	}
	if st == nil || st.InstalledVersion != "7.7.0" || st.AvailableVersion != "7.7.0" {
		t.Errorf("expected installed==available 7.7.0, got %+v", st)
	}
}

func TestWPUpdate_TrackLatestDegradedAvailableSucceeds(t *testing.T) {
	wp := wpNewClient(t)
	// AvailableVersion "" (degraded/ARP probe) cannot prove non-convergence.
	degraded := wpStateDataAvail("Microsoft.PowerShell", "7.4.6.0", "", "PowerShell 7-x64")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, degraded)}})()

	st, err := wp.Update(context.Background(), WingetPackageInput{
		PackageID:   "Microsoft.PowerShell",
		Source:      "winget",
		TrackLatest: true,
	})
	if err != nil {
		t.Fatalf("degraded tracked Update must succeed (accept), got %v", err)
	}
	if st == nil || st.InstalledVersion != "7.4.6.0" || st.AvailableVersion != "" {
		t.Errorf("expected installed 7.4.6.0 / available \"\", got %+v", st)
	}
}

func TestWPUpdate_LegacyZeroNoTrackPostCondition(t *testing.T) {
	wp := wpNewClient(t)
	// Version=="" && TrackLatest=false (zero value): legacy upgrade-to-latest
	// with NO post-condition, even when still behind the known available.
	behind := wpStateDataAvail("Microsoft.PowerShell", "7.4.6.0", "7.7.0", "PowerShell 7-x64")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, behind)}})()

	st, err := wp.Update(context.Background(), WingetPackageInput{
		PackageID:   "Microsoft.PowerShell",
		Source:      "winget",
		TrackLatest: false,
	})
	if err != nil {
		t.Fatalf("legacy zero-value Update must succeed without post-condition, got %v", err)
	}
	if st == nil || st.InstalledVersion != "7.4.6.0" || st.AvailableVersion != "7.7.0" {
		t.Errorf("expected installed 7.4.6.0 / available 7.7.0 passthrough, got %+v", st)
	}
}

func TestWPInstall_AvailableVersionMappedBehindStillSucceeds(t *testing.T) {
	wp := wpNewClient(t)
	data := wpStateDataAvail("Microsoft.VisualStudioCode", "1.85.2", "1.86.0", "Visual Studio Code")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	// TrackLatest is informational on Install: a just-installed package still
	// behind available is recorded as observed, never an install post-condition.
	st, err := wp.Install(context.Background(), WingetPackageInput{
		PackageID:   "Microsoft.VisualStudioCode",
		Source:      "winget",
		Version:     "1.85.2",
		TrackLatest: true,
	})
	if err != nil {
		t.Fatalf("behind-available Install must succeed, got %v", err)
	}
	if st == nil || st.AvailableVersion != "1.86.0" || st.InstalledVersion != "1.85.2" {
		t.Errorf("expected installed 1.85.2 / available 1.86.0, got %+v", st)
	}
}

func TestWPRead_AvailableVersionMapped(t *testing.T) {
	wp := wpNewClient(t)
	data := wpStateDataAvail("Microsoft.PowerShell", "7.4.6.0", "7.7.0", "PowerShell 7-x64")
	defer wpStubSequence([]wpResponse{{stdout: wpOK(t, data)}})()

	st, err := wp.Read(context.Background(), "Microsoft.PowerShell", "winget")
	if err != nil {
		t.Fatalf("Read error: %v", err)
	}
	if st == nil || st.AvailableVersion != "7.7.0" || st.InstalledVersion != "7.4.6.0" {
		t.Errorf("expected installed 7.4.6.0 / available 7.7.0, got %+v", st)
	}
}

// ---------------------------------------------------------------------------
// #644 — unparseable "winget list" output must fail, never fabricate state
// ---------------------------------------------------------------------------

// wpExtractPSFunction644 extracts one `function NAME ... { ... }` block from
// the real wpHeader script text by brace matching that skips single-quoted
// strings (” escape), double-quoted strings (` escape) and #-to-EOL
// comments, so braces inside regex literals (e.g. '^-{5,}\s*$') do not
// unbalance the count. Returns "" when the function is absent or unbalanced.
func wpExtractPSFunction644(name string) string {
	src := wpHeader
	marker := "function " + name
	i := strings.Index(src, marker)
	if i < 0 {
		return ""
	}
	rel := strings.Index(src[i:], "{")
	if rel < 0 {
		return ""
	}
	start := i + rel
	depth := 0
	inSingle, inDouble := false, false
	for j := start; j < len(src); j++ {
		c := src[j]
		if inSingle {
			if c == '\'' {
				if j+1 < len(src) && src[j+1] == '\'' {
					j++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '`' {
				j++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '#':
			for j < len(src) && src[j] != '\n' {
				j++
			}
			j--
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return src[i : j+1]
			}
		}
	}
	return ""
}

// wpWGConstants644 returns the $WG_* constant definition lines from the real
// script header (column-0 assignments), in source order.
func wpWGConstants644(src string) string {
	var b strings.Builder
	for _, line := range strings.Split(src, "\n") {
		if strings.HasPrefix(line, "$WG_") && strings.Contains(line, "=") {
			b.WriteString(line)
			b.WriteString("\n")
		}
	}
	return b.String()
}

// wpTable644 renders a fixed-width "winget list" table (Name col 0, Id col
// 30, Version col 55) the way ConvertFrom-WGTable slices it: header token
// offsets define the cells, the dashed separator line must be all dashes.
func wpTable644(ver string) string {
	pad := func(s string, w int) string {
		if len(s) < w {
			return s + strings.Repeat(" ", w-len(s))
		}
		return s
	}
	header := pad("Name", 30) + pad("Id", 25) + "Version"
	sep := strings.Repeat("-", 62)
	row := pad("Foo Bar", 30) + pad("Foo.Bar", 25) + ver
	return header + "\r\n" + sep + "\r\n" + row + "\r\n"
}

// TestWPGetWPState_Pwsh644 executes the REAL Get-WPState (plus its helpers)
// extracted verbatim from wpHeader under a local pwsh, with Invoke-Winget
// and Get-VersionFromExport stubbed to canned cells. This is the behavioural
// proof for #644 C1/C2: exit-0 unparseable output throws, a valid table
// parses, $WG_NO_APPS stays the only not-installed signal, an empty version
// after the export fallback throws, and a U+2026-truncated version with an
// empty export fallback throws (the coder's deliberate extension, pinned
// explicitly so review can challenge it). Skips honestly when pwsh is not
// on PATH (e.g. a bare golang image); CI ubuntu runners ship pwsh, and the
// ps-parse job parses the same script text with Parser::ParseInput.
func TestWPGetWPState_Pwsh644(t *testing.T) {
	pwshPath, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not on PATH: #644 PowerShell-behavioural cells do not execute in this environment (run under a pwsh-equipped runner/sidecar)")
	}

	fnNames := []string{
		"Classify-WG", "Get-WGTail", "Get-WGSnippet", "Throw-WGFailure",
		"Throw-WGParseFailure", "ConvertFrom-WGTable", "Get-WPAvailableVersion",
		"Get-WPState",
	}
	var fns strings.Builder
	for _, name := range fnNames {
		fn := wpExtractPSFunction644(name)
		if fn == "" {
			t.Fatalf("could not extract real %s from wpHeader", name)
		}
		fns.WriteString(fn)
		fns.WriteString("\n")
	}
	constants := wpWGConstants644(wpHeader)
	if !strings.Contains(constants, "$WG_NO_APPS") {
		t.Fatal("could not extract $WG_* constants from wpHeader")
	}

	type wpPSCase644 struct {
		name           string
		exitCode       int
		output         string
		stderr         string
		exportVersion  string
		wantKind       string // THROW, STATE or NULL
		wantVersion    string
		wantName       string
		wantMsg        string
		wantTail       string
		wantNoTail     string
		wantTailMaxLen int    // >0: captured tail (snippet) length must be <= this
		wantTailSuffix string // captured tail must end with this (e.g. cap marker)
	}
	cases := []wpPSCase644{
		{
			// C1(a): exit 0, no separator/header -> parse failure, not a state.
			name:     "exit0_garbage_no_separator_throws",
			exitCode: 0,
			output:   "garbage line one\r\nno dashed separator here\r\nsecond garbage\r\n",
			wantKind: "THROW", wantMsg: "no row was parsed", wantTail: "garbage line one",
		},
		{
			// Snippet bound: first five non-empty lines only (line 6 absent).
			name:     "exit0_garbage_snippet_first_five_lines",
			exitCode: 0,
			output:   "L1\r\nL2\r\nL3\r\nL4\r\nL5\r\nLINE6MARKER\r\nL7\r\n",
			wantKind: "THROW", wantMsg: "no row was parsed", wantTail: "L1", wantNoTail: "LINE6MARKER",
		},
		{
			// C1(b): exit 0 + valid fixed-width table -> parsed as today.
			name: "exit0_valid_table_parsed", exitCode: 0,
			output:   wpTable644("1.2.3"),
			wantKind: "STATE", wantVersion: "1.2.3", wantName: "Foo Bar",
		},
		{
			// C1(c): $WG_NO_APPS is the ONLY not-installed signal.
			name: "no_apps_null", exitCode: -1978335212,
			stderr:   "No packages found matching input criteria.",
			wantKind: "NULL",
		},
		{
			// C2: row present, version empty, export fallback empty -> error.
			name: "row_empty_version_export_empty_throws", exitCode: 0,
			output:        wpTable644(""),
			exportVersion: "",
			wantKind:      "THROW", wantMsg: "empty or ellipsis-truncated after the winget export fallback: refusing to record an empty or truncated installed_version", wantTail: "Foo Bar",
		},
		{
			// C2 extension (deliberate, coder-added): version truncated with
			// U+2026 ellipsis and export fallback empty -> error, never the
			// truncated string as installed_version.
			name: "row_ellipsis_version_export_empty_throws", exitCode: 0,
			output:        wpTable644("1.2.3\u2026"),
			exportVersion: "",
			wantKind:      "THROW", wantMsg: "empty or ellipsis-truncated after the winget export fallback: refusing to record an empty or truncated installed_version",
		},
		{
			// C2 extension, positive branch: truncated table version is
			// rescued by a non-empty export fallback.
			name: "row_ellipsis_version_export_rescues", exitCode: 0,
			output:        wpTable644("1.2.3\u2026"),
			exportVersion: "9.9.9",
			wantKind:      "STATE", wantVersion: "9.9.9", wantName: "Foo Bar",
		},
		{
			// R3(a): exit 0, dashed separator present but header carries
			// only 2 whitespace tokens (<3) -> ConvertFrom-WGTable returns
			// @() (winget_package.go $starts.Count -lt $ColumnCount) ->
			// Get-WPState no-row parse-failure branch.
			name:     "exit0_too_few_columns_header_throws",
			exitCode: 0,
			output:   "Name Id\r\n----------\r\nFoo Bar Foo.Bar 1.2.3\r\n",
			wantKind: "THROW", wantMsg: "no row was parsed", wantTail: "Name Id",
		},
		{
			// R3(b): exit 0, single >500-char line -> snippet capped at
			// 500 chars + "..." marker (503). Asserted on the captured
			// thrown tail (harness tail= field), not script text: len
			// <=503, suffix "...", and content past char 500 absent.
			name:     "exit0_long_line_snippet_capped_500",
			exitCode: 0,
			output:   strings.Repeat("A", 500) + "TAILBEYOND" + strings.Repeat("B", 100) + "\r\n",
			wantKind: "THROW", wantMsg: "no row was parsed", wantTail: "AAAA",
			wantNoTail: "TAILBEYOND", wantTailMaxLen: 503, wantTailSuffix: "...",
		},
		{
			// R3(c): stderr contributes to the snippet. The stub mirrors
			// the real Invoke-Winget contract exactly (Output/Error
			// fields, winget_package.go Invoke-Winget return), and
			// Get-WGSnippet concatenates $R.Output then $R.Error, so
			// this cell executes the real concatenation. Short stdout
			// (no separator -> parse failure) + stderr marker line ->
			// tail carries "stdout | stderr..." in that order.
			name:     "exit0_stderr_contributes_to_snippet_throws",
			exitCode: 0,
			output:   "shortstdout\r\n",
			stderr:   "STDERRMARKER detail\r\n",
			wantKind: "THROW", wantMsg: "no row was parsed", wantTail: "shortstdout | STDERRMARKER",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			script := "$ErrorActionPreference = 'Stop'\n" + constants + fns.String() + fmt.Sprintf(`
function Invoke-Winget([string[]]$WgArgs, [int]$TimeoutSec = 120) {
  if ($WgArgs[0] -eq 'upgrade') { return [pscustomobject]@{ ExitCode = 0; Output = ''; Error = '' } }
  return [pscustomobject]@{ ExitCode = %d; Output = %s; Error = %s }
}
function Get-VersionFromExport([string]$Id, [string]$Src) { return %s }
try {
  $st = Get-WPState 'Foo.Bar' 'winget'
  if ($null -eq $st) { Write-Output 'RESULT:NULL' }
  else { Write-Output ('RESULT:STATE ver=' + $st['installed_version'] + ' name=' + $st['name'] + ' avail=' + $st['available_version']) }
} catch {
  $ex = $_.Exception
  $code = if ($ex.Data.Contains('ExitCode')) { [string]$ex.Data['ExitCode'] } else { 'NONE' }
  $tail = if ($ex.Data.Contains('Tail')) { [string]$ex.Data['Tail'] } else { '' }
  Write-Output ('RESULT:THROW exit=' + $code + ' msg=' + $ex.Message + ' tail=' + $tail)
}
`, tc.exitCode, psQuote(tc.output), psQuote(tc.stderr), psQuote(tc.exportVersion))

			dir := t.TempDir()
			path := filepath.Join(dir, "harness.ps1")
			if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
				t.Fatalf("write harness: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, pwshPath, "-NoProfile", "-NonInteractive", "-File", path).CombinedOutput()
			if err != nil {
				t.Fatalf("pwsh harness failed: %v\noutput:\n%s", err, out)
			}
			got := ""
			for _, line := range strings.Split(string(out), "\n") {
				if strings.HasPrefix(line, "RESULT:") {
					got = strings.TrimSpace(line)
				}
			}
			if got == "" {
				t.Fatalf("no RESULT line from harness, output:\n%s", out)
			}
			if !strings.HasPrefix(got, "RESULT:"+tc.wantKind) {
				t.Fatalf("cell %q: got %q, want RESULT:%s", tc.name, got, tc.wantKind)
			}
			switch tc.wantKind {
			case "THROW":
				if !strings.Contains(got, "exit=0") {
					t.Errorf("parse failure must carry exit code 0, got %q", got)
				}
				if tc.wantMsg != "" && !strings.Contains(got, tc.wantMsg) {
					t.Errorf("throw message missing %q, got %q", tc.wantMsg, got)
				}
				if tc.wantTail != "" && !strings.Contains(got, tc.wantTail) {
					t.Errorf("throw tail missing %q, got %q", tc.wantTail, got)
				}
				if tc.wantNoTail != "" && strings.Contains(got, tc.wantNoTail) {
					t.Errorf("throw tail must not contain %q (first-five-lines bound), got %q", tc.wantNoTail, got)
				}
				if tc.wantTailMaxLen > 0 || tc.wantTailSuffix != "" {
					tailIdx := strings.Index(got, " tail=")
					if tailIdx < 0 {
						t.Fatalf("no tail= field in thrown result %q", got)
					}
					tailStr := got[tailIdx+len(" tail="):]
					if tc.wantTailMaxLen > 0 && len([]rune(tailStr)) > tc.wantTailMaxLen {
						t.Errorf("captured snippet length %d exceeds cap %d, tail=%q", len([]rune(tailStr)), tc.wantTailMaxLen, tailStr)
					}
					if tc.wantTailSuffix != "" && !strings.HasSuffix(tailStr, tc.wantTailSuffix) {
						t.Errorf("captured snippet must end with cap marker %q, got tail=%q", tc.wantTailSuffix, tailStr)
					}
				}
			case "STATE":
				if !strings.Contains(got, "ver="+tc.wantVersion) {
					t.Errorf("state version mismatch, got %q want ver=%s", got, tc.wantVersion)
				}
				if !strings.Contains(got, "name="+tc.wantName) {
					t.Errorf("state name mismatch, got %q want name=%s", got, tc.wantName)
				}
			case "NULL":
				// Exactly RESULT:NULL — no state object, no throw.
				if got != "RESULT:NULL" {
					t.Errorf("want exactly RESULT:NULL, got %q", got)
				}
			}
		})
	}
}

// TestWPGetWPState_ParseFailurePins644 pins the #644 script structure that
// the pwsh-behavioural cells depend on: both Throw-WGParseFailure sites sit
// inside Get-WPState before the state Emit, the $WG_NO_APPS -> $null check
// precedes them, the snippet is bounded (first 5 lines / 500 chars), and the
// availability probe keeps its degrade-to-” contract with no throw at all
// (C3) — the probe call stays after the parse guards, so a degraded probe
// can never mask or replace a parse failure.
func TestWPGetWPState_ParseFailurePins644(t *testing.T) {
	stateFn := wpExtractPSFunction644("Get-WPState")
	if stateFn == "" {
		t.Fatal("could not extract Get-WPState from wpHeader")
	}
	availFn := wpExtractPSFunction644("Get-WPAvailableVersion")
	if availFn == "" {
		t.Fatal("could not extract Get-WPAvailableVersion from wpHeader")
	}

	// Both parse-failure branches exist, with their distinct messages.
	if n := strings.Count(stateFn, "Throw-WGParseFailure $r"); n != 2 {
		t.Errorf("Get-WPState must throw via Throw-WGParseFailure at exactly 2 sites, found %d", n)
	}
	for _, pin := range []string{
		"no row was parsed",
		"could not be parsed as a winget list table",
		"empty or ellipsis-truncated after the winget export fallback",
		"refusing to record an empty or truncated installed_version",
		// Deliberate coder extension, pinned explicitly: a U+2026-truncated
		// version is treated like an empty one at BOTH the fallback gate
		// and the post-fallback gate, so review can challenge it.
		"$ver -eq '' -or $ver.Contains([string][char]0x2026)",
	} {
		if !strings.Contains(stateFn, pin) {
			t.Errorf("Get-WPState body missing parse-failure pin %q", pin)
		}
	}
	if n := strings.Count(stateFn, "$ver.Contains([string][char]0x2026)"); n != 2 {
		t.Errorf("ellipsis gate must appear twice in Get-WPState (pre/post export fallback), found %d", n)
	}

	// Order: NO_APPS -> $null precedes the non-zero throw, both parse
	// throws precede the availability probe, and the probe precedes the
	// state return — so unparseable output can never reach the state Emit.
	idxNoApps := strings.Index(stateFn, "$r.ExitCode -eq $WG_NO_APPS")
	idxThrowFail := strings.Index(stateFn, "Throw-WGFailure $r")
	idxParse1 := strings.Index(stateFn, "Throw-WGParseFailure $r")
	idxParse2 := strings.Index(stateFn[idxParse1+1:], "Throw-WGParseFailure $r")
	idxAvail := strings.Index(stateFn, "$avail = Get-WPAvailableVersion $Id $Src")
	idxReturn := strings.Index(stateFn, "return [ordered]@{")
	if idxNoApps < 0 || idxThrowFail < 0 || idxParse1 < 0 || idxParse2 < 0 || idxAvail < 0 || idxReturn < 0 {
		t.Fatalf("Get-WPState missing ordered landmarks (noApps=%d throwFail=%d parse1=%d parse2rel=%d avail=%d return=%d)",
			idxNoApps, idxThrowFail, idxParse1, idxParse2, idxAvail, idxReturn)
	}
	idxParse2 += idxParse1 + 1
	if idxNoApps >= idxThrowFail || idxThrowFail >= idxParse1 || idxParse1 >= idxParse2 || idxParse2 >= idxAvail || idxAvail >= idxReturn {
		t.Errorf("Get-WPState order must be NO_APPS < Throw-WGFailure < parse-throw < parse-throw < probe < return (noApps=%d throwFail=%d parse1=%d parse2=%d avail=%d return=%d)",
			idxNoApps, idxThrowFail, idxParse1, idxParse2, idxAvail, idxReturn)
	}
	if !strings.Contains(stateFn, "installed_version = $ver") {
		t.Error("Get-WPState state must carry installed_version = $ver")
	}

	// Snippet bounds in Get-WGSnippet: first five non-empty lines, 500 chars.
	snippetFn := wpExtractPSFunction644("Get-WGSnippet")
	if snippetFn == "" {
		t.Fatal("could not extract Get-WGSnippet from wpHeader")
	}
	for _, pin := range []string{
		"Select-Object -First 5",
		"if ($snippet.Length -gt 500)",
		"$snippet.Substring(0, 500)",
		"(empty winget output)",
		// Regression guard for the executed stderr-contributes cell:
		// Get-WGSnippet concatenates stdout then stderr.
		"[string]$R.Output",
		"[string]$R.Error",
	} {
		if !strings.Contains(snippetFn, pin) {
			t.Errorf("Get-WGSnippet missing bound pin %q", pin)
		}
	}

	// Throw-WGParseFailure carries exit code + bounded snippet like
	// Throw-WGFailure; Emit-FromCatch routes it through Emit-WGErr and
	// Classify-WG maps exit 0 to 'unknown' (never a not-installed kind).
	parseFn := wpExtractPSFunction644("Throw-WGParseFailure")
	for _, pin := range []string{"$ex.Data['ExitCode']", "$ex.Data['Tail']", "Get-WGSnippet $R"} {
		if parseFn == "" || !strings.Contains(parseFn, pin) {
			t.Errorf("Throw-WGParseFailure missing pin %q (extracted %q)", pin, parseFn)
		}
	}
	catchFn := wpExtractPSFunction644("Emit-FromCatch")
	if !strings.Contains(catchFn, "$ex.Data.Contains('ExitCode')") || !strings.Contains(catchFn, "Emit-WGErr") {
		t.Errorf("Emit-FromCatch must route thrown exit codes through Emit-WGErr, got %q", catchFn)
	}
	classifyFn := wpExtractPSFunction644("Classify-WG")
	if !strings.Contains(classifyFn, "return 'unknown'") {
		t.Errorf("Classify-WG must fall through to 'unknown' for exit 0, got %q", classifyFn)
	}

	// C3: the availability probe NEVER throws — it degrades to ''. No
	// Throw-WGParseFailure (or any throw helper) may appear in its body,
	// and its catch must still return ''.
	for _, banned := range []string{"Throw-WGParseFailure", "Throw-WGFailure", "throw "} {
		if strings.Contains(availFn, banned) {
			t.Errorf("Get-WPAvailableVersion must never throw (found %q); probe failures degrade to '' per C3", banned)
		}
	}
	if !strings.Contains(availFn, "return ''") {
		t.Error("Get-WPAvailableVersion must keep its degrade-to-'' returns (C3)")
	}
	if !strings.Contains(availFn, "catch") {
		t.Error("Get-WPAvailableVersion must keep its catch-all degrade (C3)")
	}
}

// TestWPRead_UnparseableOutput644_UnknownWithSnippet pins the Go seam of
// C1(a): the Emit-WGErr(0, ...) envelope the script produces for an
// unparseable exit-0 listing maps to a typed WingetPackageErrorUnknown with
// the exit_code/output-snippet context preserved — NOT a (nil, nil)
// not-installed result carrying an empty version.
func TestWPRead_UnparseableOutput644_UnknownWithSnippet(t *testing.T) {
	wp := wpNewClient(t)
	defer wpStubSequence([]wpResponse{{stdout: `{"ok":false,"kind":"unknown","message":"winget list exited 0 but no row was parsed for Foo.Bar from winget: the output could not be parsed as a winget list table (winget exit code 0x00000000)","context":{"package_id":"Foo.Bar","source":"winget","exit_code":"0x00000000","output":"garbage line one | no dashed separator here"}}` + "\n"}})()

	st, err := wp.Read(context.Background(), "Foo.Bar", "winget")
	if err == nil {
		t.Fatal("expected unknown error for unparseable exit-0 output, got nil")
	}
	if st != nil {
		t.Errorf("state must be nil on parse failure, got %+v", st)
	}
	if !IsWingetPackageError(err, WingetPackageErrorUnknown) {
		t.Errorf("expected WingetPackageErrorUnknown, got %v", err)
	}
	if !errors.Is(err, ErrWingetPackageUnknown) {
		t.Errorf("errors.Is(ErrWingetPackageUnknown) should match, got %v", err)
	}
	var we *WingetPackageError
	if !errors.As(err, &we) {
		t.Fatalf("error should be *WingetPackageError, got %T", err)
	}
	if we.Context["exit_code"] != "0x00000000" {
		t.Errorf("exit_code context = %q, want 0x00000000 (%v)", we.Context["exit_code"], we.Context)
	}
	if !strings.Contains(we.Context["output"], "garbage line one") {
		t.Errorf("output snippet context must carry the bounded winget output, got %q", we.Context["output"])
	}
	if we.Context["package_id"] != "Foo.Bar" || we.Context["source"] != "winget" {
		t.Errorf("package_id/source context = %v, want Foo.Bar/winget", we.Context)
	}
	if !strings.Contains(we.Message, "no row was parsed") {
		t.Errorf("message must name the parse failure, got %q", we.Message)
	}
}

// TestWPRead_EmptyVersionAfterFallback644_Unknown pins the Go seam of C2:
// a parsed row whose version stayed empty after the export fallback
// surfaces as WingetPackageErrorUnknown, never as installed_version="".
func TestWPRead_EmptyVersionAfterFallback644_Unknown(t *testing.T) {
	wp := wpNewClient(t)
	defer wpStubSequence([]wpResponse{{stdout: `{"ok":false,"kind":"unknown","message":"winget list exited 0 and a row was parsed for Foo.Bar from winget but its installed version is empty or ellipsis-truncated after the winget export fallback: refusing to record an empty or truncated installed_version (winget exit code 0x00000000)","context":{"package_id":"Foo.Bar","source":"winget","exit_code":"0x00000000","output":"Foo Bar | Foo.Bar"}}` + "\n"}})()

	st, err := wp.Read(context.Background(), "Foo.Bar", "winget")
	if err == nil {
		t.Fatal("expected unknown error for empty version after export fallback, got nil")
	}
	if st != nil {
		t.Errorf("state must be nil when the version is undeterminable, got %+v", st)
	}
	if !IsWingetPackageError(err, WingetPackageErrorUnknown) {
		t.Errorf("expected WingetPackageErrorUnknown, got %v", err)
	}
	var we *WingetPackageError
	if !errors.As(err, &we) {
		t.Fatalf("error should be *WingetPackageError, got %T", err)
	}
	if !strings.Contains(we.Message, "empty or ellipsis-truncated after the winget export fallback") ||
		!strings.Contains(we.Message, "refusing to record an empty or truncated installed_version") {
		t.Errorf("message must name the empty-version parse failure, got %q", we.Message)
	}
	if we.Context["exit_code"] != "0x00000000" {
		t.Errorf("exit_code context = %q, want 0x00000000 (%v)", we.Context["exit_code"], we.Context)
	}
}

// TestWPRead_NoApplicationsFound644_NilStateNoError is the explicit #644
// C1(c) Go-seam cell: the $WG_NO_APPS path (script emits data:null) stays
// the only not-installed signal — (nil, nil), no error. Complements
// TestWPRead_NotFound_NullData with the issue-644 framing.
func TestWPRead_NoApplicationsFound644_NilStateNoError(t *testing.T) {
	wp := wpNewClient(t)
	defer wpStubSequence([]wpResponse{{stdout: wpOKNull()}})()

	st, err := wp.Read(context.Background(), "Foo.Bar", "winget")
	if err != nil {
		t.Fatalf("NO_APPLICATIONS_FOUND must read as (nil, nil), got error %v", err)
	}
	if st != nil {
		t.Errorf("expected nil state for absent package, got %+v", st)
	}
}
