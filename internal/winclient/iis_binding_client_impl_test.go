// Package winclient — unit tests for IISBindingClient (issue #285).
//
// These tests stub the package-level runIISPowerShell seam (shared with
// service.go) and the iisBindingManagementPath probe seam so no real SSH
// connection is needed.
//
// Coverage targets:
//   - Scripts: Ensure-IIS gate, literal Where-Object lookups (never
//     Get-WebBinding -Name with raw user input), site pre-check,
//     already_exists import hint, conflict naming the other site,
//     certificate and private-key pre-checks, SslBindings clash scan,
//     New-WebBinding -SslFlags, AddSslCertificate with binding rollback,
//     auto-start, Update remove plus re-add with old-binding restore,
//     Delete certificate-then-binding idempotency
//   - SSH-port guard: provider port refusal, ServerPort refusal,
//     fail-closed probe failure, non-SSH ports pass
//   - Retry: file-has-changed-on-disk retried; other errors not retried;
//     read timeouts get one bounded retry, remote read errors do not
//   - parseIISBindingState: null, happy path, bad JSON
//   - CRUD happy paths plus validation short-circuit
package winclient

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// iisBindingNewClient returns an *IISBindingClient for tests.
func iisBindingNewClient(t *testing.T) *IISBindingClient {
	t.Helper()
	c, err := New(Config{Host: "winiis01", Username: "u", Password: "p", Timeout: 30 * time.Second, InsecureIgnoreHostKey: BoolPtr(true)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return NewIISBindingClient(c)
}

// iisBindingOK returns a JSON ok-envelope whose data field is the supplied value.
func iisBindingOK(t *testing.T, data any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		t.Fatalf("iisBindingOK marshal: %v", err)
	}
	return string(b) + "\n"
}

// iisBindingErr returns a JSON error-envelope for the given kind/message.
func iisBindingErr(t *testing.T, kind, msg string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"ok": false, "kind": kind, "message": msg, "context": map[string]string{},
	})
	if err != nil {
		t.Fatalf("iisBindingErr marshal: %v", err)
	}
	return string(b) + "\n"
}

// testIISBindingState is a minimal valid https binding JSON payload.
func testIISBindingState() map[string]any {
	return map[string]any{
		"protocol": "https", "binding_information": "*:443:example.com",
		"ip_address": "*", "port": 443, "host_header": "example.com",
		"ssl_flags": 1, "require_sni": true,
		"certificate_thumbprint": strings.Repeat("A", 40),
		"certificate_store_name": "My",
	}
}

// iisBindingStubSequence stubs runIISPowerShell with a fixed ordered list of responses.
func iisBindingStubSequence(responses []frResponse) func() {
	i := 0
	return stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		r := responses[i]
		if i < len(responses)-1 {
			i++
		}
		return r.stdout, r.stderr, r.err
	})
}

// stubIISBindingManagementPath stubs the management-path probe with a fixed
// ServerPort.
func stubIISBindingManagementPath(serverPort int) func() {
	prev := iisBindingManagementPath
	iisBindingManagementPath = func(_ context.Context, _ *Client) (*ManagementPath, error) {
		return &ManagementPath{ServerPort: serverPort, Source: "ssh_connection"}, nil
	}
	return func() { iisBindingManagementPath = prev }
}

func iisBindingCreateInput() IISBindingInput {
	sni := true
	thumb := strings.Repeat("A", 40)
	return IISBindingInput{
		SiteName: "web", Protocol: "https", IPAddress: "*",
		Port: 443, HostHeader: "Example.COM", RequireSNI: &sni,
		CertificateThumbprint: &thumb, CertificateStoreName: "My",
	}
}

// ---------------------------------------------------------------------------
// Script content: gate, literal lookups, guards, cert/SNI flow
// ---------------------------------------------------------------------------

func TestIISBindingScripts_ShipPreludeAndGate(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	if _, err := c.Create(context.Background(), iisBindingCreateInput()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"$ErrorActionPreference = 'Stop'",
		"function Ensure-IIS",
		"if (-not (Ensure-IIS)) { return }",
		"function Classify-IIS",
		"function Get-BindingData",
		"function Escape-BindingWildcard",
		// #555: the script-side class also escapes a literal backtick.
		"function Escape-BindingWildcard([string]$s) { return ($s -replace '([*?\\[\\]`])', '`$1') }",
		"$siteNames -contains $Name", // literal site check (no -Name wildcard lookup)
		"Where-Object { $_.site -eq $Name",
		"function Test-BindingIdentity", // parsed-tuple match (IPv6 unbracketed host form equals canonical)
		"$wantedBI = Get-BindingParts $BindingInfo",
		"Test-BindingIdentity $_ $Protocol $wantedBI",
		"Where-Object { $_.site -eq $Name -and $_.protocol -eq $Protocol -and $_.ip -eq $WantedIP",
		"$Name = 'web'",
		"Get-WebBinding -Name $escSn",
		"Get-ChildItem 'IIS:\\SslBindings'",
		"Get-ChildItem $certPath",
		"HasPrivateKey",
		"New-WebBinding",
		"-SslFlags $SslFlags",
		"AddSslCertificate($Thumb, $Store)",
		"Remove-WebBinding",
		"Start-Website",
		"serverAutoStart",
		// #571: a failed auto-start is recorded, never swallowed.
		"$siteStartFailed = $false",
		"$siteStartError = $null",
		"$siteStartFailed = $true",
		"$siteStartError = [string]$_.Exception.Message",
		// Both success payloads carry the start result: the normal
		// read-back (index assignment) and the hostile XML-verified
		// ordered hashtable (appended fields).
		"$readBack['site_start_failed'] = $siteStartFailed",
		"$readBack['site_start_error'] = $siteStartError",
		"site_start_failed = $siteStartFailed",
		"site_start_error = $siteStartError",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("create script missing %q", want)
		}
	}
	for _, absent := range []string{
		"Get-Website -Name",
		"Get-WebBinding -Name $Name",
		"Get-WebBinding -Name $Protocol",
		"'([*?\\[\\]])'",                           // pre-#555 class without backtick
		"catch {\n    }\n    # Tolerant read-back", // pre-#571 empty catch around Start-Website
	} {
		if strings.Contains(gotScript, absent) {
			t.Errorf("create script must not pass raw variables to -Name (wildcard expansion), found %q", absent)
		}
	}
}

func TestIISBindingCreate_ScriptDecisions(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	if _, err := c.Create(context.Background(), iisBindingCreateInput()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"'site_not_found'",
		"'already_exists'",
		"terraform import",
		"'conflict'",
		"conflicting_site",
		"one listener cannot serve two sites",
		"'certificate_not_found'",
		"windows_certificate",
		"'certificate_no_private_key'",
		"'ssl_binding_conflict'",
		"$Thumb = '" + strings.Repeat("A", 40) + "'",
		"$WantedHost = 'example.com'", // host lower-cased in the script vars
		"$BindingInfo = '*:443:example.com'",
		"$SslFlags = 1",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("create script missing %q", want)
		}
	}
}

func TestIISBindingCreate_HTTPOmitsCertFlow(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, map[string]any{
			"protocol": "http", "binding_information": "*:80:",
			"ip_address": "*", "port": 80, "host_header": "",
			"ssl_flags": 0, "require_sni": false,
			"certificate_thumbprint": "", "certificate_store_name": "",
		}), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	got, err := c.Create(context.Background(), IISBindingInput{
		SiteName: "web", Protocol: "http", IPAddress: "*", Port: 80,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(gotScript, "$SslFlags = 0") {
		t.Errorf("http create must set SslFlags 0, got:\n%s", gotScript)
	}
	if !strings.Contains(gotScript, "$Thumb = ''") {
		t.Errorf("http create without a certificate must pass an empty thumbprint, got:\n%s", gotScript)
	}
	if got.RequireSNI {
		t.Error("http binding must not report require_sni")
	}
	if got.CertificateThumbprint != "" {
		t.Errorf("http binding must not report a thumbprint, got %q", got.CertificateThumbprint)
	}
}

func TestIISBindingUpdate_ScriptContent(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	if _, err := c.Update(context.Background(), iisBindingCreateInput()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"'site_not_found'",
		"'not_found'",
		"Remove-WebBinding",
		"New-WebBinding",
		"AddSslCertificate",
		"$OldFlags", "$OldThumb", "$OldStore", // failed re-add restores the old binding
		"$restored.AddSslCertificate", // old certificate re-bound on restore
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("update script missing %q", want)
		}
	}
	// No SSH-port guard on the update path: the port is ForceNew and never
	// changes in place.
	if strings.Contains(gotScript, "would_lock_out") {
		t.Error("update script must not carry the SSH-port guard (port is ForceNew)")
	}
	// Ensure-IIS must precede the binding scan: the one-shot PowerShell 5.1
	// process starts without the WebAdministration drive, so scanning first
	// fails with "Cannot find drive" (aggressive CLI campaign, 2026-11-17).
	ensureIdx := strings.Index(gotScript, "if (-not (Ensure-IIS))")
	scanIdx := strings.Index(gotScript, "$siteNames = @(")
	if ensureIdx < 0 {
		t.Error("update script must call Ensure-IIS")
	} else if scanIdx < 0 {
		t.Error("update script must carry the binding scan")
	} else if ensureIdx > scanIdx {
		t.Error("update script must call Ensure-IIS before the binding scan")
	}
}

func TestIISBindingDelete_ScriptContent(t *testing.T) {
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, map[string]any{"deleted": true}), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	if err := c.Delete(context.Background(), "web", "https", "*:443:example.com"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"RemoveSslCertificate", // certificate removed before the binding
		"Remove-WebBinding",
		"already_absent",
		"Escape-BindingWildcard $Name",
		"Where-Object { Test-BindingIdentity $_ $Protocol $wantedBI }",
		// Concurrent-destroy tolerance (aggressive CLI campaign,
		// 2026-11-17): a failed removal re-checks the target and
		// converges to already_absent when it is verifiably gone.
		"$removeErr",
		"$siteGone",
		"$bindingGone",
		// F06 fallback: when Remove-WebBinding reports not-found while
		// $target was resolved (e.g. a backtick in the host header,
		// which the cmdlet cannot match internally), the <binding>
		// element is removed from applicationHost.config directly.
		"$fallbackRemoved",
		"Cannot find binding",
		"applicationHost.config",
		"Get-BindingParts ([string]$be.bindingInformation)",
		"RemoveChild($be)",
		"$cfgXml.Save($cfgPath)",
		"$saveErr",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("delete script missing %q", want)
		}
	}
}

func TestIISBindingDelete_BacktickHostHeaderRoundTrip(t *testing.T) {
	// F06: a backtick (U+0060) in the host header must travel to the host
	// verbatim inside a single-quoted psQuote literal (literal -eq
	// transport, same as create/read/plan) and the delete script must
	// carry the applicationHost.config fallback, since the
	// Remove-WebBinding cmdlet cannot match such a header internally.
	// The backtick is written with string concatenation below because a
	// Go raw string literal cannot contain one.
	bt := "back" + "`" + "tick.example.com"
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, map[string]any{"deleted": true}), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	if err := c.Delete(context.Background(), "web", "http", "*:18271:"+bt); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Canonical bindingInformation quoted verbatim, host carried literally
	// to -HostHeader, plus the XML fallback for the cmdlet-internal miss.
	for _, want := range []string{
		"'*:18271:" + bt + "'",
		"-HostHeader '" + bt + "'",
		"$fallbackRemoved",
		"applicationHost.config",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("backtick delete script missing %q", want)
		}
	}
}

func TestIISBindingRead_ScriptContent(t *testing.T) {
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	got, err := c.Read(context.Background(), "web", "HTTPS", "*:443:Example.COM")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"$Protocol = 'https'",
		"$BindingInfo = '*:443:example.com'", // canonicalised before quoting
		"Get-BindingData $Name $Protocol $BindingInfo",
		"Where-Object { $_.Name -eq $Name }", // literal site lookup, never Get-Website -Name
		"Emit-OK $null",                      // missing site reads as absent
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("read script missing %q", want)
		}
	}
	if got == nil || got.BindingInformation != "*:443:example.com" {
		t.Fatalf("read must return the exact binding, got %+v", got)
	}
	if !got.RequireSNI || got.SslFlags != 1 {
		t.Errorf("read must project SNI from ssl_flags, got %+v", got)
	}
	if got.CertificateThumbprint != strings.Repeat("A", 40) {
		t.Errorf("read must project the thumbprint, got %q", got.CertificateThumbprint)
	}
}

// ---------------------------------------------------------------------------
// SSH-port guard
// ---------------------------------------------------------------------------

func TestIISBindingCreate_LockoutOnProviderPort(t *testing.T) {
	c := iisBindingNewClient(t) // cfg port defaults to 22
	in := IISBindingInput{SiteName: "web", Protocol: "http", IPAddress: "*", Port: 22}
	_, err := c.Create(context.Background(), in)
	if !IsIISBindingError(err, IISBindingErrorWouldLockOut) {
		t.Fatalf("binding port 22 with provider port 22 must be would_lock_out, got %v", err)
	}
}

func TestIISBindingCreate_LockoutOnServerPort(t *testing.T) {
	defer stubIISBindingManagementPath(2222)()
	var called bool
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		called = true
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	in := IISBindingInput{SiteName: "web", Protocol: "http", IPAddress: "*", Port: 2222}
	_, err := c.Create(context.Background(), in)
	if !IsIISBindingError(err, IISBindingErrorWouldLockOut) {
		t.Fatalf("binding port 2222 with ServerPort 2222 must be would_lock_out, got %v", err)
	}
	if called {
		t.Error("lockout refusal must happen before any script runs")
	}
}

func TestIISBindingCreate_LockoutProbeFailureClosed(t *testing.T) {
	prev := iisBindingManagementPath
	iisBindingManagementPath = func(_ context.Context, _ *Client) (*ManagementPath, error) {
		return nil, NewManagementPathError(ManagementPathErrorUnknown, "no probe", nil, nil)
	}
	defer func() { iisBindingManagementPath = prev }()

	var called bool
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		called = true
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	in := IISBindingInput{SiteName: "web", Protocol: "http", IPAddress: "*", Port: 8080}
	_, err := c.Create(context.Background(), in)
	if !IsIISBindingError(err, IISBindingErrorWouldLockOut) {
		t.Fatalf("undeterminable management path must fail closed with would_lock_out, got %v", err)
	}
	if called {
		t.Error("fail-closed refusal must happen before any script runs")
	}
}

func TestIISBindingCreate_NonSSHPortPassesGuard(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	in := IISBindingInput{SiteName: "web", Protocol: "http", IPAddress: "*", Port: 8080}
	if _, err := c.Create(context.Background(), in); err != nil {
		t.Fatalf("port 8080 must pass the SSH-port guard, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Remote kinds, retry, parsing, validation short-circuit
// ---------------------------------------------------------------------------

func TestIISBindingCRUD_RemoteKinds(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	cases := []struct {
		kind string
		want IISBindingErrorKind
	}{
		{"site_not_found", IISBindingErrorSiteNotFound},
		{"already_exists", IISBindingErrorAlreadyExists},
		{"conflict", IISBindingErrorConflict},
		{"ssl_binding_conflict", IISBindingErrorSSLBindingConflict},
		{"certificate_not_found", IISBindingErrorCertificateNotFound},
		{"certificate_no_private_key", IISBindingErrorCertificateNoPrivateKey},
		{"iis_not_installed", IISBindingErrorIISNotInstalled},
		{"access_denied", IISBindingErrorAccessDenied},
	}
	for _, tc := range cases {
		restore := iisBindingStubSequence([]frResponse{
			{stdout: iisBindingErr(t, tc.kind, "nope"), stderr: "", err: nil},
		})
		c := iisBindingNewClient(t)
		_, err := c.Create(context.Background(), iisBindingCreateInput())
		restore()
		if !IsIISBindingError(err, tc.want) {
			t.Errorf("kind %q must map to %q, got %v", tc.kind, tc.want, err)
		}
	}
}

func TestIISBindingRead_NullMeansAbsent(t *testing.T) {
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return iisBindingOK(t, nil), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	got, err := c.Read(context.Background(), "web", "https", "*:443:example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != nil {
		t.Errorf("null data must read as absent, got %+v", got)
	}
}

func TestIISBindingRead_BadJSON(t *testing.T) {
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return iisBindingOK(t, "not-an-object"), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	if _, err := c.Read(context.Background(), "web", "https", "*:443:example.com"); !IsIISBindingError(err, IISBindingErrorUnknown) {
		t.Errorf("bad JSON must be unknown, got %v", err)
	}
}

func TestIISBindingRead_RetryOnTimeout(t *testing.T) {
	oldBackoff := iisRetryBackoff
	iisRetryBackoff = func(int) time.Duration { return 0 }
	defer func() { iisRetryBackoff = oldBackoff }()
	// F14 heartbeat (2026-12-12): the timeout probe is stubbed (no
	// transport) so this test keeps counting only the read attempts.
	defer stubIISHeartbeatProbe("unreadable", "")()

	calls := 0
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		calls++
		if calls == 1 {
			return "", "", context.DeadlineExceeded
		}
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	got, err := c.Read(context.Background(), "web", "https", "*:443:example.com")
	if err != nil || got == nil {
		t.Fatalf("timeout then success must succeed, got (%+v, %v)", got, err)
	}
	if calls != 2 {
		t.Errorf("expected 2 calls (timeout + success), got %d", calls)
	}
}

func TestIISBindingRead_NoRetryOnRemoteError(t *testing.T) {
	calls := 0
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		calls++
		return iisBindingErr(t, "access_denied", "Access is denied"), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	if _, err := c.Read(context.Background(), "web", "https", "*:443:example.com"); !IsIISBindingError(err, IISBindingErrorAccessDenied) {
		t.Fatalf("expected access_denied, got %v", err)
	}
	if calls != 1 {
		t.Errorf("remote read failures must not be retried, got %d calls", calls)
	}
}

func TestIISBindingRead_NoRetryWhenContextExpired(t *testing.T) {
	// F14 heartbeat (2026-12-12): the timeout probe is stubbed (no
	// transport) so an expired context still fails fast with one call.
	defer stubIISHeartbeatProbe("unreadable", "")()

	calls := 0
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		calls++
		return "", "", context.DeadlineExceeded
	})
	defer restore()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	c := iisBindingNewClient(t)
	if _, err := c.Read(ctx, "web", "https", "*:443:example.com"); !IsIISBindingError(err, IISBindingErrorUnknown) {
		t.Fatalf("expected unknown timeout, got %v", err)
	}
	if calls != 1 {
		t.Errorf("an expired context must fail fast without retry, got %d calls", calls)
	}
}

func TestIISBindingCreate_RetryOnFlake(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	oldBackoff := iisRetryBackoff
	iisRetryBackoff = func(int) time.Duration { return 0 }
	defer func() { iisRetryBackoff = oldBackoff }()

	restore := iisBindingStubSequence([]frResponse{
		{stdout: iisBindingErr(t, "unknown", "Cannot commit configuration changes because the file has changed on disk"), stderr: "", err: nil},
		{stdout: iisBindingOK(t, testIISBindingState()), stderr: "", err: nil},
	})
	defer restore()

	c := iisBindingNewClient(t)
	if _, err := c.Create(context.Background(), iisBindingCreateInput()); err != nil {
		t.Fatalf("flake then success must succeed, got %v", err)
	}
}

func TestIISBindingCreate_RetryOnNullReferenceFlake(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	oldBackoff := iisRetryBackoff
	iisRetryBackoff = func(int) time.Duration { return 0 }
	defer func() { iisRetryBackoff = oldBackoff }()

	restore := iisBindingStubSequence([]frResponse{
		{stdout: iisBindingErr(t, "unknown", "Object reference not set to an instance of an object."), stderr: "", err: nil},
		{stdout: iisBindingOK(t, testIISBindingState()), stderr: "", err: nil},
	})
	defer restore()

	c := iisBindingNewClient(t)
	if _, err := c.Create(context.Background(), iisBindingCreateInput()); err != nil {
		t.Fatalf("null-reference flake then success must succeed, got %v", err)
	}
}

func TestIISBindingCreate_NoRetryOnNamedNullReference(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	calls := 0
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		calls++
		return iisBindingErr(t, "already_exists", "Object reference not set to an instance of an object 'web'"), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	if _, err := c.Create(context.Background(), iisBindingCreateInput()); !IsIISBindingError(err, IISBindingErrorAlreadyExists) {
		t.Fatalf("expected already_exists, got %v", err)
	}
	if calls != 1 {
		t.Errorf("named already_exists carrying the null-reference phrase must not be retried, got %d calls", calls)
	}
}

func TestIISBindingCreate_NoRetryOnConflict(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	calls := 0
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		calls++
		return iisBindingErr(t, "conflict", "taken"), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	if _, err := c.Create(context.Background(), iisBindingCreateInput()); !IsIISBindingError(err, IISBindingErrorConflict) {
		t.Fatalf("expected conflict, got %v", err)
	}
	if calls != 1 {
		t.Errorf("non-flake errors must not be retried, got %d calls", calls)
	}
}

func TestIISBindingValidation_ShortCircuits(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	var called bool
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		called = true
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	bad := IISBindingInput{SiteName: "a/b", Protocol: "http", IPAddress: "*", Port: 80}
	if _, err := c.Create(context.Background(), bad); !IsIISBindingError(err, IISBindingErrorUnknown) {
		t.Errorf("invalid input must fail validation, got %v", err)
	}
	if _, err := c.Update(context.Background(), bad); !IsIISBindingError(err, IISBindingErrorUnknown) {
		t.Errorf("invalid update input must fail validation, got %v", err)
	}
	if err := c.Delete(context.Background(), "a/b", "http", "*:80:"); err == nil {
		t.Error("invalid delete name must fail validation")
	}
	if called {
		t.Error("validation failures must not run any script")
	}
}

// #571 (Create-only defence-in-depth): https without a thumbprint is
// refused before any script runs; the certless hostile-SNI shape is the
// sole exception and still dispatches. Update keeps nil-thumbprint
// "no change" semantics (ValidateIISBindingInput matrix pins that).
func TestIISBindingCreate_HTTPSNeedsCertificate(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	var called bool
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		called = true
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	noSNI := false
	for _, tc := range []struct {
		name string
		in   IISBindingInput
	}{
		{"nil thumbprint", IISBindingInput{SiteName: "web", Protocol: "https", IPAddress: "*", Port: 443, HostHeader: "example.com", RequireSNI: &noSNI}},
		{"empty thumbprint", IISBindingInput{SiteName: "web", Protocol: "https", IPAddress: "*", Port: 443, HostHeader: "example.com", RequireSNI: &noSNI, CertificateThumbprint: new(string)}},
		{"hostile header without SNI", IISBindingInput{SiteName: "web", Protocol: "https", IPAddress: "*", Port: 443, HostHeader: "qu`ote.example.com"}},
	} {
		called = false
		_, err := c.Create(context.Background(), tc.in)
		if !IsIISBindingError(err, IISBindingErrorUnknown) || !strings.Contains(err.Error(), "certificate_thumbprint is required for protocol https") {
			t.Errorf("%s: https without a thumbprint must fail the Create guard, got %v", tc.name, err)
		}
		if called {
			t.Errorf("%s: the guard must refuse before any script runs", tc.name)
		}
	}

	// Certless hostile-SNI passes the guard and reaches script dispatch.
	sni := true
	in := IISBindingInput{SiteName: "web", Protocol: "https", IPAddress: "*", Port: 443, HostHeader: "qu`ote.example.com", RequireSNI: &sni}
	called = false
	if _, err := c.Create(context.Background(), in); err != nil {
		t.Errorf("certless hostile-SNI https must pass the Create guard, got %v", err)
	}
	if !called {
		t.Error("certless hostile-SNI https must reach script dispatch")
	}
}

// #661: Update refuses an explicit "" detach on https before dispatch
// (the certless hostile-SNI shape is the sole exception), while a nil
// thumbprint keeps its Go-layer "no certificate change" legality and an
// http "" detach still passes.
func TestIISBindingUpdate_HTTPSNeedsCertificate(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	var called bool
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		called = true
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	sni := true
	noSNI := false
	empty := ""
	for _, tc := range []struct {
		name    string
		in      IISBindingInput
		wantErr bool
	}{
		{"https empty detach non-hostile", IISBindingInput{SiteName: "web", Protocol: "https", IPAddress: "*", Port: 443, HostHeader: "example.com", RequireSNI: &sni, CertificateThumbprint: &empty}, true},
		{"https nil thumbprint", IISBindingInput{SiteName: "web", Protocol: "https", IPAddress: "*", Port: 443, HostHeader: "example.com", RequireSNI: &sni}, false},
		{"https empty detach hostile-SNI", IISBindingInput{SiteName: "web", Protocol: "https", IPAddress: "*", Port: 443, HostHeader: "qu`ote.example.com", RequireSNI: &sni, CertificateThumbprint: &empty}, false},
		{"https empty detach hostile without SNI", IISBindingInput{SiteName: "web", Protocol: "https", IPAddress: "*", Port: 443, HostHeader: "qu`ote.example.com", RequireSNI: &noSNI, CertificateThumbprint: &empty}, true},
		{"http empty detach", IISBindingInput{SiteName: "web", Protocol: "http", IPAddress: "*", Port: 80, HostHeader: "example.com", RequireSNI: &noSNI, CertificateThumbprint: &empty}, false},
	} {
		called = false
		_, err := c.Update(context.Background(), tc.in)
		if tc.wantErr {
			if !IsIISBindingError(err, IISBindingErrorUnknown) || !strings.Contains(err.Error(), "certificate_thumbprint is required for protocol https") {
				t.Errorf("%s: https without a thumbprint must fail the Update guard, got %v", tc.name, err)
			}
			if called {
				t.Errorf("%s: the guard must refuse before any script runs", tc.name)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: must pass the Update guard, got %v", tc.name, err)
		}
		if !called {
			t.Errorf("%s: must reach script dispatch", tc.name)
		}
	}
}

// #571: a site_start_failed payload parses into the returned state; absent
// fields (plain payloads) default to false/nil.
func TestIISBindingCreate_SiteStartFailedPayload(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	payload := testIISBindingState()
	payload["site_start_failed"] = true
	payload["site_start_error"] = "boom-start"
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return iisBindingOK(t, payload), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	got, err := c.Create(context.Background(), iisBindingCreateInput())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.SiteStartFailed {
		t.Error("site_start_failed=true must set SiteStartFailed")
	}
	if got.SiteStartError == nil || *got.SiteStartError != "boom-start" {
		t.Errorf("site_start_error must parse into SiteStartError, got %v", got.SiteStartError)
	}

	// A payload without the start fields (every other shape) defaults.
	restore2 := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore2()
	got, err = c.Create(context.Background(), iisBindingCreateInput())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.SiteStartFailed || got.SiteStartError != nil {
		t.Errorf("absent start fields must default false/nil, got %+v", got)
	}
}

func TestIISBindingDelete_MissingIsAbsent(t *testing.T) {
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		return iisBindingOK(t, map[string]any{"deleted": true, "note": "already_absent"}), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	if err := c.Delete(context.Background(), "web", "https", "*:443:example.com"); err != nil {
		t.Fatalf("missing binding delete must succeed, got %v", err)
	}
}

func TestIISBindingScripts_IPv6BindingPartsParsesFromRight(t *testing.T) {
	// Regression guard for the host-native unbracketed IPv6 form
	// ("::1:443:example.com", which IIS stores natively) vs the canonical
	// bracketed form ("[::1]:443:example.com"). Get-BindingParts must split
	// the unbracketed branch from the right (LastIndexOf for host, then
	// port, remainder is the IP) so Test-BindingIdentity matches both
	// spellings on every tuple lookup path (Read, Create $mine guard,
	// Update $mine guard, Delete $target/$still recheck).
	for _, want := range []string{
		"function Get-BindingParts",
		"function Test-BindingIdentity",
		"$rest.LastIndexOf(':')",
		"$head.LastIndexOf(':')",
		"[int]::TryParse($portText",
	} {
		if !strings.Contains(iisBindingReadFragment, want) {
			t.Errorf("read fragment missing %q (unbracketed-IPv6 right-split)", want)
		}
	}
	if strings.Contains(iisBindingReadFragment, "$first = $rest.Split(':', 3)") {
		t.Error("read fragment must not use the left Split(':', 3) in the unbracketed branch (mis-splits ::1)")
	}
	// The SSL pre-check exclusion must stay scoped to the caller's own
	// tuple, including the protocol.
	if !strings.Contains(iisBindingSSLCheckFragment, "[string]$e.protocol -eq $Protocol") {
		t.Error("SSL check fragment must scope $ExcludeSelf by protocol")
	}
	// Go-side mirror: both spellings parse to the same tuple.
	bIP, bPort, bHost, err := ParseIISBindingInformation("[::1]:443:example.com")
	if err != nil {
		t.Fatalf("bracketed IPv6 unexpected error: %v", err)
	}
	rIP, rPort, rHost, err := ParseIISBindingInformation("::1:443:example.com")
	if err != nil {
		t.Fatalf("unbracketed IPv6 unexpected error: %v", err)
	}
	if rIP != bIP || rPort != bPort || rHost != bHost {
		t.Errorf("unbracketed tuple (%q, %d, %q) != bracketed tuple (%q, %d, %q)",
			rIP, rPort, rHost, bIP, bPort, bHost)
	}
}

// ---------------------------------------------------------------------------
// F08-F12 regression guards (cycle 4)
// ---------------------------------------------------------------------------

func TestIISBindingUpdate_DetachClearsSslCertificate(t *testing.T) {
	// F09: detaching via explicit null ($Thumb empty while $OldThumb is
	// set) must clear the HTTP.sys SslBinding before Remove-WebBinding —
	// Remove-WebBinding alone leaves the entry behind and the re-added
	// binding would silently re-inherit the old certificate. #661: the
	// fixture is retargeted to the certless hostile-SNI shape (the only
	// https detach the Update guard still allows past dispatch); the
	// script-shape assertions below are unchanged.
	bt := "back" + "`" + "tick.example.com"
	defer stubIISBindingManagementPath(22)()
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, map[string]any{
			"protocol": "https", "binding_information": "*:443:" + bt,
			"ip_address": "*", "port": 443, "host_header": bt,
			"ssl_flags": 1, "require_sni": true,
			"certificate_thumbprint": "", "certificate_store_name": "",
		}), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	empty := ""
	in := iisBindingCreateInput()
	in.HostHeader = bt
	in.CertificateThumbprint = &empty
	if _, err := c.Update(context.Background(), in); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		// F17: the detach-clear runs bounded in a background job.
		"$detachJobBody",
		"Start-Job -ScriptBlock $detachJobBody",
		"Wait-Job $detachJob -Timeout 60",
		"detach-clear:get-done",
		"detach-clear:remove-done",
		"detach-clear-get",
		"detach-clear-remove",
		"$detachHungPhase",
		"$Thumb -eq ''",
		"$OldThumb -ne ''",
		"RemoveSslCertificate",
		"$djTarget.RemoveSslCertificate()",
		"$detachErr",
		"$detachSni",
		"$detachCleared",
		"Remove-Item -Force",
		"no matchable hostname",
		"no matching HTTP.sys SSL binding was found",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("detach update script missing %q", want)
		}
	}
	// The certificate must be cleared before the binding is removed (code
	// shapes, not bare substrings: the F09 comment above the code mentions
	// Remove-WebBinding by name).
	if strings.Index(gotScript, "$djTarget.RemoveSslCertificate()") > strings.Index(gotScript, "Remove-WebBinding -Name") {
		t.Error("detach update must clear the SSL certificate before Remove-WebBinding (re-added binding would re-inherit it)")
	}
}

func TestIISBindingUpdate_HostileHeaderFallback(t *testing.T) {
	// F12 (with the F11 trigger set and F08 lock retry): the Update path
	// must carry the same applicationHost.config remove fallback as
	// Delete, so an in-place change on a cmdlet-unmatchable header (e.g.
	// backtick) removes via XML and continues to the re-add instead of
	// failing. The backtick is written with string concatenation below
	// because a Go raw string literal cannot contain one.
	bt := "back" + "`" + "tick.example.com"
	defer stubIISBindingManagementPath(22)()
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	in := iisBindingCreateInput()
	in.HostHeader = bt
	if _, err := c.Update(context.Background(), in); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"'*:443:" + bt + "'",
		"$WantedHost = '" + bt + "'",
		"$fallbackRemoved",
		"if (-not $fallbackRemoved) { throw }",
		"applicationHost.config",
		"RemoveChild($be)",
		"$cfgXml.Save($cfgPath)",
		"Cannot find binding",
		"Value does not fall within the expected range",
		"Input string was not in a correct format",
		"being used by another process",
		"$saveAttempts",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("update script missing %q", want)
		}
	}
}

func TestIISBindingDelete_HostileSubexpressionHeadersRoundTrip(t *testing.T) {
	// F11: validator-legal '$()' subexpression and '${}' brace-variable
	// headers must travel verbatim (psQuote single-quote literals) and the
	// delete script must route their raw .NET cmdlet errors into the
	// applicationHost.config fallback instead of failing. The validator is
	// NOT narrowed: these values stay accepted.
	for _, tc := range []struct{ name, host string }{
		{"sub", "tfacc-f11-s$(whoami).example.com"},
		{"brace", "tfacc-f11-s${HOME}.example.com"},
	} {
		var gotScript string
		restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
			gotScript = script
			return iisBindingOK(t, map[string]any{"deleted": true}), "", nil
		})
		c := iisBindingNewClient(t)
		if err := c.Delete(context.Background(), "web", "http", "*:18345:"+tc.host); err != nil {
			restore()
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		restore()
		// Host headers are canonicalised (lower-cased) before quoting
		// (same convention as $WantedHost/BindingInfo elsewhere), so the
		// script carries the normalised spelling verbatim in a
		// single-quoted psQuote literal — no validator narrowing.
		wantHost := NormalizeIISBindingHostHeader(tc.host)
		for _, want := range []string{
			"'*:18345:" + wantHost + "'",
			"-HostHeader '" + wantHost + "'",
			"$fallbackRemoved",
			"Value does not fall within the expected range",
			"Input string was not in a correct format",
		} {
			if !strings.Contains(gotScript, want) {
				t.Errorf("%s: delete script missing %q", tc.name, want)
			}
		}
	}
}

func TestIISBindingDelete_VerifyAfterDelete(t *testing.T) {
	// F10: after a successful Remove-WebBinding the script must re-resolve
	// the binding and retry bounded times while it is still present (the
	// concurrent-writer lost update otherwise orphaned silently with state
	// declaring success). A survivor fails loud instead.
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, map[string]any{"deleted": true}), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	if err := c.Delete(context.Background(), "web", "http", "*:80:example.com"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"$stillDel",
		"$delAttempts",
		"$retryTarget",
		"still present after removal",
		"Start-Sleep",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("delete script missing %q (verify-after-delete)", want)
		}
	}
}

// ---------------------------------------------------------------------------
// Cycle-5 fixes: F12 re-add fallback + tolerant read-back, F13 scan
// tolerance + create-only flake retry, F08 stronger Save retries, F10
// same-site Go serialisation.
// ---------------------------------------------------------------------------

func TestIISBindingUpdate_ReAddFallbackAndTolerantReadback(t *testing.T) {
	// F12: the re-add phase (native New-WebBinding / $fresh enumeration /
	// AddSslCertificate / Get-BindingData read-back) must carry the same
	// trigger set as the Remove fallback, and a good re-add whose read-back
	// enumeration throws Value-range must still report success via the
	// XML-verified fallback object. The backtick is written with string
	// concatenation below because a Go raw string literal cannot contain one.
	bt := "back" + "`" + "tick.example.com"
	defer stubIISBindingManagementPath(22)()
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	in := iisBindingCreateInput()
	in.HostHeader = bt
	if _, err := c.Update(context.Background(), in); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Re-add XML insert on the hostile-header trigger set, lock-tolerant
	// Save with the stronger F08 backoff, tolerant $fresh resolution with a
	// bounded settle, and the XML-verified tolerant read-back that keeps the
	// envelope shape. The existing non-destructive restore stays.
	for _, want := range []string{
		"$reAddErr",
		"$reCfgPath",
		"SetAttribute('bindingInformation', $BindingInfo)",
		"SetAttribute('sslFlags', \"$NewFlags\")",
		"$reSaveAttempts",
		"500 * $reSaveAttempts",
		"$freshErr",
		"Start-Sleep -Milliseconds 500",
		"$readBack",
		"$vFound",
		"certificate_thumbprint = $vThumbOut",
		"Emit-OK ($readBack)",
		"$OldFlags",
		"$OldThumb",
		"$OldStore",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("update script missing %q (F12 re-add protection)", want)
		}
	}
}

func TestIISBindingUpdate_PreservesUnmanagedSslFlagsBits(t *testing.T) {
	// #632 (C1): the Update re-add must derive its SslFlags from the
	// observed $OldFlags — ($OldFlags -band (-bnot 1)) -bor managed bit —
	// in the cmdlet (New-WebBinding) path, the applicationHost.config XML
	// fallback insert and the verification default alike, so unmanaged
	// bits above bit 0 (e.g. the central certificate store bit, flags=3)
	// survive an in-place certificate/SNI update instead of being
	// rewritten from the managed bit alone (0/1). Toggling require_sni
	// off on flags=3 must yield 2, not 0. The script pins below are the
	// source of truth (no Go-side mirror helper is kept).
	defer stubIISBindingManagementPath(22)()
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	if _, err := c.Update(context.Background(), iisBindingCreateInput()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"$OldFlags = [int]$mine.ssl_flags",
		"($OldFlags -band (-bnot 1)) -bor $SslFlags",
		"$NewFlags = $OldFlags",                   // nil-RequireSNI branch (C3, pinned in full below)
		"$SslFlags = $NewFlags",                   // shared pre-check fragments read the effective value
		"-SslFlags $NewFlags",                     // cmdlet re-add path
		"SetAttribute('sslFlags', \"$NewFlags\")", // XML fallback insert path
		"$vFlags = $NewFlags",                     // verification default
		"$SslFlags = 1",                           // managed bit for require_sni=true
		// #632 review (https-only gate): preservation applies on https
		// only; http writes exactly the managed bit (nil -> 0).
		"if ($Protocol -ne 'https') {",
		"if ($SslFlags -lt 0) { $NewFlags = 0 } else { $NewFlags = $SslFlags }",
		"} elseif ($SslFlags -lt 0) {",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("update script missing %q (#632 unmanaged-bit preservation)", want)
		}
	}
	for _, absent := range []string{
		"-SslFlags $SslFlags",
		"SetAttribute('sslFlags', \"$SslFlags\")",
		"$vFlags = $SslFlags",
	} {
		if strings.Contains(gotScript, absent) {
			t.Errorf("update script must not re-add with the managed bit alone, found %q (#632)", absent)
		}
	}
	// Order pin (#632 review completion): bare substring presence would
	// also pass a script that derives $NewFlags before $OldFlags is
	// captured, folds it back after the shared pre-checks already read
	// $SslFlags, or verifies with a stale default. The derivation must
	// sit strictly between the $OldFlags capture and every consumer.
	steps := []struct{ name, needle string }{
		{"capture $OldFlags", "$OldFlags = [int]$mine.ssl_flags"},
		{"derive $NewFlags", "($OldFlags -band (-bnot 1)) -bor $SslFlags"},
		{"fold into $SslFlags", "$SslFlags = $NewFlags"},
		{"ssl pre-check reads effective flags", "$sniWanted = (($SslFlags -band 1) -ne 0)"},
		{"cmdlet re-add", "-SslFlags $NewFlags"},
		{"xml fallback re-add", "SetAttribute('sslFlags', \"$NewFlags\")"},
		{"verification default", "$vFlags = $NewFlags"},
	}
	prev := -1
	for _, st := range steps {
		idx := strings.Index(gotScript, st.needle)
		if idx < 0 {
			t.Errorf("update script missing %q (%s, #632 order pin)", st.needle, st.name)
			continue
		}
		if idx <= prev {
			t.Errorf("update script order: %s (%q at byte %d) must come after the previous step (byte %d) (#632)", st.name, st.needle, idx, prev)
		}
		prev = idx
	}
}

func TestIISBindingUpdate_NilRequireSNILeavesFlagsUntouched(t *testing.T) {
	// #632 (C3): a nil RequireSNI at the winclient level is the documented
	// "unmanaged" contract — bindingScriptVars must emit the explicit
	// sentinel ($SslFlags = -1, never a literal 0/1) and the Update script
	// must keep the observed $OldFlags bit-for-bit ($NewFlags = $OldFlags)
	// through the cmdlet re-add, the XML fallback and verification. The
	// provider forwards a non-nil RequireSNI for every known plan value,
	// so this path is the unknown-at-plan / direct-caller shape.
	defer stubIISBindingManagementPath(22)()
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()

	in := iisBindingCreateInput()
	in.RequireSNI = nil
	c := iisBindingNewClient(t)
	if _, err := c.Update(context.Background(), in); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"$SslFlags = -1",
		// https nil branch keeps $OldFlags bit-for-bit; the http gate
		// ahead of it maps nil to exactly 0 (#632 review).
		"if ($SslFlags -lt 0) { $NewFlags = 0 } else { $NewFlags = $SslFlags }",
		"} elseif ($SslFlags -lt 0) {\n  $NewFlags = $OldFlags",
		"-SslFlags $NewFlags",
		"SetAttribute('sslFlags', \"$NewFlags\")",
		"$vFlags = $NewFlags",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("nil-RequireSNI update script missing %q (#632 unmanaged sentinel)", want)
		}
	}
	for _, absent := range []string{
		"$SslFlags = 0",
		"$SslFlags = 1",
		"-SslFlags $SslFlags",
	} {
		if strings.Contains(gotScript, absent) {
			t.Errorf("nil-RequireSNI update script must not force a managed bit, found %q (#632)", absent)
		}
	}
	// Order pin: the sentinel assignment (bindingScriptVars, script top)
	// must precede the branch that consumes it; a $NewFlags derivation
	// placed before the sentinel is set would read the script-scoped
	// previous value instead.
	sentinelIdx := strings.Index(gotScript, "$SslFlags = -1")
	branchIdx := strings.Index(gotScript, "} elseif ($SslFlags -lt 0) {\n  $NewFlags = $OldFlags")
	if sentinelIdx < 0 || branchIdx < 0 || sentinelIdx >= branchIdx {
		t.Errorf("nil-RequireSNI update script must set the $SslFlags = -1 sentinel before the $OldFlags branch (sentinel=%d branch=%d) (#632)", sentinelIdx, branchIdx)
	}
}

// #632 review (Low 2): preservation is https-only. An http Update must
// write exactly the managed bit — a nil RequireSNI maps to 0 through the
// http gate instead of keeping $OldFlags bit-for-bit (which could smuggle
// bit 0 past the https-only validation) and out-of-band http bits are
// never preserved into the re-add. The https-side pins above only ever
// generate https scripts; this test generates real http Update scripts
// (nil and explicit false) and pins the gate order: the http branch must
// precede the https nil branch and the $OldFlags derivation, so neither
// can run for http. Script pins prove the generated text and branch
// order; the host behaviour itself stays with the acceptance scenario.
func TestIISBindingUpdate_HTTPGateWritesManagedBitOnly(t *testing.T) {
	for _, tc := range []struct {
		name       string
		sni        *bool
		wantAssign string
	}{
		{"http nil RequireSNI", nil, "$SslFlags = -1"},
		{"http explicit false", BoolPtr(false), "$SslFlags = 0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer stubIISBindingManagementPath(22)()
			var gotScript string
			restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
				gotScript = script
				return iisBindingOK(t, map[string]any{
					"protocol": "http", "binding_information": "*:80:",
					"ip_address": "*", "port": 80, "host_header": "",
					"ssl_flags": 0, "require_sni": false,
					"certificate_thumbprint": "", "certificate_store_name": "",
				}), "", nil
			})
			defer restore()

			in := IISBindingInput{SiteName: "web", Protocol: "http", IPAddress: "*", Port: 80, RequireSNI: tc.sni}
			c := iisBindingNewClient(t)
			if _, err := c.Update(context.Background(), in); err != nil {
				t.Fatalf("http update must reach script dispatch: %v", err)
			}
			for _, want := range []string{
				"$Protocol = 'http'",
				tc.wantAssign,
				"if ($Protocol -ne 'https') {",
				"if ($SslFlags -lt 0) { $NewFlags = 0 } else { $NewFlags = $SslFlags }",
				"-SslFlags $NewFlags",
				"SetAttribute('sslFlags', \"$NewFlags\")",
				"$vFlags = $NewFlags",
				// The hostile-getter guard stays https-only too: http
				// keeps the silent scan defaults (no flags meaning).
				"if ($Protocol -eq 'https' -and ([bool]$mine.ssl_flags_hostile -or [bool]$mine.cert_hash_hostile)) {",
			} {
				if !strings.Contains(gotScript, want) {
					t.Errorf("http update script missing %q (#632 https-only gate)", want)
				}
			}
			// Gate order: http branch < https nil branch < derivation.
			// If evaluation reached the derivation for http, unmanaged
			// http bits would be preserved into the re-add.
			httpIdx := strings.Index(gotScript, "if ($Protocol -ne 'https') {")
			nilIdx := strings.Index(gotScript, "} elseif ($SslFlags -lt 0) {")
			deriveIdx := strings.Index(gotScript, "($OldFlags -band (-bnot 1)) -bor $SslFlags")
			if httpIdx < 0 || nilIdx < 0 || deriveIdx < 0 {
				t.Fatalf("http gate pins must all be present (http=%d nil=%d derive=%d) (#632)", httpIdx, nilIdx, deriveIdx)
			}
			if !(httpIdx < nilIdx && nilIdx < deriveIdx) {
				t.Errorf("http gate (%d) must precede the https nil branch (%d) and the derivation (%d) (#632)", httpIdx, nilIdx, deriveIdx)
			}
			for _, absent := range []string{
				"-SslFlags $SslFlags",
				"SetAttribute('sslFlags', \"$SslFlags\")",
				"$vFlags = $SslFlags",
			} {
				if strings.Contains(gotScript, absent) {
					t.Errorf("http update script must not re-add with the raw $SslFlags, found %q (#632)", absent)
				}
			}
		})
	}
}

// #632 review (BLOCKING): the scan must not fabricate ssl_flags=0 /
// cert_hash=” for $mine when the sslFlags/certificateHash getters throw
// the hostile Value-range family — Update has to fail loud (mirroring
// Get-BindingData) before deriving $NewFlags, instead of silently
// rewriting the re-add (and any restore) from fabricated values. The
// scan records the failure per entry (ssl_flags_hostile /
// cert_hash_hostile, family-scoped detection like $flagsHostile); other
// entries keep the F12/F13 scan tolerance.
func TestIISBindingUpdate_FailsLoudOnHostileScanGetters(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	if _, err := c.Update(context.Background(), iisBindingCreateInput()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		// Scan-side per-entry tracking (family-scoped, like Get-BindingData).
		"$scFlagsHostile = $false",
		"$scFlagsHostile = $true",
		"$scCertHostile = $false",
		"$scCertHostile = $true",
		"ssl_flags_hostile   = $scFlagsHostile",
		"cert_hash_hostile   = $scCertHostile",
		// Update-side $mine guard: https only, loud hostile-header
		// limitation, aborted before any change.
		"if ($Protocol -eq 'https' -and ([bool]$mine.ssl_flags_hostile -or [bool]$mine.cert_hash_hostile)) {",
		"hostile-header read limitation; Value does not fall within the expected range",
		"certificate/SslFlags state is unknown, so the update was aborted before any change",
		"Emit-Err 'unknown'",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("update script missing %q (#632 hostile-getter guard)", want)
		}
	}
	// Order pin: the guard must sit after $mine is resolved but before
	// $OldFlags is captured and $NewFlags derived — a guard placed after
	// the capture would still read the fabricated scan values.
	guardIdx := strings.Index(gotScript, "[bool]$mine.ssl_flags_hostile")
	captureIdx := strings.Index(gotScript, "$OldFlags = [int]$mine.ssl_flags")
	deriveIdx := strings.Index(gotScript, "($OldFlags -band (-bnot 1)) -bor $SslFlags")
	if guardIdx < 0 || captureIdx < 0 || deriveIdx < 0 {
		t.Fatalf("guard/capture/derive pins must all be present (guard=%d capture=%d derive=%d)", guardIdx, captureIdx, deriveIdx)
	}
	if !(guardIdx < captureIdx && captureIdx < deriveIdx) {
		t.Errorf("hostile-getter guard (%d) must precede $OldFlags capture (%d) and derivation (%d) (#632)", guardIdx, captureIdx, deriveIdx)
	}
	// The scan fragment itself keeps the F13 per-site tolerance and the
	// non-hostile defaults for other entries (guard lives in Update).
	// Both getters must classify only the hostile Value-range /
	// Input-format family (mirroring Get-BindingData's $flagsHostile /
	// $certHostile): a different getter error must not set the flag and
	// silently re-enable derivation from the fabricated default.
	for _, want := range []string{
		"$scFlagsHostile", "$scCertHostile", "ssl_flags_hostile", "cert_hash_hostile",
		"if ([string]$_.Exception.Message -match 'Value does not fall within the expected range|Input string was not in a correct format') { $scFlagsHostile = $true }",
		"if ([string]$_.Exception.Message -match 'Value does not fall within the expected range|Input string was not in a correct format') { $scCertHostile = $true }",
	} {
		if !strings.Contains(iisBindingScanFragment, want) {
			t.Errorf("scan fragment missing %q (#632 hostile-getter tracking)", want)
		}
	}
}

func TestIISBindingCreate_NilRequireSNIRemainsZeroOrOne(t *testing.T) {
	// #632 (C4): Create has no observed binding to preserve flags from, so
	// a nil RequireSNI must still yield exactly $SslFlags = 0 — never the
	// Update-only unmanaged sentinel (-1) and never a $NewFlags
	// derivation. (require_sni=true → 1 is pinned by
	// TestIISBindingCreate_ScriptDecisions.)
	defer stubIISBindingManagementPath(22)()
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, map[string]any{
			"protocol": "http", "binding_information": "*:80:",
			"ip_address": "*", "port": 80, "host_header": "",
			"ssl_flags": 0, "require_sni": false,
			"certificate_thumbprint": "", "certificate_store_name": "",
		}), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	if _, err := c.Create(context.Background(), IISBindingInput{
		SiteName: "web", Protocol: "http", IPAddress: "*", Port: 80,
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(gotScript, "$SslFlags = 0") {
		t.Errorf("create with nil RequireSNI must set SslFlags 0, got:\n%s", gotScript)
	}
	for _, absent := range []string{
		"$SslFlags = -1",
		"$NewFlags",
	} {
		if strings.Contains(gotScript, absent) {
			t.Errorf("create script must stay exactly 0/1 (no unmanaged sentinel/derivation), found %q (#632 C4)", absent)
		}
	}
}

// #632 (C2 observability half, behavioural via fake runner): a host
// binding carrying unmanaged bits must project them faithfully through
// Read — ssl_flags=3 (SNI + unmanaged bit) reads back SslFlags=3 with
// RequireSNI=true, and ssl_flags=2 reads back SslFlags=2 with
// RequireSNI=false. This proves the read-back the C2 acceptance scenario
// asserts on; it does NOT prove the Update script writes those values on
// a real host (that half is the live-lab acceptance scenario, pending an
// IIS-capable host — see TestAccWindowsIISBinding_PreservesUnmanagedSslFlags).
func TestIISBindingRead_PreservesUnmanagedSslFlagsProjection(t *testing.T) {
	for _, tc := range []struct {
		name       string
		sslFlags   int64
		wantSNI    bool
		payloadSNI bool
	}{
		{"flags=3 sni+unmanaged", 3, true, true},
		{"flags=2 unmanaged only", 2, false, false},
		{"flags=7 sni+unmanaged bits", 7, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := testIISBindingState()
			payload["ssl_flags"] = tc.sslFlags
			payload["require_sni"] = tc.payloadSNI
			restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
				return iisBindingOK(t, payload), "", nil
			})
			defer restore()

			c := iisBindingNewClient(t)
			got, err := c.Read(context.Background(), "web", "https", "*:443:example.com")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got == nil {
				t.Fatal("host-shaped ssl_flags payload must read as a present binding")
			}
			if got.SslFlags != tc.sslFlags {
				t.Errorf("read must project ssl_flags verbatim: got %d, want %d (#632)", got.SslFlags, tc.sslFlags)
			}
			if got.RequireSNI != tc.wantSNI {
				t.Errorf("ssl_flags=%d must project require_sni=%v, got %v (#632)", tc.sslFlags, tc.wantSNI, got.RequireSNI)
			}
		})
	}
}

func TestIISBindingUpdate_RestoreMirrorsReAddFallback(t *testing.T) {
	// M1: the failed-re-add restore must mirror the re-add XML insert
	// (tuple check + insert + tolerant Save) instead of relying on a
	// cmdlet-only New-WebBinding that cannot match hostile headers
	// (F06/F11 class) and is swallowed by SilentlyContinue. Any
	// persistent restore failure states loud that the original binding
	// may NOT have been restored instead of suggesting a safe retry.
	defer stubIISBindingManagementPath(22)()
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	if _, err := c.Update(context.Background(), iisBindingCreateInput()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(gotScript, "%!s(MISSING)") {
		t.Error("update script has an unfilled Sprintf verb (site-name arg count mismatch)")
	}
	for _, want := range []string{
		"$restoreFailed",
		"$rsCfgPath",
		"$rsExists",
		"SetAttribute('sslFlags', \"$OldFlags\")",
		"$rsSaveAttempts",
		"500 * $rsSaveAttempts",
		"$rsRestored.AddSslCertificate",
		"may NOT have been restored",
		"inspect the site before retrying",
		"$OldFlags",
		"$OldThumb",
		"$OldStore",
		"$restored.AddSslCertificate",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("update script missing %q (M1 restore fallback)", want)
		}
	}
}

func TestIISBindingScan_ToleratesValueRangePerSite(t *testing.T) {
	// F13: the global Create/Update scan must not die when one site's
	// Get-WebBinding enumeration throws Value-range on a partially written
	// hostile sibling. The site is skipped this pass; the Go writer retry
	// re-runs the full scan after backoff.
	for _, want := range []string{
		"$siteBs",
		"$scanErr",
		"Value does not fall within the expected range",
		"continue",
		"$scHash",
		"$scStore",
	} {
		if !strings.Contains(iisBindingScanFragment, want) {
			t.Errorf("scan fragment missing %q (F13 per-site tolerance)", want)
		}
	}
	// Non-matching enumeration errors still abort the scan loudly (no masking).
	if !strings.Contains(iisBindingScanFragment, "throw") {
		t.Error("scan fragment must rethrow non-flake enumeration errors")
	}
}

func TestIISBindingCreate_RetryOnScanValueRangeFlake(t *testing.T) {
	// F13: a transient scan-enumeration Value-range (unknown kind, create
	// path) is retried and converges.
	defer stubIISBindingManagementPath(22)()
	oldBackoff := iisRetryBackoff
	iisRetryBackoff = func(int) time.Duration { return 0 }
	defer func() { iisRetryBackoff = oldBackoff }()

	restore := iisBindingStubSequence([]frResponse{
		{stdout: iisBindingErr(t, "unknown", "get-webconfigurationproperty : Value does not fall within the expected range"), stderr: "", err: nil},
		{stdout: iisBindingOK(t, testIISBindingState()), stderr: "", err: nil},
	})
	defer restore()

	c := iisBindingNewClient(t)
	if _, err := c.Create(context.Background(), iisBindingCreateInput()); err != nil {
		t.Fatalf("scan Value-range flake then success must succeed, got %v", err)
	}
}

func TestIISBindingCreate_NoRetryOnHostileLimitation(t *testing.T) {
	// F13 narrowing: a deterministic post-write/read hostile-header
	// limitation that quotes the Value-range phrase must fail fast on the
	// create path (single call), not waste one retry as the transient scan
	// flake. The bare scan flake (no hostile-header marker) still retries
	// per TestIISBindingCreate_RetryOnScanValueRangeFlake.
	defer stubIISBindingManagementPath(22)()
	calls := 0
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		calls++
		return iisBindingErr(t, "unknown", "The certificate properties of IIS binding 'x' on site 's' cannot be read through WebAdministration for this host header (hostile-header read limitation; Value does not fall within the expected range). The binding was found but its certificate state is unknown; inspect the site before retrying."), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	if _, err := c.Create(context.Background(), iisBindingCreateInput()); err == nil {
		t.Fatal("hostile-header limitation must surface, got nil")
	}
	if calls != 1 {
		t.Errorf("hostile-header limitation must not be retried Go-side, got %d calls", calls)
	}
}

func TestIISBindingUpdate_NoRetryOnValueRange(t *testing.T) {
	// F12 guard: the same Value-range text on the update path marks the
	// deterministic cmdlet-match failure handled script-side, so the Go
	// writer must fail fast instead of replaying Remove/re-add mutations.
	defer stubIISBindingManagementPath(22)()
	calls := 0
	restore := stubIISRun(func(_ context.Context, _ *Client, _, _ string) (string, string, error) {
		calls++
		return iisBindingErr(t, "unknown", "Value does not fall within the expected range"), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	if _, err := c.Update(context.Background(), iisBindingCreateInput()); err == nil {
		t.Fatal("update Value-range must surface, got nil")
	}
	if calls != 1 {
		t.Errorf("update Value-range must not be retried Go-side, got %d calls", calls)
	}
}

func TestIISBindingFallback_SaveRetriesFiveWithStrongerBackoff(t *testing.T) {
	// F08: the shared XML fallback Save must tolerate longer contention
	// windows (5 attempts, 500ms linear backoff).
	frag := iisBindingXMLFallbackFragment("delete")
	for _, want := range []string{
		"$saveAttempts",
		"-lt 5",
		"500 * $saveAttempts",
		"being used by another process",
	} {
		if !strings.Contains(frag, want) {
			t.Errorf("fallback fragment missing %q (F08 stronger Save retry)", want)
		}
	}
}

func TestIISBindingSiteMutex_SameSiteSharesMutex(t *testing.T) {
	// F10: same-site deletes (case-insensitive) share one mutex; other
	// sites get their own, so serialisation never leaks across sites.
	if iisBindingSiteMutex("Web") != iisBindingSiteMutex("web") {
		t.Error("same site with different casing must share one mutex")
	}
	if iisBindingSiteMutex("Web") == iisBindingSiteMutex("other-site-f10") {
		t.Error("different sites must not share a mutex")
	}
}

func TestIISBindingLockSite_CancelWhileHeld(t *testing.T) {
	// F10: waiting for a held per-site lock honours ctx cancellation, and
	// the lock releases normally afterwards (bounded, deadlock-free).
	const site = "locktest-site-f10"
	unlock, err := iisBindingLockSite(context.Background(), site)
	if err != nil {
		t.Fatalf("initial lock: %v", err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := iisBindingLockSite(cctx, site); err == nil {
		unlock()
		t.Fatal("cancelled wait on a held lock must return an error")
	}
	unlock()
	unlock2, err := iisBindingLockSite(context.Background(), site)
	if err != nil {
		t.Fatalf("re-acquire after unlock: %v", err)
	}
	unlock2()
}

func TestIISBindingReadFragment_FailLoudOnHostileCertGetters(t *testing.T) {
	// F12: Get-BindingData must never silently default hostile getters on
	// https bindings (SNI true + empty thumbprint while the host still
	// carries the cert diverges state from host). A loud hostile-header
	// limitation beats a lying state; http bindings keep the silent defaults
	// (no certificate meaning; F06/F07/F11 paths unchanged).
	for _, want := range []string{
		"$flagsHostile",
		"$certHostile",
		"hostile-header read limitation",
		"$Protocol -eq 'https'",
		"certificate state is unknown",
	} {
		if !strings.Contains(iisBindingReadFragment, want) {
			t.Errorf("read fragment missing %q (F12 fail-loud)", want)
		}
	}
	if !strings.Contains(iisBindingReadFragment, "$certHash = ''") {
		t.Error("read fragment must keep the empty-cert default for non-hostile reads")
	}
}

func TestIISBindingUpdate_HostilePathAvoidsThrowingGetters(t *testing.T) {
	// F12: once a hostile signature is observed in the update (remove/re-add
	// fallback, fresh enumeration), the read-back skips the throwing
	// WebAdministration getters entirely and reports the XML-verified
	// known-good values; a persistently unresolvable fresh object verifies
	// the inherited HTTP.sys SSL binding via the stable IIS:\SslBindings
	// lookup instead of failing the good re-add. Non-hostile updates keep
	// the live Get-BindingData read first, and a genuinely missing re-add
	// still throws into the restore path. The backtick is written with
	// string concatenation below because a Go raw string literal cannot
	// contain one.
	defer stubIISBindingManagementPath(22)()
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	bt := "back" + "`" + "tick.example.com"
	in := iisBindingCreateInput()
	in.HostHeader = bt
	if _, err := c.Update(context.Background(), in); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"$hostilePath = $false",
		"$hostilePath = $true",
		"if (-not $hostilePath)",
		// Phase tags: the two update catches report the throwing phase
		// (pre/detach/remove/readd/bind/readback) in the step string.
		"$updatePhase = 'pre'",
		"$updatePhase = 'detach'",
		"$updatePhase = 'remove'",
		"$updatePhase = 'readd'",
		"$updatePhase = 'bind'",
		"$updatePhase = 'readback'",
		"('update-' + $updatePhase)",
		// F17: the detach-clear is bounded (job + Wait-Job timeout) and
		// the hang surfaces loud with the stalled phase named.
		"Wait-Job $detachJob -Timeout 60",
		"detach-clear:get-done",
		"detach-clear-get",
		"detach-clear-remove",
		"$detachHungPhase",
		"Get-BindingData $Name $Protocol $BindingInfo",
		"$freshHostile",
		"$boundOk",
		"$sThumb -ne $Thumb",
		"$sniWantedUpdate",
		"$sHost -eq $WantedHost",
		"$detachErr",
		"$detachSni",
		"$detachCleared",
		"Remove-Item -Force",
		"no matching HTTP.sys SSL binding was found",
		"the re-added binding was not found after New-WebBinding",
		"certificate_thumbprint = $vThumbOut",
		"Emit-OK ($readBack)",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("update script missing %q (F12 hostile-path)", want)
		}
	}
	if strings.Contains(gotScript, "%!s(MISSING)") {
		t.Error("update script has an unfilled Sprintf verb (site-name arg count mismatch)")
	}
}

func TestIISBindingCreate_HostilePostWriteTolerance(t *testing.T) {
	// F20: the Create post-write phase (the $fresh lookup, the certificate
	// bind and the Get-BindingData read-back) must tolerate hostile headers
	// the same way the Update hostile-path does — tolerant $fresh
	// resolution, a netsh certificate bind when no MWA object is obtainable
	// (or when the MWA AddSslCertificate bind itself throws the hostile
	// family on SNI+backtick) verified via a netsh http show sslcert text
	// scrape (no MWA enumeration), an XML-verified read-back of the
	// known-good values — and a failure must roll the just-created binding
	// back (cmdlet removal, else the XML fallback) instead of stranding an
	// orphan outside state. A survivor is disclosed with its import hint.
	defer stubIISBindingManagementPath(22)()
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()

	c := iisBindingNewClient(t)
	bt := "back" + "`" + "tick.example.com"
	in := iisBindingCreateInput()
	in.HostHeader = bt
	if _, err := c.Create(context.Background(), in); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"$createdBinding = $false",
		"$createdBinding = $true",
		"$freshHostile",
		"$freshErr2",
		"Start-Sleep -Milliseconds 500",
		// F20 phase tags: the single post-write catch reports the
		// throwing sub-step in the step string (fresh/bind/readback).
		"$createPhase = 'fresh'",
		"$createPhase = 'bind'",
		"$createPhase = 'readback'",
		"('create-' + $createPhase)",
		// The MWA bind that throws hostile on SNI+backtick even though $fresh
		// resolved, and its fallthrough into the MWA-object-free netsh bind
		// (no AddSslCertificate target) plus its verification and rollback.
		"AddSslCertificate($Thumb, $Store)", // plain-header bind path stays
		"$mwaBindErr",
		"$fresh = $null",
		"netsh http add sslcert",
		"hostnameport=$sslHostPort",
		"ipport=$sslIpPort",
		"certstorename=$Store",
		"$LASTEXITCODE -ne 0",
		// The netsh-show text-scrape verification (no MWA enumeration):
		// endpoint value at end of line plus thumbprint hex in one block.
		"netsh http show sslcert",
		"Out-String",
		"$verifyEp",
		"$verifyEpRe",
		"[regex]::Escape",
		"$showBlock",
		"$boundOkCreate",
		"hostile-header limitation",
		"$sslAdded",
		"netsh http delete sslcert",
		// The XML-verified tolerant read-back of the known-good values.
		"$readBack",
		"$vFound",
		"certificate_thumbprint = $vThumbOut",
		"Emit-OK ($readBack)",
		// The never-silent rollback: removal, XML fallback, absence
		// verification and the orphan disclosure with import hint.
		"$rolledBack",
		"$discloseOrphan",
		"$fallbackRemoved",
		"applicationHost.config",
		"could NOT be rolled back automatically",
		"terraform import",
		"was rolled back",
		"AddSslCertificate($Thumb, $Store)", // plain-header bind path stays
		"the new binding was not found after New-WebBinding",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("create script missing %q (F20 hostile post-write tolerance)", want)
		}
	}
	if strings.Contains(gotScript, "%!s(MISSING)") {
		t.Error("create script has an unfilled Sprintf verb (site-name arg count mismatch)")
	}
	// The emitted post-write notes must never quote the .NET
	// Value-range/Input-format phrases: on the create path the Go writer
	// retries unknown-kind errors carrying them as the transient F13 scan
	// flake, so a deterministic post-write failure must fail fast. The
	// Go-side narrowing (isBindingScanEnumFlake excludes hostile-header
	// limitation markers) is the fail-fast guarantee; this trap scans the
	// WHOLE script so a future verification throw quoting the bare flake
	// phrases cannot slip past a rolled-back-only check. Lines carrying
	// the phrases legitimately are allowlisted: -match/-notmatch hostile
	// detection guards, comments, and deterministic throws that also carry
	// the hostile-header marker (exempted from the F13 retry).
	for _, line := range strings.Split(gotScript, "\n") {
		if !strings.Contains(line, "Value does not fall within the expected range") &&
			!strings.Contains(line, "Input string was not in a correct format") {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(line, "-match") || strings.Contains(line, "-notmatch") {
			continue
		}
		if strings.Contains(strings.ToLower(line), "hostile-header") {
			continue
		}
		t.Errorf("create script quotes the flake trigger phrases outside a guard/marker (F13 retry trap): %q", strings.TrimSpace(line))
	}
}

// ---------------------------------------------------------------------------
// F41: host-native unbracketed IPv6 canonicalisation on the read path
// ---------------------------------------------------------------------------

func TestIISBindingParseState_UnbracketedIPv6Canonicalises(t *testing.T) {
	// F41: Get-BindingData projects the host spelling verbatim, and IIS
	// natively stores "::1:port:host" unbracketed while the schema
	// promises the canonical bracketed form ("[::1]:port:host").
	// parseIISBindingState must canonicalise Go-side so every Read path
	// (resource + data source share this helper) returns the bracketed
	// spelling. An unparsable spelling must fall back to the trimmed
	// host spelling, never fail the good read-back.
	payload := map[string]any{
		"protocol": "http", "binding_information": "::1:19061:",
		"ip_address": "::1", "port": 19061, "host_header": "",
		"ssl_flags": 0, "require_sni": false,
		"certificate_thumbprint": "", "certificate_store_name": "",
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	got, err := parseIISBindingState("read", "web", json.RawMessage(raw))
	if err != nil {
		t.Fatalf("parseIISBindingState unexpected error: %v", err)
	}
	if got == nil {
		t.Fatal("parseIISBindingState returned nil state")
	}
	if got.BindingInformation != "[::1]:19061:" {
		t.Errorf("BindingInformation = %q, want %q (canonical bracketed)", got.BindingInformation, "[::1]:19061:")
	}
	if got.IPAddress != "::1" || got.Port != 19061 || got.HostHeader != "" {
		t.Errorf("tuple = (%q, %d, %q), want (::1, 19061, \"\")", got.IPAddress, got.Port, got.HostHeader)
	}
	// Canonical spellings stay untouched.
	for _, tc := range []struct{ in, want string }{
		{"[::1]:19061:", "[::1]:19061:"},
		{"*:80:example.com", "*:80:example.com"},
		{"127.0.0.1:8080:", "127.0.0.1:8080:"},
	} {
		payload["binding_information"] = tc.in
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		got, err := parseIISBindingState("read", "web", json.RawMessage(raw))
		if err != nil {
			t.Fatalf("parseIISBindingState(%q) unexpected error: %v", tc.in, err)
		}
		if got.BindingInformation != tc.want {
			t.Errorf("parseIISBindingState(%q) BindingInformation = %q, want %q", tc.in, got.BindingInformation, tc.want)
		}
	}
	// Unparsable spelling falls back to the trimmed host text.
	payload["binding_information"] = "  not-a-binding  "
	raw, err = json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	got, err = parseIISBindingState("read", "web", json.RawMessage(raw))
	if err != nil {
		t.Fatalf("parseIISBindingState unparsable unexpected error: %v", err)
	}
	if got.BindingInformation != "not-a-binding" {
		t.Errorf("unparsable BindingInformation = %q, want trimmed %q", got.BindingInformation, "not-a-binding")
	}
}
