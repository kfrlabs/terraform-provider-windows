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
	// F09: detaching via explicit "" ($ThumbMode 'detach' while $OldThumb
	// is set; #690 threaded the tri-state, so a nil keep no longer reaches
	// this clear) must clear the HTTP.sys SslBinding before Remove-WebBinding —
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
		"$ThumbMode -eq 'detach'",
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

// #690: the certificate tri-state is threaded into the Update script as
// $ThumbMode beside $Thumb. nil -> keep (no SslBinding mutation: the
// detach-clear gate requires 'detach', the cert/SSL checks and the bind
// block require 'bind', and the XML read-back fallback projects
// $OldThumb/$OldStore), pointer to "" -> detach (the detach-clear gate is
// armable), pointer to a thumbprint -> bind (cert-check, SSL-check and
// bind gates). These are script-text pins captured through the fake
// runner: they prove the dispatch contract, never host behaviour — the
// HTTP.sys entry surviving a keep-mode update needs the lab trace (C1).
func TestIISBindingUpdate_ThumbModeTriState(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	c := iisBindingNewClient(t)
	thumbA := strings.Repeat("A", 40)
	thumbB := strings.Repeat("B", 40)
	noSNI := false
	empty := ""
	bt := "back" + "`" + "tick.example.com"

	// captureUpdate dispatches one Update through the fake runner and
	// returns the script plus the parsed state. The payload thumbprint
	// simulates the host read-back: keep mode must surface the observed
	// bound thumbprint (thumbB), never a blanked one.
	captureUpdate := func(in IISBindingInput, payloadThumb string) (string, *IISBindingState, error) {
		payload := testIISBindingState()
		payload["certificate_thumbprint"] = payloadThumb
		var gotScript string
		restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
			gotScript = script
			return iisBindingOK(t, payload), "", nil
		})
		defer restore()
		st, err := c.Update(context.Background(), in)
		return gotScript, st, err
	}

	httpsInput := func(thumb *string) IISBindingInput {
		in := iisBindingCreateInput()
		in.CertificateThumbprint = thumb
		return in
	}
	httpInput := func(thumb *string) IISBindingInput {
		return IISBindingInput{
			SiteName: "web", Protocol: "http", IPAddress: "*",
			Port: 80, HostHeader: "example.com", RequireSNI: &noSNI,
			CertificateThumbprint: thumb,
		}
	}
	// The only https detach the Go guard lets dispatch is the certless
	// hostile-SNI shape (#661), so the armable-detach pin uses it.
	hostileDetach := httpsInput(&empty)
	hostileDetach.HostHeader = bt

	const detachGate = "if ($Protocol -eq 'https' -and $ThumbMode -eq 'detach' -and $OldThumb -ne '') {"
	const keepFallback = "elseif ($ThumbMode -eq 'keep') {\n        $vThumbOut = $OldThumb; $vStoreOut = $OldStore"
	const bindFallback = "if ($ThumbMode -eq 'bind') { $vThumbOut = $Thumb; $vStoreOut = $Store }"

	for _, tc := range []struct {
		name           string
		in             IISBindingInput
		protocol       string
		wantMode       string
		wantThumb      string // script $Thumb literal ("" when empty)
		payloadThumb   string
		wantStateThumb string
	}{
		{name: "https nil keeps", in: httpsInput(nil), protocol: "https", wantMode: "keep", wantThumb: "", payloadThumb: thumbB, wantStateThumb: thumbB},
		{name: "https hostile-SNI empty detaches", in: hostileDetach, protocol: "https", wantMode: "detach", wantThumb: "", payloadThumb: "", wantStateThumb: ""},
		{name: "https thumbprint binds", in: httpsInput(&thumbA), protocol: "https", wantMode: "bind", wantThumb: thumbA, payloadThumb: thumbA, wantStateThumb: thumbA},
		{name: "http nil keeps", in: httpInput(nil), protocol: "http", wantMode: "keep", wantThumb: "", payloadThumb: thumbB, wantStateThumb: thumbB},
		{name: "http empty detaches", in: httpInput(&empty), protocol: "http", wantMode: "detach", wantThumb: "", payloadThumb: "", wantStateThumb: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script, st, err := captureUpdate(tc.in, tc.payloadThumb)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if st == nil || st.CertificateThumbprint != tc.wantStateThumb {
				t.Errorf("returned thumbprint = %+v, want observed %q", st, tc.wantStateThumb)
			}
			for _, want := range []string{
				"$Protocol = '" + tc.protocol + "'",
				"$ThumbMode = '" + tc.wantMode + "'",
				"$Thumb = '" + tc.wantThumb + "'",
				// Shared gates: detach-clear requires detach mode, the
				// XML fallback projects OldThumb only in keep mode and
				// $Thumb only in bind mode. With $ThumbMode = 'keep'
				// the detach-clear block below is unreachable at
				// runtime — the HTTP.sys entry is left intact.
				detachGate,
				keepFallback,
				bindFallback,
			} {
				if !strings.Contains(script, want) {
					t.Errorf("update script (%s) missing %q", tc.name, want)
				}
			}
			// The detach-clear job must sit inside the detach gate and
			// before Remove-WebBinding for every mode (only the mode
			// assignment decides whether it runs).
			gateIdx := strings.Index(script, detachGate)
			jobIdx := strings.Index(script, "$djTarget.RemoveSslCertificate()")
			removeIdx := strings.Index(script, "Remove-WebBinding -Name 'web'")
			if gateIdx < 0 || jobIdx <= gateIdx || removeIdx <= jobIdx {
				t.Errorf("detach-clear must be gated before Remove-WebBinding (gate=%d job=%d remove=%d)", gateIdx, jobIdx, removeIdx)
			}
			// Cert-check, SSL-check and the bind block gate on the
			// effective bind (#690 review loop 1: $EffBind covers bind
			// mode and the keep-mode SNI migration; the fragments and
			// the bind block use $EffThumb/$EffStore), while the XML
			// fallback still gates on $ThumbMode 'bind'. Keep/detach
			// assignments leave the effective-bind gates inert ($EffBind
			// seeds from $ThumbMode in bindingScriptVars).
			if n := strings.Count(script, "if ($EffBind) {"); n < 3 {
				t.Errorf("effective-bind gates = %d, want at least 3 (cert-check, ssl-check, bind block)", n)
			}
			if n := strings.Count(script, "if ($ThumbMode -eq 'bind') {"); n < 1 {
				t.Errorf("bind-mode fallback gate = %d, want at least 1", n)
			}
			if tc.wantMode == "bind" {
				bindIdx := strings.Index(script, "if ($EffBind) {")
				freshIdx := strings.Index(script, "$fresh.AddSslCertificate($EffThumb, $EffStore)")
				if bindIdx < 0 || freshIdx <= bindIdx {
					t.Errorf("bind block must gate AddSslCertificate (bind=%d add=%d)", bindIdx, freshIdx)
				}
			}
			for _, other := range []string{"keep", "detach", "bind"} {
				if other != tc.wantMode && strings.Contains(script, "$ThumbMode = '"+other+"'") {
					t.Errorf("update script must emit exactly one mode ($ThumbMode = %q), found %q too", tc.wantMode, other)
				}
			}
		})
	}

	// Bind on http is illegal input at the client layer (thumbprints
	// need https): validation refuses before any script is built, so
	// the http+bind script shape is pinned at the bindingScriptVars
	// level in TestBindingScriptVars_ThumbModeTriState instead.
	t.Run("http thumbprint refused before dispatch", func(t *testing.T) {
		script, _, err := captureUpdate(httpInput(&thumbA), thumbA)
		if !IsIISBindingError(err, IISBindingErrorUnknown) || !strings.Contains(err.Error(), "certificate_thumbprint needs protocol https") {
			t.Fatalf("http bind must fail validation, got %v", err)
		}
		if script != "" {
			t.Error("http bind refusal must happen before any script runs")
		}
	})
}

// #690 script-vars level: bindingScriptVars derives $ThumbMode from the
// thumbprint pointer for both nil contracts. Update passes keep (nil
// means "no certificate change"), Create passes detach (a fresh binding
// has nothing to keep); pointer to "" or whitespace is always detach and
// a thumbprint is always bind, on http and https inputs alike.
func TestBindingScriptVars_ThumbModeTriState(t *testing.T) {
	thumb := strings.Repeat("a", 40) // lower-case: $Thumb must normalise
	empty := ""
	spaces := "   "
	thumbPtr := &thumb
	for _, proto := range []string{"http", "https"} {
		port := int64(80)
		if proto == "https" {
			port = 443
		}
		for _, nilMode := range []string{iisBindingThumbModeKeep, iisBindingThumbModeDetach} {
			for _, tc := range []struct {
				name     string
				thumb    *string
				wantMode string
				wantLit  string
			}{
				{"nil uses caller contract", nil, nilMode, ""},
				{"explicit empty detaches", &empty, iisBindingThumbModeDetach, ""},
				{"whitespace-only detaches", &spaces, iisBindingThumbModeDetach, ""},
				{"thumbprint binds normalised", thumbPtr, iisBindingThumbModeBind, strings.Repeat("A", 40)},
			} {
				in := IISBindingInput{
					SiteName: "web", Protocol: proto, IPAddress: "*", Port: port,
					HostHeader: "example.com", CertificateThumbprint: tc.thumb,
					CertificateStoreName: "My",
				}
				out := bindingScriptVars(in, true, nilMode, true)
				if !strings.Contains(out, "$ThumbMode = '"+tc.wantMode+"'") {
					t.Errorf("%s nilMode=%s %s: missing $ThumbMode = %q in:\n%s", proto, nilMode, tc.name, tc.wantMode, out)
				}
				if !strings.Contains(out, "$Thumb = '"+tc.wantLit+"'") {
					t.Errorf("%s nilMode=%s %s: missing $Thumb = %q in:\n%s", proto, nilMode, tc.name, tc.wantLit, out)
				}
			}
		}
	}
	// The two production contracts, spelled out: Create nil -> detach
	// (binds nothing), Update nil -> keep.
	createIn := IISBindingInput{SiteName: "web", Protocol: "http", IPAddress: "*", Port: 80}
	if out := bindingScriptVars(createIn, false, iisBindingThumbModeDetach, false); !strings.Contains(out, "$ThumbMode = 'detach'") {
		t.Errorf("Create nil thumbprint must emit detach mode, got:\n%s", out)
	}
	if out := bindingScriptVars(createIn, true, iisBindingThumbModeKeep, true); !strings.Contains(out, "$ThumbMode = 'keep'") {
		t.Errorf("Update nil thumbprint must emit keep mode, got:\n%s", out)
	}
}

// #690 Create path: nil thumbprint emits detach mode (a fresh binding
// has no certificate to keep, and the bind block gates on 'bind', so
// nothing is bound); a thumbprint emits bind. Plain https with a
// nil/empty thumbprint never reaches the script at all — the Go guard
// refuses it first (pinned by TestIISBindingCreate_HTTPSNeedsCertificate,
// #571/#661).
func TestIISBindingCreate_ThumbMode(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	c := iisBindingNewClient(t)
	thumbA := strings.Repeat("A", 40)
	empty := ""
	noSNI := false
	sni := true
	bt := "back" + "`" + "tick.example.com"

	captureCreate := func(in IISBindingInput) (string, error) {
		var gotScript string
		restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
			gotScript = script
			return iisBindingOK(t, testIISBindingState()), "", nil
		})
		defer restore()
		_, err := c.Create(context.Background(), in)
		return gotScript, err
	}

	for _, tc := range []struct {
		name      string
		in        IISBindingInput
		wantMode  string
		wantThumb string
	}{
		{"http nil emits detach and binds nothing", IISBindingInput{SiteName: "web", Protocol: "http", IPAddress: "*", Port: 80, HostHeader: "example.com", RequireSNI: &noSNI}, iisBindingThumbModeDetach, ""},
		{"http explicit empty emits detach", IISBindingInput{SiteName: "web", Protocol: "http", IPAddress: "*", Port: 80, HostHeader: "example.com", RequireSNI: &noSNI, CertificateThumbprint: &empty}, iisBindingThumbModeDetach, ""},
		{"https hostile-SNI nil emits detach", IISBindingInput{SiteName: "web", Protocol: "https", IPAddress: "*", Port: 443, HostHeader: bt, RequireSNI: &sni}, iisBindingThumbModeDetach, ""},
		{"https thumbprint emits bind", IISBindingInput{SiteName: "web", Protocol: "https", IPAddress: "*", Port: 443, HostHeader: "example.com", RequireSNI: &sni, CertificateThumbprint: &thumbA, CertificateStoreName: "My"}, iisBindingThumbModeBind, thumbA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script, err := captureCreate(tc.in)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !strings.Contains(script, "$ThumbMode = '"+tc.wantMode+"'") {
				t.Errorf("create script missing $ThumbMode = %q", tc.wantMode)
			}
			if !strings.Contains(script, "$Thumb = '"+tc.wantThumb+"'") {
				t.Errorf("create script missing $Thumb = %q", tc.wantThumb)
			}
			for _, other := range []string{iisBindingThumbModeKeep, iisBindingThumbModeDetach, iisBindingThumbModeBind} {
				if other != tc.wantMode && strings.Contains(script, "$ThumbMode = '"+other+"'") {
					t.Errorf("create script must emit exactly one mode (%q), found %q too", tc.wantMode, other)
				}
			}
			// Cert-check and SSL-check gate on the effective bind
			// ($EffBind, seeded from $ThumbMode in bindingScriptVars;
			// #690 review loop 1), the bind block and the XML read-back
			// fallback on $ThumbMode 'bind' — a detach-mode create
			// therefore binds nothing either way.
			if n := strings.Count(script, "if ($EffBind) {"); n < 2 {
				t.Errorf("create effective-bind gates = %d, want at least 2 (cert-check, ssl-check)", n)
			}
			if n := strings.Count(script, "if ($ThumbMode -eq 'bind') {"); n < 2 {
				t.Errorf("create bind gates = %d, want at least 2 (bind block, fallback)", n)
			}
			if tc.wantMode == iisBindingThumbModeBind {
				bindIdx := strings.Index(script, "if ($ThumbMode -eq 'bind') {")
				freshIdx := strings.Index(script, "$fresh.AddSslCertificate($Thumb, $Store)")
				if bindIdx < 0 || freshIdx <= bindIdx {
					t.Errorf("create bind block must gate AddSslCertificate (bind=%d add=%d)", bindIdx, freshIdx)
				}
			}
		})
	}
}

// captureIISBindingUpdateScript dispatches one Update through the fake
// runner and returns the generated PowerShell script (#690 review loop 1
// pins). Like the other script pins it proves the script text and its
// dispatch contract, never host behaviour: that the HTTP.sys entry really
// migrates / survives on a Windows host still needs the lab trace (C1,
// Tier A — see test_report.yaml proof_gaps).
func captureIISBindingUpdateScript(t *testing.T, c *IISBindingClient, in IISBindingInput) string {
	t.Helper()
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()
	if _, err := c.Update(context.Background(), in); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if gotScript == "" {
		t.Fatal("fake runner captured no Update script")
	}
	return gotScript
}

// iisBindingKeepUpdateInput builds an https keep-mode Update input (nil
// thumbprint = no certificate change, #690) with the given new SNI value.
func iisBindingKeepUpdateInput(sni bool) IISBindingInput {
	in := iisBindingCreateInput()
	in.CertificateThumbprint = nil
	in.RequireSNI = &sni
	return in
}

// #690 review loop 1, Finding 1 (keep-mode SNI-key migration): flipping
// require_sni changes the HTTP.sys sslcert key (ipport <-> hostnameport), so
// pure-skip keep would strand the entry under the old key while the re-added
// binding sits certless under the new one. The script must compute
// $KeepMigrate gated on keep + non-empty $OldThumb + SNI-bit change, flip
// $EffThumb/$EffStore/$EffBind to the observed old pair BEFORE the cert-check
// and SSL-check fragments, and route the bind block (B1 hostile gate
// included) through $EffBind/$EffThumb. The computation is symmetric — one
// ($OldSni -ne $NewSni) comparison covers both flip directions — so both new
// SNI values are pinned against the same unchanged migration text.
func TestIISBindingUpdate_KeepModeSNIMigration(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	c := iisBindingNewClient(t)

	const keepMigrateLine = "$KeepMigrate = ($ThumbMode -eq 'keep' -and $OldThumb -ne '' -and ($OldSni -ne $NewSni))"
	const migrateIfLine = "if ($KeepMigrate) { $EffThumb = $OldThumb; $EffStore = $OldStore; $EffBind = $true }"

	for _, tc := range []struct {
		name      string
		sni       bool
		wantFlags string
	}{
		{"SNI on to off binds old pair under ipport key", false, "$SslFlags = 0"},
		{"SNI off to on binds old pair under hostnameport key", true, "$SslFlags = 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := captureIISBindingUpdateScript(t, c, iisBindingKeepUpdateInput(tc.sni))

			for _, want := range []string{
				"$ThumbMode = 'keep'",
				"$Thumb = ''",
				tc.wantFlags,
				keepMigrateLine,
				migrateIfLine,
				"$OldThumb = [string]$mine.cert_hash",
				"$OldSni = (([int]$OldFlags -band 1) -ne 0)",
				"$NewSni = (([int]$SslFlags -band 1) -ne 0)",
				// Cert-check fragment parameterised on the effective pair.
				"$certPath = ('Cert:\\LocalMachine\\' + $EffStore)",
				"$_.Thumbprint -eq $EffThumb",
				// SSL-check fragment clashes compared against $EffThumb.
				"$sThumb -ne $EffThumb",
				// B1 hostile gate, key-aware (#690 review loop 1): a
				// hostnameport entry (host exposed) does not prove the
				// non-SNI ipport key; SNI still requires the hostname match.
				"if (-not $sniWantedUpdate) { if ($sHost -eq '') { $boundOk = $true; break } else { continue } }",
				"if ($sHost -ne '' -and $sHost -eq $WantedHost) { $boundOk = $true; break }",
			} {
				if !strings.Contains(script, want) {
					t.Errorf("keep-mode update script (%s) missing %q", tc.name, want)
				}
			}
			if strings.Contains(script, "$fresh.AddSslCertificate($Thumb, $Store)") {
				t.Error("update bind block must bind the effective pair ($EffThumb/$EffStore), never the raw keep $Thumb/$Store")
			}

			// Ordering: the migration flip lands after the old pair and both
			// SNI bits are observed, but before the cert-check and SSL-check
			// fragments consume $EffThumb/$EffStore/$EffBind.
			oldThumbIdx := strings.Index(script, "$OldThumb = [string]$mine.cert_hash")
			oldSniIdx := strings.Index(script, "$OldSni = (([int]$OldFlags -band 1) -ne 0)")
			newSniIdx := strings.Index(script, "$NewSni = (([int]$SslFlags -band 1) -ne 0)")
			migrateIdx := strings.Index(script, keepMigrateLine)
			migrateIfIdx := strings.Index(script, migrateIfLine)
			certFragIdx := strings.Index(script, "$certPath = ('Cert:\\LocalMachine\\' + $EffStore)")
			sslFragIdx := strings.Index(script, "$sniWanted = (($SslFlags -band 1) -ne 0)")
			if oldThumbIdx < 0 || oldSniIdx <= oldThumbIdx || newSniIdx <= oldSniIdx || migrateIdx <= newSniIdx || migrateIfIdx <= migrateIdx || certFragIdx <= migrateIfIdx || sslFragIdx <= migrateIfIdx {
				t.Errorf("migration must flip $Eff* after observing old pair/SNI bits and before cert/SSL fragments (oldThumb=%d oldSni=%d newSni=%d migrate=%d migrateIf=%d cert=%d ssl=%d)",
					oldThumbIdx, oldSniIdx, newSniIdx, migrateIdx, migrateIfIdx, certFragIdx, sslFragIdx)
			}

			// Bind block: gated on $EffBind, binds $EffThumb under the new
			// key, and the B1 key-aware gate sits inside the block before
			// the loud unproven throw.
			phaseIdx := strings.Index(script, "$updatePhase = 'bind'")
			bindGateRel := strings.Index(script[max(phaseIdx, 0):], "if ($EffBind) {")
			bindGateIdx := -1
			if phaseIdx >= 0 && bindGateRel >= 0 {
				bindGateIdx = phaseIdx + bindGateRel
			}
			freshIdx := strings.Index(script, "$fresh.AddSslCertificate($EffThumb, $EffStore)")
			b1NonSNIRel := strings.Index(script[max(bindGateIdx, 0):], "if (-not $sniWantedUpdate)")
			b1Idx := -1
			if bindGateIdx >= 0 && b1NonSNIRel >= 0 {
				b1Idx = bindGateIdx + b1NonSNIRel
			}
			throwIdx := -1
			if b1Idx >= 0 {
				if rel := strings.Index(script[b1Idx:], "no matching HTTP.sys SSL binding was found"); rel >= 0 {
					throwIdx = b1Idx + rel
				}
			}
			if phaseIdx < 0 || bindGateIdx <= phaseIdx || freshIdx <= bindGateIdx || b1Idx <= freshIdx || throwIdx <= b1Idx {
				t.Errorf("bind block must gate AddSslCertificate($EffThumb) and the key-aware B1 verdict before the loud throw (phase=%d gate=%d add=%d b1=%d throw=%d)",
					phaseIdx, bindGateIdx, freshIdx, b1Idx, throwIdx)
			}
		})
	}
}

// #690 review loop 1, Finding 1 (pure-skip keep): with keep mode and no
// migration $EffBind must stay false so the cert-check, SSL-check and bind
// fragments stay inert and the untouched HTTP.sys entry is re-inherited.
// Script structure proves it by construction: $EffBind is seeded from bind
// mode only ($ThumbMode -eq 'bind' is false for keep), and the single
// $EffBind = $true assignment in the whole script sits inside the
// conditional $KeepMigrate flip, which itself requires the SNI bit to change.
func TestIISBindingUpdate_KeepPureSkipWhenSNIUnchanged(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	c := iisBindingNewClient(t)
	script := captureIISBindingUpdateScript(t, c, iisBindingKeepUpdateInput(true))

	for _, want := range []string{
		"$ThumbMode = 'keep'",
		"$EffThumb = $Thumb",
		"$EffStore = $Store",
		"$EffBind = ($ThumbMode -eq 'bind')",
		"$KeepMigrate = $false",
		"$KeepMigrate = ($ThumbMode -eq 'keep' -and $OldThumb -ne '' -and ($OldSni -ne $NewSni))",
		"if ($KeepMigrate) { $EffThumb = $OldThumb; $EffStore = $OldStore; $EffBind = $true }",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("keep update script missing %q", want)
		}
	}
	// Exactly one unconditional-looking flip exists and it is the
	// conditional migration assignment: no other path can raise $EffBind,
	// so keep with an unchanged SNI bit (or empty $OldThumb) never rebinds.
	if n := strings.Count(script, "$EffBind = $true"); n != 1 {
		t.Errorf("$EffBind = $true occurrences = %d, want exactly 1 (the conditional migration flip)", n)
	}
	if n := strings.Count(script, "$EffThumb = $OldThumb"); n != 1 {
		t.Errorf("$EffThumb = $OldThumb occurrences = %d, want exactly 1 (the conditional migration flip)", n)
	}
	migLineIdx := strings.Index(script, "if ($KeepMigrate) { $EffThumb = $OldThumb; $EffStore = $OldStore; $EffBind = $true }")
	effTrueIdx := strings.Index(script, "$EffBind = $true")
	if migLineIdx < 0 || effTrueIdx <= migLineIdx || effTrueIdx > migLineIdx+len("if ($KeepMigrate) { $EffThumb = $OldThumb; $EffStore = $OldStore; $EffBind = $true }") {
		t.Errorf("the sole $EffBind = $true must be inside the conditional migration line (mig=%d flip=%d)", migLineIdx, effTrueIdx)
	}
	seedIdx := strings.Index(script, "$EffBind = ($ThumbMode -eq 'bind')")
	seedMigIdx := strings.Index(script, "$KeepMigrate = $false")
	if seedIdx < 0 || seedMigIdx <= seedIdx || migLineIdx <= seedMigIdx {
		t.Errorf("effective-bind seeding must precede the migration flip (seed=%d seedMigrate=%d mig=%d)", seedIdx, seedMigIdx, migLineIdx)
	}
}

// #690 review loop 1, Finding 1 (fail-loud post-condition): on https keep
// with a previously bound certificate — migration or not — an empty final
// verified thumbprint must Emit-Err 'unknown' naming the update-readback
// phase before Emit-OK, never succeed certless. The ($OldThumb -ne ” -or
// $KeepMigrate) disjunction is the point: the gate is NOT limited to the
// migration case, so a pure-skip keep whose entry vanished also fails loud.
// #690 review loop 2 extends the disjunction with ($KeepFlipPlanned -and
// -not $OldPairProven) so an unverified old pair on https keep+flip fails
// loud here too (flip shapes are normally resolved or failed loud
// pre-mutation by keep-old-pair-resolution; scan-defaulted values never
// decide this gate).
func TestIISBindingUpdate_KeepFailLoudOnEmptyReadback(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	c := iisBindingNewClient(t)
	script := captureIISBindingUpdateScript(t, c, iisBindingKeepUpdateInput(true))

	const gate = "if ($Protocol -eq 'https' -and $ThumbMode -eq 'keep' -and ($OldThumb -ne '' -or $KeepMigrate -or ($KeepFlipPlanned -and -not $OldPairProven)) -and [string]$readBack['certificate_thumbprint'] -eq '') {"
	gateIdx := strings.Index(script, gate)
	if gateIdx < 0 {
		t.Fatalf("keep fail-loud gate missing: %q", gate)
	}
	if !strings.Contains(gate, "($OldThumb -ne '' -or $KeepMigrate -or ($KeepFlipPlanned -and -not $OldPairProven))") {
		t.Fatalf("fail-loud gate must cover any bound keep, not migration only: %q", gate)
	}
	rest := script[gateIdx:]
	emitErrIdx := gateIdx + strings.Index(rest, "Emit-Err 'unknown'")
	retIdx := gateIdx + strings.Index(rest, "return")
	emitOKIdx := gateIdx + strings.Index(rest, "Emit-OK ($readBack)")
	fallbackIdx := strings.Index(script, "certificate_thumbprint = $vThumbOut")
	bindAddIdx := strings.Index(script, "$fresh.AddSslCertificate($EffThumb, $EffStore)")
	if fallbackIdx < 0 || gateIdx <= fallbackIdx || emitErrIdx <= gateIdx || emitOKIdx <= emitErrIdx || retIdx < emitErrIdx || retIdx > emitOKIdx {
		t.Errorf("fail-loud Emit-Err must follow the read-back construction and precede Emit-OK with a return (fallback=%d gate=%d emitErr=%d ret=%d emitOK=%d)",
			fallbackIdx, gateIdx, emitErrIdx, retIdx, emitOKIdx)
	}
	if bindAddIdx < 0 || gateIdx <= bindAddIdx {
		t.Errorf("fail-loud gate must follow the bind block (bind=%d gate=%d)", bindAddIdx, gateIdx)
	}
	region := script[gateIdx:emitOKIdx]
	for _, want := range []string{
		"phase update-readback, keep verification",
		"step = 'update-readback'",
		"verified no certificate thumbprint although a certificate was bound before the update",
	} {
		if !strings.Contains(region, want) {
			t.Errorf("fail-loud region missing %q", want)
		}
	}
}

// #690 review loop 1, Finding 3 (hostile keep XML-fallback verification):
// on a hostile https binding the scan certificate getter throws and
// defaults $OldThumb to ”, so the XML read-back fallback must never
// project that ” as observed. In the https-keep-$OldThumb=” branch the
// script scrapes netsh http show sslcert endpoint-aware for the NEW key:
// an empty scrape fails loud ('unknown', update-readback), a nonempty
// scrape with no matching endpoint block proves ” through the scrape.
func TestIISBindingUpdate_KeepHostileScrapeVerification(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	c := iisBindingNewClient(t)
	script := captureIISBindingUpdateScript(t, c, iisBindingKeepUpdateInput(true))

	const scrapeGate = "if ($Protocol -eq 'https' -and $OldThumb -eq '') {"
	keepFallbackIdx := strings.Index(script, "elseif ($ThumbMode -eq 'keep') {")
	gateRel := -1
	if keepFallbackIdx >= 0 {
		gateRel = strings.Index(script[keepFallbackIdx:], scrapeGate)
	}
	gateIdx := -1
	if keepFallbackIdx >= 0 && gateRel >= 0 {
		gateIdx = keepFallbackIdx + gateRel
	}
	if gateIdx < 0 {
		t.Fatalf("https keep $OldThumb='' scrape branch missing (keepFallback=%d)", keepFallbackIdx)
	}
	for _, want := range []string{
		"$vThumbOut = $OldThumb; $vStoreOut = $OldStore",
		"$keepSniOut = (([int]$vFlags -band 1) -ne 0)",
		"if ($keepSslIp -eq '' -or $keepSslIp -eq '*') { $keepSslIp = '0.0.0.0' }",
		"if ($keepSniOut) { $keepEp = ($WantedHost + ':' + $Port) } else { $keepEp = ($keepSslIp + ':' + $Port) }",
		"try { $keepShowText = (netsh http show sslcert | Out-String) } catch {}",
		"if ($keepBlock -notmatch ('(?m):\\s*' + $keepEpRe + '\\s*$')) { continue }",
		"$keepThumbMatch = [regex]::Match($keepCompact, '[0-9A-Fa-f]{40}')",
		"$keepFoundThumb = ''",
		"if ($keepFoundThumb -ne '') {",
		"$vThumbOut = $keepFoundThumb",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("hostile keep scrape script missing %q", want)
		}
	}
	// The scrape branch sits inside the keep XML fallback, before $readBack
	// is assembled from the verified values.
	readBackIdx := strings.Index(script, "$readBack = [ordered]@{")
	scrapeIdx := strings.Index(script, "try { $keepShowText = (netsh http show sslcert | Out-String) } catch {}")
	if keepFallbackIdx < 0 || gateIdx <= keepFallbackIdx || scrapeIdx <= gateIdx || readBackIdx <= scrapeIdx {
		t.Errorf("scrape must run inside the keep fallback before $readBack assembly (keep=%d gate=%d scrape=%d readBack=%d)",
			keepFallbackIdx, gateIdx, scrapeIdx, readBackIdx)
	}
	// Empty scrape fails loud: Emit-Err 'unknown' + return inside the
	// IsNullOrWhiteSpace branch, before any thumbprint is extracted.
	emptyRel := strings.Index(script, "if ([string]::IsNullOrWhiteSpace([string]$keepShowText)) {")
	foundSeedRel := -1
	if emptyRel >= 0 {
		foundSeedRel = strings.Index(script[emptyRel:], "$keepFoundThumb = ''")
	}
	if emptyRel < 0 || foundSeedRel < 0 {
		t.Fatalf("empty-scrape branch not found (empty=%d foundSeed=%d)", emptyRel, foundSeedRel)
	}
	emptyRegion := script[emptyRel : emptyRel+foundSeedRel]
	for _, want := range []string{
		"Emit-Err 'unknown'",
		"netsh http show sslcert scrape returned no output",
		"step = 'update-readback'",
		"return",
	} {
		if !strings.Contains(emptyRegion, want) {
			t.Errorf("empty-scrape loud branch missing %q", want)
		}
	}
	// Nonempty scrape without an endpoint block proves '' by construction:
	// $keepFoundThumb is seeded '' and only a block matching the endpoint
	// (with a 40-hex thumbprint) replaces it, guarded before projection.
	foundSeedIdx := strings.Index(script, "$keepFoundThumb = ''")
	foundGuardIdx := strings.Index(script, "if ($keepFoundThumb -ne '') {")
	assignIdx := -1
	if foundGuardIdx >= 0 {
		if rel := strings.Index(script[foundGuardIdx:], "$vThumbOut = $keepFoundThumb"); rel >= 0 {
			assignIdx = foundGuardIdx + rel
		}
	}
	if foundSeedIdx < 0 || foundGuardIdx <= foundSeedIdx || assignIdx <= foundGuardIdx {
		t.Errorf("scrape thumbprint must be seeded empty and guarded before projection (seed=%d guard=%d assign=%d)",
			foundSeedIdx, foundGuardIdx, assignIdx)
	}
}

// #690 review loop 1, Finding 4 (restore tolerance): the XML restore's
// AddSslCertificate sits in try/catch; a throw is tolerated only when a
// verified already-bound entry exists under the OLD key ($SslBindings
// ip/port/thumb plus the old-key shape — hostname match for an SNI old
// entry, no exposed host for an ipport old entry). Anything unproven
// rethrows into $restoreFailed so the failure stays loud.
func TestIISBindingUpdate_RestoreToleratesVerifiedAlreadyBound(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	c := iisBindingNewClient(t)
	script := captureIISBindingUpdateScript(t, c, iisBindingKeepUpdateInput(true))

	addIdx := strings.Index(script, "$rsRestored.AddSslCertificate($OldThumb, $OldStore)")
	if addIdx < 0 {
		t.Fatal("restore AddSslCertificate($OldThumb, $OldStore) missing")
	}
	catchRel := strings.Index(script[addIdx:], "} catch {")
	seedRel := strings.Index(script[addIdx:], "$rsAddVerified = $false")
	if catchRel < 0 || seedRel <= catchRel {
		t.Fatalf("restore verification must live in the catch after AddSslCertificate (catch=%d seed=%d)", catchRel, seedRel)
	}
	seedIdx := addIdx + seedRel
	tail := script[seedIdx:]
	for _, want := range []string{
		"$rsOldSni = (([int]$OldFlags -band 1) -ne 0)",
		"Get-ChildItem 'IIS:\\SslBindings' -ErrorAction SilentlyContinue",
		"if ($rsSThumb -eq '' -or $rsSThumb -ne $OldThumb) { continue }",
		"if ($rsSHost -ne '' -and $rsSHost -eq $WantedHost) { $rsAddVerified = $true; break }",
		"elseif ($rsSHost -eq '') { $rsAddVerified = $true; break }",
		"if (-not $rsAddVerified) { throw }",
	} {
		if !strings.Contains(tail, want) {
			t.Errorf("restore verification region missing %q", want)
		}
	}
	// Ordering: seed -> old-key SNI derivation -> SslBindings lookup ->
	// thumbprint compare -> SNI/ipport verdicts -> rethrow -> only then
	// may $restoreFailed be set (by the rethrown failure).
	chain := []struct {
		name string
		idx  int
	}{
		{"seed", strings.Index(tail, "$rsAddVerified = $false")},
		{"oldSni", strings.Index(tail, "$rsOldSni = (([int]$OldFlags -band 1) -ne 0)")},
		{"lookup", strings.Index(tail, "Get-ChildItem 'IIS:\\SslBindings'")},
		{"thumbCmp", strings.Index(tail, "if ($rsSThumb -eq '' -or $rsSThumb -ne $OldThumb) { continue }")},
		{"sniVerdict", strings.Index(tail, "if ($rsSHost -ne '' -and $rsSHost -eq $WantedHost) { $rsAddVerified = $true; break }")},
		{"ipportVerdict", strings.Index(tail, "elseif ($rsSHost -eq '') { $rsAddVerified = $true; break }")},
		{"rethrow", strings.Index(tail, "if (-not $rsAddVerified) { throw }")},
	}
	for i, step := range chain {
		if step.idx < 0 {
			t.Fatalf("restore verification step %q missing", step.name)
		}
		if i > 0 && step.idx <= chain[i-1].idx {
			t.Errorf("restore verification steps out of order: %q (%d) must follow %q (%d)", step.name, step.idx, chain[i-1].name, chain[i-1].idx)
		}
	}
	afterAdd := script[addIdx:]
	rethrowAbs := addIdx + strings.Index(afterAdd, "if (-not $rsAddVerified) { throw }")
	restoreFailedRel := strings.Index(script[rethrowAbs:], "$restoreFailed = $true")
	if restoreFailedRel < 0 {
		t.Error("no $restoreFailed = $true may follow the tolerated-restore verification")
	}
	if addIdx >= seedIdx {
		t.Errorf("AddSslCertificate (%d) must precede the catch verification seed (%d)", addIdx, seedIdx)
	}
}

// captureIISBindingCreateScript dispatches one Create through the fake
// runner and returns the generated PowerShell script (#690 review loop 2
// pins). Like the Update capture helper it proves script text only.
func captureIISBindingCreateScript(t *testing.T, c *IISBindingClient, in IISBindingInput) string {
	t.Helper()
	var gotScript string
	restore := stubIISRun(func(_ context.Context, _ *Client, script, _ string) (string, string, error) {
		gotScript = script
		return iisBindingOK(t, testIISBindingState()), "", nil
	})
	defer restore()
	if _, err := c.Create(context.Background(), in); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if gotScript == "" {
		t.Fatal("fake runner captured no Create script")
	}
	return gotScript
}

// #690 review loop 2, item 1 (scan provenance markers): the shared scan
// fragment records a getter-threw marker beside every defaulted value
// (ssl_flags_threw / cert_hash_threw / cert_store_threw), Update reads
// them from $mine into $OldFlagsThrew/$OldHashThrew/$OldStoreThrew, seeds
// $OldPairProven only from the flags+hash getters NOT throwing, and seeds
// $KeepFlipPlanned only from a PROVEN old SNI bit guard (-not
// $OldFlagsThrew) — the initial flip computation must never run on the
// defaulted flags 0. Script-text pins through the fake runner; host
// behaviour still needs the lab trace (Tier A, see test_report.yaml).
func TestIISBindingUpdate_KeepOldPairProvenance(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	c := iisBindingNewClient(t)
	script := captureIISBindingUpdateScript(t, c, iisBindingKeepUpdateInput(true))

	for _, want := range []string{
		"$scFlagsThrew = $false",
		// Merged #632/#690 scan catch: any throw raises *_threw, and the
		// hostile Value-range family additionally raises *_hostile.
		"try { $flags = [int]$b.sslFlags } catch {\n      $scFlagsThrew = $true",
		"$scHashThrew = $false",
		"try { $scHash = [string]$b.certificateHash } catch {\n      $scHashThrew = $true",
		"$scStoreThrew = $false",
		"try { $scStore = [string]$b.certificateStoreName } catch { $scStoreThrew = $true }",
		"ssl_flags_threw     = $scFlagsThrew",
		"cert_hash_threw     = $scHashThrew",
		"cert_store_threw    = $scStoreThrew",
		"$OldFlagsThrew = [bool]$mine.ssl_flags_threw",
		"$OldHashThrew = [bool]$mine.cert_hash_threw",
		"$OldStoreThrew = [bool]$mine.cert_store_threw",
		"$OldFlagsThrewOrig = $OldFlagsThrew",
		"$OldPairProven = (-not $OldFlagsThrew -and -not $OldHashThrew)",
		"$KeepFlipPlanned = ($ThumbMode -eq 'keep' -and $Protocol -eq 'https' -and (-not $OldFlagsThrew) -and ($OldSni -ne $NewSni))",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("keep old-pair provenance script missing %q", want)
		}
	}
	// The seeds are unique: exactly one initial $OldPairProven seed and
	// exactly one initial (proven-bit-gated) $KeepFlipPlanned seed.
	if n := strings.Count(script, "$OldPairProven = (-not $OldFlagsThrew -and -not $OldHashThrew)"); n != 1 {
		t.Errorf("initial $OldPairProven seed occurrences = %d, want exactly 1", n)
	}
	if n := strings.Count(script, "$KeepFlipPlanned = ($ThumbMode -eq 'keep' -and $Protocol -eq 'https' -and (-not $OldFlagsThrew) -and ($OldSni -ne $NewSni))"); n != 1 {
		t.Errorf("initial proven-gated $KeepFlipPlanned seed occurrences = %d, want exactly 1", n)
	}
	// No flip computation from defaulted flags: the unguarded seed shape
	// (keep+https straight into the SNI comparison) must be absent.
	if strings.Contains(script, "$KeepFlipPlanned = ($ThumbMode -eq 'keep' -and $Protocol -eq 'https' -and ($OldSni -ne $NewSni))") {
		t.Error("initial $KeepFlipPlanned must be gated on (-not $OldFlagsThrew); found an unguarded flip computation from defaulted flags")
	}
	// Ordering: scan catch/entry markers -> $mine provenance reads ->
	// $OldPairProven seed -> proven-gated $KeepFlipPlanned seed -> trigger.
	chain := []string{
		"try { $flags = [int]$b.sslFlags } catch {\n      $scFlagsThrew = $true",
		"ssl_flags_threw     = $scFlagsThrew",
		"cert_hash_threw     = $scHashThrew",
		"cert_store_threw    = $scStoreThrew",
		"$OldFlagsThrew = [bool]$mine.ssl_flags_threw",
		"$OldHashThrew = [bool]$mine.cert_hash_threw",
		"$OldStoreThrew = [bool]$mine.cert_store_threw",
		"$OldFlagsThrewOrig = $OldFlagsThrew",
		"$OldPairProven = (-not $OldFlagsThrew -and -not $OldHashThrew)",
		"$KeepFlipPlanned = ($ThumbMode -eq 'keep' -and $Protocol -eq 'https' -and (-not $OldFlagsThrew) -and ($OldSni -ne $NewSni))",
		"$ResolveOldPair = ($ThumbMode -eq 'keep' -and $Protocol -eq 'https' -and ($OldFlagsThrewOrig -or ($OldHashThrew -and $KeepFlipPlanned) -or ($OldStoreThrew -and $KeepFlipPlanned)))",
	}
	prev := -1
	for _, step := range chain {
		idx := strings.Index(script, step)
		if idx < 0 {
			t.Fatalf("provenance chain step missing %q", step)
		}
		if idx <= prev {
			t.Errorf("provenance chain out of order at %q (idx=%d prev=%d)", step, idx, prev)
		}
		prev = idx
	}
}

// #690 review loop 2, item 2 (resolution trigger): pre-mutation old-pair
// resolution runs only for https keep when flip detection was unreliable
// at scan time ($OldFlagsThrewOrig, the PRE-recovery marker — #632 review
// F1: the XML recovery clears $OldFlagsThrew for the seeds/conflict
// checks, but must not suppress the resolution main always ran for
// sslFlags-threw keeps, which also proves the thumbprint and adopts the
// store), or a PROVEN flip is planned while the hash getter threw
// ($OldHashThrew -and $KeepFlipPlanned), or a PROVEN flip is planned
// while the store getter threw ($OldStoreThrew -and $KeepFlipPlanned;
// otherwise $KeepMigrate would re-bind under the fabricated 'My'
// default). A flags-proven no-flip keep with only the hash getter thrown
// therefore does NOT enter resolution by construction: $KeepFlipPlanned
// is false without a proven flip, and the hash/store disjuncts are
// conjoined with it (never standalone disjuncts).
func TestIISBindingUpdate_KeepOldPairResolutionTrigger(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	c := iisBindingNewClient(t)
	script := captureIISBindingUpdateScript(t, c, iisBindingKeepUpdateInput(true))

	const trigger = "$ResolveOldPair = ($ThumbMode -eq 'keep' -and $Protocol -eq 'https' -and ($OldFlagsThrewOrig -or ($OldHashThrew -and $KeepFlipPlanned) -or ($OldStoreThrew -and $KeepFlipPlanned)))"
	if n := strings.Count(script, trigger); n != 1 {
		t.Fatalf("resolution trigger occurrences = %d, want exactly 1 (%q)", n, trigger)
	}
	for _, want := range []string{
		"($ThumbMode -eq 'keep' -and $Protocol -eq 'https' -and ($OldFlagsThrewOrig -or ($OldHashThrew -and $KeepFlipPlanned) -or ($OldStoreThrew -and $KeepFlipPlanned))",
		"($OldFlagsThrewOrig -or ($OldHashThrew -and $KeepFlipPlanned) -or ($OldStoreThrew -and $KeepFlipPlanned))",
		"if ($ResolveOldPair) {",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("resolution trigger script missing %q", want)
		}
	}
	if n := strings.Count(script, "if ($ResolveOldPair) {"); n != 1 {
		t.Errorf("resolution block guard occurrences = %d, want exactly 1", n)
	}
	// Structure: the hash-threw and store-threw legs are conjoined with
	// the proven-flip verdict, never standalone disjuncts, and the
	// trigger never reads the (possibly defaulted) $OldSni bit directly.
	if strings.Contains(trigger, "($OldHashThrew -or") || strings.Contains(trigger, "-or $OldHashThrew)") {
		t.Errorf("hash-threw must not be a standalone trigger disjunct: %q", trigger)
	}
	if strings.Contains(trigger, "($OldStoreThrew -or") || strings.Contains(trigger, "-or $OldStoreThrew)") {
		t.Errorf("store-threw must not be a standalone trigger disjunct: %q", trigger)
	}
	if !strings.Contains(trigger, "($OldStoreThrew -and $KeepFlipPlanned)") {
		t.Errorf("trigger must conjoin store-threw with the proven-flip verdict: %q", trigger)
	}
	if !strings.Contains(trigger, "$OldFlagsThrewOrig -or") {
		t.Errorf("trigger must key the flags-threw leg on the pre-recovery marker: %q", trigger)
	}
	if strings.Contains(trigger, "$OldSni") {
		t.Errorf("trigger must not decide from the raw $OldSni bit (defaulted when flags threw): %q", trigger)
	}
	if !strings.Contains(trigger, "($OldHashThrew -and $KeepFlipPlanned)") {
		t.Errorf("trigger must conjoin hash-threw with the proven-flip verdict: %q", trigger)
	}
	// The proven-flip seed that feeds the hash leg precedes the trigger:
	// no proven flip -> $KeepFlipPlanned false -> hash-threw alone cannot
	// enter resolution (pure-skip read-back scrape verifies that shape).
	seedIdx := strings.Index(script, "$KeepFlipPlanned = ($ThumbMode -eq 'keep' -and $Protocol -eq 'https' -and (-not $OldFlagsThrew) -and ($OldSni -ne $NewSni))")
	triggerIdx := strings.Index(script, trigger)
	blockIdx := strings.Index(script, "if ($ResolveOldPair) {")
	if seedIdx < 0 || triggerIdx <= seedIdx || blockIdx <= triggerIdx {
		t.Errorf("proven-flip seed must precede trigger and block (seed=%d trigger=%d block=%d)", seedIdx, triggerIdx, blockIdx)
	}
}

// #690 review loop 2, item 3 (resolution algorithm): inside
// if ($ResolveOldPair) the script scrapes netsh http show sslcert matched
// endpoint-aware against BOTH old keys (ipport with wildcard -> 0.0.0.0
// and IPv6 bracketing, hostnameport only when a host header exists);
// exactly one key proves $OldThumb/$OldSni/$OldFlags(1/0) and recomputes
// $KeepFlipPlanned before $KeepMigrate; both-keys / duplicate-conflicting
// / no-readable-thumb / incomplete-scrape and proven-value conflicts all
// Emit-Err 'unknown' step 'keep-old-pair-resolution' before $KeepMigrate
// and before Remove-WebBinding; a complete scrape with no entry proves
// certless (”, $OldPairProven=$true, $KeepFlipPlanned=$false).
func TestIISBindingUpdate_KeepOldPairResolutionAlgorithm(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	c := iisBindingNewClient(t)
	script := captureIISBindingUpdateScript(t, c, iisBindingKeepUpdateInput(true))

	const trigger = "$ResolveOldPair = ($ThumbMode -eq 'keep' -and $Protocol -eq 'https' -and ($OldFlagsThrewOrig -or ($OldHashThrew -and $KeepFlipPlanned) -or ($OldStoreThrew -and $KeepFlipPlanned)))"
	const keepMigrate = "$KeepMigrate = ($ThumbMode -eq 'keep' -and $OldThumb -ne '' -and ($OldSni -ne $NewSni))"
	triggerIdx := strings.Index(script, trigger)
	keepMigrateIdx := strings.Index(script, keepMigrate)
	removeIdx := strings.Index(script, "Remove-WebBinding -Name 'web'")
	if triggerIdx < 0 || keepMigrateIdx <= triggerIdx || removeIdx <= keepMigrateIdx {
		t.Fatalf("resolution ordering anchors missing (trigger=%d keepMigrate=%d remove=%d)", triggerIdx, keepMigrateIdx, removeIdx)
	}
	region := script[triggerIdx:keepMigrateIdx]

	for _, want := range []string{
		// Both old keys, ipport normalisation + IPv6 bracketing,
		// hostnameport conditional on a host header.
		"$rpSslIp = $WantedIP",
		"if ($rpSslIp -eq '' -or $rpSslIp -eq '*') { $rpSslIp = '0.0.0.0' }",
		"elseif ($rpSslIp.Contains(':')) { $rpSslIp = '[' + $rpSslIp + ']' }",
		"$rpIpPortEp = ($rpSslIp + ':' + $Port)",
		"$rpIpPortRe = [regex]::Escape($rpIpPortEp)",
		"if ($WantedHost -ne '') { $rpHostPortEp = ($WantedHost + ':' + $Port) }",
		"if ($rpHostPortEp -ne '') { $rpHostPortRe = [regex]::Escape($rpHostPortEp) }",
		"$rpShowText = (netsh http show sslcert | Out-String)",
		"if ($LASTEXITCODE -ne 0) { $rpShowOk = $false }",
		"} catch { $rpShowOk = $false }",
		"$rpIsIp = ($rpBlock -match ('(?m):\\s*' + $rpIpPortRe + '\\s*$'))",
		"if ($rpHostPortRe -ne '') { $rpIsHost = ($rpBlock -match ('(?m):\\s*' + $rpHostPortRe + '\\s*$')) }",
		"if ($rpIsIp -and $rpIsHost) { $rpBothMatch = $true; continue }",
		"if (-not $rpIsIp -and -not $rpIsHost) { continue }",
		"$rpCompact = ([string]$rpBlock -replace '\\s', '')",
		"$rpThumbMatch = [regex]::Match($rpCompact, '[0-9A-Fa-f]{40}')",
		"if (-not $rpThumbMatch.Success) { $rpUnprovenBlock = $true; continue }",
		"$rpThumb = $rpThumbMatch.Value.ToUpper()",
		"$rpIpportBlocks += 1",
		"$rpHostBlocks += 1",
		// Incomplete scrape guard.
		"if (-not $rpShowOk -or [string]::IsNullOrWhiteSpace([string]$rpShowText)) {",
		// Ambiguous guard: both keys, no-readable-thumb, duplicates.
		"if ($rpBothMatch -or $rpUnprovenBlock -or $rpIpportThumbs.Count -gt 1 -or $rpHostThumbs.Count -gt 1 -or ($rpIpportBlocks -gt 0 -and $rpHostBlocks -gt 0)) {",
		// None-in-complete-scrape branch.
		"if ($rpIpportBlocks -eq 0 -and $rpHostBlocks -eq 0) {",
		"$OldThumb = ''",
		"$KeepFlipPlanned = $false",
		// Exactly-one-key resolution.
		"$rpResolvedSni = ($rpHostBlocks -gt 0)",
		"if ($rpResolvedSni) { $rpResolvedThumb = $rpHostThumbs[0] } else { $rpResolvedThumb = $rpIpportThumbs[0] }",
		"$OldThumb = $rpResolvedThumb",
		"$OldSni = $rpResolvedSni",
		"if ($rpResolvedSni) { $OldFlags = ($OldFlags -band (-bnot 1)) -bor 1 } else { $OldFlags = ($OldFlags -band (-bnot 1)) }",
		"$KeepFlipPlanned = ($OldSni -ne $NewSni)",
		// Proven-value conflicts fail loud.
		"if ((-not $OldFlagsThrew) -and ($rpResolvedSni -ne $OldSni)) { $rpConflict = $true }",
		"if (-not $OldHashThrew) {",
		"if ($rpScanThumb -ne $rpResolvedThumb) { $rpConflict = $true }",
		"if ($rpConflict) {",
	} {
		if !strings.Contains(region, want) {
			t.Errorf("resolution region missing %q", want)
		}
	}
	if n := strings.Count(script, "step = 'keep-old-pair-resolution'"); n != 3 {
		t.Errorf("keep-old-pair-resolution Emit-Err steps = %d, want exactly 3 (incomplete, ambiguous, conflict)", n)
	}
	if n := strings.Count(region, "$OldPairProven = $true"); n != 2 {
		t.Errorf("resolution $OldPairProven = $true occurrences = %d, want 2 (none branch + resolved branch)", n)
	}
	// Every resolution Emit-Err sits before $KeepMigrate and before
	// Remove-WebBinding (pre-mutation by ordering).
	stepIdxs := []int{}
	for from := 0; ; {
		rel := strings.Index(script[from:], "step = 'keep-old-pair-resolution'")
		if rel < 0 {
			break
		}
		idx := from + rel
		stepIdxs = append(stepIdxs, idx)
		from = idx + 1
	}
	if len(stepIdxs) != 3 {
		t.Fatalf("resolution step indexes = %v, want 3", stepIdxs)
	}
	for _, idx := range stepIdxs {
		if idx <= triggerIdx || idx >= keepMigrateIdx || idx >= removeIdx {
			t.Errorf("resolution Emit-Err (idx=%d) must sit after the trigger and before $KeepMigrate (%d) and Remove-WebBinding (%d)", idx, keepMigrateIdx, removeIdx)
		}
		emitRel := strings.LastIndex(script[triggerIdx:idx], "Emit-Err 'unknown'")
		if emitRel < 0 {
			t.Errorf("resolution step at %d lacks a preceding Emit-Err 'unknown' in the resolution region", idx)
		}
	}
	// Guard order inside the region: incomplete -> ambiguous -> none ->
	// exactly-one assignment -> flags reset -> proven+recompute -> migrate.
	chain := []string{
		"if (-not $rpShowOk -or [string]::IsNullOrWhiteSpace([string]$rpShowText)) {",
		"if ($rpBothMatch -or $rpUnprovenBlock",
		"if ($rpIpportBlocks -eq 0 -and $rpHostBlocks -eq 0) {",
		"$OldThumb = ''",
		"$rpResolvedSni = ($rpHostBlocks -gt 0)",
		"$OldThumb = $rpResolvedThumb",
		"$OldSni = $rpResolvedSni",
		"if ($rpResolvedSni) { $OldFlags = ($OldFlags -band (-bnot 1)) -bor 1 } else { $OldFlags = ($OldFlags -band (-bnot 1)) }",
		"$KeepFlipPlanned = ($OldSni -ne $NewSni)",
	}
	prev := -1
	for _, step := range chain {
		rel := strings.Index(region, step)
		if rel < 0 {
			t.Fatalf("resolution chain step missing %q", step)
		}
		if prev >= 0 && rel <= prev {
			t.Errorf("resolution chain out of order at %q (rel=%d prev=%d)", step, rel, prev)
		}
		prev = rel
	}
	// None branch proves certless: '' thumb, proven pair, no flip planned.
	noneRel := strings.Index(region, "if ($rpIpportBlocks -eq 0 -and $rpHostBlocks -eq 0) {")
	noneRegion := region[noneRel : noneRel+strings.Index(region[noneRel:], "$rpResolvedSni = ($rpHostBlocks -gt 0)")]
	for _, want := range []string{"$OldThumb = ''", "$OldPairProven = $true", "$KeepFlipPlanned = $false"} {
		if !strings.Contains(noneRegion, want) {
			t.Errorf("none-in-complete-scrape branch missing %q in %q", want, noneRegion)
		}
	}
	// Conflict Emit-Err follows its guard and precedes any assignment of
	// the resolved thumbprint.
	conflictGuardRel := strings.Index(region, "if ($rpConflict) {")
	conflictEmitRel := strings.Index(region[conflictGuardRel:], "Emit-Err 'unknown'")
	assignRel := strings.Index(region, "$OldThumb = $rpResolvedThumb")
	if conflictGuardRel < 0 || conflictEmitRel <= 0 || assignRel <= conflictGuardRel+conflictEmitRel {
		t.Errorf("conflict guard must Emit-Err before the resolved-thumb assignment (guard=%d emit=%d assign=%d)", conflictGuardRel, conflictEmitRel, assignRel)
	}
}

// #690 review loop 2, item 4 (store adoption): in the resolution, a proven
// scan store wins first; otherwise an IIS SslBindings entry may supply
// the store only after the B1 key checks for the RESOLVED old key shape
// (port, ip with wildcard equivalence, thumbprint, hostname verdict per
// shape); otherwise an exact My/WebHosting value line in the resolved
// netsh block; otherwise the pre-existing 'My' default stands (the
// overwrite is conditional on a non-empty adopted store). The hostile
// keep read-back scrape applies the same B1 checks for the NEW key shape
// ($keepSniOut) before adopting a store spelling.
func TestIISBindingUpdate_KeepOldPairStoreAdoption(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	c := iisBindingNewClient(t)
	script := captureIISBindingUpdateScript(t, c, iisBindingKeepUpdateInput(true))

	const trigger = "$ResolveOldPair = ($ThumbMode -eq 'keep' -and $Protocol -eq 'https' -and ($OldFlagsThrewOrig -or ($OldHashThrew -and $KeepFlipPlanned) -or ($OldStoreThrew -and $KeepFlipPlanned)))"
	triggerIdx := strings.Index(script, trigger)
	if triggerIdx < 0 {
		t.Fatal("resolution trigger missing")
	}
	resolution := script[triggerIdx:]

	// --- Resolution store chain -------------------------------------
	for _, want := range []string{
		"$rpStore = ''",
		"if ((-not $OldStoreThrew) -and $OldStore -ne '') { $rpStore = $OldStore }",
		"if ($rpSPort -ne $Port) { continue }",
		"$rpIpMatch = ($rpSIP -eq $WantedIP) -or (($WantedIP -eq '*' -or $WantedIP -eq '') -and ($rpSIP -eq '*' -or $rpSIP -eq '0.0.0.0'))",
		"if (-not $rpIpMatch) { continue }",
		"if ($rpSThumb -eq '' -or $rpSThumb -ne $rpResolvedThumb) { continue }",
		"if ($rpResolvedSni) {",
		"if ($rpSHost -eq '' -or $rpSHost -ne $WantedHost) { continue }",
		"} elseif ($rpSHost -ne '') { continue }",
		"foreach ($rpLine in ([string]$rpResolvedBlock -split '\\r?\\n')) {",
		"if ($rpVal -ieq 'WebHosting') { $rpStore = 'WebHosting'; break }",
		"if ($rpVal -ieq 'My') { $rpStore = 'My'; break }",
		"if ($rpStore -ne '') { $OldStore = $rpStore }",
		"if ($OldStore -eq '') { $OldStore = 'My' }",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("resolution store adoption script missing %q", want)
		}
	}
	// Proven scan store first, then the $rpStore -eq '' gated B1 lookup,
	// then the $rpStore -eq '' gated exact netsh-line fallback, then the
	// conditional overwrite (so the 'My' default is the last resort).
	provenIdx := strings.Index(resolution, "if ((-not $OldStoreThrew) -and $OldStore -ne '') { $rpStore = $OldStore }")
	b1GateRel := strings.Index(resolution[provenIdx:], "if ($rpStore -eq '') {")
	b1LoopRel := strings.Index(resolution[provenIdx:], "foreach ($rpS in @(Get-ChildItem 'IIS:\\SslBindings' -ErrorAction SilentlyContinue)) {")
	netshGateRel := -1
	netshLoopRel := -1
	if b1LoopRel >= 0 {
		// The netsh-line fallback is the SECOND $rpStore -eq '' gate.
		afterB1 := resolution[provenIdx+b1LoopRel:]
		if rel := strings.Index(afterB1, "if ($rpStore -eq '') {"); rel >= 0 {
			netshGateRel = provenIdx + b1LoopRel + rel
		}
		if rel := strings.Index(afterB1, "foreach ($rpLine in ([string]$rpResolvedBlock -split '\\r?\\n')) {"); rel >= 0 {
			netshLoopRel = provenIdx + b1LoopRel + rel
		}
	}
	assignRel := strings.Index(resolution, "if ($rpStore -ne '') { $OldStore = $rpStore }")
	myDefaultIdx := strings.Index(script, "if ($OldStore -eq '') { $OldStore = 'My' }")
	if provenIdx < 0 || b1GateRel < 0 || b1LoopRel <= b1GateRel || netshGateRel <= provenIdx+b1LoopRel || netshLoopRel <= netshGateRel || assignRel <= netshLoopRel {
		t.Errorf("resolution store chain must order proven -> B1 adoption -> exact netsh-line fallback -> conditional overwrite (proven=%d b1Gate=%d b1Loop=%d netshGate=%d netshLoop=%d assign=%d)",
			provenIdx, b1GateRel, b1LoopRel, netshGateRel, netshLoopRel, assignRel)
	}
	if myDefaultIdx < 0 || myDefaultIdx >= triggerIdx {
		t.Errorf("the 'My' default seed (%d) must precede resolution (%d) and survive unless adoption overwrites it", myDefaultIdx, triggerIdx)
	}
	// B1 verdict order inside the adoption loop: port -> ip -> thumb ->
	// hostname verdict for the resolved key shape.
	b1Chain := []string{
		"if ($rpSPort -ne $Port) { continue }",
		"$rpIpMatch = ($rpSIP -eq $WantedIP) -or (($WantedIP -eq '*' -or $WantedIP -eq '') -and ($rpSIP -eq '*' -or $rpSIP -eq '0.0.0.0'))",
		"if (-not $rpIpMatch) { continue }",
		"if ($rpSThumb -eq '' -or $rpSThumb -ne $rpResolvedThumb) { continue }",
		"if ($rpResolvedSni) {",
		"if ($rpSHost -eq '' -or $rpSHost -ne $WantedHost) { continue }",
		"} elseif ($rpSHost -ne '') { continue }",
	}
	// Sequential search from the previous step: "if ($rpResolvedSni) {"
	// also heads the earlier resolved-thumb selection, so a plain first
	// Index would match that occurrence instead of the B1 verdict.
	prev := -1
	for _, step := range b1Chain {
		start := prev + 1
		if start < 0 {
			start = 0
		}
		rel := strings.Index(resolution[start:], step)
		if rel < 0 {
			t.Fatalf("resolution B1 step missing %q after offset %d", step, start)
		}
		prev = start + rel
	}

	// --- Read-back scrape store adoption (NEW key shape) -------------
	keepFallbackIdx := strings.Index(script, "elseif ($ThumbMode -eq 'keep') {")
	foundRel := -1
	if keepFallbackIdx >= 0 {
		foundRel = strings.Index(script[keepFallbackIdx:], "$vThumbOut = $keepFoundThumb")
	}
	if foundRel < 0 {
		t.Fatal("read-back scrape thumbprint projection missing")
	}
	foundIdx := keepFallbackIdx + foundRel
	tail := script[foundIdx:]
	for _, want := range []string{
		"foreach ($ks in @(Get-ChildItem 'IIS:\\SslBindings' -ErrorAction SilentlyContinue)) {",
		"if ($ksPort -ne $Port) { continue }",
		"$ksIpMatch = ($ksIP -eq $WantedIP) -or (($WantedIP -eq '*' -or $WantedIP -eq '') -and ($ksIP -eq '*' -or $ksIP -eq '0.0.0.0'))",
		"if (-not $ksIpMatch) { continue }",
		"if ($ksThumb -eq '' -or $ksThumb -ne $keepFoundThumb) { continue }",
		"if ($keepSniOut) {",
		"if ($ksHost -eq '' -or $ksHost -ne $WantedHost) { continue }",
		"} elseif ($ksHost -ne '') { continue }",
		"$vStoreOut = $ksStoreV",
	} {
		if !strings.Contains(tail, want) {
			t.Errorf("read-back scrape store adoption missing %q", want)
		}
	}
	ksChain := []string{
		"foreach ($ks in @(Get-ChildItem 'IIS:\\SslBindings' -ErrorAction SilentlyContinue)) {",
		"if ($ksPort -ne $Port) { continue }",
		"$ksIpMatch = ($ksIP -eq $WantedIP) -or (($WantedIP -eq '*' -or $WantedIP -eq '') -and ($ksIP -eq '*' -or $ksIP -eq '0.0.0.0'))",
		"if (-not $ksIpMatch) { continue }",
		"if ($ksThumb -eq '' -or $ksThumb -ne $keepFoundThumb) { continue }",
		"if ($keepSniOut) {",
		"if ($ksHost -eq '' -or $ksHost -ne $WantedHost) { continue }",
		"} elseif ($ksHost -ne '') { continue }",
		"$vStoreOut = $ksStoreV",
	}
	prev = -1
	for _, step := range ksChain {
		idx := strings.Index(tail, step)
		if idx < 0 {
			t.Fatalf("read-back B1 step missing %q", step)
		}
		if prev >= 0 && idx <= prev {
			t.Errorf("read-back B1 steps out of order at %q (%d <= %d)", step, idx, prev)
		}
		prev = idx
	}
	// The adopted store is projected only after the B1 verdicts and
	// before the read-back hashtable is assembled.
	assemblyRel := strings.Index(tail, "$readBack = [ordered]@{")
	storeAssignRel := strings.Index(tail, "$vStoreOut = $ksStoreV")
	if assemblyRel < 0 || storeAssignRel < 0 || storeAssignRel >= assemblyRel {
		t.Errorf("read-back store adoption must precede $readBack assembly (assign=%d assembly=%d)", storeAssignRel, assemblyRel)
	}
}

// #690 review loop 2, item 5 (fail-loud gate extension): the https keep
// read-back gate gains the ($KeepFlipPlanned -and -not $OldPairProven)
// disjunct, so a keep+SNI flip whose old pair reaches read-back
// unverified fails loud even when $OldThumb defaulted to ” and
// $KeepMigrate stayed false. The exact extended gate line is pinned here;
// TestIISBindingUpdate_KeepFailLoudOnEmptyReadback pins its ordering
// against Emit-OK.
func TestIISBindingUpdate_KeepFailLoudGateExtensionReviewLoop2(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	c := iisBindingNewClient(t)
	script := captureIISBindingUpdateScript(t, c, iisBindingKeepUpdateInput(true))

	const gate = "if ($Protocol -eq 'https' -and $ThumbMode -eq 'keep' -and ($OldThumb -ne '' -or $KeepMigrate -or ($KeepFlipPlanned -and -not $OldPairProven)) -and [string]$readBack['certificate_thumbprint'] -eq '') {"
	if n := strings.Count(script, gate); n != 1 {
		t.Fatalf("extended fail-loud gate occurrences = %d, want exactly 1 (%q)", n, gate)
	}
	if !strings.Contains(gate, "($OldThumb -ne '' -or $KeepMigrate -or ($KeepFlipPlanned -and -not $OldPairProven))") {
		t.Fatalf("gate must carry the review-loop-2 clause as a third disjunct: %q", gate)
	}
	// The clause stands alone: with $OldThumb '' and $KeepMigrate false
	// the gate still arms on ($KeepFlipPlanned -and -not $OldPairProven).
	if !strings.Contains(gate, "-or ($KeepFlipPlanned -and -not $OldPairProven))") {
		t.Fatalf("gate extension clause %q missing from %q", "($KeepFlipPlanned -and -not $OldPairProven)", gate)
	}
	gateIdx := strings.Index(script, gate)
	// Ordering: the gate follows the resolution recompute of
	// $KeepFlipPlanned and the resolution Emit-Err steps, and its loud
	// branch precedes Emit-OK ($readBack).
	recomputeIdx := strings.Index(script, "$KeepFlipPlanned = ($OldSni -ne $NewSni)")
	lastStepIdx := strings.LastIndex(script, "step = 'keep-old-pair-resolution'")
	rest := script[gateIdx:]
	emitErrRel := strings.Index(rest, "Emit-Err 'unknown'")
	emitOKRel := strings.Index(rest, "Emit-OK ($readBack)")
	if gateIdx <= recomputeIdx || gateIdx <= lastStepIdx || emitErrRel < 0 || emitOKRel <= emitErrRel {
		t.Errorf("extended gate must follow resolution (recompute=%d lastStep=%d gate=%d emitErr=%d emitOK=%d)",
			recomputeIdx, lastStepIdx, gateIdx, emitErrRel, emitOKRel)
	}
	region := rest[:emitOKRel]
	for _, want := range []string{
		"phase update-readback, keep verification",
		"step = 'update-readback'",
	} {
		if !strings.Contains(region, want) {
			t.Errorf("extended gate loud branch missing %q", want)
		}
	}
}

// #690 review loop 2, item 6 (Create non-regression): Create shares the
// scan fragment (the *_threw markers are present there), but it must
// never run provenance-driven old-pair resolution: no
// keep-old-pair-resolution step, no $mine marker reads into $Old*Threw,
// no $OldPairProven/$KeepFlipPlanned/$ResolveOldPair machinery.
func TestIISBindingCreate_NoKeepOldPairResolution(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	c := iisBindingNewClient(t)
	script := captureIISBindingCreateScript(t, c, iisBindingCreateInput())

	// Sanity: this captured the intended bind-mode Create script, and
	// the shared scan fragment markers are present (allowed).
	for _, want := range []string{
		"$ThumbMode = 'bind'",
		"ssl_flags_threw     = $scFlagsThrew",
		"cert_hash_threw     = $scHashThrew",
		"cert_store_threw    = $scStoreThrew",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("create script missing %q", want)
		}
	}
	for _, absent := range []string{
		"keep-old-pair-resolution",
		"$mine.ssl_flags_threw",
		"$mine.cert_hash_threw",
		"$mine.cert_store_threw",
		"$OldFlagsThrew",
		"$OldHashThrew",
		"$OldStoreThrew",
		"$OldPairProven",
		"$KeepFlipPlanned",
		"$ResolveOldPair",
		"$rpShowText",
		"$rpResolvedThumb",
	} {
		if strings.Contains(script, absent) {
			t.Errorf("create script must not carry keep old-pair resolution machinery, found %q", absent)
		}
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
		// #632 getter-threw completion: a recovered/resolved $OldFlags must
		// land before the derivation, which would otherwise consume the
		// fabricated scan default 0 (dropping every unmanaged bit) or the
		// pre-resolution bit-0 value. The recovery reseeding is pinned
		// against the proven-seed order in
		// TestIISBindingUpdate_RecoversOldFlagsFromXMLOnGetterThrow; here
		// both reseeding sites must precede the derivation itself.
		{"XML recovery reseeds $OldFlags", "$OldFlags = [int]$ofValue"},
		{"keep resolution reseeds $OldFlags bit 0", "if ($rpResolvedSni) { $OldFlags = ($OldFlags -band (-bnot 1)) -bor 1 } else { $OldFlags = ($OldFlags -band (-bnot 1)) }"},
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
	// #632 (C3, sentinel-correction chain): -1 has bit 0 set, so every
	// $NewSni computation must be corrected back to the observed $OldSni
	// for a nil RequireSNI — early (against the scan value), inside the
	// getter-threw XML recovery (against the recovered flags, before the
	// proven seeds consume $NewSni), and again after the keep old-pair
	// resolution may have corrected $OldSni (before $KeepMigrate compares
	// the bits). Dropping any site lets the sentinel bit masquerade as a
	// genuine SNI flip on a keep update. The correction line occurs
	// exactly three times in the script; pin the count and the chain
	// sequentially (repeated needle, searched from the previous hit).
	const correction = "if ($SslFlags -lt 0) { $NewSni = $OldSni }"
	if n := strings.Count(gotScript, correction); n != 3 {
		t.Errorf("nil-SNI $NewSni correction occurrences = %d, want exactly 3 (early, XML recovery, post-resolution) (#632 C3)", n)
	}
	chain := []struct{ name, needle string }{
		{"sentinel", "$SslFlags = -1"},
		{"early correction", correction},
		{"XML recovery reseeds $OldFlags", "$OldFlags = [int]$ofValue"},
		{"recovery correction", correction},
		{"proven seed", "$OldPairProven = (-not $OldFlagsThrew -and -not $OldHashThrew)"},
		{"keep resolution reseeds $OldFlags bit 0", "if ($rpResolvedSni) { $OldFlags = ($OldFlags -band (-bnot 1)) -bor 1 } else { $OldFlags = ($OldFlags -band (-bnot 1)) }"},
		{"post-resolution correction", correction},
		{"nil branch keeps $OldFlags", "} elseif ($SslFlags -lt 0) {\n  $NewFlags = $OldFlags"},
		{"fold into $SslFlags", "$SslFlags = $NewFlags"},
		{"keep-migrate reads corrected bits", "$KeepMigrate = ($ThumbMode -eq 'keep' -and $OldThumb -ne '' -and ($OldSni -ne $NewSni))"},
		{"cmdlet re-add", "-SslFlags $NewFlags"},
		{"xml fallback re-add", "SetAttribute('sslFlags', \"$NewFlags\")"},
		{"verification default", "$vFlags = $NewFlags"},
	}
	prev := -1
	for _, st := range chain {
		rel := strings.Index(gotScript[prev+1:], st.needle)
		if rel < 0 {
			t.Fatalf("nil-RequireSNI update script missing %q (%s, #632 C3 order pin)", st.needle, st.name)
		}
		idx := prev + 1 + rel
		if idx <= prev {
			t.Errorf("nil-RequireSNI script order: %s (%q at byte %d) must follow the previous step (byte %d) (#632 C3)", st.name, st.needle, idx, prev)
		}
		prev = idx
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
			if httpIdx >= nilIdx || nilIdx >= deriveIdx {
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
	if guardIdx >= captureIdx || captureIdx >= deriveIdx {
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

// #632 (threw-provenance completion): when the sslFlags getter threw a
// non-hostile-family error, $mine.ssl_flags is the fabricated default
// 0 — deriving $NewFlags from it would silently drop unmanaged bits
// above bit 0 (and rewrite them outright for a nil RequireSNI). The
// Update script must recover the observed flags pre-mutation from
// applicationHost.config by parsed tuple (missing sslFlags attribute
// = IIS default 0), fail loud when that read cannot prove them, and
// only then re-seed $OldSni/$OldFlagsThrew for the proven seeds and
// the $NewFlags derivation. The PRE-recovery marker $OldFlagsThrewOrig
// is captured before the recovery and keys the $ResolveOldPair trigger
// (#632 review F1), so flags-threw keeps still run the pre-mutation
// old-pair resolution (proving the thumbprint/store) exactly as on
// main, while the conflict checks keep using the recovered $OldSni via
// the cleared $OldFlagsThrew.
func TestIISBindingUpdate_RecoversOldFlagsFromXMLOnGetterThrow(t *testing.T) {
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
		"if ($Protocol -eq 'https' -and $OldFlagsThrew) {",
		"$ofCfgPath = (Join-Path $env:WINDIR 'System32\\inetsrv\\config\\applicationHost.config')",
		"$ofWanted = Get-BindingParts $BindingInfo",
		"if ([string]$ofParts.ip -ne [string]$ofWanted.ip) { continue }",
		"if ([int]$ofParts.port -ne [int]$ofWanted.port) { continue }",
		"if ([string]$ofParts.host_header -ne [string]$ofWanted.host_header) { continue }",
		"$ofAttr = [string]$ofBe.sslFlags",
		"if ($ofAttr -ne '') { $ofValue = [int]$ofAttr }",
		"step = 'update-old-flags-resolution'",
		"$OldFlags = [int]$ofValue",
		"$OldSni = (([int]$OldFlags -band 1) -ne 0)",
		"$OldFlagsThrew = $false",
		"$OldFlagsThrewOrig = $OldFlagsThrew",
		"$ResolveOldPair = ($ThumbMode -eq 'keep' -and $Protocol -eq 'https' -and ($OldFlagsThrewOrig -or ($OldHashThrew -and $KeepFlipPlanned) -or ($OldStoreThrew -and $KeepFlipPlanned)))",
		"if ((-not $OldFlagsThrew) -and ($rpResolvedSni -ne $OldSni)) { $rpConflict = $true }",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("update script missing %q (#632 old-flags XML recovery)", want)
		}
	}
	if n := strings.Count(gotScript, "step = 'update-old-flags-resolution'"); n != 1 {
		t.Errorf("update-old-flags-resolution Emit-Err steps = %d, want exactly 1 (#632)", n)
	}
	if n := strings.Count(gotScript, "$OldFlagsThrewOrig = $OldFlagsThrew"); n != 1 {
		t.Errorf("pre-recovery $OldFlagsThrewOrig capture occurrences = %d, want exactly 1 (#632 review F1)", n)
	}
	// The recovered marker (not the pre-recovery one) gates the
	// conflict check against the netsh-resolved SNI bit: the recovered
	// XML value is observed, so a disagreement must still fail loud.
	if strings.Contains(gotScript, "(-not $OldFlagsThrewOrig) -and ($rpResolvedSni") {
		t.Error("resolution conflict check must use the recovered $OldFlagsThrew/$OldSni, not $OldFlagsThrewOrig (#632 review F1)")
	}
	// Order pin: the pre-recovery marker is captured after the $mine
	// provenance reads and BEFORE the XML recovery clears
	// $OldFlagsThrew; recovery itself runs after the provenance reads
	// and strictly before the $OldPairProven seed, the $ResolveOldPair
	// trigger and the $NewFlags derivation, so neither the seeds nor
	// the derivation ever consume the fabricated default, and clearing
	// the marker cannot suppress the resolution trigger.
	steps := []struct{ name, needle string }{
		{"provenance read", "$OldStoreThrew = [bool]$mine.cert_store_threw"},
		{"pre-recovery marker capture", "$OldFlagsThrewOrig = $OldFlagsThrew"},
		{"XML recovery gate", "if ($Protocol -eq 'https' -and $OldFlagsThrew) {"},
		{"recovery clears marker", "$OldFlagsThrew = $false"},
		{"proven seed", "$OldPairProven = (-not $OldFlagsThrew -and -not $OldHashThrew)"},
		{"resolution trigger", "$ResolveOldPair = ($ThumbMode -eq 'keep' -and $Protocol -eq 'https' -and ($OldFlagsThrewOrig -or ($OldHashThrew -and $KeepFlipPlanned) -or ($OldStoreThrew -and $KeepFlipPlanned)))"},
		{"derive $NewFlags", "($OldFlags -band (-bnot 1)) -bor $SslFlags"},
	}
	prev := -1
	for _, st := range steps {
		idx := strings.Index(gotScript, st.needle)
		if idx < 0 {
			t.Errorf("update script missing %q (%s, #632 recovery order pin)", st.needle, st.name)
			continue
		}
		if idx <= prev {
			t.Errorf("update script order: %s (%q at byte %d) must come after the previous step (byte %d) (#632)", st.name, st.needle, idx, prev)
		}
		prev = idx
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

// #632 (C4, https half): a new https binding must also get exactly the
// managed bit — explicit require_sni=false writes $SslFlags = 0 and a nil
// RequireSNI on Create (allowUnmanaged=false) writes 0 as well, never the
// Update-only -1 sentinel and never a $NewFlags derivation (Create has no
// observed flags to preserve from). The http nil case is pinned by
// TestIISBindingCreate_NilRequireSNIRemainsZeroOrOne and https true -> 1 by
// TestIISBindingCreate_ScriptDecisions; this covers the https 0 arm, which
// neither reaches. Script-text pins through the fake runner: host
// behaviour stays with the acceptance scenario (C2 live leg).
func TestIISBindingCreate_HTTPSFalseAndNilExactlyZero(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	c := iisBindingNewClient(t)
	noSNI := false
	for _, tc := range []struct {
		name string
		sni  *bool
	}{
		{"https explicit false", &noSNI},
		{"https nil RequireSNI", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := iisBindingCreateInput()
			in.RequireSNI = tc.sni
			script := captureIISBindingCreateScript(t, c, in)
			for _, want := range []string{
				"$Protocol = 'https'",
				"$SslFlags = 0",
				"-SslFlags $SslFlags", // Create writes the managed bit directly
			} {
				if !strings.Contains(script, want) {
					t.Errorf("https create script (%s) missing %q (#632 C4)", tc.name, want)
				}
			}
			for _, absent := range []string{
				"$SslFlags = -1",
				"$SslFlags = 1",
				"$NewFlags",
			} {
				if strings.Contains(script, absent) {
					t.Errorf("https create script (%s) must stay exactly 0/1 (no unmanaged sentinel/derivation), found %q (#632 C4)", tc.name, absent)
				}
			}
		})
	}
}

// F632-3/F632-2 (Update script pins): AddSslCertificate must be followed
// by a post-bind re-assertion of the effective $NewFlags (parsed-tuple
// applicationHost.config SetAttribute + bounded Save, the re-add XML
// fallback pattern), the CCS empty-thumbprint live read-back must fall
// through to the XML-verified bind-mode fallback projection, and the
// final read-back must assert ssl_flags == $NewFlags (unknown-kind
// update-readback gate) instead of Emit-OKing manufactured flags. Script
// pins prove text and order only; host behaviour is the regress-F632-2
// lab leg.
func TestIISBindingUpdate_PostBindFlagReassertCCSAndReadbackEquality(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	c := iisBindingNewClient(t)
	script := captureIISBindingUpdateScript(t, c, iisBindingCreateInput())
	for _, want := range []string{
		"$fresh.AddSslCertificate($EffThumb, $EffStore)",
		"$pbBe.SetAttribute('sslFlags', \"$NewFlags\")", // post-bind re-assert to effective flags
		"$pbCfgXml.Save($pbCfgPath)",                    // bounded lock-tolerant config save
		// Parsed-tuple match, fail-loud not-found and the bounded
		// lock-tolerant save of the post-bind block: SetAttribute alone
		// would also pass a block that rewrote the first binding on the
		// site, silently skipped a missing tuple, or saved unbounded.
		"if ([string]$pbBe.protocol -eq $Protocol -and [string]$pbParts.ip -eq [string]$wantedBI.ip -and [int]$pbParts.port -eq [int]$wantedBI.port -and [string]$pbParts.host_header -eq [string]$wantedBI.host_header) {",
		"if (-not $pbFound) { throw 'the re-added binding could not be located in applicationHost.config while re-asserting its sslFlags after the certificate bind (phase update-bind, post-bind flag re-assertion)' }",
		"$pbSaveErr -match 'being used by another process|process cannot access the file' -and $pbSaveAttempts -lt 5",
		"$ThumbMode -eq 'bind' -and (([int]$NewFlags -band 2) -ne 0) -and [string]$readBack['certificate_thumbprint'] -eq ''", // F632-2 CCS gate
		// The gate's action, not just its condition: the live read-back
		// must actually be nulled so execution reaches the fallback.
		"-and [string]$readBack['certificate_thumbprint'] -eq '') {\n      $readBack = $null\n    }",
		"if ($ThumbMode -eq 'bind') { $vThumbOut = $Thumb; $vStoreOut = $Store }", // fallback bind projection
		"[int]$readBack['ssl_flags'] -ne [int]$NewFlags",                          // F632-3 read-back equality
		"post-bind flag verification",
		// The equality gate must fail loud as an unknown-kind
		// update-readback Emit-Err, not Emit-OK wrong flags.
		"(phase update-readback, post-bind flag verification); inspect the binding before retrying') @{ site_name = $Name; protocol = $Protocol; binding_information = $BindingInfo; step = 'update-readback' }",
		// F632-2: the keep gate is deliberately unchanged (not widened for
		// CCS emptiness — keep mode has no just-bound pair to project).
		"if ($Protocol -eq 'https' -and $ThumbMode -eq 'keep' -and ($OldThumb -ne '' -or $KeepMigrate -or ($KeepFlipPlanned -and -not $OldPairProven)) -and [string]$readBack['certificate_thumbprint'] -eq '')",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("update script missing %q (F632-2/F632-3)", want)
		}
	}
	// Order pin: bind -> re-assert -> live read-back -> CCS fallthrough ->
	// fallback projection -> flags equality -> Emit-OK. A re-assert placed
	// before AddSslCertificate could not correct a bit manufactured by the
	// bind; a CCS gate after the fallback could not reach it.
	steps := []struct{ name, needle string }{
		{"AddSslCertificate bind", "$fresh.AddSslCertificate($EffThumb, $EffStore)"},
		{"post-bind sslFlags re-assert", "$pbBe.SetAttribute('sslFlags', \"$NewFlags\")"},
		{"post-bind config save", "$pbCfgXml.Save($pbCfgPath)"},
		{"live read-back", "$readBack = Get-BindingData $Name $Protocol $BindingInfo"},
		{"CCS empty-thumb fallthrough gate", "$ThumbMode -eq 'bind' -and (([int]$NewFlags -band 2) -ne 0) -and [string]$readBack['certificate_thumbprint'] -eq ''"},
		{"fallback bind projection", "if ($ThumbMode -eq 'bind') { $vThumbOut = $Thumb; $vStoreOut = $Store }"},
		{"read-back ssl_flags equality", "[int]$readBack['ssl_flags'] -ne [int]$NewFlags"},
		{"Emit-OK readBack", "Emit-OK ($readBack)"},
	}
	prev := -1
	for _, st := range steps {
		rel := strings.Index(script[prev+1:], st.needle)
		if rel < 0 {
			t.Fatalf("update script missing %q (%s, F632-2/F632-3 order pin)", st.needle, st.name)
		}
		prev = prev + 1 + rel
	}
}

// F632-3 (Create mirror, script pins): the Create bind block must
// re-assert the exact managed $SslFlags (0/1) after AddSslCertificate,
// and the verified read-back must assert ssl_flags equals it before
// Emit-OK. Create keeps no $NewFlags derivation (#632 C4 pins above
// assert its absence), so the re-assert targets $SslFlags verbatim.
func TestIISBindingCreate_PostBindFlagReassertAndReadbackEquality(t *testing.T) {
	defer stubIISBindingManagementPath(22)()
	c := iisBindingNewClient(t)
	script := captureIISBindingCreateScript(t, c, iisBindingCreateInput())
	for _, want := range []string{
		"$fresh.AddSslCertificate($Thumb, $Store)",
		"$pbBe.SetAttribute('sslFlags', \"$SslFlags\")", // post-bind re-assert to exact 0/1
		"$pbCfgXml.Save($pbCfgPath)",
		// Same parsed-tuple / not-found / bounded-save pins as the
		// Update mirror: the Create copy must rewrite exactly the new
		// binding, fail loud when it cannot be located, and save with
		// the bounded lock-tolerant retry.
		"if ([string]$pbBe.protocol -eq $Protocol -and [string]$pbParts.ip -eq [string]$wantedBI.ip -and [int]$pbParts.port -eq [int]$wantedBI.port -and [string]$pbParts.host_header -eq [string]$wantedBI.host_header) {",
		"if (-not $pbFound) { throw 'the new binding could not be located in applicationHost.config while re-asserting its sslFlags after the certificate bind (phase create-bind, post-bind flag re-assertion)' }",
		"$pbSaveErr -match 'being used by another process|process cannot access the file' -and $pbSaveAttempts -lt 5",
		"[int]$readBack['ssl_flags'] -ne [int]$SslFlags", // read-back equality
		"post-bind flag verification",
		// The equality gate throws (into the create rollback catch),
		// naming the effective flags it must equal.
		"does not equal the effective flags ' + [int]$SslFlags + ' (phase create-readback, post-bind flag verification)')",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("create script missing %q (F632-3 mirror)", want)
		}
	}
	if strings.Contains(script, "$NewFlags") {
		t.Error("create script must keep exact 0/1 flags (no $NewFlags derivation, #632 C4)")
	}
	steps := []struct{ name, needle string }{
		{"AddSslCertificate bind", "$fresh.AddSslCertificate($Thumb, $Store)"},
		{"post-bind sslFlags re-assert", "$pbBe.SetAttribute('sslFlags', \"$SslFlags\")"},
		{"post-bind config save", "$pbCfgXml.Save($pbCfgPath)"},
		{"live read-back", "$readBack = Get-BindingData $Name $Protocol $BindingInfo"},
		{"read-back ssl_flags equality", "[int]$readBack['ssl_flags'] -ne [int]$SslFlags"},
		{"Emit-OK readBack", "Emit-OK ($readBack)"},
	}
	prev := -1
	for _, st := range steps {
		rel := strings.Index(script[prev+1:], st.needle)
		if rel < 0 {
			t.Fatalf("create script missing %q (%s, F632-3 mirror order pin)", st.needle, st.name)
		}
		prev = prev + 1 + rel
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
		thumb      string
	}{
		{"flags=3 sni+unmanaged", 3, true, true, strings.Repeat("A", 40)},
		{"flags=2 unmanaged only", 2, false, false, strings.Repeat("A", 40)},
		{"flags=7 sni+unmanaged bits", 7, true, true, strings.Repeat("A", 40)},
		// F632-2/F632-4 host shape: under CCS bit 1 IIS reports
		// certificateHash="" by design. That empty thumbprint must
		// read through verbatim (flags intact) so the provider CCS
		// echo arm — not this parser — decides the projection.
		{"flags=3 CCS empty thumbprint", 3, true, true, ""},
		{"flags=2 CCS empty thumbprint", 2, false, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := testIISBindingState()
			payload["ssl_flags"] = tc.sslFlags
			payload["require_sni"] = tc.payloadSNI
			payload["certificate_thumbprint"] = tc.thumb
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
			if got.CertificateThumbprint != tc.thumb {
				t.Errorf("ssl_flags=%d thumbprint must read through verbatim: got %q, want %q (F632 CCS empty-hash shape)", tc.sslFlags, got.CertificateThumbprint, tc.thumb)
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
		"$sThumb -ne $EffThumb",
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
