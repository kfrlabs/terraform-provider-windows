// Package winclient — unit tests for FirewallProfileClient and the shared
// sshpath lockout-guard helpers.
//
// These tests stub the package-level runPowerShell seam (shared with
// service.go) so no real SSH connection is needed. Coverage targets (issue
// #223):
//
//	FirewallProfileError: Error(), Unwrap(), Is(), sentinels
//	mapFirewallProfileKind: all known kinds + unknown fallback
//	ValidateFirewallProfileName: case-insensitive accept, reject, short-circuit
//	sshConnectionServerIP: IPv4, IPv6, missing/malformed fail-closed
//	normalizeNetworkCategory: Public/Private/DomainAuthenticated/Domain + bad
//	firewallRuleCoversProfile: Any/exact/Any-absent + lab case (Private-only rule vs Public SSH)
//	sshProviderPort: default 22, honour non-22, clamp garbage
//	buildFirewallProfileParams: only-configured-attrs emission
//	buildFirewallProfileRestoreParams: verbatim incl. NotConfigured tri-states
//	effectiveGuardInputs: configured vs CURRENT
//	parseFirewallProfileState: null, valid, bad JSON, alias quirk, NotConfigured filter
//	runFirewallProfileEnvelope: transport/ctx/no-envelope/bad-JSON/Emit-Err mapping
//	Read/Apply/Restore: happy paths, guard fragment shipped, no-op Apply, invalid names
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// fpNewClient returns a *FirewallProfileClient for tests.
func fpNewClient(t *testing.T) *FirewallProfileClient {
	t.Helper()
	c, err := New(Config{Host: "winfp01", Username: "u", Password: "p", Timeout: 30 * time.Second, InsecureIgnoreHostKey: BoolPtr(true)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return NewFirewallProfileClient(c)
}

// fpOK returns a JSON ok-envelope whose data field is the supplied value.
func fpOK(t *testing.T, data any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		t.Fatalf("fpOK marshal: %v", err)
	}
	return string(b) + "\n"
}

// fpErr returns a JSON error-envelope for the given kind/message.
func fpErr(t *testing.T, kind, msg string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"ok": false, "kind": kind, "message": msg, "context": map[string]string{},
	})
	if err != nil {
		t.Fatalf("fpErr marshal: %v", err)
	}
	return string(b) + "\n"
}

// testFirewallProfileState is a minimal valid FirewallProfileState JSON payload.
func testFirewallProfileState() map[string]any {
	return map[string]any{
		"name":                                "Public",
		"enabled":                             true,
		"default_inbound_action":              "Allow",
		"default_outbound_action":             "Allow",
		"allow_inbound_rules":                 "True",
		"allow_local_firewall_rules":          "NotConfigured",
		"allow_local_ipsec_rules":             "NotConfigured",
		"allow_unicast_response_to_multicast": "NotConfigured",
		"notify_on_listen":                    false,
		"log_file_name":                       `%systemroot%\system32\LogFiles\Firewall\pfirewall.log`,
		"log_max_size_kilobytes":              4096,
		"log_allowed":                         "False",
		"log_blocked":                         "False",
		"log_ignored":                         "False",
		"disabled_interface_aliases":          []any{},
	}
}

// fpStubSequence stubs runPowerShell with a fixed ordered list of responses.
func fpStubSequence(responses []frResponse) func() {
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
// FirewallProfileError
// ---------------------------------------------------------------------------

func TestFirewallProfileError_ErrorWithCause(t *testing.T) {
	cause := errors.New("boom")
	e := NewFirewallProfileError(FirewallProfileErrorAccessDenied, "denied", cause,
		map[string]string{"host": "win01"})
	msg := e.Error()
	if !strings.Contains(msg, "access_denied") || !strings.Contains(msg, "denied") || !strings.Contains(msg, "boom") {
		t.Errorf("missing kind/message/cause: %q", msg)
	}
	e2 := NewFirewallProfileError(FirewallProfileErrorInvalidProfile, "bad", nil, nil)
	if strings.Contains(e2.Error(), "<nil>") {
		t.Errorf("no-cause Error leaks <nil>: %q", e2.Error())
	}
}

func TestFirewallProfileError_Is(t *testing.T) {
	e := NewFirewallProfileError(FirewallProfileErrorWouldLockOut, "x", nil, nil)
	if !errors.Is(e, ErrFirewallProfileWouldLockOut) {
		t.Error("errors.Is(ErrFirewallProfileWouldLockOut) should match by kind")
	}
	if errors.Is(e, ErrFirewallProfileAccessDenied) {
		t.Error("errors.Is across kinds should not match")
	}
	if !IsFirewallProfileError(e, FirewallProfileErrorWouldLockOut) {
		t.Error("IsFirewallProfileError should match")
	}
	if IsFirewallProfileError(errors.New("plain"), FirewallProfileErrorWouldLockOut) {
		t.Error("IsFirewallProfileError on plain error must be false")
	}
	if e.Is(errors.New("plain")) {
		t.Error("Is against non-FirewallProfileError should be false")
	}
}

func TestMapFirewallProfileKind(t *testing.T) {
	cases := map[string]FirewallProfileErrorKind{
		"invalid_profile":              FirewallProfileErrorInvalidProfile,
		"access_denied":                FirewallProfileErrorAccessDenied,
		"would_lock_out":               FirewallProfileErrorWouldLockOut,
		"firewall_service_unavailable": FirewallProfileErrorServiceUnavailable,
		"":                             FirewallProfileErrorUnknown,
		"weird_kind":                   FirewallProfileErrorUnknown,
	}
	for in, want := range cases {
		if got := mapFirewallProfileKind(in); got != want {
			t.Errorf("mapFirewallProfileKind(%q) = %q, want %q", in, got, want)
		}
	}
}

// ---------------------------------------------------------------------------
// ValidateFirewallProfileName
// ---------------------------------------------------------------------------

func TestValidateFirewallProfileName(t *testing.T) {
	for _, n := range []string{"Domain", "Private", "Public", "domain", "PRIVATE", "public"} {
		if err := ValidateFirewallProfileName(n); err != nil {
			t.Errorf("name %q should be valid, got %v", n, err)
		}
	}
	for _, n := range []string{"", "Any", "All", "Domainx", "Private ", "GPO"} {
		if err := ValidateFirewallProfileName(n); !IsFirewallProfileError(err, FirewallProfileErrorInvalidProfile) {
			t.Errorf("name %q should yield invalid_profile, got %v", n, err)
		}
	}
	if got := canonicalFirewallProfileName("private"); got != "Private" {
		t.Errorf("canonicalFirewallProfileName(private) = %q, want Private", got)
	}
}

func TestFirewallProfileRead_InvalidNameShortCircuits(t *testing.T) {
	called := false
	restore := stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		called = true
		return "", "", nil
	})
	defer restore()

	c := fpNewClient(t)
	if _, err := c.Read(context.Background(), "Bogus"); !IsFirewallProfileError(err, FirewallProfileErrorInvalidProfile) {
		t.Errorf("expected invalid_profile, got %v", err)
	}
	if called {
		t.Error("invalid profile name must not reach the host")
	}
}

// ---------------------------------------------------------------------------
// sshpath helpers
// ---------------------------------------------------------------------------

func TestSSHConnectionServerIP(t *testing.T) {
	// Lab shape: client IP/port + server IP/port.
	got, err := sshConnectionServerIP("172.31.248.83 49890 172.18.122.203 22")
	if err != nil || got != "172.18.122.203" {
		t.Errorf("IPv4 parse = %q, %v; want 172.18.122.203, nil", got, err)
	}
	// IPv6 tokens contain no whitespace: same split applies.
	got, err = sshConnectionServerIP("fe80::1 51234 fe80::2 22")
	if err != nil || got != "fe80::2" {
		t.Errorf("IPv6 parse = %q, %v; want fe80::2, nil", got, err)
	}
	// Fail closed on missing/malformed values.
	for _, bad := range []string{"", "   ", "only-two tokens", "a b c"} {
		if _, err := sshConnectionServerIP(bad); err == nil {
			t.Errorf("connection %q should fail closed, got nil error", bad)
		}
	}
}

func TestNormalizeNetworkCategory(t *testing.T) {
	cases := map[string]string{
		"Public":              "Public",
		"Private":             "Private",
		"DomainAuthenticated": "Domain",
		"Domain":              "Domain",
	}
	for in, want := range cases {
		got, err := normalizeNetworkCategory(in)
		if err != nil || got != want {
			t.Errorf("normalizeNetworkCategory(%q) = %q, %v; want %q, nil", in, got, err, want)
		}
	}
	if _, err := normalizeNetworkCategory("Nope"); err == nil {
		t.Error("unknown category should fail")
	}
	if _, err := normalizeNetworkCategory(""); err == nil {
		t.Error("empty category should fail")
	}
}

func TestFirewallRuleCoversProfile(t *testing.T) {
	tests := []struct {
		name  string
		rules []string
		ssh   string
		want  bool
	}{
		{"any covers", []string{"Any"}, "Public", true},
		{"empty covers (windows default)", nil, "Public", true},
		{"exact match", []string{"Private"}, "Private", true},
		{"case-insensitive", []string{"public"}, "Public", true},
		// Lab case: the SSH session rides Public while OpenSSH-Server-In-TCP
		// covers Private only — that rule must NOT count as coverage.
		{"lab private-only vs public ssh", []string{"Private"}, "Public", false},
		{"multi without ssh profile", []string{"Domain", "Private"}, "Public", false},
		{"multi with ssh profile", []string{"Domain", "Public"}, "Public", true},
		{"any among others", []string{"Private", "Any"}, "Domain", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := firewallRuleCoversProfile(tc.rules, tc.ssh); got != tc.want {
				t.Errorf("firewallRuleCoversProfile(%v, %q) = %v, want %v", tc.rules, tc.ssh, got, tc.want)
			}
		})
	}
}

func TestSSHProviderPort(t *testing.T) {
	if got := sshProviderPort(0); got != 22 {
		t.Errorf("unset port = %d, want 22", got)
	}
	if got := sshProviderPort(2222); got != 2222 {
		t.Errorf("custom port = %d, want 2222 (non-22 ports must be honoured)", got)
	}
	for _, bad := range []int{-1, 70000} {
		if got := sshProviderPort(bad); got != 22 {
			t.Errorf("garbage port %d = %d, want fail-closed 22", bad, got)
		}
	}
}

// ---------------------------------------------------------------------------
// Guard decision table (Go-side inputs the PS guard reasons about)
// ---------------------------------------------------------------------------

func TestEffectiveGuardInputs(t *testing.T) {
	allow := "Allow"
	// Nothing configured: all four resolve live on the host.
	in, ai, al, en := effectiveGuardInputs(FirewallProfileSettings{})
	if in != "CURRENT" || ai != "CURRENT" || al != "CURRENT" || en != "CURRENT" {
		t.Errorf("empty settings = (%q, %q, %q, %q), want (CURRENT, CURRENT, CURRENT, CURRENT)", in, ai, al, en)
	}
	// Risky quadruple: Block + disabled inbound rules + local rules
	// disabled + profile being enabled.
	f := false
	block := "Block"
	tr := true
	in, ai, al, en = effectiveGuardInputs(FirewallProfileSettings{
		DefaultInboundAction: &block, AllowInboundRules: &f, AllowLocalFirewallRules: &f, Enabled: &tr,
	})
	if in != "Block" || ai != "False" || al != "False" || en != "True" {
		t.Errorf("risky settings = (%q, %q, %q, %q), want (Block, False, False, True)", in, ai, al, en)
	}
	// Safe quadruple stays safe; resulting Enabled=false forwards False
	// (the guard must not demand coverage for a profile being disabled).
	in, ai, al, en = effectiveGuardInputs(FirewallProfileSettings{
		DefaultInboundAction: &allow, AllowInboundRules: &tr, AllowLocalFirewallRules: &tr, Enabled: &f,
	})
	if in != "Allow" || ai != "True" || al != "True" || en != "False" {
		t.Errorf("safe settings = (%q, %q, %q, %q), want (Allow, True, True, False)", in, ai, al, en)
	}
	// allow_local=false alone forwards False while the others keep
	// resolving live; enabled=true alone forwards True (enabling a
	// disabled profile is exactly the case the pre-change Enabled missed).
	in, ai, al, en = effectiveGuardInputs(FirewallProfileSettings{AllowLocalFirewallRules: &f})
	if in != "CURRENT" || ai != "CURRENT" || al != "False" || en != "CURRENT" {
		t.Errorf("allow_local-only settings = (%q, %q, %q, %q), want (CURRENT, CURRENT, False, CURRENT)", in, ai, al, en)
	}
	in, ai, al, en = effectiveGuardInputs(FirewallProfileSettings{Enabled: &tr})
	if in != "CURRENT" || ai != "CURRENT" || al != "CURRENT" || en != "True" {
		t.Errorf("enabled-only settings = (%q, %q, %q, %q), want (CURRENT, CURRENT, CURRENT, True)", in, ai, al, en)
	}
}

// ---------------------------------------------------------------------------
// Param builders: only configured attributes are emitted
// ---------------------------------------------------------------------------

func TestBuildFirewallProfileParams_OnlyConfigured(t *testing.T) {
	// Empty settings: identity only, nothing to write.
	script := buildFirewallProfileParams("Public", FirewallProfileSettings{})
	if strings.Contains(script, "Enabled") || strings.Contains(script, "LogAllowed") ||
		strings.Contains(script, "DisabledInterfaceAliases") || strings.Contains(script, "DefaultInboundAction") {
		t.Errorf("empty settings must emit no attribute params, got:\n%s", script)
	}
	if !strings.Contains(script, "PersistentStore") {
		t.Errorf("params must pin -PolicyStore PersistentStore, got:\n%s", script)
	}

	allow := "Allow"
	f := false
	size := int64(8192)
	script = buildFirewallProfileParams("Private", FirewallProfileSettings{
		Enabled:              &f,
		DefaultInboundAction: &allow,
		LogMaxSizeKilobytes:  &size,
	})
	for _, want := range []string{"Enabled = 'False'", "'Allow'", "LogMaxSizeKilobytes = 8192"} {
		if !strings.Contains(script, want) {
			t.Errorf("script missing %q, got:\n%s", want, script)
		}
	}
	if strings.Contains(script, "DisabledInterfaceAliases") {
		t.Errorf("unset alias list must be omitted (unmanaged), got:\n%s", script)
	}

	// Configured-but-empty alias list IS authoritative: emits @().
	script = buildFirewallProfileParams("Private", FirewallProfileSettings{
		DisabledInterfaceAliases:    []string{},
		DisabledInterfaceAliasesSet: true,
	})
	if !strings.Contains(script, "DisabledInterfaceAliases = @()") {
		t.Errorf("empty-but-set alias list must clear exclusions, got:\n%s", script)
	}

	// User strings travel through psQuote.
	evil := "x'; Write-Host pwned; '"
	script = buildFirewallProfileParams("Public", FirewallProfileSettings{LogFileName: &evil})
	if strings.Contains(script, evil) {
		t.Errorf("user value must be quoted, got:\n%s", script)
	}
	if !strings.Contains(script, psQuote(evil)) {
		t.Errorf("user value must appear psQuote'd, got:\n%s", script)
	}
}

func TestFirewallProfileApply_GuardCoversAnyProtocol(t *testing.T) {
	// Any-protocol inbound Allow rule covering the SSH port must count as
	// coverage alongside TCP (lab: Get-NetFirewallPortFilter may report
	// Protocol Any).
	var gotScript string
	restore := stubRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		gotScript = script
		raw, _ := json.Marshal(testFirewallProfileState())
		return fpOK(t, json.RawMessage(raw)), "", nil
	})
	defer restore()

	c := fpNewClient(t)
	block := "Block"
	f := false
	if _, err := c.Apply(context.Background(), "Public", FirewallProfileSettings{
		DefaultInboundAction: &block, AllowInboundRules: &f,
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(gotScript, "$f.Protocol -eq 'Any'") {
		t.Errorf("guard must treat Protocol 'Any' as covering alongside 'TCP', got:\n%s", gotScript)
	}
}

// TestFirewallProfileGuard_ServiceAxisShipped pins the #685 service-axis
// asymmetry on the emitted guard: the probed session service name reaches
// both judgement calls, a Block counts for any specific service unless
// the probed name proves exclusion, the listener is session-bound, and no
// renamed service name is hard-coded into the script.
func TestFirewallProfileGuard_ServiceAxisShipped(t *testing.T) {
	var gotScript string
	restore := stubRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		gotScript = script
		raw, _ := json.Marshal(testFirewallProfileState())
		return fpOK(t, json.RawMessage(raw)), "", nil
	})
	defer restore()

	c := fpNewClient(t)
	block := "Block"
	f := false
	if _, err := c.Apply(context.Background(), "Public", FirewallProfileSettings{
		DefaultInboundAction: &block, AllowInboundRules: &f,
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"function Test-FirewallServiceAdmits",
		// Block: unknown probe ('') counts as competing (fail closed);
		// a known probed name admits only itself.
		"if ($SshdService -eq '' -or $svc -eq $SshdService) { return $true }",
		// Allow: legacy 'sshd' admission unchanged (C2) plus the
		// probed session service name.
		"if ($svc -eq 'sshd') { return $true }",
		"if ($SshdService -ne '' -and $svc -eq $SshdService) { return $true }",
		"Get-SSHServerServiceName $sshServerPort $sshClientIP $sshClientPort $sshServerIP",
		"$sshdPath $sshdService $false",
		"$sshdPath $sshdService $true",
		// C4: listener binding via session ancestry, not first-listener.
		"function Get-SSHVerifiedListener",
		"Get-SSHProcessAncestors $PID",
		"$bound.ContainsKey([int]$l.OwningProcess)",
		"Get-CimInstance -ClassName Win32_Service -Filter ('ProcessId=' + $candId)",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("guard script missing %q", want)
		}
	}
	if strings.Contains(gotScript, "sshd2") {
		t.Error("no renamed service name may be hard-coded into the guard script (#685)")
	}
}

// fpPwshBinary locates a PowerShell executable (pwsh, else Windows
// PowerShell) for the executable guard tests below. Without one the
// caller skips honestly: the substring pins still run, but they never
// substitute for the executable proof.
func fpPwshBinary(t *testing.T) (string, bool) {
	t.Helper()
	bin, err := exec.LookPath("pwsh")
	if err != nil {
		bin, err = exec.LookPath("powershell")
	}
	if err != nil {
		t.Skip("no pwsh/powershell on PATH; executable PowerShell test skipped")
		return "", false
	}
	return bin, true
}

// fpRunPwshScript runs script under bin and requires the harness 'ok'
// marker; on failure the full script is dumped so the failing PowerShell
// case is reproducible by hand.
func fpRunPwshScript(t *testing.T, bin, script string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
	if err != nil {
		t.Fatalf("executable PowerShell cases failed (%v):\n%s\nscript:\n%s", err, out, script)
	}
	if !strings.Contains(string(out), "ok") {
		t.Errorf("expected ok from pwsh harness, got:\n%s", out)
	}
}

// fpGuardSlice extracts the [startMarker, endMarker) slice of the shipped
// guard fragment so executable tests run the production PowerShell text,
// not a copy that could drift from it.
func fpGuardSlice(t *testing.T, startMarker, endMarker string) string {
	t.Helper()
	start := strings.Index(fpGuardFragment, startMarker)
	if start < 0 {
		t.Fatalf("cannot extract %q from guard fragment", startMarker)
	}
	if endMarker == "" {
		return fpGuardFragment[start:]
	}
	end := strings.Index(fpGuardFragment[start:], endMarker)
	if end <= 0 {
		t.Fatalf("cannot extract %q .. %q from guard fragment (start=%d)", startMarker, endMarker, start)
	}
	return fpGuardFragment[start : start+end]
}

// TestFirewallProfileGuardServiceAxisExecutable executes the extracted
// pure service-axis function under pwsh/powershell when one is available
// (CI ps-parse hosts; skipped elsewhere): renamed-service Blocks count
// as competing, probed-name exclusion is the only Block exclusion, an
// unknown probe fails closed, and Allow admission is unchanged apart
// from the probed name (C1/C2). The table also pins the production
// trimming of the rule service and PowerShell's case-insensitive '-eq'
// (probed-name match and legacy 'sshd' admission), plus an arbitrary
// probed name so no renamed service can be hard-coded (#685).
func TestFirewallProfileGuardServiceAxisExecutable(t *testing.T) {
	bin, ok := fpPwshBinary(t)
	if !ok {
		return
	}
	script := fpGuardSlice(t, "function Test-FirewallServiceAdmits", "# True when one candidate rule admits this SSH session") + `
$failures = @()
$cases = @(
  @{ Svc='sshd2'; Probe='sshd2'; ForBlock=$true; Want=$true }
  @{ Svc='sshd2'; Probe=''; ForBlock=$true; Want=$true }
  @{ Svc='sshd2'; Probe='sshd'; ForBlock=$true; Want=$false }
  @{ Svc='wuauserv'; Probe=''; ForBlock=$true; Want=$true }
  @{ Svc='wuauserv'; Probe='sshd'; ForBlock=$true; Want=$false }
  @{ Svc='sshd'; Probe='sshd2'; ForBlock=$true; Want=$false }
  @{ Svc='Any'; Probe=''; ForBlock=$true; Want=$true }
  @{ Svc=''; Probe='sshd2'; ForBlock=$true; Want=$true }
  @{ Svc=''; Probe=''; ForBlock=$false; Want=$true }
  @{ Svc='Any'; Probe='sshd2'; ForBlock=$false; Want=$true }
  @{ Svc='*'; Probe='sshd2'; ForBlock=$false; Want=$true }
  @{ Svc='sshd'; Probe='sshd2'; ForBlock=$false; Want=$true }
  @{ Svc='sshd2'; Probe='sshd2'; ForBlock=$false; Want=$true }
  @{ Svc='SSHD2'; Probe='sshd2'; ForBlock=$false; Want=$true }
  @{ Svc='sshd2'; Probe='sshd'; ForBlock=$false; Want=$false }
  @{ Svc='sshd2'; Probe=''; ForBlock=$false; Want=$false }
  @{ Svc='wuauserv'; Probe='sshd'; ForBlock=$false; Want=$false }
  # Block: legacy 'sshd' still competes, excluded only by a known
  # probed name that differs; service is trimmed; '-eq' is
  # case-insensitive; an arbitrary probed name matches itself.
  @{ Svc='sshd'; Probe=''; ForBlock=$true; Want=$true }
  @{ Svc='sshd'; Probe='sshd'; ForBlock=$true; Want=$true }
  @{ Svc='SSHD'; Probe='sshd2'; ForBlock=$true; Want=$false }
  @{ Svc='sshd2'; Probe='SSHD2'; ForBlock=$true; Want=$true }
  @{ Svc=' sshd2 '; Probe='sshd2'; ForBlock=$true; Want=$true }
  @{ Svc=' sshd2 '; Probe=''; ForBlock=$true; Want=$true }
  @{ Svc=' sshd2 '; Probe='sshd'; ForBlock=$true; Want=$false }
  @{ Svc='   '; Probe='sshd'; ForBlock=$true; Want=$true }
  @{ Svc='wuauserv'; Probe='wuauserv'; ForBlock=$true; Want=$true }
  @{ Svc='CustomSshSvc'; Probe='customsshsvc'; ForBlock=$true; Want=$true }
  @{ Svc='CustomSshSvc'; Probe='sshd2'; ForBlock=$true; Want=$false }
  @{ Svc='any'; Probe='sshd'; ForBlock=$true; Want=$true }
  @{ Svc=' * '; Probe='sshd'; ForBlock=$true; Want=$true }
  # Allow: legacy 'sshd' admission unchanged (with or without a probe,
  # case-insensitively, trimmed); only ''/Any/*/sshd/probed admits.
  @{ Svc='sshd'; Probe=''; ForBlock=$false; Want=$true }
  @{ Svc='SSHD'; Probe=''; ForBlock=$false; Want=$true }
  @{ Svc='SSHD'; Probe='sshd2'; ForBlock=$false; Want=$true }
  @{ Svc=' sshd '; Probe='sshd2'; ForBlock=$false; Want=$true }
  @{ Svc=' sshd2 '; Probe='sshd2'; ForBlock=$false; Want=$true }
  @{ Svc=' sshd2 '; Probe='sshd'; ForBlock=$false; Want=$false }
  @{ Svc='   '; Probe='sshd2'; ForBlock=$false; Want=$true }
  @{ Svc='wuauserv'; Probe='wuauserv'; ForBlock=$false; Want=$true }
  @{ Svc='CustomSshSvc'; Probe='customsshsvc'; ForBlock=$false; Want=$true }
  @{ Svc='CustomSshSvc'; Probe='sshd2'; ForBlock=$false; Want=$false }
  @{ Svc='any'; Probe=''; ForBlock=$false; Want=$true }
  @{ Svc=' * '; Probe='sshd'; ForBlock=$false; Want=$true }
  @{ Svc='sshd2'; Probe='SSHD2'; ForBlock=$false; Want=$true }
)
foreach ($c in $cases) {
  $got = Test-FirewallServiceAdmits -Svc $c.Svc -SshdService $c.Probe -ForBlock $c.ForBlock
  if ($got -ne $c.Want) {
    $failures += ('svc={0} probe={1} block={2} want={3} got={4}' -f $c.Svc, $c.Probe, $c.ForBlock, $c.Want, $got)
  }
}
if ($failures.Count -gt 0) { throw ($failures -join '; ') }
Write-Output 'ok'
`
	fpRunPwshScript(t, bin, script)
}

// TestFirewallProfileGuardRuleCoversSSHExecutable_ServiceAxis executes
// the shipped Test-FirewallRuleCoversSSH (with the shipped
// Test-FirewallPortCovers) under pwsh/powershell, stubbing only the
// Get-NetFirewall*Filter cmdlets with host-shaped filter objects. Every
// other dimension of the built rule admits the session, so the service
// axis alone decides: a renamed-service Block (sshd2) counts as
// competing when the probed session service is sshd2 or unknown, is
// excluded only when the probed name is known and different, and an
// Allow admits only ”/Any/*/sshd/probed (C1/C2 at rule level, not just
// the pure helper). Skipped honestly without pwsh/powershell.
func TestFirewallProfileGuardRuleCoversSSHExecutable_ServiceAxis(t *testing.T) {
	bin, ok := fpPwshBinary(t)
	if !ok {
		return
	}
	portStart := strings.Index(fpPsHeaderRemainder, "function Test-FirewallPortCovers")
	if portStart < 0 {
		t.Fatal("cannot extract Test-FirewallPortCovers from fpPsHeaderRemainder")
	}
	script := fpPsHeaderRemainder[portStart:] + "\n" +
		fpGuardSlice(t, "function Compare-FirewallIPBytes", "# Effective post-apply values") + `
function Get-NetFirewallPortFilter { [CmdletBinding()] param([Parameter(ValueFromPipeline=$true)]$InputRule) process { $InputRule.PortFilter } }
function Get-NetFirewallAddressFilter { [CmdletBinding()] param([Parameter(ValueFromPipeline=$true)]$InputRule) process { $InputRule.AddressFilter } }
function Get-NetFirewallApplicationFilter { [CmdletBinding()] param([Parameter(ValueFromPipeline=$true)]$InputRule) process { $InputRule.AppFilter } }
function Get-NetFirewallServiceFilter { [CmdletBinding()] param([Parameter(ValueFromPipeline=$true)]$InputRule) process { $InputRule.ServiceFilter } }
function Get-NetFirewallInterfaceFilter { [CmdletBinding()] param([Parameter(ValueFromPipeline=$true)]$InputRule) process { $InputRule.InterfaceFilter } }
function Get-NetFirewallInterfaceTypeFilter { [CmdletBinding()] param([Parameter(ValueFromPipeline=$true)]$InputRule) process { $InputRule.InterfaceTypeFilter } }
function New-FpSvcRule([string]$Svc) {
  [pscustomobject]@{
    Profile = 'Public'
    PolicyStore = 'PersistentStore'
    PortFilter = [pscustomobject]@{ Protocol = 'TCP'; LocalPort = '22'; RemotePort = 'Any' }
    AddressFilter = [pscustomobject]@{ RemoteAddress = 'Any'; LocalAddress = 'Any' }
    AppFilter = [pscustomobject]@{ Program = 'Any' }
    ServiceFilter = [pscustomobject]@{ Service = $Svc }
    InterfaceFilter = [pscustomobject]@{ InterfaceAlias = 'Any' }
    InterfaceTypeFilter = [pscustomobject]@{ InterfaceType = 'Any' }
  }
}
$failures = @()
$cases = @(
  @{ Svc='sshd2'; Probe='sshd2'; ForBlock=$true; Want=$true }
  @{ Svc='sshd2'; Probe=''; ForBlock=$true; Want=$true }
  @{ Svc='sshd2'; Probe='sshd'; ForBlock=$true; Want=$false }
  @{ Svc='wuauserv'; Probe=''; ForBlock=$true; Want=$true }
  @{ Svc='wuauserv'; Probe='sshd'; ForBlock=$true; Want=$false }
  @{ Svc='Any'; Probe='sshd'; ForBlock=$true; Want=$true }
  @{ Svc=''; Probe='sshd2'; ForBlock=$true; Want=$true }
  @{ Svc='sshd2'; Probe='sshd2'; ForBlock=$false; Want=$true }
  @{ Svc='sshd2'; Probe='sshd'; ForBlock=$false; Want=$false }
  @{ Svc='sshd2'; Probe=''; ForBlock=$false; Want=$false }
  @{ Svc='sshd'; Probe=''; ForBlock=$false; Want=$true }
  @{ Svc='sshd'; Probe='sshd2'; ForBlock=$false; Want=$true }
  @{ Svc='Any'; Probe=''; ForBlock=$false; Want=$true }
  @{ Svc='wuauserv'; Probe='wuauserv'; ForBlock=$false; Want=$true }
  @{ Svc='wuauserv'; Probe='sshd'; ForBlock=$false; Want=$false }
)
foreach ($c in $cases) {
  $rule = New-FpSvcRule $c.Svc
  $got = Test-FirewallRuleCoversSSH -Rule $rule -Port 22 -ClientIP '10.0.0.5' -ServerIP '10.0.0.9' -AllowLocal 'True' -SshProfile 'Public' -ClientPort 54321 -Alias 'Ethernet0' -SshdPath 'C:\nope\sshd.exe' -SshdService $c.Probe -ForBlock $c.ForBlock
  if ($got -ne $c.Want) {
    $failures += ('svc={0} probe={1} block={2} want={3} got={4}' -f $c.Svc, $c.Probe, $c.ForBlock, $c.Want, $got)
  }
}
if ($failures.Count -gt 0) { throw ($failures -join '; ') }
Write-Output 'ok'
`
	fpRunPwshScript(t, bin, script)
}

// TestFirewallProfileGuardVerifiedListenerExecutable executes the
// shipped Get-SSHVerifiedListener / Get-SSHServerPath /
// Get-SSHServerServiceName ladder under pwsh/powershell with the host
// cmdlets (Get-NetTCPConnection, Get-CimInstance, Get-Process,
// Get-SSHProcessAncestors, Get-SSHSessionBoundIds) stubbed by canned
// host-shaped objects (C4): the verified listener must be the
// session-bound one even when a foreign listener is listed first, a
// foreign-only listener yields no verified listener and never supplies
// path or service, the probed service name comes from the verified
// listener pid or a session-bound ancestor (” when unprobed, which
// Test-FirewallServiceAdmits treats fail-closed), and the server path
// ladder is verified-listener, then session-bound sshd ancestor, then
// the conventional sshd service image. Skipped honestly without
// pwsh/powershell.
func TestFirewallProfileGuardVerifiedListenerExecutable(t *testing.T) {
	bin, ok := fpPwshBinary(t)
	if !ok {
		return
	}
	script := fpGuardSlice(t, "function Get-SSHVerifiedListener", "# Service-axis admission") + `
function Get-SSHSessionBoundIds { param([int]$Port, [string]$ClientIP, [int]$ClientPort, [string]$ServerIP) return $global:FpBound }
function Get-NetTCPConnection { [CmdletBinding()] param([string]$State, [int]$LocalPort) foreach ($l in @($global:FpListeners)) { $l } }
function Get-Process { [CmdletBinding()] param([int]$Id) if ($null -ne $global:FpProcPaths -and $global:FpProcPaths.ContainsKey($Id)) { [pscustomobject]@{ Id = $Id; Path = $global:FpProcPaths[$Id] } } }
function Get-CimInstance { [CmdletBinding()] param([string]$ClassName, [string]$Filter)
  if ($Filter -match '^ProcessId=(\d+)$') {
    $cand = [int]$Matches[1]
    if ($null -ne $global:FpSvcByPid -and $global:FpSvcByPid.ContainsKey($cand)) { [pscustomobject]@{ Name = $global:FpSvcByPid[$cand] } }
    return
  }
  if ($Filter -match "Name='sshd'" -and $global:FpLegacyImage -ne '') { [pscustomobject]@{ Name = 'sshd'; PathName = $global:FpLegacyImage } }
}
function Get-SSHProcessAncestors { param([int]$StartId) return $global:FpAncestors }
function Reset-FpStubs {
  $global:FpBound = @{}
  $global:FpListeners = @()
  $global:FpProcPaths = @{}
  $global:FpSvcByPid = @{}
  $global:FpAncestors = @{}
  $global:FpLegacyImage = ''
}
function Assert-FpEq([string]$Name, [object]$Want, [object]$Got) {
  $wantStr = '<null>'
  $gotStr = '<null>'
  if ($null -ne $Want) { $wantStr = [string]$Want }
  if ($null -ne $Got) { $gotStr = [string]$Got }
  if ($wantStr -ne $gotStr) { $global:FpFailures += ($Name + ': want=' + $wantStr + ' got=' + $gotStr) }
}
$global:FpFailures = @()
Reset-FpStubs
$global:FpListeners = @([pscustomobject]@{ OwningProcess = 9999 }, [pscustomobject]@{ OwningProcess = 4242 })
$global:FpBound = @{ 4242 = $true }
$listener = Get-SSHVerifiedListener 22 '10.0.0.5' 23456 '10.0.0.9'
$listenerPid = $null
if ($null -ne $listener) { $listenerPid = $listener.OwningProcess }
Assert-FpEq 'verified-listener-skips-foreign-first' '4242' $listenerPid
Reset-FpStubs
$global:FpListeners = @([pscustomobject]@{ OwningProcess = 9999 })
$global:FpBound = @{}
Assert-FpEq 'verified-listener-foreign-only' $null (Get-SSHVerifiedListener 22 '10.0.0.5' 23456 '10.0.0.9')
Reset-FpStubs
$global:FpBound = @{ 4242 = $true }
Assert-FpEq 'verified-listener-none-listening' $null (Get-SSHVerifiedListener 22 '10.0.0.5' 23456 '10.0.0.9')
Reset-FpStubs
$global:FpListeners = @([pscustomobject]@{ OwningProcess = 4242 })
$global:FpBound = @{ 4242 = $true; 1111 = $true }
$global:FpSvcByPid = @{ 4242 = 'sshd2' }
Assert-FpEq 'service-name-via-verified-listener' 'sshd2' (Get-SSHServerServiceName 22 '10.0.0.5' 23456 '10.0.0.9')
Reset-FpStubs
$global:FpBound = @{ 4242 = $true; 1111 = $true }
$global:FpSvcByPid = @{ 4242 = 'sshd2' }
Assert-FpEq 'service-name-via-bound-ancestor' 'sshd2' (Get-SSHServerServiceName 22 '10.0.0.5' 23456 '10.0.0.9')
Reset-FpStubs
$global:FpBound = @{ 1111 = $true }
Assert-FpEq 'service-name-unknown-empty' '' (Get-SSHServerServiceName 22 '10.0.0.5' 23456 '10.0.0.9')
Reset-FpStubs
$global:FpListeners = @([pscustomobject]@{ OwningProcess = 4242 })
$global:FpBound = @{ 4242 = $true }
$global:FpProcPaths = @{ 4242 = 'C:\Custom\sshd.exe' }
$global:FpLegacyImage = 'C:\Legacy\sshd.exe'
Assert-FpEq 'server-path-verified-listener-wins' 'C:\Custom\sshd.exe' (Get-SSHServerPath 22 '10.0.0.5' 23456 '10.0.0.9')
Reset-FpStubs
$global:FpListeners = @([pscustomobject]@{ OwningProcess = 9999 })
$global:FpBound = @{}
$global:FpProcPaths = @{ 9999 = 'C:\Foreign\sshd.exe' }
$global:FpAncestors = @{ 5555 = [pscustomobject]@{ ExecutablePath = 'C:\Session\sshd.exe' } }
Assert-FpEq 'server-path-ancestor-foreign-listener-ignored' 'C:\Session\sshd.exe' (Get-SSHServerPath 22 '10.0.0.5' 23456 '10.0.0.9')
Reset-FpStubs
$global:FpListeners = @([pscustomobject]@{ OwningProcess = 9999 })
$global:FpBound = @{}
$global:FpProcPaths = @{ 9999 = 'C:\Foreign\sshd.exe' }
$global:FpAncestors = @{ 5555 = [pscustomobject]@{ ExecutablePath = 'C:\Windows\powershell.exe' } }
$global:FpLegacyImage = 'C:\Legacy\sshd.exe'
Assert-FpEq 'server-path-legacy-foreign-listener-ignored' 'C:\Legacy\sshd.exe' (Get-SSHServerPath 22 '10.0.0.5' 23456 '10.0.0.9')
Reset-FpStubs
$global:FpAncestors = @{ 5555 = [pscustomobject]@{ ExecutablePath = 'C:\Windows\powershell.exe' } }
Assert-FpEq 'server-path-none' $null (Get-SSHServerPath 22 '10.0.0.5' 23456 '10.0.0.9')
if ($global:FpFailures.Count -gt 0) { throw ($global:FpFailures -join '; ') }
Write-Output 'ok'
`
	fpRunPwshScript(t, bin, script)
}

func TestBuildFirewallProfileRestoreParams_Verbatim(t *testing.T) {
	snap := FirewallProfileState{
		Name: "Public", Enabled: true,
		DefaultInboundAction: "Block", DefaultOutboundAction: "Allow",
		AllowInboundRules: "False", AllowLocalFirewallRules: "NotConfigured",
		AllowLocalIPsecRules: "True", AllowUnicastResponseToMulticast: "False",
		NotifyOnListen: false, LogFileName: "C:\\Logs\\fw.log", LogMaxSizeKilobytes: 4096,
		LogAllowed: "NotConfigured", LogBlocked: "True", LogIgnored: "False",
		DisabledInterfaceAliases: []string{"Ethernet 2"},
	}
	script := buildFirewallProfileRestoreParams("Public", snap)
	for _, want := range []string{
		"Enabled = 'True'", "'Block'", "AllowInboundRules = 'False'",
		"AllowLocalFirewallRules = 'NotConfigured'", "LogAllowed = 'NotConfigured'",
		"'Ethernet 2'",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("restore params missing %q, got:\n%s", want, script)
		}
	}
}

func TestBuildFirewallProfileRestoreParams_NotConfiguredActionsVerbatim(t *testing.T) {
	// Lab evidence: Set-NetFirewallProfile -PolicyStore PersistentStore
	// accepts NotConfigured for DefaultInboundAction/DefaultOutboundAction
	// (Action type) as well as the GPO tri-states — a snapshot containing
	// NotConfigured actions must round-trip verbatim, never dropped.
	snap := FirewallProfileState{
		Name: "Public", Enabled: true,
		DefaultInboundAction: "NotConfigured", DefaultOutboundAction: "NotConfigured",
		AllowInboundRules: "NotConfigured", AllowLocalFirewallRules: "NotConfigured",
		AllowLocalIPsecRules: "NotConfigured", AllowUnicastResponseToMulticast: "NotConfigured",
		NotifyOnListen: false, LogFileName: `%systemroot%\system32\LogFiles\Firewall\pfirewall.log`,
		LogMaxSizeKilobytes: 4096,
		LogAllowed:          "NotConfigured", LogBlocked: "NotConfigured", LogIgnored: "NotConfigured",
		DisabledInterfaceAliases: []string{},
	}
	script := buildFirewallProfileRestoreParams("Public", snap)
	for _, want := range []string{
		"DefaultInboundAction = 'NotConfigured'",
		"DefaultOutboundAction = 'NotConfigured'",
		"AllowInboundRules = 'NotConfigured'",
		"LogBlocked = 'NotConfigured'",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("restore params must emit verbatim %q, got:\n%s", want, script)
		}
	}
}

// ---------------------------------------------------------------------------
// parseFirewallProfileState
// ---------------------------------------------------------------------------

func TestParseFirewallProfileState_Null(t *testing.T) {
	resp := &psResponse{Data: json.RawMessage("null")}
	st, err := parseFirewallProfileState(resp, "Public")
	if err != nil || st != nil {
		t.Errorf("null data should be (nil, nil), got (%+v, %v)", st, err)
	}
}

func TestParseFirewallProfileState_HappyPath(t *testing.T) {
	raw, _ := json.Marshal(testFirewallProfileState())
	resp := &psResponse{Data: raw}
	st, err := parseFirewallProfileState(resp, "Public")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if st.Name != "Public" || !st.Enabled || st.DefaultInboundAction != "Allow" {
		t.Errorf("unexpected state: %+v", st)
	}
	if st.AllowLocalFirewallRules != "NotConfigured" {
		t.Errorf("tri-state must round-trip raw, got %q", st.AllowLocalFirewallRules)
	}
	if st.LogMaxSizeKilobytes != 4096 {
		t.Errorf("log size = %d, want 4096", st.LogMaxSizeKilobytes)
	}
	if len(st.DisabledInterfaceAliases) != 0 {
		t.Errorf("empty aliases = %v, want []", st.DisabledInterfaceAliases)
	}
}

func TestParseFirewallProfileState_BadJSON(t *testing.T) {
	resp := &psResponse{Data: json.RawMessage("{nope")}
	if _, err := parseFirewallProfileState(resp, "Public"); !IsFirewallProfileError(err, FirewallProfileErrorUnknown) {
		t.Errorf("expected unknown, got %v", err)
	}
}

func TestParseFirewallProfileAliases_Quirks(t *testing.T) {
	// Bare string: ConvertTo-Json single-element quirk.
	st, err := parseFirewallProfileAliases(json.RawMessage(`"Ethernet 2"`))
	if err != nil || len(st) != 1 || st[0] != "Ethernet 2" {
		t.Errorf("bare string aliases = %v, %v", st, err)
	}
	// NotConfigured sentinel filters to empty.
	st, err = parseFirewallProfileAliases(json.RawMessage(`["NotConfigured"]`))
	if err != nil || len(st) != 0 {
		t.Errorf("NotConfigured aliases = %v, %v; want empty", st, err)
	}
	// Null and empty.
	for _, raw := range []string{"null", ""} {
		st, err = parseFirewallProfileAliases(json.RawMessage(raw))
		if err != nil || len(st) != 0 {
			t.Errorf("raw %q aliases = %v, %v; want empty", raw, st, err)
		}
	}
}

// ---------------------------------------------------------------------------
// runFirewallProfileEnvelope: ctx cancel / transport / no envelope / bad JSON
// ---------------------------------------------------------------------------

func TestRunFirewallProfileEnvelope_Timeout(t *testing.T) {
	restore := fpStubSequence([]frResponse{{stdout: "", stderr: "", err: context.Canceled}})
	defer restore()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := fpNewClient(t)
	_, err := c.Read(ctx, "Public")
	if !IsFirewallProfileError(err, FirewallProfileErrorUnknown) {
		t.Errorf("expected unknown (timeout) kind, got %v", err)
	}
	var fe *FirewallProfileError
	if !errors.As(err, &fe) {
		t.Fatalf("expected *FirewallProfileError, got %T", err)
	}
	if !strings.Contains(fe.Message, `"Read"`) || !strings.Contains(fe.Message, "Public") {
		t.Errorf("Message = %q, want operation and profile name", fe.Message)
	}
}

func TestRunFirewallProfileEnvelope_TransportError(t *testing.T) {
	restore := fpStubSequence([]frResponse{{stdout: "", stderr: "boom", err: errors.New("ssh dial failed")}})
	defer restore()

	c := fpNewClient(t)
	_, err := c.Read(context.Background(), "Public")
	if !IsFirewallProfileError(err, FirewallProfileErrorUnknown) {
		t.Errorf("expected unknown kind, got %v", err)
	}
}

func TestRunFirewallProfileEnvelope_NoEnvelope(t *testing.T) {
	restore := fpStubSequence([]frResponse{{stdout: "not json at all", stderr: "", err: nil}})
	defer restore()

	c := fpNewClient(t)
	_, err := c.Read(context.Background(), "Public")
	if !IsFirewallProfileError(err, FirewallProfileErrorUnknown) {
		t.Errorf("expected unknown kind, got %v", err)
	}
}

func TestRunFirewallProfileEnvelope_BadJSON(t *testing.T) {
	restore := fpStubSequence([]frResponse{{stdout: "{not valid json}", stderr: "", err: nil}})
	defer restore()

	c := fpNewClient(t)
	_, err := c.Read(context.Background(), "Public")
	if !IsFirewallProfileError(err, FirewallProfileErrorUnknown) {
		t.Errorf("expected unknown kind, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Remote error kinds, one fixture each
// ---------------------------------------------------------------------------

func TestFirewallProfileRemoteKinds(t *testing.T) {
	cases := []struct {
		remote string
		want   FirewallProfileErrorKind
	}{
		{"invalid_profile", FirewallProfileErrorInvalidProfile},
		{"access_denied", FirewallProfileErrorAccessDenied},
		{"would_lock_out", FirewallProfileErrorWouldLockOut},
		{"firewall_service_unavailable", FirewallProfileErrorServiceUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.remote, func(t *testing.T) {
			restore := fpStubSequence([]frResponse{{stdout: fpErr(t, tc.remote, "boom "+tc.remote), stderr: "", err: nil}})
			defer restore()

			c := fpNewClient(t)
			_, err := c.Read(context.Background(), "Public")
			if !IsFirewallProfileError(err, tc.want) {
				t.Errorf("remote kind %q should map to %q, got %v", tc.remote, tc.want, err)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Classify-FirewallProfile pins: envelope fixtures for InvalidProfile,
// AccessDenied and MpsSvc-stopped records
// ---------------------------------------------------------------------------

func TestClassifyFirewallProfile_ScriptContent(t *testing.T) {
	var gotScript string
	restore := stubRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		gotScript = script
		raw, _ := json.Marshal(testFirewallProfileState())
		return fpOK(t, json.RawMessage(raw)), "", nil
	})
	defer restore()

	c := fpNewClient(t)
	if _, err := c.Read(context.Background(), "Public"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"function Classify-FirewallProfile",
		"MpsSvc",
		"Windows Firewall service",
		"Access is denied",
		"No MSFT_NetFirewallProfile",
		"InvalidProfile",
		"'firewall_service_unavailable'",
		"'access_denied'",
		"'invalid_profile'",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("Classify-FirewallProfile must handle the MpsSvc-stopped/access/invalid records; script missing %q", want)
		}
	}
	// Locale safety: the session culture is pinned like firewall_rule.
	if !strings.Contains(gotScript, "InvariantCulture") {
		t.Error("script must pin InvariantCulture for locale-stable enum decoding")
	}
}

// ---------------------------------------------------------------------------
// SSHProfile
// ---------------------------------------------------------------------------

func TestFirewallProfileSSHProfile_HappyPath(t *testing.T) {
	restore := fpStubSequence([]frResponse{{stdout: fpOK(t, "Public"), stderr: "", err: nil}})
	defer restore()

	c := fpNewClient(t)
	got, err := c.SSHProfile(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "Public" {
		t.Errorf("SSHProfile = %q, want Public", got)
	}
}

func TestFirewallProfileSSHProfile_FailClosed(t *testing.T) {
	// Unresolvable SSH profile surfaces a typed error (the guard fails
	// closed on it); an unparseable payload is unknown, never a guess.
	restore := fpStubSequence([]frResponse{{stdout: fpErr(t, "unknown", "SSH_CONNECTION is not set"), stderr: "", err: nil}})
	defer restore()

	c := fpNewClient(t)
	if _, err := c.SSHProfile(context.Background()); !IsFirewallProfileError(err, FirewallProfileErrorUnknown) {
		t.Errorf("expected unknown, got %v", err)
	}
}

func TestFirewallProfileSSHProfile_RejectsUnknownProfile(t *testing.T) {
	restore := fpStubSequence([]frResponse{{stdout: fpOK(t, "Bogus"), stderr: "", err: nil}})
	defer restore()

	c := fpNewClient(t)
	if _, err := c.SSHProfile(context.Background()); !IsFirewallProfileError(err, FirewallProfileErrorUnknown) {
		t.Errorf("expected unknown for a non-profile answer, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

func TestFirewallProfileRead_HappyPath(t *testing.T) {
	restore := fpStubSequence([]frResponse{{stdout: fpOK(t, testFirewallProfileState()), stderr: "", err: nil}})
	defer restore()

	c := fpNewClient(t)
	st, err := c.Read(context.Background(), "public")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if st.Name != "Public" || !st.Enabled || st.NotifyOnListen {
		t.Errorf("unexpected state: %+v", st)
	}
	if st.AllowLocalFirewallRules != "NotConfigured" {
		t.Errorf("tri-state must survive Read raw, got %q", st.AllowLocalFirewallRules)
	}
}

// ---------------------------------------------------------------------------
// Apply
// ---------------------------------------------------------------------------

func TestFirewallProfileApply_HappyPath(t *testing.T) {
	var gotScript string
	restore := stubRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		gotScript = script
		raw, _ := json.Marshal(testFirewallProfileState())
		return fpOK(t, json.RawMessage(raw)), "", nil
	})
	defer restore()

	c := fpNewClient(t)
	tr := true
	st, err := c.Apply(context.Background(), "Public", FirewallProfileSettings{LogBlocked: &tr})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if st == nil || st.Name != "Public" {
		t.Errorf("unexpected state: %+v", st)
	}
	// Partial management: only the configured attribute is written.
	// ($params entries use two-space indent and PascalCase names; the
	// readback block below uses four-space indent and snake_case keys.)
	if !strings.Contains(gotScript, "  LogBlocked = 'True'") {
		t.Errorf("script must set the configured attribute, got:\n%s", gotScript)
	}
	for _, absent := range []string{"  LogAllowed = ", "  DefaultInboundAction = ", "  Enabled = "} {
		if strings.Contains(gotScript, absent) {
			t.Errorf("script must not emit unconfigured attribute %q, got:\n%s", absent, gotScript)
		}
	}
	if !strings.Contains(gotScript, "Set-NetFirewallProfile") || !strings.Contains(gotScript, "PersistentStore") {
		t.Errorf("script must use Set-NetFirewallProfile -PolicyStore PersistentStore, got:\n%s", gotScript)
	}
}

func TestFirewallProfileApply_ShipsGuard(t *testing.T) {
	var gotScript string
	restore := stubRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		gotScript = script
		raw, _ := json.Marshal(testFirewallProfileState())
		return fpOK(t, json.RawMessage(raw)), "", nil
	})
	defer restore()

	c := fpNewClient(t)
	block := "Block"
	f := false
	// Risky change: Block + disabled inbound rules. The unit seam cannot run
	// the host-side check; it pins that the guard ships with the risky
	// effective values and the would_lock_out refusal path.
	if _, err := c.Apply(context.Background(), "Public", FirewallProfileSettings{
		DefaultInboundAction: &block, AllowInboundRules: &f,
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"$env:SSH_CONNECTION",
		"Get-NetIPAddress",
		"Get-NetConnectionProfile",
		"Get-NetFirewallRule",
		"Get-NetFirewallPortFilter",
		"would_lock_out",
		"windows_firewall_rule",
		"'Block'",
		"'False'",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("guard script missing %q", want)
		}
	}
	// Coverage is judged on the probed endpoint, never the provider port
	// (#649).
	for _, want := range []string{
		"$sshServerPort = 0",
		"[int]::TryParse($sshTokens[3], [ref]$sshServerPort)",
		"Test-FirewallRuleCoversSSH $r $sshServerPort",
		"$sshClientPort $sshAlias $sshdPath $sshdService $false",
		"$sshClientPort $sshAlias $sshdPath $sshdService $true",
		"Test-FirewallRemotePortAdmits",
		// A Block counts when it overlaps the future ephemeral window,
		// not only when it contains the current source port (#649 review).
		"$lo -le 65535 -and $hi -ge 1024",
		"MapToIPv4()",
		"Test-FirewallAddressExcludes",
		"Get-SSHServerPath",
		"Get-FirewallPrefixLength",
		"Get-NetFirewallInterfaceFilter",
	} {
		if !strings.Contains(gotScript, want) {
			t.Errorf("guard script missing %q", want)
		}
	}
}

func TestFirewallProfileApply_NoOpWithoutSettings(t *testing.T) {
	var gotScript string
	restore := stubRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		gotScript = script
		raw, _ := json.Marshal(testFirewallProfileState())
		return fpOK(t, json.RawMessage(raw)), "", nil
	})
	defer restore()

	c := fpNewClient(t)
	if _, err := c.Apply(context.Background(), "Public", FirewallProfileSettings{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Nothing configured: short-circuit to Read, no Set round trip.
	if strings.Contains(gotScript, "Set-NetFirewallProfile") {
		t.Errorf("unconfigured Apply must not write, got:\n%s", gotScript)
	}
}

func TestFirewallProfileApply_WouldLockOut(t *testing.T) {
	restore := fpStubSequence([]frResponse{{stdout: fpErr(t, "would_lock_out", "Refusing to tighten firewall profile Public"), stderr: "", err: nil}})
	defer restore()

	c := fpNewClient(t)
	block := "Block"
	f := false
	_, err := c.Apply(context.Background(), "Public", FirewallProfileSettings{
		DefaultInboundAction: &block, AllowInboundRules: &f,
	})
	if !IsFirewallProfileError(err, FirewallProfileErrorWouldLockOut) {
		t.Errorf("expected would_lock_out, got %v", err)
	}
}

func TestFirewallProfileApply_InvalidNameShortCircuits(t *testing.T) {
	called := false
	restore := stubRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		called = true
		return "", "", nil
	})
	defer restore()

	c := fpNewClient(t)
	if _, err := c.Apply(context.Background(), "Bogus", FirewallProfileSettings{}); !IsFirewallProfileError(err, FirewallProfileErrorInvalidProfile) {
		t.Errorf("expected invalid_profile, got %v", err)
	}
	if called {
		t.Error("invalid profile name must not reach the host")
	}
}

// ---------------------------------------------------------------------------
// Restore
// ---------------------------------------------------------------------------

func TestFirewallProfileRestore_HappyPath(t *testing.T) {
	var gotScript string
	restore := stubRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		gotScript = script
		raw, _ := json.Marshal(testFirewallProfileState())
		return fpOK(t, json.RawMessage(raw)), "", nil
	})
	defer restore()

	c := fpNewClient(t)
	snap := FirewallProfileState{
		Name: "Public", Enabled: true,
		DefaultInboundAction: "Allow", DefaultOutboundAction: "Allow",
		AllowInboundRules: "True", AllowLocalFirewallRules: "NotConfigured",
		AllowLocalIPsecRules: "NotConfigured", AllowUnicastResponseToMulticast: "NotConfigured",
		NotifyOnListen: false, LogFileName: `%systemroot%\system32\LogFiles\Firewall\pfirewall.log`,
		LogMaxSizeKilobytes: 4096,
		LogAllowed:          "False", LogBlocked: "False", LogIgnored: "False",
		DisabledInterfaceAliases: []string{},
	}
	if _, err := c.Restore(context.Background(), snap, false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(gotScript, "Set-NetFirewallProfile") {
		t.Errorf("restore must write via Set-NetFirewallProfile, got:\n%s", gotScript)
	}
}

func TestFirewallProfileRestore_InvalidName(t *testing.T) {
	c := fpNewClient(t)
	if _, err := c.Restore(context.Background(), FirewallProfileState{Name: "Bogus"}, false); !IsFirewallProfileError(err, FirewallProfileErrorInvalidProfile) {
		t.Errorf("expected invalid_profile, got %v", err)
	}
}

// fpRiskySnapshot is a snapshot whose restore the guard must evaluate:
// Block default inbound, inbound rules disabled, local rules disabled.
func fpRiskySnapshot() FirewallProfileState {
	return FirewallProfileState{
		Name: "Public", Enabled: true,
		DefaultInboundAction: "Block", DefaultOutboundAction: "Allow",
		AllowInboundRules: "False", AllowLocalFirewallRules: "False",
		AllowLocalIPsecRules: "NotConfigured", AllowUnicastResponseToMulticast: "NotConfigured",
		NotifyOnListen: false, LogFileName: `%systemroot%\system32\LogFiles\Firewall\pfirewall.log`,
		LogMaxSizeKilobytes: 4096,
		LogAllowed:          "False", LogBlocked: "False", LogIgnored: "False",
		DisabledInterfaceAliases: []string{},
	}
}

// fpAssertGuardShipped pins the shared guard contract on an emitted
// Apply/Restore script: every scoping filter is consulted, the
// would_lock_out refusal precedes the Set call, and no @@ placeholder
// survives rendering.
func fpAssertGuardShipped(t *testing.T, script string) {
	t.Helper()
	for _, want := range []string{
		"Get-NetFirewallAddressFilter",
		"Get-NetFirewallApplicationFilter",
		"Get-NetFirewallServiceFilter",
		"Get-NetFirewallInterfaceTypeFilter",
		"Get-NetFirewallPortFilter",
		"Test-FirewallRuleCoversSSH",
		"Test-FirewallServiceAdmits",
		"Get-SSHServerServiceName",
		"Get-SSHVerifiedListener",
		"Test-FirewallAddressCovers",
		"PersistentStore",
		"$sshClientIP = $sshTokens[0]",
		"$wantAllowLocal",
		"$wantEnabled = ",
		"if ($wantEnabled -eq 'CURRENT')",
		"$profEnabled = ($wantEnabled -eq 'True')",
		"without a competing covering Block rule",
		"would_lock_out",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("guard script missing %q", want)
		}
	}
	if strings.Contains(script, "@@") {
		t.Errorf("no @@ placeholder may survive rendering, got:\n%s", script)
	}
	guardAt := strings.Index(script, "would_lock_out")
	setAt := strings.Index(script, "Set-NetFirewallProfile @params")
	if guardAt < 0 || setAt < 0 || guardAt > setAt {
		t.Errorf("the would_lock_out refusal must precede the Set call (guard=%d set=%d)", guardAt, setAt)
	}
}

// fpAssertGuardAbsent pins the opt-out contract: with
// unsafe_skip_management_check the guard fragment is not shipped at all.
func fpAssertGuardAbsent(t *testing.T, script string) {
	t.Helper()
	for _, absent := range []string{
		"Get-NetFirewallAddressFilter",
		"Test-FirewallRuleCoversSSH",
		"would_lock_out",
		"@@GUARD@@",
		"@@RESULT_ALLOW_LOCAL@@",
		"@@RESULT_ENABLED@@",
	} {
		if strings.Contains(script, absent) {
			t.Errorf("unsafe skip must omit the guard fragment; found %q", absent)
		}
	}
	if !strings.Contains(script, "Set-NetFirewallProfile @params") {
		t.Error("the Set call itself must still ship with the opt-out")
	}
}

func TestFirewallProfileApply_GuardFragmentShipped(t *testing.T) {
	var gotScript string
	restore := stubRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		gotScript = script
		raw, _ := json.Marshal(testFirewallProfileState())
		return fpOK(t, json.RawMessage(raw)), "", nil
	})
	defer restore()

	c := fpNewClient(t)
	block := "Block"
	f := false
	tr := true
	if _, err := c.Apply(context.Background(), "Public", FirewallProfileSettings{
		DefaultInboundAction: &block, AllowInboundRules: &f, AllowLocalFirewallRules: &f, Enabled: &tr,
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	fpAssertGuardShipped(t, gotScript)
	// The effective allow_local=false and resulting enabled=true values
	// reach the guard, and a NotConfigured default inbound on a
	// resulting-enabled profile counts risky.
	if !strings.Contains(gotScript, "$wantAllowLocal = 'False'") {
		t.Errorf("guard must receive the effective allow_local value, got:\n%s", gotScript)
	}
	if !strings.Contains(gotScript, "$wantEnabled = 'True'") {
		t.Errorf("guard must receive the resulting enabled value, got:\n%s", gotScript)
	}
	if !strings.Contains(gotScript, "$wantInbound -eq 'NotConfigured'") {
		t.Errorf("guard must treat NotConfigured inbound as risky on an enabled profile, got:\n%s", gotScript)
	}
}

func TestFirewallProfileRestore_GuardFragmentShipped(t *testing.T) {
	var gotScript string
	restore := stubRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		gotScript = script
		raw, _ := json.Marshal(testFirewallProfileState())
		return fpOK(t, json.RawMessage(raw)), "", nil
	})
	defer restore()

	c := fpNewClient(t)
	if _, err := c.Restore(context.Background(), fpRiskySnapshot(), false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	fpAssertGuardShipped(t, gotScript)
	// Restore feeds the snapshot tri-states into the guard verbatim.
	if !strings.Contains(gotScript, "$wantAllowLocal = 'False'") {
		t.Errorf("restore guard must receive the snapshot allow_local value, got:\n%s", gotScript)
	}
	if !strings.Contains(gotScript, "$wantInbound = 'Block'") {
		t.Errorf("restore guard must receive the snapshot inbound action, got:\n%s", gotScript)
	}
	// fpRiskySnapshot carries Enabled=true: the restore guard receives the
	// snapshot's resulting enabled value, not the live profile's.
	if !strings.Contains(gotScript, "$wantEnabled = 'True'") {
		t.Errorf("restore guard must receive the snapshot enabled value, got:\n%s", gotScript)
	}
}

func TestFirewallProfileApply_UnsafeSkipOmitsGuard(t *testing.T) {
	var gotScript string
	restore := stubRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		gotScript = script
		raw, _ := json.Marshal(testFirewallProfileState())
		return fpOK(t, json.RawMessage(raw)), "", nil
	})
	defer restore()

	c := fpNewClient(t)
	block := "Block"
	f := false
	if _, err := c.Apply(context.Background(), "Public", FirewallProfileSettings{
		DefaultInboundAction: &block, AllowInboundRules: &f,
		UnsafeSkipManagementCheck: true,
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	fpAssertGuardAbsent(t, gotScript)
}

func TestFirewallProfileRestore_UnsafeSkipOmitsGuard(t *testing.T) {
	var gotScript string
	restore := stubRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		gotScript = script
		raw, _ := json.Marshal(testFirewallProfileState())
		return fpOK(t, json.RawMessage(raw)), "", nil
	})
	defer restore()

	c := fpNewClient(t)
	if _, err := c.Restore(context.Background(), fpRiskySnapshot(), true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	fpAssertGuardAbsent(t, gotScript)
}

func TestFirewallProfileRestore_WouldLockOut(t *testing.T) {
	restore := fpStubSequence([]frResponse{{stdout: fpErr(t, "would_lock_out", "Refusing to tighten firewall profile Public"), stderr: "", err: nil}})
	defer restore()

	c := fpNewClient(t)
	_, err := c.Restore(context.Background(), fpRiskySnapshot(), false)
	if !IsFirewallProfileError(err, FirewallProfileErrorWouldLockOut) {
		t.Errorf("expected would_lock_out from a refused restore, got %v", err)
	}
}
