// Package winclient — unit tests for SSHServerClient.
//
// These tests stub the package-level seam runSSHServerPowerShell to inject
// scripted stdout/stderr/err triples and capture the emitted scripts. They
// cover:
//
//	Validation            — port range, service_startup/service_state enums
//	Happy paths            — Create/Read/Update/Delete parse the envelope
//	Read absent            — found=false returns (nil, nil) for RemoveResource
//	Kind mapping           — Emit-Err kinds to typed SSHServerError kinds
//	Transport/timeout      — SSH errors, cancelled ctx, no envelope, bad JSON
//	Malformed data         — ok=true with a non-object data payload
//	Envelope-wins          — valid envelope on stdout wins over transport err
//	Script building        — $null for unset, literals for set, psQuote for keys
//	Canonical/hash         — exact canonical string, sha256 pin, change signal
//	Header invariants      — classifier present, no `exit` in scripts
package winclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func newSSHServerTestClient(t *testing.T) *Client {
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

// stubSSHServerRun replaces runSSHServerPowerShell for the duration of a
// test and returns a restore function (typically deferred).
func stubSSHServerRun(fn func(ctx context.Context, c *Client, script string) (string, string, error)) func() {
	prev := runSSHServerPowerShell
	runSSHServerPowerShell = fn
	return func() { runSSHServerPowerShell = prev }
}

func sshServerOK(t *testing.T, data any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		t.Fatalf("marshal ok: %v", err)
	}
	return string(b) + "\n"
}

func sshServerErr(t *testing.T, kind, msg string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"ok":      false,
		"kind":    kind,
		"message": msg,
		"context": map[string]string{},
	})
	if err != nil {
		t.Fatalf("marshal err: %v", err)
	}
	return string(b) + "\n"
}

// sshServerPayload builds a full read/apply data payload with overrides.
func sshServerPayload(overrides map[string]any) map[string]any {
	base := map[string]any{
		"found":                   true,
		"port":                    2222,
		"password_authentication": true,
		"pubkey_authentication":   true,
		"permit_empty_passwords":  false,
		"strict_modes":            true,
		"service_startup":         "Automatic",
		"service_state":           "running",
		"firewall_enabled":        true,
		"authorized_keys":         map[string]string{"alice": "ssh-ed25519 AAAA alice"},
		"host_key_fingerprints":   []string{"SHA256:abc123 (ED25519)"},
		"restarted":               false,
	}
	for k, v := range overrides {
		base[k] = v
	}
	return base
}

func sshServerClient(t *testing.T) *SSHServerClientImpl {
	t.Helper()
	return NewSSHServerClient(newSSHServerTestClient(t))
}

var sshServerExitRe = regexp.MustCompile(`(?m)^\s*exit(\s|;|$)`)

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

func TestSSHServerError_ErrorAndUnwrap(t *testing.T) {
	cause := errors.New("underlying-cause")
	e := NewSSHServerError(SSHServerErrorInvalidConfig, "bad config", cause,
		map[string]string{"host": "win01"})
	if !errors.Is(e, cause) {
		t.Error("Unwrap mismatch")
	}
	msg := e.Error()
	if !strings.Contains(msg, "invalid_config") || !strings.Contains(msg, "bad config") ||
		!strings.Contains(msg, "underlying-cause") {
		t.Errorf("Error() unexpected: %q", msg)
	}
	e2 := NewSSHServerError(SSHServerErrorUnknown, "boom", nil, nil)
	if strings.Contains(e2.Error(), "<nil>") {
		t.Errorf("no-cause Error leaks <nil>: %q", e2.Error())
	}
}

func TestSSHServerError_IsAndHelper(t *testing.T) {
	e := NewSSHServerError(SSHServerErrorNotFound, "x", nil, nil)
	if !errors.Is(e, ErrSSHServerNotFound) {
		t.Error("errors.Is(ErrSSHServerNotFound) should match by kind")
	}
	if errors.Is(e, ErrSSHServerPermission) {
		t.Error("errors.Is across kinds must not match")
	}
	if !IsSSHServerError(e, SSHServerErrorNotFound) {
		t.Error("IsSSHServerError should match")
	}
	if IsSSHServerError(errors.New("plain"), SSHServerErrorNotFound) {
		t.Error("IsSSHServerError on plain error must be false")
	}
	if e.Is(errors.New("plain")) {
		t.Error("Is against non-SSHServerError should be false")
	}
}

func TestMapSSHServerErrorKind(t *testing.T) {
	cases := map[string]SSHServerErrorKind{
		"invalid_config":    SSHServerErrorInvalidConfig,
		"permission_denied": SSHServerErrorPermission,
		"not_found":         SSHServerErrorNotFound,
		"":                  SSHServerErrorUnknown,
		"weird_kind":        SSHServerErrorUnknown,
		"unknown":           SSHServerErrorUnknown,
	}
	for in, want := range cases {
		if got := mapSSHServerErrorKind(in); got != want {
			t.Errorf("mapSSHServerErrorKind(%q) = %q, want %q", in, got, want)
		}
	}
}

// ---------------------------------------------------------------------------
// validateSSHServerInput
// ---------------------------------------------------------------------------

func TestValidateSSHServerInput(t *testing.T) {
	badPort := int64(0)
	negPort := int64(-1)
	bigPort := int64(70000)
	for _, tc := range []struct {
		name  string
		input SSHServerInput
		want  SSHServerErrorKind
	}{
		{"zero port", SSHServerInput{Port: &badPort}, SSHServerErrorInvalidConfig},
		{"negative port", SSHServerInput{Port: &negPort}, SSHServerErrorInvalidConfig},
		{"port above 65535", SSHServerInput{Port: &bigPort}, SSHServerErrorInvalidConfig},
		{"bad startup", SSHServerInput{ServiceStartup: "Auto"}, SSHServerErrorInvalidConfig},
		{"bad state", SSHServerInput{ServiceState: "Running"}, SSHServerErrorInvalidConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateSSHServerInput(tc.input)
			if !IsSSHServerError(err, tc.want) {
				t.Errorf("expected %q, got %v", tc.want, err)
			}
		})
	}

	goodPort := int64(2222)
	if err := validateSSHServerInput(SSHServerInput{
		Port:           &goodPort,
		ServiceStartup: SSHServerStartupManual,
		ServiceState:   SSHServerStateStopped,
	}); err != nil {
		t.Errorf("valid input rejected: %v", err)
	}
	if err := validateSSHServerInput(SSHServerInput{}); err != nil {
		t.Errorf("empty input (all untouched) rejected: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Canonical string + config hash
// ---------------------------------------------------------------------------

func TestSSHServerCanonical_Exact(t *testing.T) {
	got := sshServerCanonical(22, true, true, false, true)
	want := "Port=22;PasswordAuthentication=yes;PubkeyAuthentication=yes;PermitEmptyPasswords=no;StrictModes=yes"
	if got != want {
		t.Errorf("canonical = %q, want %q", got, want)
	}
}

func TestSSHServerConfigHash_PinAndChangeSignal(t *testing.T) {
	sum := sha256.Sum256([]byte("Port=22;PasswordAuthentication=yes;PubkeyAuthentication=yes;PermitEmptyPasswords=no;StrictModes=yes"))
	want := hex.EncodeToString(sum[:])
	if got := sshServerConfigHash(22, true, true, false, true); got != want {
		t.Errorf("hash = %q, want pinned sha256 %q", got, want)
	}
	a := sshServerConfigHash(22, true, true, false, true)
	if b := sshServerConfigHash(22, true, true, false, true); a != b {
		t.Error("hash must be deterministic")
	}
	if b := sshServerConfigHash(2222, true, true, false, true); a == b {
		t.Error("hash must change when the port changes (drift/restart gating)")
	}
	if b := sshServerConfigHash(22, false, true, false, true); a == b {
		t.Error("hash must change when password_authentication changes")
	}
	if len(a) != 64 {
		t.Errorf("hash must be 64 hex chars, got %q", a)
	}
}

func TestParseSSHServerYesNo(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"yes", true}, {"YES", true}, {"Yes", true},
		{"true", true}, {"1", true},
		{"yes # comment", true},
		{"no", false}, {"NO", false}, {"false", false}, {"0", false},
		{"", false}, {"maybe", false},
	} {
		if got := parseSSHServerYesNo(tc.in); got != tc.want {
			t.Errorf("parseSSHServerYesNo(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

// ---------------------------------------------------------------------------
// stateFromData
// ---------------------------------------------------------------------------

func TestStateFromData_NilMaps(t *testing.T) {
	st := stateFromData(&sshServerData{Port: 22})
	if st.AuthorizedKeys == nil {
		t.Error("AuthorizedKeys must be non-nil (empty map)")
	}
	if st.HostKeyFingerprints == nil {
		t.Error("HostKeyFingerprints must be non-nil (empty slice)")
	}
	if st.ID != SSHServerSingletonID {
		t.Errorf("ID = %q, want %q", st.ID, SSHServerSingletonID)
	}
	if st.ConfigHash == "" {
		t.Error("ConfigHash must be recomputed in Go")
	}
	want := sshServerConfigHash(22, false, false, false, false)
	if st.ConfigHash != want {
		t.Errorf("ConfigHash = %q, want %q", st.ConfigHash, want)
	}
}

// ---------------------------------------------------------------------------
// Envelope pipeline: timeout / transport / no envelope / bad JSON
// ---------------------------------------------------------------------------

func TestSSHServerRunScript_Timeout(t *testing.T) {
	restore := stubSSHServerRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", context.Canceled
	})
	defer restore()
	s := sshServerClient(t)
	_, err := s.Read(context.Background())
	if !IsSSHServerError(err, SSHServerErrorUnknown) {
		t.Errorf("cancelled transport must surface unknown, got %v", err)
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Errorf("timeout message expected, got %v", err)
	}
}

func TestSSHServerRunScript_TransportError(t *testing.T) {
	restore := stubSSHServerRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "junk-out", "junk-err", errors.New("ssh: tcp reset")
	})
	defer restore()
	s := sshServerClient(t)
	_, err := s.Read(context.Background())
	if !IsSSHServerError(err, SSHServerErrorUnknown) {
		t.Errorf("transport error must surface unknown, got %v", err)
	}
	var rerr *SSHServerError
	if !errors.As(err, &rerr) {
		t.Fatal("expected *SSHServerError")
	}
	if rerr.Context["host"] != "win01" {
		t.Errorf("context[host] = %q", rerr.Context["host"])
	}
}

func TestSSHServerRunScript_NoEnvelope(t *testing.T) {
	restore := stubSSHServerRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "WARNING: nothing here\nfoo\n", "", nil
	})
	defer restore()
	s := sshServerClient(t)
	_, err := s.Read(context.Background())
	if !IsSSHServerError(err, SSHServerErrorUnknown) {
		t.Errorf("missing envelope must surface unknown, got %v", err)
	}
}

func TestSSHServerRunScript_BadJSON(t *testing.T) {
	restore := stubSSHServerRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "{not-json\n", "", nil
	})
	defer restore()
	s := sshServerClient(t)
	_, err := s.Read(context.Background())
	if !IsSSHServerError(err, SSHServerErrorUnknown) {
		t.Errorf("malformed envelope must surface unknown, got %v", err)
	}
}

func TestSSHServerEnvelope_WinsOverTransportError(t *testing.T) {
	restore := stubSSHServerRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return sshServerOK(t, sshServerPayload(nil)), "", errors.New("ssh: channel closed after output")
	})
	defer restore()
	s := sshServerClient(t)
	st, err := s.Read(context.Background())
	if err != nil {
		t.Fatalf("valid envelope must win over the transport error, got %v", err)
	}
	if st.Port != 2222 {
		t.Errorf("port = %d, want 2222", st.Port)
	}
}

func TestSSHServerRunScript_ClassifiedErrors(t *testing.T) {
	for _, tc := range []struct {
		kind string
		want SSHServerErrorKind
		sent error
	}{
		{"invalid_config", SSHServerErrorInvalidConfig, ErrSSHServerInvalidConfig},
		{"permission_denied", SSHServerErrorPermission, ErrSSHServerPermission},
		{"not_found", SSHServerErrorNotFound, ErrSSHServerNotFound},
		{"weird_kind", SSHServerErrorUnknown, ErrSSHServerUnknown},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			restore := stubSSHServerRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
				return sshServerErr(t, tc.kind, "remote says no"), "", nil
			})
			defer restore()
			s := sshServerClient(t)
			_, err := s.Read(context.Background())
			if !IsSSHServerError(err, tc.want) {
				t.Errorf("kind %q: got %v, want %q", tc.kind, err, tc.want)
			}
			if !errors.Is(err, tc.sent) {
				t.Errorf("kind %q: errors.Is sentinel mismatch: %v", tc.kind, err)
			}
		})
	}
}

func TestSSHServerCreate_MalformedDataPayload(t *testing.T) {
	restore := stubSSHServerRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return `{"ok":true,"data":"not-an-object"}` + "\n", "", nil
	})
	defer restore()
	s := sshServerClient(t)
	_, err := s.Create(context.Background(), SSHServerInput{})
	if !IsSSHServerError(err, SSHServerErrorUnknown) {
		t.Errorf("malformed data payload must surface unknown, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// CRUD happy paths
// ---------------------------------------------------------------------------

func TestSSHServerCreate_HappyPath(t *testing.T) {
	var gotScript string
	restore := stubSSHServerRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		gotScript = script
		return sshServerOK(t, sshServerPayload(nil)), "", nil
	})
	defer restore()
	s := sshServerClient(t)
	port := int64(2222)
	pw := true
	st, err := s.Create(context.Background(), SSHServerInput{Port: &port, PasswordAuthentication: &pw})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if st.ID != SSHServerSingletonID {
		t.Errorf("ID = %q, want singleton %q", st.ID, SSHServerSingletonID)
	}
	if st.Port != 2222 || !st.PasswordAuthentication || !st.PubkeyAuthentication {
		t.Errorf("unexpected state: %+v", st)
	}
	if st.ServiceStartup != "Automatic" || st.ServiceState != "running" {
		t.Errorf("unexpected service fields: %+v", st)
	}
	if st.AuthorizedKeys["alice"] != "ssh-ed25519 AAAA alice" {
		t.Errorf("authorized_keys not mapped: %+v", st.AuthorizedKeys)
	}
	if len(st.HostKeyFingerprints) != 1 {
		t.Errorf("fingerprints not mapped: %+v", st.HostKeyFingerprints)
	}
	if st.ConfigHash == "" {
		t.Error("ConfigHash must be set")
	}
	if !strings.Contains(gotScript, "sshd_config") {
		t.Error("create script must touch sshd_config")
	}
}

func TestSSHServerCreate_ValidationShortCircuits(t *testing.T) {
	calls := 0
	restore := stubSSHServerRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		calls++
		return sshServerOK(t, sshServerPayload(nil)), "", nil
	})
	defer restore()
	s := sshServerClient(t)
	bad := int64(70000)
	if _, err := s.Create(context.Background(), SSHServerInput{Port: &bad}); !IsSSHServerError(err, SSHServerErrorInvalidConfig) {
		t.Errorf("expected invalid_config, got %v", err)
	}
	if calls != 0 {
		t.Errorf("validation must short-circuit before SSH, got %d calls", calls)
	}
}

func TestSSHServerRead_HappyPath(t *testing.T) {
	restore := stubSSHServerRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return sshServerOK(t, sshServerPayload(nil)), "", nil
	})
	defer restore()
	s := sshServerClient(t)
	st, err := s.Read(context.Background())
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if st == nil {
		t.Fatal("expected non-nil state")
	}
	if st.Port != 2222 || st.PermitEmptyPasswords || !st.StrictModes {
		t.Errorf("unexpected state: %+v", st)
	}
}

func TestSSHServerRead_NotFound(t *testing.T) {
	restore := stubSSHServerRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return sshServerOK(t, map[string]any{"found": false}), "", nil
	})
	defer restore()
	s := sshServerClient(t)
	st, err := s.Read(context.Background())
	if err != nil {
		t.Fatalf("absent sshd must not error, got %v", err)
	}
	if st != nil {
		t.Errorf("absent sshd must return (nil, nil), got %+v", st)
	}
}

func TestSSHServerRead_RemoteError(t *testing.T) {
	restore := stubSSHServerRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return sshServerErr(t, "permission_denied", "Access is denied"), "", nil
	})
	defer restore()
	s := sshServerClient(t)
	_, err := s.Read(context.Background())
	if !IsSSHServerError(err, SSHServerErrorPermission) {
		t.Errorf("expected permission_denied, got %v", err)
	}
}

func TestSSHServerUpdate_HappyPath(t *testing.T) {
	var gotScript string
	restore := stubSSHServerRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		gotScript = script
		return sshServerOK(t, sshServerPayload(map[string]any{
			"port":         2200,
			"strict_modes": false,
		})), "", nil
	})
	defer restore()
	s := sshServerClient(t)
	port := int64(2200)
	strict := false
	st, err := s.Update(context.Background(), SSHServerInput{Port: &port, StrictModes: &strict})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if st.Port != 2200 || st.StrictModes {
		t.Errorf("unexpected state: %+v", st)
	}
	if !strings.Contains(gotScript, "2200") {
		t.Error("update script must carry the desired port")
	}
}

func TestSSHServerUpdate_ValidationShortCircuits(t *testing.T) {
	s := sshServerClient(t)
	if _, err := s.Update(context.Background(), SSHServerInput{ServiceState: "bogus"}); !IsSSHServerError(err, SSHServerErrorInvalidConfig) {
		t.Errorf("expected invalid_config, got %v", err)
	}
}

func TestSSHServerDelete_HappyPath(t *testing.T) {
	var gotScript string
	restore := stubSSHServerRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		gotScript = script
		return sshServerOK(t, map[string]any{"deleted": true}), "", nil
	})
	defer restore()
	s := sshServerClient(t)
	if err := s.Delete(context.Background()); err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !strings.Contains(gotScript, "sshd_config") {
		t.Error("delete script must touch sshd_config")
	}
	if sshServerExitRe.MatchString(gotScript) {
		t.Error("delete script must not contain a bare `exit` (shared persistent session)")
	}
}

func TestSSHServerDelete_RemoteError(t *testing.T) {
	restore := stubSSHServerRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return sshServerErr(t, "not_found", "sshd service is not installed"), "", nil
	})
	defer restore()
	s := sshServerClient(t)
	err := s.Delete(context.Background())
	if !IsSSHServerError(err, SSHServerErrorNotFound) {
		t.Errorf("expected not_found, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// buildApplyScript
// ---------------------------------------------------------------------------

func TestBuildApplyScript_NilBecomesNull(t *testing.T) {
	script := buildApplyScript(SSHServerInput{})
	if strings.Contains(script, "@@") {
		t.Error("unreplaced placeholder left in the apply script")
	}
	for _, frag := range []string{"$DesiredPort = $null", "$DesiredKeys = $null", "$DesiredFW = $null"} {
		if !strings.Contains(script, frag) {
			t.Errorf("unset input must render %q", frag)
		}
	}
}

func TestBuildApplyScript_SetValues(t *testing.T) {
	port := int64(2222)
	pw := true
	fw := true
	script := buildApplyScript(SSHServerInput{
		Port:                   &port,
		PasswordAuthentication: &pw,
		FirewallEnabled:        &fw,
		ServiceStartup:         SSHServerStartupManual,
		ServiceState:           SSHServerStateStopped,
		AuthorizedKeys:         map[string]string{"alice": "ssh-ed25519 AAAA"},
	})
	for _, frag := range []string{
		"$DesiredPort = 2222",
		"$DesiredPW = 'yes'",
		"$DesiredFW = $true",
		"'Manual'",
		"'stopped'",
		"'alice'",
	} {
		if !strings.Contains(script, frag) {
			t.Errorf("apply script must contain %q", frag)
		}
	}
	if sshServerExitRe.MatchString(script) {
		t.Error("apply script must not contain a bare `exit` (shared persistent session)")
	}
}

func TestBuildApplyScript_EmptyKeysMapIsApplied(t *testing.T) {
	// A non-nil but empty map is applied (clears keys); nil leaves them.
	script := buildApplyScript(SSHServerInput{AuthorizedKeys: map[string]string{}})
	if !strings.Contains(script, "$DesiredKeys = @{}") {
		t.Errorf("empty keys map must render @{}, got:\n%s", script)
	}
}

func TestBuildApplyScript_QuotesUserInput(t *testing.T) {
	script := buildApplyScript(SSHServerInput{
		AuthorizedKeys: map[string]string{"o'brien": "ssh-ed25519 AAAA'; evil"},
	})
	if !strings.Contains(script, "'o''brien'") {
		t.Errorf("username quote must be doubled, got:\n%s", script)
	}
	if strings.Contains(script, "'o'brien'") {
		t.Errorf("unescaped quote leaks an injection vector:\n%s", script)
	}
}

// ---------------------------------------------------------------------------
// Header invariants
// ---------------------------------------------------------------------------

func TestSSHServerHeader_Conventions(t *testing.T) {
	for _, want := range []string{
		"function Classify-SSHServer",
		"$ErrorActionPreference",
		"sshd -t",
	} {
		if !strings.Contains(psSSHServerHeader, want) {
			t.Errorf("header must contain %q", want)
		}
	}
	// administrators_authorized_keys lives in the script bodies, not the
	// shared header; assert it on the composed scripts instead.
	for _, script := range []string{psSSHServerReadBody, psSSHServerApplyBody, psSSHServerDeleteBody} {
		if !strings.Contains(psSSHServerHeader+script, "administrators_authorized_keys") {
			t.Error("composed script must reference administrators_authorized_keys")
		}
	}
	for _, body := range []string{psSSHServerReadBody, psSSHServerApplyBody, psSSHServerDeleteBody} {
		if sshServerExitRe.MatchString(psSSHServerHeader + body) {
			t.Error("scripts must not contain a bare `exit` (kills the shared session, ADR-0010)")
		}
	}
}

func TestSSHServerReadScript_NoMutationVerbs(t *testing.T) {
	script := psSSHServerHeader + psSSHServerReadBody
	for _, verb := range []string{"Set-Content", "Move-Item", "Restart-Service", "New-NetFirewallRule", "Remove-Item"} {
		if strings.Contains(script, verb) {
			t.Errorf("read script must not mutate, found %q", verb)
		}
	}
}

func TestSSHServerScripts_CaptureRead(t *testing.T) {
	var scripts []string
	restore := stubSSHServerRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		scripts = append(scripts, script)
		return sshServerOK(t, sshServerPayload(nil)), "", nil
	})
	defer restore()
	s := sshServerClient(t)
	if _, err := s.Read(context.Background()); err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if len(scripts) != 1 {
		t.Fatalf("read must issue exactly one script, got %d", len(scripts))
	}
	if !strings.Contains(scripts[0], "Emit-OK") {
		t.Error("read script must emit through the JSON envelope helpers")
	}
}

func TestSSHServerError_MessageCarriesOp(t *testing.T) {
	restore := stubSSHServerRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return "", "", fmt.Errorf("dial tcp: connection refused")
	})
	defer restore()
	s := sshServerClient(t)
	_, err := s.Create(context.Background(), SSHServerInput{})
	if err == nil || !strings.Contains(err.Error(), "ssh_server create") {
		t.Errorf("create error must carry the op prefix, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Username validation (LOW 3 — path traversal guard)
// ---------------------------------------------------------------------------

func TestValidateSSHServerUsername(t *testing.T) {
	for _, tc := range []struct {
		name    string
		user    string
		wantErr bool
	}{
		{"plain", "alice", false},
		{"domain qualified", `CONTOSO\alice`, false},
		{"empty", "", true},
		{"whitespace", "   ", true},
		{"leading space", " alice", true},
		{"trailing dot", "alice.", true},
		{"dot", ".", true},
		{"dotdot", "..", true},
		{"double backslash", `A\B\C`, true},
		{"empty part", `CONTOSO\`, true},
		{"slash", "a/b", true},
		{"colon", "a:b", true},
		{"pipe", "a|b", true},
		{"control char", "a\x01b", true},
		{"too long", strings.Repeat("a", 21), true},
		{"max length", strings.Repeat("a", 20), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateSSHServerUsername(tc.user)
			if (err != nil) != tc.wantErr {
				t.Errorf("validateSSHServerUsername(%q) err=%v, wantErr=%v", tc.user, err, tc.wantErr)
			}
			if err != nil && !IsSSHServerError(err, SSHServerErrorInvalidConfig) {
				t.Errorf("username rejection must be invalid_config, got %v", err)
			}
		})
	}
}

func TestValidateSSHServerInput_RejectsBadUsername(t *testing.T) {
	if err := validateSSHServerInput(SSHServerInput{
		AuthorizedKeys: map[string]string{"a/b": "ssh-ed25519 AAAA"},
	}); !IsSSHServerError(err, SSHServerErrorInvalidConfig) {
		t.Errorf("slash username must fail invalid_config, got %v", err)
	}
	if err := validateSSHServerInput(SSHServerInput{
		AuthorizedKeys: map[string]string{`CONTOSO\alice`: "ssh-ed25519 AAAA"},
	}); err != nil {
		t.Errorf("domain-qualified username must pass, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// HIGH 2 — per-user authorized_keys markers: unmanaged keys stay untouched
// ---------------------------------------------------------------------------

func TestSSHServerHeader_PerUserMarkers(t *testing.T) {
	header := psSSHServerHeader
	// Read must only import per-user content inside managed BEGIN/END blocks.
	if !strings.Contains(header+psSSHServerReadBody, "BEGIN terraform windows_ssh_server user:") {
		t.Error("read script must parse managed BEGIN/END blocks")
	}
	if !strings.Contains(header+psSSHServerReadBody, "unmanaged") &&
		!strings.Contains(header+psSSHServerReadBody, "sawMarker") {
		t.Error("read script must skip per-user files without a managed marker")
	}
	// Apply must preserve unmanaged lines and strip only the managed block.
	apply := header + psSSHServerApplyBody
	for _, frag := range []string{
		"$unmanaged",
		"# BEGIN terraform windows_ssh_server user:",
		"# END terraform windows_ssh_server user:",
	} {
		if !strings.Contains(apply, frag) {
			t.Errorf("apply script must contain %q (preserve unmanaged, mark managed)", frag)
		}
	}
}

// ---------------------------------------------------------------------------
// LOW 1 — firewall presence checks the rule's LocalPort, LOW 4 — enum compare
// ---------------------------------------------------------------------------

func TestSSHServerHeader_FirewallChecksPort(t *testing.T) {
	header := psSSHServerHeader
	if !strings.Contains(header, "Get-NetFirewallPortFilter") {
		t.Error("Get-FirewallPresent must resolve ports via Get-NetFirewallPortFilter")
	}
	if !strings.Contains(header, "[string]$lp") || !strings.Contains(header, "[string]$Port") {
		t.Error("Get-FirewallPresent must compare each LocalPort against the effective port")
	}
}

func TestSSHServerHeader_RestartGateStringCompare(t *testing.T) {
	header := psSSHServerHeader
	if !strings.Contains(header+psSSHServerApplyBody, ".Status.ToString()") {
		t.Error("restart gate must compare Status.ToString() to 'Running' (enum-to-string)")
	}
	if strings.Contains(header+psSSHServerApplyBody, "$now -eq 'Running'") {
		t.Error("restart gate must not compare the raw Status enum to a string")
	}
}
