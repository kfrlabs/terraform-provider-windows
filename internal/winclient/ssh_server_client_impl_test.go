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
	"reflect"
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

// sshServerCanonicalV2Want is the pinned canonical_hash_v2 string for the
// legacy defaults state (22/yes/yes/no/yes, gap-4 scalars at sshd
// defaults, every list absent). Field separator \x1f.
const sshServerCanonicalV2Want = "Port=22\x1fPasswordAuthentication=yes\x1fPubkeyAuthentication=yes\x1fPermitEmptyPasswords=no\x1fStrictModes=yes\x1fListenAddress=<absent>\x1fAddressFamily=any\x1fProtocol=2\x1fKexAlgorithms=<absent>\x1fCiphers=<absent>\x1fMACs=<absent>\x1fHostKeyAlgorithms=<absent>\x1fHostKey=<absent>\x1fAuthenticationMethods=<absent>\x1fLogLevel=INFO\x1fSyslogFacility=AUTH\x1fMaxAuthTries=6\x1fMaxSessions=10\x1fMaxStartups=10:30:100\x1fLoginGraceTime=120\x1fClientAliveInterval=0\x1fClientAliveCountMax=3\x1fSubsystem=<absent>\x1fExtraConfigLines=<absent>\x1fManagedMatchBlocks=<absent>"

func TestSSHServerCanonical_Exact(t *testing.T) {
	got := sshServerCanonical(22, true, true, false, true)
	want := sshServerCanonicalV2Want
	if got != want {
		t.Errorf("canonical = %q, want %q", got, want)
	}
}

func TestSSHServerConfigHash_PinAndChangeSignal(t *testing.T) {
	sum := sha256.Sum256([]byte(sshServerCanonicalV2Want))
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
	want := sshServerStateConfigHash(st, nil)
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
	if _, err := s.Delete(context.Background(), false); err != nil {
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
	_, err := s.Delete(context.Background(), false)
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

// TestSSHServerClassify_SetownerDeniedIsPermissionDenied pins the
// classifier half of the owner-repair Low: a denied icacls /setowner
// failure must classify permission_denied, not unknown. The throw
// embeds the captured icacls output verbatim (single-lined), and real
// icacls denials say "Access is denied" — matched by the existing
// permission_denied row ('Access is denied|...|icacls.*denied|...',
// first row, so it wins). No classifier pattern was broadened (a bare
// `setowner` alternative would misclassify non-permission failures
// such as a missing file); embedding the output is the smallest change
// that makes a denied setowner classify correctly, while a non-denied
// failure stays unknown but now carries its root cause in the message.
// The header regex is extracted and compiled with (?i), mirroring
// PowerShell -match case-insensitivity (no PS runner in unit tests).
func TestSSHServerClassify_SetownerDeniedIsPermissionDenied(t *testing.T) {
	var pat string
	for _, ln := range strings.Split(psSSHServerHeader, "\n") {
		if !strings.Contains(ln, "'permission_denied'") {
			continue
		}
		start := strings.Index(ln, "'")
		end := strings.Index(ln, "', 'permission_denied'")
		if start < 0 || end < 0 || end <= start {
			t.Fatalf("cannot extract permission_denied pattern from classifier row: %q", ln)
		}
		pat = ln[start+1 : end]
		break
	}
	if pat == "" {
		t.Fatal("permission_denied classifier row not found in psSSHServerHeader")
	}
	re := regexp.MustCompile("(?i)" + pat)
	denied := "icacls /setowner SYSTEM failed for administrators_authorized_keys (exit 5): Access is denied."
	if !re.MatchString(denied) {
		t.Errorf("denied setowner message must match the permission_denied classifier pattern %q (PowerShell -match, case-insensitive): %q", pat, denied)
	}
	// Negative controls: the bare prefix (the old discard-stderr shape,
	// exit code only) must NOT classify — pinning that the embedded
	// output is what carries the classification; and a non-denied
	// icacls failure must stay unclassified (root cause visible in the
	// message, not forced into permission_denied).
	bare := "icacls /setowner SYSTEM failed for administrators_authorized_keys (exit 5)"
	if re.MatchString(bare) {
		t.Errorf("bare exit-code-only setowner message must not match permission_denied (capture+embed is required): %q", bare)
	}
	other := "icacls /setowner SYSTEM failed for administrators_authorized_keys (exit 2): The system cannot find the file specified."
	if re.MatchString(other) {
		t.Errorf("non-denied setowner failure must not be forced into permission_denied: %q", other)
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
// F17 — non-ASCII/control authorized_keys content must be rejected
// pre-transport (ascii Set-Content would mangle it to '?')
// ---------------------------------------------------------------------------

func TestValidateSSHServerInput_RejectsNonASCIIContent(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"accented comment", "ssh-ed25519 AAAA café-secret-token"},
		{"emoji comment", "ssh-ed25519 AAAA key-🔑"},
		{"DEL char", "ssh-ed25519 AAAA\x7f"},
		{"control char", "ssh-ed25519 AAAA\x01"},
		{"vertical tab", "ssh-ed25519 AAAA\x0b"},
		{"non-breaking space", "ssh-ed25519 AAAA\u00a0x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateSSHServerInput(SSHServerInput{
				AuthorizedKeys: map[string]string{"alice": tc.content},
			})
			if !IsSSHServerError(err, SSHServerErrorInvalidConfig) {
				t.Fatalf("content %q must fail invalid_config, got %v", tc.content, err)
			}
			if !strings.Contains(err.Error(), "alice") {
				t.Errorf("error must name the username, got %q", err.Error())
			}
			if strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), tc.content) {
				t.Errorf("error must not dump the full content, got %q", err.Error())
			}
		})
	}

	for _, tc := range []struct {
		name    string
		content string
	}{
		{"plain key", "ssh-ed25519 AAAA user@host"},
		{"multiline", "ssh-ed25519 AAAA one\nssh-rsa BBBB two"},
		{"CRLF multiline", "ssh-ed25519 AAAA one\r\nssh-rsa BBBB two\r\n"},
		{"tab separated", "ssh-ed25519\tAAAA\tuser@host"},
		{"injection shaped ascii", "ssh-ed25519 AAAA $(evil) `tick` \"quoted\" 'sq' $HOME"},
		{"trailing newline", "ssh-ed25519 AAAA user@host\n"},
		{"empty content", ""},
	} {
		t.Run("accept/"+tc.name, func(t *testing.T) {
			if err := validateSSHServerInput(SSHServerInput{
				AuthorizedKeys: map[string]string{"alice": tc.content},
			}); err != nil {
				t.Errorf("content %q must pass, got %v", tc.content, err)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// F18 — marker-shaped content lines must be rejected pre-transport, and
// Read-ManagedKeys must not let a nested BEGIN hijack an outer capture
// ---------------------------------------------------------------------------

func TestValidateSSHServerInput_RejectsMarkerLines(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"nested fake pair (scenario 31 shape)",
			"ssh-ed25519 AAAA top\n# BEGIN terraform windows_ssh_server user:fake\nssh-ed25519 BBBB inner\n# END terraform windows_ssh_server user:fake\nssh-ed25519 CCCC tail"},
		{"begin for own user", "# BEGIN terraform windows_ssh_server user:alice\nssh-ed25519 AAAA"},
		{"lowercase begin", "# begin terraform windows_ssh_server user:fake\nssh-ed25519 BBBB"},
		{"leading whitespace", "  # BEGIN terraform windows_ssh_server user:fake\nssh-ed25519 BBBB"},
		{"end only", "ssh-ed25519 AAAA\n# END terraform windows_ssh_server user:fake"},
		{"marker as last line no newline", "ssh-ed25519 AAAA\n# BEGIN terraform windows_ssh_server user:fake"},
		{"crlf marker line", "ssh-ed25519 AAAA\r\n# BEGIN terraform windows_ssh_server user:fake\r\nssh-ed25519 BBBB\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateSSHServerInput(SSHServerInput{
				AuthorizedKeys: map[string]string{"alice": tc.content},
			})
			if !IsSSHServerError(err, SSHServerErrorInvalidConfig) {
				t.Fatalf("marker content must fail invalid_config, got %v", err)
			}
			if !strings.Contains(err.Error(), "alice") || !strings.Contains(err.Error(), "marker") {
				t.Errorf("error must name the user and the marker problem, got %q", err.Error())
			}
		})
	}

	for _, tc := range []struct {
		name    string
		content string
	}{
		{"marker text mid-line after blob", "ssh-ed25519 AAAA x # BEGIN terraform windows_ssh_server user:fake"},
		{"harmless comment line", "# a harmless comment\nssh-ed25519 AAAA"},
		{"begin mention without grammar", "# BEGIN something else\nssh-ed25519 AAAA"},
		{"multiline ascii", "ssh-ed25519 AAAA one\nssh-rsa BBBB two"},
		{"empty content", ""},
	} {
		t.Run("accept/"+tc.name, func(t *testing.T) {
			if err := validateSSHServerInput(SSHServerInput{
				AuthorizedKeys: map[string]string{"alice": tc.content},
			}); err != nil {
				t.Errorf("content %q must pass, got %v", tc.content, err)
			}
		})
	}
}

// TestSSHServerCreateUpdate_BadContentNeverTransports pins F17/F18 as
// pre-transport validation: Create/Update with unicode or marker-shaped
// content must fail invalid_config with ZERO transport invocations.
func TestSSHServerCreateUpdate_BadContentNeverTransports(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"unicode content", "ssh-ed25519 AAAA café"},
		{"marker content", "# BEGIN terraform windows_ssh_server user:fake\nssh-ed25519 BBBB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			restore := stubSSHServerRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
				calls++
				return sshServerOK(t, sshServerPayload(nil)), "", nil
			})
			defer restore()
			cli := sshServerClient(t)
			input := SSHServerInput{AuthorizedKeys: map[string]string{"alice": tc.content}}

			if _, err := cli.Create(context.Background(), input); !IsSSHServerError(err, SSHServerErrorInvalidConfig) {
				t.Errorf("Create must fail invalid_config, got %v", err)
			}
			if _, err := cli.Update(context.Background(), input); !IsSSHServerError(err, SSHServerErrorInvalidConfig) {
				t.Errorf("Update must fail invalid_config, got %v", err)
			}
			if calls != 0 {
				t.Errorf("transport invoked %d times; bad content must be rejected pre-transport (zero remote writes)", calls)
			}
		})
	}
}

// TestSSHServerReadManagedKeys_NestedMarkerGuard is the F18 script-shape
// pin: the admin branch opens a block only when no capture is running and
// closes only on a $cur-matching END; the per-user branch does not reset
// $buf on a nested BEGIN while already capturing.
func TestSSHServerReadManagedKeys_NestedMarkerGuard(t *testing.T) {
	header := psSSHServerHeader
	threadIdx := strings.Index(header, "function Read-ManagedKeys")
	if threadIdx < 0 {
		t.Fatal("header must define Read-ManagedKeys")
	}
	readFn := header[threadIdx:]
	adminEnd := strings.Index(readFn, "$usersDir = Join-Path")
	if adminEnd < 0 {
		t.Fatal("Read-ManagedKeys must keep the admin section before the per-user dir scan")
	}
	admin := readFn[:adminEnd]
	perUser := readFn[adminEnd:]

	if !strings.Contains(admin, "if ($null -eq $cur)") {
		t.Error("admin branch must open a block only when $cur is null (nested BEGIN must not hijack, F18)")
	}
	if !strings.Contains(admin, "$Matches[1].Trim() -eq $cur") {
		t.Error("admin branch must close only when the END user equals $cur (F18)")
	}
	if !strings.Contains(perUser, "if ($inManaged)") {
		t.Error("per-user branch must guard the nested BEGIN on $inManaged (F18)")
	}
	if !strings.Contains(perUser, "$Matches[1].Trim() -eq $name") {
		t.Error("per-user branch must keep the $name matching semantics (F18)")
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
	// #558/#654: presence is judged on the unique rule addressed by
	// -Name only, requiring the FULL strict convergence shape (Enabled
	// included) via the shared Test-FwRuleShape predicate — identical
	// set to the apply repair, so no plan loop. Lookup errors other
	// than not-found must throw, never collapse to a blanket $false,
	// and no -DisplayName lookup may remain in the presence path.
	seg := sshServerSegment(t, header, "function Get-FirewallPresent", "\nfunction Get-HostKeyFingerprints")
	for _, frag := range []string{
		"Get-FwRuleByName $FwRuleName",
		"if ($null -eq $rule) { return $false }",
		"return (Test-FwRuleShape $rule $Port $true)",
	} {
		if !strings.Contains(seg, frag) {
			t.Errorf("Get-FirewallPresent must contain %q (#558 strict presence by -Name, #654 full shape)", frag)
		}
	}
	for _, frag := range []string{"Get-NetFirewallRule -DisplayName", "catch { return $false }", "SilentlyContinue"} {
		if strings.Contains(seg, frag) {
			t.Errorf("Get-FirewallPresent must not contain %q (#558: no DisplayName lookup, no swallowed errors)", frag)
		}
	}
	// The shared strict shape (issues #654, #688): int-enum comparisons
	// (locale-safe, windows_firewall_rule precedent), Profile exactly
	// Any, exactly-one port filter with LocalPort exactly [$Port],
	// RemotePort Any, and all six remaining filter getters -ErrorAction
	// Stop with ''/'*' normalised to Any — including the #688
	// interface-alias filter pinned to exactly [Any] and the security
	// filter pinned to the unscoped NotRequired/Any-principal defaults
	// (a non-Any alias or a user/computer-scoped principal deviates).
	shape := sshServerSegment(t, header, "function Test-FwRuleShape", "\nfunction Test-FwLegacyManagedShape")
	for _, frag := range []string{
		"$Rule.Enabled -eq $true",
		"[string]$Rule.Enabled -eq 'True'",
		"[int]$Rule.Direction -ne 1",
		"[int]$Rule.Action -ne 2",
		"[int]$Rule.EdgeTraversalPolicy -ne 0",
		"[string]$Rule.Profile -ne 'Any'",
		"Get-NetFirewallPortFilter -ErrorAction Stop",
		"$pfs.Count -ne 1",
		"[string]$pf.Protocol -ne 'TCP'",
		"$lps.Count -ne 1 -or [string]$lps[0] -ne [string]$Port",
		"$remotePort -ne 'Any'",
		"Get-NetFirewallAddressFilter -ErrorAction Stop",
		"$localAddr -ne 'Any'",
		"$remoteAddr -ne 'Any'",
		"Get-NetFirewallApplicationFilter -ErrorAction Stop",
		"$prog -ne 'Any'",
		"Get-NetFirewallServiceFilter -ErrorAction Stop",
		"$svc -ne 'Any'",
		"Get-NetFirewallInterfaceTypeFilter -ErrorAction Stop",
		"[int]$itfs[0].InterfaceType -ne 0",
		"if ($prog -eq '' -or $prog -eq '*') { $prog = 'Any' }",
		"if ($svc -eq '' -or $svc -eq '*') { $svc = 'Any' }",
		// Issue #688: exactly one interface-alias filter pinned to
		// [Any] (''/'*' normalised) and exactly one security filter
		// pinned to NotRequired auth/encryption (enum name or CIM
		// uint16 '0'), OverrideBlockRules not True, and Any
		// LocalUser/RemoteUser/RemoteMachine principals. Any deviation
		// returns $false: drift on the managed rule (C2) and foreign
		// for the legacy sweep (C1) — same predicate, both callers.
		"Get-NetFirewallInterfaceFilter -ErrorAction Stop",
		"$iffs.Count -ne 1",
		"$aliases = @($iffs[0].InterfaceAlias)",
		"$aliases.Count -ne 1",
		"if ($alias -eq '' -or $alias -eq '*') { $alias = 'Any' }",
		"if ($alias -ne 'Any') { return $false }",
		"Get-NetFirewallSecurityFilter -ErrorAction Stop",
		"$secfs.Count -ne 1",
		"$auth -ne 'NotRequired' -and $auth -ne '0'",
		"$enc -ne 'NotRequired' -and $enc -ne '0'",
		"$obr -eq $true -or [string]$obr -eq 'True' -or [string]$obr -eq '1'",
		"foreach ($principal in @($sec.LocalUser, $sec.RemoteUser, $sec.RemoteMachine))",
		"if ($pv -eq '' -or $pv -eq '*') { $pv = 'Any' }",
		"if ($pv -ne 'Any') { return $false }",
	} {
		if !strings.Contains(shape, frag) {
			t.Errorf("Test-FwRuleShape must contain %q (#654/#688 strict convergence set)", frag)
		}
	}
	if strings.Contains(shape, "SilentlyContinue") {
		t.Error("Test-FwRuleShape must not swallow filter errors with SilentlyContinue (#654: fail loud)")
	}
}

// ---------------------------------------------------------------------------
// #558 — unique firewall rule identity + error surfacing (windows_ssh_server)
// ---------------------------------------------------------------------------

// sshServerAssertNoSilentlyContinueOnFirewallLines fails when any script
// line touching NetFirewallRule swallows its error (#558: legit absence
// is handled by explicit -Name presence checks, never a blanket
// SilentlyContinue on firewall Get/Remove).
func sshServerAssertNoSilentlyContinueOnFirewallLines(t *testing.T, body string) {
	t.Helper()
	for i, ln := range strings.Split(body, "\n") {
		if strings.Contains(ln, "NetFirewallRule") && strings.Contains(ln, "SilentlyContinue") {
			t.Errorf("firewall line %d must not swallow errors with SilentlyContinue (#558): %s", i, strings.TrimSpace(ln))
		}
	}
}

func TestSSHServerFirewall_UniqueNameIdentity(t *testing.T) {
	if sshServerFirewallRuleName != "Terraform.windows_ssh_server.sshd" {
		t.Errorf("unique rule name = %q, want Terraform.windows_ssh_server.sshd (#558)", sshServerFirewallRuleName)
	}
	if sshServerFirewallDisplayName != "Terraform windows_ssh_server sshd" {
		t.Errorf("display name = %q, want the legacy literal (continuity for pre-#558 rules)", sshServerFirewallDisplayName)
	}
	// Single Go const source: every body renders exactly one $FwName and
	// one $FwRuleName assignment from the shared consts.
	for name, body := range map[string]string{
		"read":   psSSHServerReadBody,
		"apply":  psSSHServerApplyBody,
		"delete": psSSHServerDeleteBody,
	} {
		if got := strings.Count(body, "$FwName = "+sshServerFirewallDisplayNamePS); got != 1 {
			t.Errorf("%s body must assign $FwName from the single const exactly once, got %d (#558)", name, got)
		}
		if got := strings.Count(body, "$FwRuleName = "+sshServerFirewallRuleNamePS); got != 1 {
			t.Errorf("%s body must assign $FwRuleName from the single const exactly once, got %d (#558)", name, got)
		}
	}
	// Read (and the data source twin through the same Get-ObservedData)
	// judges presence by the unique name, never by DisplayName.
	if !strings.Contains(psSSHServerReadBody, "Get-ObservedData $parsed $SSHDir (Get-KeygenExePath) $AdminKeys $FwRuleName") {
		t.Error("read body must pass $FwRuleName to Get-ObservedData (#558)")
	}
	if !strings.Contains(psSSHServerHeader, "function Get-ObservedData([hashtable]$Parsed, [string]$SSHDir, [string]$Keygen, [string]$AdminKeys, [string]$FwRuleName)") {
		t.Error("Get-ObservedData must take $FwRuleName (#558)")
	}
}

func TestSSHServerFirewall_NotFoundHelper(t *testing.T) {
	header := psSSHServerHeader
	// Mirror of the firewall_rule.go Classify-FR not_found precedent:
	// -ErrorAction Stop lookup, message-pattern match -> $null (absent),
	// anything else throws (outer catch -> Emit-Err).
	seg := sshServerSegment(t, header, "function Get-FwRuleByName", "\nfunction Test-FwLegacyManagedShape")
	for _, frag := range []string{
		"Get-NetFirewallRule -Name $RuleName -ErrorAction Stop",
		"Test-FwRuleNotFound ([string]$_.Exception.Message)",
		"return $null",
		"throw",
	} {
		if !strings.Contains(seg, frag) {
			t.Errorf("Get-FwRuleByName must contain %q (#558)", frag)
		}
	}
	nf := sshServerSegment(t, header, "function Test-FwRuleNotFound", "\nfunction Get-FwRuleByName")
	for _, frag := range []string{"No MSFT_NetFirewallRule", "ObjectNotFound", "ItemNotFoundException", "not exist", "not found"} {
		if !strings.Contains(nf, frag) {
			t.Errorf("Test-FwRuleNotFound must contain %q (firewall_rule.go Classify-FR precedent, #558)", frag)
		}
	}
}

func TestSSHServerFirewall_LegacyShapeAndEnumeration(t *testing.T) {
	header := psSSHServerHeader
	// Issue #654 tightened fingerprint: braced-GUID Name regex (the
	// captured pre-#581 Name shape, case-insensitive -match), empty
	// Group/Description, then the shared strict shape WITHOUT Enabled.
	shape := sshServerSegment(t, header, "function Test-FwLegacyManagedShape", "\nfunction Get-FwLegacyManagedRules")
	for _, frag := range []string{
		`[string]$Rule.Name -notmatch '^\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}$'`,
		"[string]$Rule.Group -ne ''",
		"[string]$Rule.Description -ne ''",
		"return (Test-FwRuleShape $Rule $Port $false)",
		// Issue #688 (C1/C3): the fingerprint delegates to the shared
		// shape, which now includes the interface-alias and security
		// filters — a same-DisplayName rule scoped to one interface or
		// to specific users/computers is foreign and survives; and the
		// port term is the effective port at sweep time, so a legacy
		// rule left on a previous port never matches (documented in
		// the function comment, pinned here).
		"Ethernet 2) or to specific users/computers survives the sweep",
		"previous port deliberately never matches",
	} {
		if !strings.Contains(shape, frag) {
			t.Errorf("Test-FwLegacyManagedShape must contain %q (#654 tightened fingerprint)", frag)
		}
	}
	if strings.Contains(shape, "$Rule.Enabled") {
		t.Error("Test-FwLegacyManagedShape must not filter on $Rule.Enabled: disabled legacy duplicates are still sweepable (#654 deliberately excludes Enabled from the fingerprint)")
	}
	// Enumeration returns DESCRIPTORS (Name/Profile/address scope
	// strings captured before removal for the apply-time warning), not
	// rule objects; the unique rule stays excluded by Name.
	enum := sshServerSegment(t, header, "function Get-FwLegacyManagedRules", "\nfunction Get-FirewallPresent")
	for _, frag := range []string{
		"Get-NetFirewallRule -DisplayName $FwName -ErrorAction Stop",
		"[string]$r.Name -eq $FwRuleName",
		"Test-FwLegacyManagedShape $r $Port",
		"$addrFilter = @($r | Get-NetFirewallAddressFilter -ErrorAction Stop)[0]",
		"$out += @{ name = [string]$r.Name; profile = [string]$r.Profile; local_address = (@($addrFilter.LocalAddress) -join ','); remote_address = (@($addrFilter.RemoteAddress) -join ',') }",
	} {
		if !strings.Contains(enum, frag) {
			t.Errorf("Get-FwLegacyManagedRules must contain %q (#654 descriptor capture)", frag)
		}
	}
}

// TestSSHServerFirewall_InterfaceSecurityShape688 pins the issue-#688
// linkage at script level (host behaviour itself needs the lab trace;
// see test_report proof_gaps):
//   - C1: ONE shared predicate (Test-FwRuleShape) judges both the
//     legacy-sweep fingerprint (RequireEnabled=$false) and managed-rule
//     presence (RequireEnabled=$true), so a same-DisplayName rule with
//     a non-Any interface alias or a user/computer-scoped security
//     filter fails the fingerprint and is never enumerated for removal
//     in either apply branch or in Delete.
//   - C2: Read's firewall_enabled comes from Get-FirewallPresent (the
//     same predicate), so an out-of-band alias/security edit reads
//     false -> plan diff; the apply repair resets both filters and the
//     fail-loud convergence throw guards the read-back.
//   - C3 (old-port half): the sweep port is the EFFECTIVE port
//     ($eff.Port on apply, $curEff.Port on delete) — a legacy rule on a
//     previous port fails the LocalPort term and is never swept.
func TestSSHServerFirewall_InterfaceSecurityShape688(t *testing.T) {
	header := psSSHServerHeader
	// C1: legacy fingerprint delegates to the shared shape without the
	// Enabled term; managed presence uses it with Enabled required.
	legacy := sshServerSegment(t, header, "function Test-FwLegacyManagedShape", "\nfunction Get-FwLegacyManagedRules")
	if !strings.Contains(legacy, "return (Test-FwRuleShape $Rule $Port $false)") {
		t.Error("legacy fingerprint must delegate to Test-FwRuleShape (#688 C1)")
	}
	present := sshServerSegment(t, header, "function Get-FirewallPresent", "\nfunction Get-HostKeyFingerprints")
	if !strings.Contains(present, "return (Test-FwRuleShape $rule $Port $true)") {
		t.Error("Get-FirewallPresent must use Test-FwRuleShape with RequireEnabled (#688 C2)")
	}
	// C2: Read observes firewall_enabled through Get-FirewallPresent
	// (Get-ObservedData, used by the read body, sets it from $fw).
	for _, frag := range []string{
		"Get-FirewallPresent $FwRuleName $eff.Port",
		"firewall_enabled = $fw",
	} {
		if !strings.Contains(header, frag) {
			t.Errorf("read path must contain %q (#688 C2: alias/security drift reads firewall_enabled=false)", frag)
		}
	}
	// C1: the enumeration that feeds every removal (apply true branch,
	// apply false branch, delete) is the fingerprint-gated one, and it
	// is gated by $SweepLegacy everywhere it appears.
	if got := strings.Count(psSSHServerApplyBody, "Get-FwLegacyManagedRules $FwName $FwRuleName $eff.Port"); got != 2 {
		t.Errorf("apply must enumerate legacy rules in BOTH branches, got %d (#688 C1)", got)
	}
	if got := strings.Count(psSSHServerDeleteBody, "Get-FwLegacyManagedRules $FwName $FwRuleName $legacyFwPort"); got != 1 {
		t.Errorf("delete must enumerate legacy rules exactly once, got %d (#688 C1)", got)
	}
	// C2: exactly one reset per new filter, ordered before the gated
	// sweep and before the fail-loud read-back throw.
	body := psSSHServerApplyBody
	for _, frag := range []string{
		"Set-NetFirewallInterfaceFilter -InterfaceAlias Any -ErrorAction Stop",
		"Set-NetFirewallSecurityFilter -Authentication NotRequired -Encryption NotRequired -OverrideBlockRules $false -LocalUser Any -RemoteUser Any -RemoteMachine Any -ErrorAction Stop",
	} {
		if got := strings.Count(body, frag); got != 1 {
			t.Errorf("apply repair must reset %q exactly once, got %d (#688 C2)", frag, got)
		}
	}
	sshServerAssertOrder(t, body,
		"$repairedFw | Get-NetFirewallInterfaceFilter | Set-NetFirewallInterfaceFilter -InterfaceAlias Any",
		"$repairedFw | Get-NetFirewallSecurityFilter | Set-NetFirewallSecurityFilter -Authentication NotRequired",
		// Review F2 (#688): the early convergence throw fires right
		// after create/repair, BEFORE the first true-branch sweep.
		"if (-not (Get-FirewallPresent $FwRuleName $eff.Port)) { throw ('firewall rule did not converge",
		"$fw = Get-FirewallPresent $FwRuleName $eff2.Port",
		"if ($DesiredFW -and -not $fw) { throw ('firewall rule did not converge",
	)
	// C3: old-port legacy rules never match — the delete sweep binds to
	// the live effective port ($curEff), defaulting to 22 only when no
	// config was present, and the shape compares LocalPort to $Port.
	for _, frag := range []string{
		"$legacyFwPort = 22",
		"if ($null -ne $curEff) { $legacyFwPort = $curEff.Port }",
	} {
		if !strings.Contains(psSSHServerDeleteBody, frag) {
			t.Errorf("delete body must contain %q (#688 C3: sweep port = effective port)", frag)
		}
	}
}

// TestSSHServerFirewall_EarlyConvergenceThrowF2 pins review follow-up
// F2 (issue #688): in the DesiredFW=true branch, after create/repair
// (all seven filter resets, incl. the #688 interface-alias and
// security resets), Get-FirewallPresent is re-checked and a
// non-converged unique rule throws IMMEDIATELY — before the first
// (true-branch) $SweepLegacy sweep — so an ineffective reset fails
// loudly while the sweep stays armed (its removal descriptors/warnings
// are not lost in Emit-Err) for the retry. Exactly two convergence
// throws exist in the apply body: this early one and the retained late
// read-back verify, which still runs before the detached restart
// dispatch. Script pins only; host behaviour needs the lab trace.
func TestSSHServerFirewall_EarlyConvergenceThrowF2(t *testing.T) {
	body := psSSHServerApplyBody
	const convergeThrow = "throw ('firewall rule did not converge to the desired managed shape after repair: ' + $FwRuleName)"
	if got := strings.Count(body, convergeThrow); got != 2 {
		t.Errorf("apply body must contain exactly 2 convergence throws (early F2 + late verify), got %d (#688 F2)", got)
	}
	// Early throw: last repair reset (security) -> early throw ->
	// first true-branch SweepLegacy gate -> sweep enumeration. The
	// segment spans the repair block up to the service handling
	// ($pendingStop), so it contains the early throw but not the late
	// read-back verify.
	trueSeg := sshServerSegment(t, body, "$repairedFw = Get-FwRuleByName $FwRuleName", "$pendingStop = $false")
	if got := strings.Count(trueSeg, convergeThrow); got != 1 {
		t.Errorf("DesiredFW=true branch must contain exactly 1 (early) convergence throw, got %d (#688 F2)", got)
	}
	sshServerAssertOrder(t, trueSeg,
		"$repairedFw | Get-NetFirewallInterfaceFilter | Set-NetFirewallInterfaceFilter -InterfaceAlias Any",
		"$repairedFw | Get-NetFirewallSecurityFilter | Set-NetFirewallSecurityFilter -Authentication NotRequired",
		"if (-not (Get-FirewallPresent $FwRuleName $eff.Port)) { throw ('firewall rule did not converge",
		"if ($SweepLegacy) {",
		"Get-FwLegacyManagedRules $FwName $FwRuleName $eff.Port",
	)
	// Late verify retained: strict read-back -> late throw -> detached
	// restart dispatch (never launch the restart over a non-converged
	// rule, and never burn the 5s fuse on the throw path).
	sshServerAssertOrder(t, body,
		"$fw = Get-FirewallPresent $FwRuleName $eff2.Port",
		"if ($DesiredFW -and -not $fw) { throw ('firewall rule did not converge",
		"Invoke-DetachedSshdRestart -Stop:$pendingStop",
	)
}

func TestSSHServerApply_FirewallUniqueNameAndLegacyMigration(t *testing.T) {
	body := psSSHServerApplyBody
	for _, frag := range []string{
		"New-NetFirewallRule -Name $FwRuleName -DisplayName $FwName -Direction Inbound -Protocol TCP -LocalPort $eff.Port -Action Allow -ErrorAction Stop",
		// Issue #654 repair IN PLACE: main Set converges every functional
		// field (DisplayName via -NewDisplayName), then the seven filter
		// resets on the re-fetched rule — never remove+recreate.
		"Set-NetFirewallRule -Name $FwRuleName -NewDisplayName $FwName -Direction Inbound -Action Allow -Profile Any -Enabled True -EdgeTraversalPolicy Block -LocalPort $eff.Port -ErrorAction Stop",
		"$repairedFw = Get-FwRuleByName $FwRuleName",
		// Filter resets pipe the FILTER object (rule | Get-*Filter |
		// Set-*Filter): piping the rule object itself does not bind
		// (lab-verified Server 2025, iteration 2).
		"$repairedFw | Get-NetFirewallPortFilter | Set-NetFirewallPortFilter -Protocol TCP -LocalPort $eff.Port -RemotePort Any -ErrorAction Stop",
		"$repairedFw | Get-NetFirewallAddressFilter | Set-NetFirewallAddressFilter -LocalAddress Any -RemoteAddress Any -ErrorAction Stop",
		"$repairedFw | Get-NetFirewallApplicationFilter | Set-NetFirewallApplicationFilter -Program Any -ErrorAction Stop",
		"$repairedFw | Get-NetFirewallServiceFilter | Set-NetFirewallServiceFilter -Service Any -ErrorAction Stop",
		"$repairedFw | Get-NetFirewallInterfaceTypeFilter | Set-NetFirewallInterfaceTypeFilter -InterfaceType Any -ErrorAction Stop",
		// Issue #688 repair resets: widen an out-of-band interface-alias
		// scope and a user/computer security scope back to the unscoped
		// creation defaults, in the same repair-in-place pass (C2).
		"$repairedFw | Get-NetFirewallInterfaceFilter | Set-NetFirewallInterfaceFilter -InterfaceAlias Any -ErrorAction Stop",
		"$repairedFw | Get-NetFirewallSecurityFilter | Set-NetFirewallSecurityFilter -Authentication NotRequired -Encryption NotRequired -OverrideBlockRules $false -LocalUser Any -RemoteUser Any -RemoteMachine Any -ErrorAction Stop",
		// Both sweeps gated by the provider-computed $SweepLegacy.
		"$SweepLegacy = @@FWSWEEP@@",
		"if ($SweepLegacy) {",
		"Get-FwLegacyManagedRules $FwName $FwRuleName $eff.Port",
		// Descriptor captured BEFORE removal (apply warning evidence).
		"$legacyFwRemoved += $legacyFw",
		"Remove-NetFirewallRule -Name $legacyFw.Name -ErrorAction Stop",
		"Remove-NetFirewallRule -Name $FwRuleName -ErrorAction Stop",
		// Absence re-verified after every removal; still-present throws
		// into the outer catch (Emit-Err).
		"if ($null -ne (Get-FwRuleByName $FwRuleName)) { throw ('firewall rule still present after removal: ' + $FwRuleName) }",
		"if ($null -ne (Get-FwRuleByName $legacyFw.Name)) { throw ('legacy firewall rule still present after removal: ' + [string]$legacyFw.Name) }",
		"$fw = Get-FirewallPresent $FwRuleName $eff2.Port",
		// Fail-loud convergence + envelope descriptors. Review F2
		// (#688): the early throw in the DesiredFW=true branch (before
		// the sweep) plus the retained late read-back verify below.
		"if (-not (Get-FirewallPresent $FwRuleName $eff.Port)) { throw ('firewall rule did not converge to the desired managed shape after repair: ' + $FwRuleName) }",
		"if ($DesiredFW -and -not $fw) { throw ('firewall rule did not converge to the desired managed shape after repair: ' + $FwRuleName) }",
		"$data['legacy_firewall_removed'] = @($legacyFwRemoved)",
	} {
		if !strings.Contains(body, frag) {
			t.Errorf("apply body must contain %q (#558/#654)", frag)
		}
	}
	// No bulk DisplayName targeting anywhere in the apply body: the only
	// -DisplayName use is stamping the unique rule at creation time.
	// Also no rule-object piping into Set-*Filter (does not bind —
	// lab-verified iteration 2).
	for _, frag := range []string{
		"Get-NetFirewallRule -DisplayName",
		"Set-NetFirewallRule -DisplayName",
		"Remove-NetFirewallRule -DisplayName",
		"Get-NetFirewallRule -Name $FwName",
		"$repairedFw | Set-NetFirewallPortFilter",
		"$repairedFw | Set-NetFirewallAddressFilter",
		"$repairedFw | Set-NetFirewallApplicationFilter",
		"$repairedFw | Set-NetFirewallServiceFilter",
		"$repairedFw | Set-NetFirewallInterfaceTypeFilter",
		"$repairedFw | Set-NetFirewallInterfaceFilter",
		"$repairedFw | Set-NetFirewallSecurityFilter",
	} {
		if strings.Contains(body, frag) {
			t.Errorf("apply body must not contain %q: only the unique rule is modified/removed (#558)", frag)
		}
	}
	sshServerAssertNoSilentlyContinueOnFirewallLines(t, body)
	fwRegion := sshServerSegment(t, body, "if ($null -ne $DesiredFW)", "if ($null -ne $DesiredStartup)")
	if strings.Contains(fwRegion, "SilentlyContinue") {
		t.Error("apply firewall region must not swallow any error (#558)")
	}
	// Repair-in-place only: the DesiredFW=true branch never removes the
	// unique rule (remove+recreate would briefly close the SSH port and
	// lose rule identity); drift converges via Set + filter resets.
	trueSeg := sshServerSegment(t, body, "if ($DesiredFW) {", "} else {")
	if strings.Contains(trueSeg, "Remove-NetFirewallRule -Name $FwRuleName") {
		t.Error("DesiredFW=true branch must repair the unique rule in place, never remove it (#654)")
	}
	// Order in the true branch: main Set (widening) first, then the seven
	// filter resets, then the gated sweep (descriptor capture BEFORE
	// removal), all after the unique rule exists (no SSH gap).
	sshServerAssertOrder(t, body,
		"Set-NetFirewallRule -Name $FwRuleName -NewDisplayName $FwName",
		"$repairedFw | Get-NetFirewallPortFilter | Set-NetFirewallPortFilter",
		"$repairedFw | Get-NetFirewallAddressFilter | Set-NetFirewallAddressFilter",
		"$repairedFw | Get-NetFirewallApplicationFilter | Set-NetFirewallApplicationFilter",
		"$repairedFw | Get-NetFirewallServiceFilter | Set-NetFirewallServiceFilter",
		"$repairedFw | Get-NetFirewallInterfaceTypeFilter | Set-NetFirewallInterfaceTypeFilter",
		"$repairedFw | Get-NetFirewallInterfaceFilter | Set-NetFirewallInterfaceFilter -InterfaceAlias Any",
		"$repairedFw | Get-NetFirewallSecurityFilter | Set-NetFirewallSecurityFilter -Authentication NotRequired",
		// Review F2 (#688): early convergence throw after repair,
		// BEFORE the first true-branch sweep gate.
		"if (-not (Get-FirewallPresent $FwRuleName $eff.Port)) { throw ('firewall rule did not converge to the desired managed shape after repair: ' + $FwRuleName) }",
		"if ($SweepLegacy) {",
		"Get-FwLegacyManagedRules $FwName $FwRuleName $eff.Port",
		"$legacyFwRemoved += $legacyFw",
		"Remove-NetFirewallRule -Name $legacyFw.Name -ErrorAction Stop",
		"if ($null -ne (Get-FwRuleByName $legacyFw.Name)) { throw",
	)
	sshServerAssertOrder(t, body,
		"New-NetFirewallRule -Name $FwRuleName",
		"Get-FwLegacyManagedRules $FwName $FwRuleName $eff.Port",
	)
	// Fail-loud read-back throw: AFTER the strict presence read-back and
	// BEFORE the detached dispatch (R2 region), so no state is persisted
	// over a non-converged rule and the 5s fuse is never burned by it.
	sshServerAssertOrder(t, body,
		"$fw = Get-FirewallPresent $FwRuleName $eff2.Port",
		"if ($DesiredFW -and -not $fw) { throw ('firewall rule did not converge",
		"Invoke-DetachedSshdRestart -Stop:$pendingStop",
	)
	// DesiredFW=false legacy sweep (#654): a pre-#581 host whose first
	// post-upgrade apply disables the firewall must also lose its
	// fingerprint-matching GUID rule — otherwise the port stays open
	// indefinitely while firewall_enabled (judged by -Name only)
	// already reads false. Unique removal first, then the gated sweep.
	sshServerAssertOrder(t, body,
		"Remove-NetFirewallRule -Name $FwRuleName -ErrorAction Stop",
		"if ($SweepLegacy) {",
		"Get-FwLegacyManagedRules $FwName $FwRuleName $eff.Port",
		"$legacyFwRemoved += $legacyFw",
		"Remove-NetFirewallRule -Name $legacyFw.Name -ErrorAction Stop",
	)
	// Both branches enumerate + remove legacy rules exactly once each,
	// both behind the sweep gate.
	if got := strings.Count(body, "Get-FwLegacyManagedRules $FwName $FwRuleName $eff.Port"); got != 2 {
		t.Errorf("apply body must enumerate legacy rules in BOTH DesiredFW branches, got %d enumerations (#558)", got)
	}
	if got := strings.Count(body, "Remove-NetFirewallRule -Name $legacyFw.Name -ErrorAction Stop"); got != 2 {
		t.Errorf("apply body must remove legacy rules by .Name in BOTH DesiredFW branches, got %d (#558)", got)
	}
	if got := strings.Count(body, "if ($SweepLegacy) {"); got != 2 {
		t.Errorf("apply body must gate BOTH legacy sweeps on $SweepLegacy, got %d gates (#654)", got)
	}
}

func TestSSHServerDelete_FirewallUniqueNameAndLegacyCleanup(t *testing.T) {
	body := psSSHServerDeleteBody
	for _, frag := range []string{
		"$legacyFwPort = 22",
		"if ($null -ne $curEff) { $legacyFwPort = $curEff.Port }",
		"Remove-NetFirewallRule -Name $FwRuleName -ErrorAction Stop",
		"if ($null -ne (Get-FwRuleByName $FwRuleName)) { throw ('firewall rule still present after removal: ' + $FwRuleName) }",
		// Issue #654: the destroy sweep is gated by the provider-computed
		// $SweepLegacy placeholder (false unless marker absent AND not
		// opted out) and captures descriptors before removal.
		"$SweepLegacy = @@FWSWEEP@@",
		"if ($SweepLegacy) {",
		"Get-FwLegacyManagedRules $FwName $FwRuleName $legacyFwPort",
		"$legacyFwRemoved += $legacyFw",
		"Remove-NetFirewallRule -Name $legacyFw.Name -ErrorAction Stop",
		"if ($null -ne (Get-FwRuleByName $legacyFw.Name)) { throw ('legacy firewall rule still present after removal: ' + [string]$legacyFw.Name) }",
		"legacy_firewall_removed = @($legacyFwRemoved)",
	} {
		if !strings.Contains(body, frag) {
			t.Errorf("delete body must contain %q (#558/#654)", frag)
		}
	}
	for _, frag := range []string{
		"Remove-NetFirewallRule -DisplayName",
		"Set-NetFirewallRule -DisplayName",
		"New-NetFirewallRule -DisplayName",
	} {
		if strings.Contains(body, frag) {
			t.Errorf("delete body must not bulk-target by -DisplayName %q (#558: removals by exact -Name only)", frag)
		}
	}
	sshServerAssertNoSilentlyContinueOnFirewallLines(t, body)
	// Unique removal first, then legacy enumeration + by-Name removal,
	// all at the historical firewall position (the R2 marker test pins
	// firewall removal before the detached-restart invocation).
	sshServerAssertOrder(t, body,
		"Remove-NetFirewallRule -Name $FwRuleName -ErrorAction Stop",
		"if ($SweepLegacy) {",
		"Get-FwLegacyManagedRules $FwName $FwRuleName $legacyFwPort",
		"$legacyFwRemoved += $legacyFw",
		"Remove-NetFirewallRule -Name $legacyFw.Name -ErrorAction Stop",
	)
	if got := strings.Count(body, "if ($SweepLegacy) {"); got != 1 {
		t.Errorf("delete body must gate its legacy sweep exactly once, got %d gates (#654)", got)
	}
}

// TestSSHServer_FWSweepPlaceholderRendering pins the issue-#654 sweep
// gate rendering: nil LegacyFirewallSweep (direct callers) and explicit
// false render $false; only an explicit true renders $true — in both
// the apply script builder and the delete script builder. No
// placeholder may survive rendering.
func TestSSHServer_FWSweepPlaceholderRendering(t *testing.T) {
	tr, fa := true, false
	for _, tc := range []struct {
		name  string
		input SSHServerInput
		want  string
	}{
		{"nil sweep renders false", SSHServerInput{}, "$SweepLegacy = $false"},
		{"explicit false renders false", SSHServerInput{LegacyFirewallSweep: &fa}, "$SweepLegacy = $false"},
		{"explicit true renders true", SSHServerInput{LegacyFirewallSweep: &tr}, "$SweepLegacy = $true"},
	} {
		script := buildApplyScript(tc.input)
		if !strings.Contains(script, tc.want) {
			t.Errorf("%s: apply script must contain %q", tc.name, tc.want)
		}
		if strings.Contains(script, "@@FWSWEEP@@") {
			t.Errorf("%s: apply script must not retain the @@FWSWEEP@@ placeholder", tc.name)
		}
	}
	for _, tc := range []struct {
		sweep bool
		want  string
	}{{false, "$SweepLegacy = $false"}, {true, "$SweepLegacy = $true"}} {
		script := buildDeleteScript(tc.sweep)
		if !strings.Contains(script, tc.want) {
			t.Errorf("delete script (sweep=%v) must contain %q", tc.sweep, tc.want)
		}
		if strings.Contains(script, "@@FWSWEEP@@") {
			t.Errorf("delete script (sweep=%v) must not retain the @@FWSWEEP@@ placeholder", tc.sweep)
		}
	}
}

// TestSSHServer_LegacyFirewallRemovedPayload pins the envelope plumbing:
// legacy_firewall_removed descriptors land on the returned state
// (Create, no detached action) and on Delete's return value; an absent
// payload (Read shape) normalizes to an empty list.
func TestSSHServer_LegacyFirewallRemovedPayload(t *testing.T) {
	removed := []map[string]any{{
		"name":           "{78666a9a-a19e-4e70-9f7d-d967cb0d7f27}",
		"profile":        "Any",
		"local_address":  "Any",
		"remote_address": "Any",
	}}
	restore := stubSSHServerRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return sshServerOK(t, sshServerPayload(map[string]any{
			"legacy_firewall_removed": removed,
		})), "", nil
	})
	s := sshServerClient(t)
	st, err := s.Create(context.Background(), SSHServerInput{})
	restore()
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if len(st.LegacyFirewallRemoved) != 1 {
		t.Fatalf("LegacyFirewallRemoved = %+v, want exactly the payload descriptor", st.LegacyFirewallRemoved)
	}
	got := st.LegacyFirewallRemoved[0]
	want := SSHServerLegacyFirewallRuleRemoved{
		Name: "{78666a9a-a19e-4e70-9f7d-d967cb0d7f27}", Profile: "Any",
		LocalAddress: "Any", RemoteAddress: "Any",
	}
	if got != want {
		t.Errorf("LegacyFirewallRemoved[0] = %+v, want %+v", got, want)
	}

	// Absent payload (Read shape) -> empty, non-nil.
	restore2 := stubSSHServerRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return sshServerOK(t, sshServerPayload(nil)), "", nil
	})
	st2, err := s.Read(context.Background())
	restore2()
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if st2.LegacyFirewallRemoved == nil || len(st2.LegacyFirewallRemoved) != 0 {
		t.Errorf("Read LegacyFirewallRemoved = %+v, want empty non-nil", st2.LegacyFirewallRemoved)
	}

	// Delete returns the descriptors (and renders the sweep gate).
	var gotScript string
	restore3 := stubSSHServerRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		gotScript = script
		return sshServerOK(t, map[string]any{
			"deleted":                 true,
			"legacy_firewall_removed": removed,
		}), "", nil
	})
	removedOut, err := s.Delete(context.Background(), true)
	restore3()
	if err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if !strings.Contains(gotScript, "$SweepLegacy = $true") {
		t.Error("Delete(true) script must render $SweepLegacy = $true")
	}
	if len(removedOut) != 1 || removedOut[0] != want {
		t.Errorf("Delete removed = %+v, want [%+v]", removedOut, want)
	}
}

// TestSSHServer_LegacyFirewallRemovedSurvivesDetachedRestart pins the
// issue-#654 re-attach: a restart apply returns the T1 post-restart
// read-back state (which never carries envelope descriptors), so the
// apply envelope's legacy_firewall_removed must be re-attached by
// Create/Update or restart-applies would lose their warnings.
func TestSSHServer_LegacyFirewallRemovedSurvivesDetachedRestart(t *testing.T) {
	s, _, _, _ := sshServerVerifyImpl(t)
	restore := stubSSHServerRun(func(context.Context, *Client, string) (string, string, error) {
		return sshServerOK(t, sshServerPayload(map[string]any{
			"port":            int64(22),
			"detached_action": "restart",
			"restarted":       true,
			"legacy_firewall_removed": []map[string]any{{
				"name":           "{78666a9a-a19e-4e70-9f7d-d967cb0d7f27}",
				"profile":        "Any",
				"local_address":  "Any",
				"remote_address": "Any",
			}},
		})), "", nil
	})
	defer restore()
	s.verifyRead = func(context.Context) (*SSHServerState, error) {
		return &SSHServerState{
			ID: SSHServerSingletonID, Port: 22, ServiceState: "running",
			HostKeyFingerprints: []string{"SHA256:postrestart"},
		}, nil
	}
	st, err := s.Create(context.Background(), SSHServerInput{})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if len(st.HostKeyFingerprints) != 1 || st.HostKeyFingerprints[0] != "SHA256:postrestart" {
		t.Fatalf("expected the T1 post-restart state, got %+v", st)
	}
	if len(st.LegacyFirewallRemoved) != 1 || st.LegacyFirewallRemoved[0].Name != "{78666a9a-a19e-4e70-9f7d-d967cb0d7f27}" {
		t.Errorf("detached restart must re-attach envelope descriptors, got %+v", st.LegacyFirewallRemoved)
	}
}

func TestSSHServerCreate_FirewallScriptUsesUniqueName(t *testing.T) {
	var gotScript string
	restore := stubSSHServerRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
		gotScript = script
		return sshServerOK(t, sshServerPayload(nil)), "", nil
	})
	defer restore()
	s := sshServerClient(t)
	fw := true
	if _, err := s.Create(context.Background(), SSHServerInput{FirewallEnabled: &fw}); err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	for _, frag := range []string{
		"$FwRuleName = 'Terraform.windows_ssh_server.sshd'",
		"$FwName = 'Terraform windows_ssh_server sshd'",
		"New-NetFirewallRule -Name $FwRuleName -DisplayName $FwName",
		"function Get-FwRuleByName",
		"function Get-FwLegacyManagedRules",
	} {
		if !strings.Contains(gotScript, frag) {
			t.Errorf("dispatched apply script must contain %q (#558)", frag)
		}
	}
	if strings.Contains(gotScript, "Remove-NetFirewallRule -DisplayName") || strings.Contains(gotScript, "Set-NetFirewallRule -DisplayName") {
		t.Error("dispatched apply script must not bulk-target firewall rules by -DisplayName (#558)")
	}
}

// TestSSHServerReadDelete_FirewallScriptUsesUniqueName extends the
// dispatched-script capture above to the Read and Delete entry points:
// the production-composed scripts (not just the body consts) must carry
// both firewall identity literals from the single Go consts (#558).
func TestSSHServerReadDelete_FirewallScriptUsesUniqueName(t *testing.T) {
	assertIdentityLiterals := func(t *testing.T, op, script string) {
		t.Helper()
		for _, frag := range []string{
			"$FwRuleName = 'Terraform.windows_ssh_server.sshd'",
			"$FwName = 'Terraform windows_ssh_server sshd'",
			"function Get-FwRuleByName",
			"function Get-FwLegacyManagedRules",
		} {
			if !strings.Contains(script, frag) {
				t.Errorf("dispatched %s script must contain %q (#558)", op, frag)
			}
		}
		if strings.Contains(script, "Remove-NetFirewallRule -DisplayName") || strings.Contains(script, "Set-NetFirewallRule -DisplayName") {
			t.Errorf("dispatched %s script must not bulk-target firewall rules by -DisplayName (#558)", op)
		}
	}

	t.Run("read", func(t *testing.T) {
		var gotScript string
		restore := stubSSHServerRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
			gotScript = script
			return sshServerOK(t, sshServerPayload(nil)), "", nil
		})
		defer restore()
		s := sshServerClient(t)
		st, err := s.Read(context.Background())
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if st == nil || !st.FirewallEnabled {
			t.Fatalf("expected state with firewall_enabled from payload, got %+v", st)
		}
		assertIdentityLiterals(t, "read", gotScript)
		if !strings.Contains(gotScript, "Get-FirewallPresent $FwRuleName") {
			t.Error("dispatched read script must judge firewall presence by $FwRuleName (#558)")
		}
	})

	t.Run("delete", func(t *testing.T) {
		var gotScript string
		restore := stubSSHServerRun(func(_ context.Context, _ *Client, script string) (string, string, error) {
			gotScript = script
			return sshServerOK(t, map[string]any{"deleted": true}), "", nil
		})
		defer restore()
		s := sshServerClient(t)
		if _, err := s.Delete(context.Background(), false); err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		assertIdentityLiterals(t, "delete", gotScript)
		if !strings.Contains(gotScript, "Remove-NetFirewallRule -Name $FwRuleName -ErrorAction Stop") {
			t.Error("dispatched delete script must remove the unique rule by -Name (#558)")
		}
	})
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

// ---------------------------------------------------------------------------
// F01/F02 regression — script-shape invariants (lab DOWN, no live rerun)
// ---------------------------------------------------------------------------

// sshServerBareSessionKillRe matches an INLINE sshd restart/stop statement
// issued from inside the managed persistent session (kills the transport
// before Emit-OK, F02). The detached helper builds its action as a quoted
// string assigned to $action, never as a bare statement, so it does not
// match this pattern.
var sshServerBareSessionKillRe = regexp.MustCompile(`(?m)^\s*(Restart-Service|Stop-Service)\s+-Name\s+sshd\b`)

func TestSSHServerDetachedRestartHelper(t *testing.T) {
	if !strings.Contains(psSSHServerDetachedRestart, "function Invoke-DetachedSshdRestart") {
		t.Fatal("detached-restart const must define the Invoke-DetachedSshdRestart helper")
	}
	for _, frag := range []string{"Invoke-CimMethod", "Win32_Process", "-MethodName Create", "Start-Sleep", "-EncodedCommand", "ReturnValue"} {
		if !strings.Contains(psSSHServerDetachedRestart, frag) {
			t.Errorf("detached helper must contain %q (CIM detach + delay + encoded payload + checked launch, F07)", frag)
		}
	}
	for _, frag := range []string{"Start-Process", "-RedirectStandardOutput", "-RedirectStandardError", "Join-Path $env:TEMP"} {
		if strings.Contains(psSSHServerDetachedRestart, frag) {
			t.Errorf("detached helper must not contain %q (F07: CIM spawn, no pipe inheritance, absolute SystemRoot log path)", frag)
		}
	}
	if sshServerBareSessionKillRe.MatchString(psSSHServerDetachedRestart) {
		t.Error("detached helper must build its action as a quoted string, never as a bare inline statement (F02)")
	}
	// The read path must carry no service-control code at all.
	if strings.Contains(psSSHServerHeader+psSSHServerReadBody, "Invoke-DetachedSshdRestart") {
		t.Error("read script must not reference the restart helper")
	}
}

// sshServerFullApplyScript / sshServerFullDeleteScript compose the exact
// scripts production sends (header + detached helper + body).
func sshServerFullApplyScript() string {
	return psSSHServerHeader + psSSHServerDetachedRestart + psSSHServerApplyBody
}

func sshServerFullDeleteScript() string {
	return psSSHServerHeader + psSSHServerDetachedRestart + psSSHServerDeleteBody
}

// sshServerInvocationLines returns the 0-based line indices of actual
// Invoke-DetachedSshdRestart invocation statements in a script body.
// Comment lines (trimmed, starting with '#') and the function definition
// line are excluded, so prose mentions of the helper never count.
func sshServerInvocationLines(body string) []int {
	var lines []int
	for i, ln := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(ln)
		if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "function ") {
			continue
		}
		if strings.HasPrefix(trimmed, "Invoke-DetachedSshdRestart") {
			lines = append(lines, i)
		}
	}
	return lines
}

// sshServerLineIndex returns the 0-based index of the first line
// containing frag, or -1 when absent.
func sshServerLineIndex(body, frag string) int {
	for i, ln := range strings.Split(body, "\n") {
		if strings.Contains(ln, frag) {
			return i
		}
	}
	return -1
}

// assertSSHServerAdminOwnerRepair pins the F06 owner repair at every
// shared-admin ACL site in a body: each Set-StrictKeyAcl $AdminKeys
// repair must be immediately followed by icacls /setowner 'SYSTEM'
// (restoring ownership a Set-Content rewrite may have flipped to the
// SSH user, so StrictModes=yes keeps accepting admin keys) whose
// $LASTEXITCODE is checked with a throw (loud failure). The icacls
// output must be CAPTURED ($ownerOut), never discarded via Out-Null,
// and the throw must embed it: with stderr discarded the message was
// only a bare exit code, matched neither icacls.*denied nor any other
// classifier pattern, and hid the root cause (review Low). Per-user
// files must NOT get /setowner (they keep user ownership), so the
// count of owner-repair statements must equal the count of admin ACL
// sites.
func assertSSHServerAdminOwnerRepair(t *testing.T, body string) {
	t.Helper()
	lines := strings.Split(body, "\n")
	owners := 0
	for i, ln := range lines {
		if !strings.Contains(ln, "Set-StrictKeyAcl $AdminKeys @()") {
			continue
		}
		if i+1 >= len(lines) || !strings.Contains(lines[i+1], "$ownerOut = & icacls.exe $AdminKeys /setowner 'SYSTEM' 2>&1") {
			t.Errorf("admin ACL repair at line %d must be immediately followed by output-capturing icacls /setowner 'SYSTEM' ($ownerOut = & icacls.exe $AdminKeys /setowner 'SYSTEM' 2>&1, F06 owner repair)", i)
		} else if strings.Contains(lines[i+1], "Out-Null") {
			t.Errorf("admin /setowner at line %d must capture icacls output, not discard it via Out-Null (root cause must reach the throw)", i+1)
		}
		if i+2 >= len(lines) || !strings.Contains(lines[i+2], "$LASTEXITCODE") || !strings.Contains(lines[i+2], "throw") || !strings.Contains(lines[i+2], "$ownerOut") {
			t.Errorf("admin /setowner after line %d must check $LASTEXITCODE and throw embedding the captured $ownerOut on failure (loud, F06)", i)
		}
		owners++
	}
	if owners == 0 {
		t.Error("expected at least one admin ACL repair site to pin owner repair on (F06)")
	}
	if got := strings.Count(body, "& icacls.exe $AdminKeys /setowner 'SYSTEM'"); got != owners {
		t.Errorf("owner repair must appear exactly at the shared-admin sites and nowhere else in the body (per-user files unchanged): %d /setowner statements vs %d admin ACL sites (F06)", got, owners)
	}
}

func TestSSHServerApply_RestartIsDetached(t *testing.T) {
	script := sshServerFullApplyScript()
	if sshServerBareSessionKillRe.MatchString(script) {
		t.Error("apply must not restart/stop sshd inline (kills the managed session before Emit-OK, F02): use Invoke-DetachedSshdRestart")
	}
	if strings.Count(script, "Invoke-DetachedSshdRestart") < 2 {
		t.Error("apply must route the DesiredState stop and the config-change restart through Invoke-DetachedSshdRestart (helper def + single pre-Emit-OK dispatch, R2/R3)")
	}
	if !strings.Contains(script, "Emit-OK") {
		t.Error("apply must still report through the JSON envelope")
	}
}

func TestSSHServerDelete_RestartIsDetached(t *testing.T) {
	script := sshServerFullDeleteScript()
	if sshServerBareSessionKillRe.MatchString(script) {
		t.Error("delete must not restart sshd inline (kills the managed session before Emit-OK, F02): use Invoke-DetachedSshdRestart")
	}
	if !strings.Contains(script, "Invoke-DetachedSshdRestart") {
		t.Error("delete must schedule the post-restore restart via Invoke-DetachedSshdRestart")
	}
}

func TestSSHServerDelete_PreservesUnmanagedAdminKeys(t *testing.T) {
	body := psSSHServerDeleteBody
	// Marker gate: the admin-file section must only run when a managed
	// BEGIN block is present; otherwise the file is left byte-identical.
	if !strings.Contains(body, "$adminSawManaged") {
		t.Error("delete must gate the administrators_authorized_keys section on a managed-marker check (F01)")
	}
	if !strings.Contains(body, "leave it byte-identical") {
		t.Error("delete must document the leave-byte-identical path for unmanaged-only files")
	}
	// Residue guard: never delete when unmanaged entries remain.
	if !strings.Contains(body, "$residue") {
		t.Error("delete must compute the unmanaged residue and only Remove-Item when it is empty (F01)")
	}
	// Gate containment (R3): Remove-Item on $AdminKeys must sit INSIDE
	// the if ($adminSawManaged) block — after the gate line and before
	// that block's closing brace (brace-matched). Moving the removal
	// outside the gate must fail this test.
	gateIdx := strings.Index(body, "if ($adminSawManaged) {")
	removeIdx := strings.Index(body, "Remove-Item -Path $AdminKeys")
	if gateIdx < 0 || removeIdx < 0 || removeIdx < gateIdx {
		t.Fatalf("delete Remove-Item on $AdminKeys must occur after the if ($adminSawManaged) gate (gate=%d remove=%d)", gateIdx, removeIdx)
	}
	openIdx := gateIdx + strings.Index(body[gateIdx:], "{")
	depth, endIdx := 0, -1
	for i := openIdx; i < len(body) && endIdx < 0; i++ {
		switch body[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				endIdx = i
			}
		}
	}
	if endIdx < 0 || removeIdx > endIdx {
		t.Errorf("delete Remove-Item on $AdminKeys must occur before the end of the if ($adminSawManaged) block (gate containment, R3)")
	}
	// Write-then-repair ordering: the admin Set-Content must precede its
	// Set-StrictKeyAcl repair (a repair before the rewrite is useless).
	writeIdx := strings.Index(body, "Set-Content -Path $AdminKeys")
	if writeIdx < 0 || !strings.Contains(body[writeIdx:], "Set-StrictKeyAcl $AdminKeys @()") {
		t.Error("delete admin-file write must be followed by its Set-StrictKeyAcl repair (R3)")
	}
	// Every admin-file rewrite must be followed by an ACL repair.
	writes := strings.Count(body, "Set-Content -Path $AdminKeys")
	repairs := strings.Count(body, "Set-StrictKeyAcl $AdminKeys @()")
	if writes == 0 {
		t.Error("delete admin section must still strip managed blocks (expected a Set-Content path)")
	}
	if writes != repairs {
		t.Errorf("every delete admin-file write must be ACL-repaired (F01): %d writes vs %d repairs", writes, repairs)
	}
	// Owner repair (F06): shared admin file only.
	assertSSHServerAdminOwnerRepair(t, body)
}

func TestSSHServerApply_AdminKeyAclRepair(t *testing.T) {
	body := psSSHServerApplyBody
	if !strings.Contains(body, "$adminSawManaged") {
		t.Error("apply must gate the empty-final admin branch on the managed-marker check (F01)")
	}
	// Both admin write paths (managed content + unmanaged-residue) must
	// repair the ACL: without it Set-Content flips ownership to the SSH
	// user and sshd rejects admin keys under StrictModes=yes.
	writes := strings.Count(body, "Set-Content -Path $AdminKeys")
	repairs := strings.Count(body, "Set-StrictKeyAcl $AdminKeys @()")
	if writes < 2 {
		t.Errorf("apply must keep both admin write paths, got %d", writes)
	}
	if writes != repairs {
		t.Errorf("every apply admin-file write must be ACL-repaired (F01): %d writes vs %d repairs", writes, repairs)
	}
	// Owner repair (F06): shared admin file only, at both write paths.
	assertSSHServerAdminOwnerRepair(t, body)
}

func TestSSHServerApply_UnmanagedPerUserKeysUntouched(t *testing.T) {
	body := psSSHServerApplyBody
	if !strings.Contains(body, "$sawManaged") {
		t.Error("apply per-user section must track whether a managed block exists for the user (F01)")
	}
	if !strings.Contains(body, "leave it byte-identical") {
		t.Error("apply must leave unmanaged-only per-user files byte-identical on empty desired content (F01)")
	}
}

// ---------------------------------------------------------------------------
// F05/F06 regression — real join separators + line-count invariants
// ---------------------------------------------------------------------------

// TestSSHServerScripts_NoLiteralJoinSeparators pins F05/F06: in
// PowerShell a double-quoted "\r\n" / "\n" is literal backslash text
// (the PS escape is the backtick, unavailable inside Go raw-string
// consts), so joining with it glued whole files onto one physical line.
// File writes must join with [Environment]::NewLine (real CRLF) and
// managed-key state strings with [char]10 (real LF). The -split regex
// sites are CORRECT as regex and must stay untouched.
func TestSSHServerScripts_NoLiteralJoinSeparators(t *testing.T) {
	scripts := map[string]string{
		"read":   psSSHServerHeader + psSSHServerReadBody,
		"apply":  sshServerFullApplyScript(),
		"delete": sshServerFullDeleteScript(),
	}
	for name, script := range scripts {
		for _, bad := range []string{"-join \"\\r\\n\"", "-join \"\\n\""} {
			if strings.Contains(script, bad) {
				t.Errorf("%s script must not contain literal join separator %q (glues files to one line, F05/F06)", name, bad)
			}
		}
		// The regex split sites keep their (correct) regex escapes.
		if !strings.Contains(script, "-split \"\\r?\\n\"") {
			t.Errorf("%s script must keep the regex -split line splitting (correct as regex, F05/F06)", name)
		}
	}
	if got := strings.Count(scripts["apply"], "-join [Environment]::NewLine"); got < 4 {
		t.Errorf("apply file joins must use [Environment]::NewLine (config, per-user x2, shared admin), got %d sites (F05/F06)", got)
	}
	if got := strings.Count(scripts["delete"], "-join [Environment]::NewLine"); got < 2 {
		t.Errorf("delete file joins must use [Environment]::NewLine (config, admin strip), got %d sites (F05/F06)", got)
	}
	if got := strings.Count(scripts["read"], "-join [char]10"); got != 2 {
		t.Errorf("read managed-key state joins must use [char]10 (shared + per-user), got %d sites (F05/F06)", got)
	}
}

// TestSSHServerWriteSites_LineCountInvariant pins the F05/F06
// defence-in-depth: at both sshd_config write sites and both
// shared-admin write sites, the joined text must be asserted to split
// back (regex split is safe) to the expected line count BEFORE it is
// installed (tmp Move-Item / Set-Content), throwing a classify-able
// invalid_config error otherwise — a separator regression can then
// never install a glued one-line file.
func TestSSHServerWriteSites_LineCountInvariant(t *testing.T) {
	for name, body := range map[string]string{
		"apply":  psSSHServerApplyBody,
		"delete": psSSHServerDeleteBody,
	} {
		if !strings.Contains(body, "@($newContent -split \"\\r?\\n\")") {
			t.Errorf("%s sshd_config write must split the joined content back for the line-count invariant (F05)", name)
		}
		if !strings.Contains(body, "sshd_config validation failed: joined content does not split back to the expected line count") {
			t.Errorf("%s sshd_config invariant must throw a classify-able invalid_config error before installing (F05)", name)
		}
		if !strings.Contains(body, "@($joined -split \"\\r?\\n\")") {
			t.Errorf("%s shared-admin write must split the joined content back for the line-count invariant (F06)", name)
		}
		if !strings.Contains(body, "administrators_authorized_keys validation failed: joined content does not split back to the expected line count") {
			t.Errorf("%s shared-admin invariant must throw a classify-able invalid_config error before Set-Content (F06)", name)
		}
		// The invariant must guard the install, not trail it: the
		// config invariant precedes the tmp Move-Item and the admin
		// invariant precedes the admin Set-Content writes.
		cfgInv := strings.Index(body, "sshd_config validation failed: joined content")
		adminInv := strings.Index(body, "administrators_authorized_keys validation failed: joined content")
		moveIdx := strings.Index(body, "Move-Item -Path $tmp -Destination $CfgPath")
		writeIdx := strings.Index(body, "Set-Content -Path $AdminKeys")
		if cfgInv < 0 || moveIdx < 0 || cfgInv > moveIdx {
			t.Errorf("%s sshd_config invariant (offset %d) must precede the tmp Move-Item install (offset %d, F05)", name, cfgInv, moveIdx)
		}
		if adminInv < 0 || writeIdx < 0 || adminInv > writeIdx {
			t.Errorf("%s shared-admin invariant (offset %d) must precede the admin Set-Content writes (offset %d, F06)", name, adminInv, writeIdx)
		}
	}
}

// ---------------------------------------------------------------------------
// F08 regression — sshd_config install ACL repair + trailing-blank trim
// ---------------------------------------------------------------------------

// TestSSHServerConfigInstall_AclRepairAfterMoveItem pins F08: both
// sshd_config install sites (apply tmp Move-Item, delete tmp
// Move-Item) must REPAIR the installed ACL immediately after the
// rename, because the same-volume Move-Item preserves the temp file's
// ssh-directory-inherited descriptor (SYSTEM/Administrators (I)(F)
// plus Authenticated Users (I)(RX)) instead of the strict baseline
// (non-inherited SYSTEM:(F) + Administrators:(F)). The repair must
// capture the icacls output (never Out-Null) and throw embedding it
// single-lined on a non-zero exit — loud via the outer catch's
// Emit-Err, mirroring the admin-key /setowner repairs — and it must
// run on EVERY install (it sits unconditionally in the install block,
// which itself runs only on the config write path), ordered after
// Move-Item and before any read-back/restart dispatch. No /setowner
// for the config: live evidence shows Move-Item preserves the owner
// (BUILTIN\Administrators), unlike the Set-Content key rewrites.
func TestSSHServerConfigInstall_AclRepairAfterMoveItem(t *testing.T) {
	const aclStmt = "$cfgAclOut = & icacls.exe $CfgPath /inheritance:r /grant:r 'SYSTEM:(F)' /grant:r 'Administrators:(F)' 2>&1"
	bodies := map[string]string{
		"apply":  psSSHServerApplyBody,
		"delete": psSSHServerDeleteBody,
	}
	for name, body := range bodies {
		if got := strings.Count(body, aclStmt); got != 1 {
			t.Errorf("%s sshd_config install must carry exactly one ACL-repair icacls statement (capture var, /inheritance:r, SYSTEM:(F) + Administrators:(F) grants), got %d (F08)", name, got)
		}
		if got := strings.Count(body, "& icacls.exe $CfgPath"); got != 1 {
			t.Errorf("%s must not carry any other icacls on $CfgPath besides the ACL repair, got %d (F08)", name, got)
		}
		if strings.Contains(body, "$CfgPath /setowner") {
			t.Errorf("%s sshd_config repair must NOT /setowner (Move-Item preserves the BUILTIN\\Administrators owner, F08)", name)
		}
		lines := strings.Split(body, "\n")
		aclLine := -1
		for i, ln := range lines {
			if strings.Contains(ln, "$cfgAclOut = & icacls.exe $CfgPath") {
				aclLine = i
				if strings.Contains(ln, "Out-Null") {
					t.Errorf("%s ACL repair at line %d must capture icacls output in $cfgAclOut, not discard it via Out-Null (F08)", name, i)
				}
			}
		}
		if aclLine < 0 {
			t.Fatalf("%s ACL repair statement not found (F08)", name)
		}
		if aclLine+1 >= len(lines) {
			t.Fatalf("%s ACL repair at line %d has no following throw check (F08)", name, aclLine)
		}
		next := lines[aclLine+1]
		for _, want := range []string{"if ($LASTEXITCODE -ne 0)", "throw", "icacls ACL repair failed for sshd_config (exit ", "$cfgAclOut", "-replace '\\s+', ' '"} {
			if !strings.Contains(next, want) {
				t.Errorf("%s line after ACL repair must check $LASTEXITCODE and throw embedding the captured $cfgAclOut single-lined (loud, F08), missing %q in %q", name, want, next)
			}
		}
		moveIdx := strings.Index(body, "Move-Item -Path $tmp -Destination $CfgPath")
		aclIdx := strings.Index(body, aclStmt)
		if moveIdx < 0 || aclIdx < moveIdx {
			t.Errorf("%s ACL repair (offset %d) must follow the tmp Move-Item install (offset %d, F08)", name, aclIdx, moveIdx)
		}
		// Ordered before any subsequent read-back / restart dispatch:
		// apply re-validates the live config (sshd -t read-back) right
		// after install and dispatches the detached restart only
		// before Emit-OK; delete records the restart intent right
		// after install and dispatches likewise before Emit-OK.
		var boundaryDesc string
		var boundaryIdx int
		if name == "apply" {
			rel := strings.Index(body[moveIdx:], "Invoke-SshdValidate $Sshd '-t' 'live recheck after write'")
			boundaryIdx = moveIdx + rel
			boundaryDesc = "the post-install sshd -t read-back"
			dispatchIdx := strings.Index(body, "Invoke-DetachedSshdRestart -Stop:$pendingStop")
			if dispatchIdx >= 0 && aclIdx > dispatchIdx {
				t.Errorf("%s ACL repair (offset %d) must precede the detached restart dispatch (offset %d, F08)", name, aclIdx, dispatchIdx)
			}
		} else {
			boundaryIdx = strings.Index(body, "$pendingRestart = $true")
			boundaryDesc = "the post-install restart-intent recording"
		}
		if rel := boundaryIdx; rel < 0 || aclIdx > rel {
			t.Errorf("%s ACL repair (offset %d) must precede %s (offset %d, F08)", name, aclIdx, boundaryDesc, boundaryIdx)
		}
	}

	// Classifier half (mirror TestSSHServerClassify_SetownerDenied...):
	// the throw embeds the captured icacls output, and a denied
	// output ("Access is denied") matches the existing first-row
	// permission_denied patterns — no new classifier pattern. A bare
	// exit-code-only message must NOT classify.
	var pat string
	for _, ln := range strings.Split(psSSHServerHeader, "\n") {
		if !strings.Contains(ln, "'permission_denied'") {
			continue
		}
		start := strings.Index(ln, "'")
		end := strings.Index(ln, "', 'permission_denied'")
		if start < 0 || end < 0 || end <= start {
			t.Fatalf("cannot extract permission_denied pattern from classifier row: %q", ln)
		}
		pat = ln[start+1 : end]
		break
	}
	if pat == "" {
		t.Fatal("permission_denied classifier row not found in psSSHServerHeader")
	}
	re := regexp.MustCompile("(?i)" + pat)
	denied := "icacls ACL repair failed for sshd_config (exit 5): Access is denied."
	if !re.MatchString(denied) {
		t.Errorf("denied config ACL-repair message must match the permission_denied classifier pattern %q: %q (F08)", pat, denied)
	}
	bare := "icacls ACL repair failed for sshd_config (exit 5)"
	if re.MatchString(bare) {
		t.Errorf("bare exit-code-only ACL-repair message must not match permission_denied (capture+embed is required): %q (F08)", bare)
	}
}

// TestSSHServerConfigRewrite_TrimsTrailingBlanks pins the F08 hygiene
// half: Get-SSHGlobals splits the raw config on CRLF, so each
// trailing CRLF leaves an empty element at the end of the assembled
// line list; preserved verbatim (with Set-Content adding its own
// final CRLF) blank lines accumulated per rewrite (live 10 -> 11 ->
// 12). Both config rewrite sites must drop trailing empty lines from
// the ASSEMBLED list ($newLines, after the Tail append) BEFORE the
// join, with the split-back invariant comparing against the trimmed
// count. Interior blanks stay preserved; the key-assembly lists gain
// their own F15 tail trim on the pre-append lists (never on $out).
func TestSSHServerConfigRewrite_TrimsTrailingBlanks(t *testing.T) {
	const trimStmt = "while ($newLines.Count -gt 0 -and $newLines[$newLines.Count - 1] -eq '') { $newLines = @($newLines | Select-Object -First ($newLines.Count - 1)) }"
	for name, body := range map[string]string{
		"apply":  psSSHServerApplyBody,
		"delete": psSSHServerDeleteBody,
	} {
		if got := strings.Count(body, trimStmt); got != 1 {
			t.Errorf("%s sshd_config rewrite must trim trailing blank lines from the assembled list exactly once (F08), got %d", name, got)
		}
		tailIdx := strings.Index(body, "if ($parsed.Tail.Count -gt 0)")
		trimIdx := strings.Index(body, trimStmt)
		joinIdx := strings.Index(body, "$newContent = ($newLines -join [Environment]::NewLine)")
		invIdx := strings.Index(body, "sshd_config validation failed: joined content does not split back to the expected line count")
		if tailIdx < 0 || trimIdx <= tailIdx {
			t.Errorf("%s trailing-blank trim (offset %d) must follow the Tail append (offset %d, F08)", name, trimIdx, tailIdx)
		}
		if trimIdx < 0 || joinIdx <= trimIdx {
			t.Errorf("%s trailing-blank trim (offset %d) must precede the config join (offset %d, F08)", name, trimIdx, joinIdx)
		}
		if invIdx <= joinIdx {
			t.Errorf("%s split-back invariant (offset %d) must follow the trimmed join (offset %d, F08)", name, invIdx, joinIdx)
		}
		if !strings.Contains(body, "@($newContent -split \"\\r?\\n\")).Count -ne $newLines.Count") {
			t.Errorf("%s split-back invariant must compare against the TRIMMED line count ($newLines.Count after the trim, F08)", name)
		}
		// The config trim must not move onto the assembled key output:
		// F15 trims the pre-append key lists ($keptLines/$unmanaged),
		// never $out after the managed block has been appended (F08/F15).
		if strings.Contains(body, "while ($out.Count") {
			t.Errorf("%s trailing-blank trim must not leak onto the assembled $out key output (F08/F15)", name)
		}
	}
}

// ---------------------------------------------------------------------------
// Review LOWs (folded into the unvalidated F01/F02 fix, lab DOWN)
// ---------------------------------------------------------------------------

// TestSSHServerMarkerGateAnchored pins LOW 1: both the apply and delete
// admin-file gates must anchor the marker match to line start
// ((?m)^...), mirroring the per-line strip logic. A key comment merely
// containing the marker text mid-line must NOT count as managed,
// otherwise an unmanaged file would be rewritten/deleted.
func TestSSHServerMarkerGateAnchored(t *testing.T) {
	const anchored = "(?m)^# BEGIN terraform windows_ssh_server user:"
	for name, body := range map[string]string{
		"apply":  psSSHServerApplyBody,
		"delete": psSSHServerDeleteBody,
	} {
		if !strings.Contains(body, anchored) {
			t.Errorf("%s marker gate must anchor to line start: %q", name, anchored)
		}
		if strings.Contains(body, "-match '# BEGIN terraform windows_ssh_server user:'") {
			t.Errorf("%s still contains the unanchored marker gate", name)
		}
	}
	// Pin the anchored semantics in Go (mirrors PowerShell (?m)^):
	// a line-start marker counts, a mid-line substring does not.
	re := regexp.MustCompile(`(?m)^# BEGIN terraform windows_ssh_server user:`)
	if !re.MatchString("ssh-ed25519 AAAA alice\n# BEGIN terraform windows_ssh_server user:alice\nkey\n") {
		t.Error("anchored gate must match a line-start marker")
	}
	if re.MatchString("ssh-ed25519 AAAA note: see # BEGIN terraform windows_ssh_server user:alice for details") {
		t.Error("anchored gate must NOT match marker text appearing mid-line")
	}
}

// TestSSHServerDetachedRestart_LogsOutcome pins LOW 2 (path hardened
// by F07): the detached grandchild must leave its outcome somewhere
// observable — the ABSOLUTE %SystemRoot%\Temp log documented in the
// helper comment and the resource description (valid in both user and
// SYSTEM contexts, unlike the context-dependent $env:TEMP), plus a
// matching .err file for unhandled grandchild errors — while the
// detached/delayed mechanics themselves stay unchanged.
func TestSSHServerDetachedRestart_LogsOutcome(t *testing.T) {
	const logName = "terraform-windows_ssh_server-sshd-restart.log"
	if !strings.Contains(psSSHServerDetachedRestart, logName) {
		t.Errorf("detached helper must log its outcome to %q", logName)
	}
	if !strings.Contains(psSSHServerDetachedRestart, "Add-Content") {
		t.Error("detached helper must append its outcome via Add-Content")
	}
	for _, frag := range []string{
		"$logPath = Join-Path $env:SystemRoot 'Temp\\terraform-windows_ssh_server-sshd-restart.log'",
		"$errPath = Join-Path $env:SystemRoot 'Temp\\terraform-windows_ssh_server-sshd-restart.err'",
	} {
		if !strings.Contains(psSSHServerDetachedRestart, frag) {
			t.Errorf("detached helper must resolve the absolute outcome path %q (F07)", frag)
		}
	}
	if strings.Contains(psSSHServerDetachedRestart, "Join-Path $env:TEMP") {
		t.Error("detached helper must not resolve outcome paths under the context-dependent $env:TEMP (F07)")
	}
	if !strings.Contains(psSSHServerDetachedRestart, "Start-Sleep") ||
		!strings.Contains(psSSHServerDetachedRestart, "Invoke-CimMethod") {
		t.Error("detached helper must keep the delay + detach mechanics (transport constraint F02, launch F07)")
	}
}

// TestSSHServerApply_StopIsDetached pins LOW 3: the DesiredState=stopped
// branch must stay routed through the detached helper (never an inline
// Stop-Service, which would kill the managed session before Emit-OK).
// The stop lands ~5 s after launch; since F23a the envelope carries
// detached_action=stop and the Go layer verifies the stop landed
// (bounded inverse poll) before returning success, reporting stopped —
// no longer eventually consistent.
func TestSSHServerApply_StopIsDetached(t *testing.T) {
	script := sshServerFullApplyScript()
	if !strings.Contains(script, "Invoke-DetachedSshdRestart -Stop") {
		t.Error("apply must schedule DesiredState=stopped via Invoke-DetachedSshdRestart -Stop (never inline)")
	}
	if sshServerBareSessionKillRe.MatchString(script) {
		t.Error("apply must not stop/restart sshd inline (kills the managed session before Emit-OK, F02)")
	}
}

// ---------------------------------------------------------------------------
// Review R1/R2/R3 + F07 — spawn mechanism (CIM), encoded launch, scheduling
// ---------------------------------------------------------------------------

// TestSSHServerDetachedRestart_SpawnMechanismCIM pins F07 (replacing
// the R1 redirect-target test): the grandchild must be spawned via CIM
// Win32_Process.Create — owned by the WMI service, independent of the
// SSH session/job. The earlier Start-Process child stayed in the
// session job and was killed during its 5 s sleep at session teardown,
// silently losing the restart (no outcome log >=16 s after dispatch).
// The CIM spawn inherits no stdout/stderr pipes at all, so no redirects
// are needed (the R1 identical-redirect-target constraint is moot),
// and the launch ReturnValue must be checked with a throw on non-zero
// so a launch failure is loud (outer catch -> Emit-Err).
func TestSSHServerDetachedRestart_SpawnMechanismCIM(t *testing.T) {
	helper := psSSHServerDetachedRestart
	if !strings.Contains(helper, "Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmdLine }") {
		t.Error("detached helper must spawn the grandchild via CIM Win32_Process.Create (F07)")
	}
	if strings.Contains(helper, "Start-Process") {
		t.Error("detached helper must not use Start-Process: its child remains in the SSH session job and died during the 5s sleep (F07)")
	}
	for _, frag := range []string{"-RedirectStandardOutput", "-RedirectStandardError"} {
		if strings.Contains(helper, frag) {
			t.Errorf("CIM spawn needs no %q redirect (no pipe inheritance at all, F07)", frag)
		}
	}
	if !strings.Contains(helper, "if ($created.ReturnValue -ne 0) { throw (") {
		t.Error("detached helper must throw on a non-zero Win32_Process.Create ReturnValue (loud failure, F07)")
	}
}

// TestSSHServerDetachedRestart_UsesEncodedCommand pins R1/R4
// (retained under the F07 CIM spawn): the grandchild script (which
// embeds double quotes) must be launched via -EncodedCommand carrying
// Unicode base64, never via -Command.
func TestSSHServerDetachedRestart_UsesEncodedCommand(t *testing.T) {
	helper := psSSHServerDetachedRestart
	if !strings.Contains(helper, "[Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($cmd))") {
		t.Error("grandchild script must be Unicode-base64 encoded for -EncodedCommand (R1/R4)")
	}
	if !strings.Contains(helper, "$cmdLine = 'powershell.exe -NoProfile -NonInteractive -EncodedCommand ' + $enc") {
		t.Error("grandchild must launch via -EncodedCommand in the CIM CommandLine (R1/R4, F07)")
	}
	if strings.Contains(helper, "'-Command'") || strings.Contains(helper, " -Command ") {
		t.Error("grandchild must not use -Command: embedded-quote handling mangles it (R4)")
	}
	// The actual CIM Create statement (not a comment mention) must
	// create Win32_Process with the encoded CommandLine.
	found := false
	for _, ln := range strings.Split(helper, "\n") {
		trimmed := strings.TrimSpace(ln)
		if strings.HasPrefix(trimmed, "#") || !strings.Contains(trimmed, "Invoke-CimMethod") {
			continue
		}
		found = true
		if !strings.Contains(trimmed, "Win32_Process") || !strings.Contains(trimmed, "CommandLine = $cmdLine") {
			t.Errorf("CIM launch statement must create Win32_Process with the encoded CommandLine: %s", trimmed)
		}
	}
	if !found {
		t.Error("detached helper must contain an Invoke-CimMethod launch statement")
	}
}

// TestSSHServerDetachedRestart_ScheduledImmediatelyBeforeEmitOK pins R2:
// in BOTH the apply and delete bodies there is exactly one actual
// invocation line (comment mentions and the helper definition excluded),
// it sits after the read-back / firewall-removal markers, and only the
// dispatch block's closing brace stands between it and Emit-OK — so the
// 5 s fuse starts at envelope flush, never before remaining script work.
func TestSSHServerDetachedRestart_ScheduledImmediatelyBeforeEmitOK(t *testing.T) {
	assertOnlyBraceBetween := func(t *testing.T, body string, inv, emit int) {
		t.Helper()
		lines := strings.Split(body, "\n")
		for i := inv + 1; i < emit; i++ {
			if trimmed := strings.TrimSpace(lines[i]); trimmed != "" && trimmed != "}" {
				t.Errorf("only the dispatch closing brace may stand between the invocation (line %d) and Emit-OK (line %d); line %d is %q", inv, emit, i, trimmed)
			}
		}
	}

	t.Run("apply", func(t *testing.T) {
		body := psSSHServerApplyBody
		inv := sshServerInvocationLines(body)
		if len(inv) != 1 {
			t.Fatalf("apply body must contain exactly one Invoke-DetachedSshdRestart invocation line, got %d at lines %v", len(inv), inv)
		}
		readback := sshServerLineIndex(body, "$fps = @(Get-HostKeyFingerprints $SSHDir $Keygen)")
		emit := sshServerLineIndex(body, "Emit-OK $data")
		if readback < 0 || emit < 0 {
			t.Fatalf("apply body markers missing (readback=%d emit=%d)", readback, emit)
		}
		if inv[0] <= readback {
			t.Errorf("apply invocation (line %d) must occur after the read-back block (line %d) so the 5s fuse cannot burn during it (R2)", inv[0], readback)
		}
		if inv[0] >= emit {
			t.Errorf("apply invocation (line %d) must occur before Emit-OK (line %d, R2)", inv[0], emit)
		}
		assertOnlyBraceBetween(t, body, inv[0], emit)
		// Single dispatch carries the stop precedence: -Stop bound to
		// the pending-stop flag (pendingRestart is only set when no
		// stop is scheduled).
		line := strings.Split(body, "\n")[inv[0]]
		if !strings.Contains(line, "Invoke-DetachedSshdRestart -Stop:$pendingStop") {
			t.Errorf("apply dispatch must bind -Stop to $pendingStop (stop wins over restart, R2), got %q", strings.TrimSpace(line))
		}
	})

	t.Run("delete", func(t *testing.T) {
		body := psSSHServerDeleteBody
		inv := sshServerInvocationLines(body)
		if len(inv) != 1 {
			t.Fatalf("delete body must contain exactly one Invoke-DetachedSshdRestart invocation line, got %d at lines %v", len(inv), inv)
		}
		fwRemoval := sshServerLineIndex(body, "Remove-NetFirewallRule -Name $FwRuleName")
		startSvc := sshServerLineIndex(body, "$cur = Get-Service -Name sshd")
		emit := sshServerLineIndex(body, "Emit-OK @{ deleted = $true; detached_action = $detachedAction; legacy_firewall_removed = @($legacyFwRemoved) }")
		if fwRemoval < 0 || startSvc < 0 || emit < 0 {
			t.Fatalf("delete body markers missing (fwRemoval=%d startSvc=%d emit=%d)", fwRemoval, startSvc, emit)
		}
		if inv[0] <= fwRemoval || inv[0] <= startSvc {
			t.Errorf("delete invocation (line %d) must occur after firewall removal (line %d) and the Start-Service block (line %d) (R2)", inv[0], fwRemoval, startSvc)
		}
		if inv[0] >= emit {
			t.Errorf("delete invocation (line %d) must occur before Emit-OK (line %d, R2)", inv[0], emit)
		}
		assertOnlyBraceBetween(t, body, inv[0], emit)
	})
}

// ---------------------------------------------------------------------------
// F14 regression — managed-block emission must parenthesize concatenations
// ---------------------------------------------------------------------------

// sshServerSplitTopLevelCommas splits s at commas that are neither nested
// inside parentheses nor inside a single-quoted PowerShell literal (a
// doubled single quote is an escaped quote inside such a literal). It
// mirrors just enough of PowerShell expression structure to count the
// elements of an @(...) array construction in a script-shape pin.
func sshServerSplitTopLevelCommas(s string) []string {
	var parts []string
	depth := 0
	inQuote := false
	start := 0
	for i := 0; i < len(s); i++ {
		switch {
		case inQuote:
			if s[i] == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++ // '' escape: skip both quotes
				} else {
					inQuote = false
				}
			}
		case s[i] == '\'':
			inQuote = true
		case s[i] == '(':
			depth++
		case s[i] == ')':
			depth--
		case s[i] == ',' && depth == 0:
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	return append(parts, s[start:])
}

// sshServerRenderManagedElem renders one element of the managed-block
// @(...) construction for a known $uname/$content pair. Only two shapes
// render: the bare $content element, and a PARENTHESIZED single-quoted
// literal concatenation ('...' + $uname). An unparenthesized concatenation
// returns ok=false — in PowerShell ',' binds tighter than '+', so that
// shape does not produce separate BEGIN/content/END elements at all (F14).
func sshServerRenderManagedElem(elem, uname, content string) (string, bool) {
	elem = strings.TrimSpace(elem)
	if elem == "$content" {
		return content, true
	}
	const suffix = "' + $uname"
	if len(elem) < 2 || elem[0] != '(' || elem[len(elem)-1] != ')' {
		return "", false
	}
	inner := strings.TrimSpace(elem[1 : len(elem)-1])
	if !strings.HasPrefix(inner, "'") || !strings.HasSuffix(inner, suffix) {
		return "", false
	}
	lit := inner[1 : len(inner)-len(suffix)]
	if strings.Contains(lit, "'") {
		return "", false
	}
	return lit + uname, true
}

// TestSSHServerApply_ManagedBlockEmissionParenthesized pins F14: both
// managed-block emission sites in the apply body (per-user file and
// shared administrators file) must build the block as
//
//	$out += @(('# BEGIN ... user:' + $uname), $content, ('# END ... user:' + $uname))
//
// with each concatenation parenthesized. Unparenthesized, PowerShell's
// comma binds tighter than '+', so the whole construction space-joins
// into ONE glued BEGIN/content/END line: Read-ManagedKeys never finds an
// own-line END, the read-back is empty, and authorized_keys goes null
// (every CREATE/UPDATE with keys fails inconsistent; the managed key is
// silently inert). The round-trip half renders each site's three elements
// in Go and runs the anchored BEGIN/END line parse over them, pinning
// BEGIN line, content element(s) and END line as separate array elements
// as far as string shape allows (Go unit tests cannot execute PowerShell;
// the live round-trip is the acceptance campaign's job).
func TestSSHServerApply_ManagedBlockEmissionParenthesized(t *testing.T) {
	body := psSSHServerApplyBody
	const wantBlock = "@(('# BEGIN terraform windows_ssh_server user:' + $uname), $content, ('# END terraform windows_ssh_server user:' + $uname))"
	if got := strings.Count(body, wantBlock); got != 2 {
		t.Errorf("apply body must contain the parenthesized 3-element managed-block construction at BOTH the per-user and shared-admin sites (F14), got %d", got)
	}
	if got := strings.Count(sshServerFullApplyScript(), wantBlock); got != 2 {
		t.Errorf("composed apply script must contain the parenthesized managed-block construction exactly twice (F14), got %d", got)
	}
	// The glued form must be absent: `@('# BEGIN...' + $uname, $content`.
	if strings.Contains(body, "@('# BEGIN terraform windows_ssh_server user:' + $uname, $content") {
		t.Error("apply body still contains the unparenthesized glued managed-block construction `@('# BEGIN...' + $uname, $content` (F14: ',' binds tighter than '+')")
	}
	if strings.Contains(body, "@('# BEGIN") {
		t.Error("apply body must not open a managed-block array with an unparenthesized `@('# BEGIN...` literal (F14)")
	}
	gluedRe := regexp.MustCompile(`@\('# BEGIN[^\n]*\+ \$uname, \$content`)
	if gluedRe.MatchString(body) {
		t.Error("apply body still matches the unparenthesized `@('# BEGIN ... + $uname, $content` pattern (F14)")
	}

	// Collect the emission sites (trimmed lines) and pin their identity:
	// site 0 is the per-user block (after $out = @($unmanaged), before the
	// per-user Set-Content), site 1 is the shared-admin block (inside the
	// $adminUsers loop, before the admin join).
	var sites []string
	for _, ln := range strings.Split(body, "\n") {
		if strings.Contains(ln, "$out += @(") && strings.Contains(ln, "# BEGIN terraform windows_ssh_server user:") {
			sites = append(sites, strings.TrimSpace(ln))
		}
	}
	if len(sites) != 2 {
		t.Fatalf("expected exactly 2 managed-block emission sites in the apply body, got %d: %v (F14)", len(sites), sites)
	}
	first := strings.Index(body, wantBlock)
	second := -1
	if first >= 0 {
		if rel := strings.Index(body[first+len(wantBlock):], wantBlock); rel >= 0 {
			second = first + len(wantBlock) + rel
		}
	}
	if first < 0 || second < 0 {
		t.Fatalf("both parenthesized emission sites must be locatable (first=%d second=%d, F14)", first, second)
	}
	unmanagedIdx := strings.Index(body, "$out = @($unmanaged)")
	perUserWriteRel := strings.Index(body[first:], "Set-Content -Path $f -Value $final")
	perUserWriteIdx := -1
	if perUserWriteRel >= 0 {
		perUserWriteIdx = first + perUserWriteRel
	}
	if unmanagedIdx < 0 || first <= unmanagedIdx || perUserWriteIdx <= first {
		t.Errorf("first emission site (offset %d) must be the per-user block: after $out = @($unmanaged) (offset %d) and before the per-user Set-Content (offset %d, F14)", first, unmanagedIdx, perUserWriteIdx)
	}
	adminLoopIdx := strings.LastIndex(body[:second], "foreach ($uname in $adminUsers)")
	adminJoinRel := strings.Index(body[second:], "$joined = ($out -join [Environment]::NewLine)")
	if adminLoopIdx < 0 || second <= adminLoopIdx || adminJoinRel < 0 {
		t.Errorf("second emission site (offset %d) must be the shared-admin block: inside foreach ($uname in $adminUsers) (offset %d) and before the admin join (relative offset %d, F14)", second, adminLoopIdx, adminJoinRel)
	}

	wantLine := "$out += " + wantBlock
	const uname, content = "alice", "ssh-ed25519 AAAA alice@tfacc"
	wantLines := []string{"# BEGIN terraform windows_ssh_server user:" + uname, content, "# END terraform windows_ssh_server user:" + uname}
	beginRe := regexp.MustCompile(`^# BEGIN terraform windows_ssh_server user:(.+)$`)
	endRe := regexp.MustCompile(`^# END terraform windows_ssh_server user:(.+)$`)
	for i, site := range sites {
		if site != wantLine {
			t.Errorf("emission site %d must be exactly %q (F14), got %q", i, wantLine, site)
		}
		open := strings.Index(site, "@(")
		if open < 0 || !strings.HasSuffix(site, ")") {
			t.Errorf("emission site %d: cannot extract the @(...) construction from %q (F14)", i, site)
			continue
		}
		elems := sshServerSplitTopLevelCommas(site[open+2 : len(site)-1])
		if len(elems) != 3 {
			t.Errorf("emission site %d: managed block must have 3 array elements (BEGIN, content, END), got %d: %q (F14)", i, len(elems), elems)
			continue
		}
		var lines []string
		for _, el := range elems {
			rendered, ok := sshServerRenderManagedElem(el, uname, content)
			if !ok {
				t.Errorf("emission site %d element %q is neither $content nor a parenthesized ('...' + $uname) concatenation — unparenthesized, ',' binds tighter than '+' and BEGIN/content/END glue onto one line (F14)", i, strings.TrimSpace(el))
				continue
			}
			lines = append(lines, rendered)
		}
		if len(lines) != 3 {
			continue
		}
		for j, want := range wantLines {
			if lines[j] != want {
				t.Errorf("emission site %d rendered line %d = %q, want own-line %q (F14 round-trip shape)", i, j, lines[j], want)
			}
		}
		if strings.Contains(lines[0], "# END") || strings.Contains(lines[2], "# BEGIN") {
			t.Errorf("emission site %d: BEGIN and END must be separate own-line elements, got %q (F14)", i, lines)
		}
		// Round-trip: the anchored BEGIN/END parse (Read-ManagedKeys shape)
		// over the rendered elements must recover the content element.
		parsed := map[string]string{}
		inManaged := false
		curUser := ""
		var buf []string
		for _, ln := range lines {
			if m := beginRe.FindStringSubmatch(ln); m != nil {
				curUser, inManaged, buf = m[1], true, nil
				continue
			}
			if m := endRe.FindStringSubmatch(ln); m != nil {
				if inManaged && m[1] == curUser {
					parsed[curUser] = strings.Join(buf, "\n")
				}
				inManaged = false
				continue
			}
			if inManaged {
				buf = append(buf, ln)
			}
		}
		if parsed[uname] != content {
			t.Errorf("emission site %d: BEGIN/content/END round-trip must recover %q for %q, got %q (F14)", i, content, uname, parsed[uname])
		}
	}
}

// ---------------------------------------------------------------------------
// F15 regression — key assembly must trim the split-artifact tail
// ---------------------------------------------------------------------------

// TestSSHServerKeyAssembly_TrimsTrailingBlanks pins F15: both apply
// key-assembly sites split the existing file on CRLF, so a file-final
// CRLF leaves a trailing empty-string element; kept verbatim it lands
// immediately before the appended BEGIN marker (one spurious blank per
// rewrite, accumulating). The per-user ($unmanaged) and shared-admin
// ($keptLines) lists must therefore drop trailing empty-string
// elements — the F08 config-trim loop form, exact empty-string only
// (interior and whitespace-only lines preserved) — BEFORE the
// managed-block append, the join, and (admin) the split-back
// invariant's expected-count computation, which counts the trimmed
// $out. The delete-strip mirror trims $keptLines before its
// join/invariant; $residue below it keeps only lines non-empty after
// Trim(), so the trim cannot change residue/remove
// decisions. F08 config trims must remain, and no trim may move onto
// the assembled $out (after the block append).
func TestSSHServerKeyAssembly_TrimsTrailingBlanks(t *testing.T) {
	const keptTrim = "while ($keptLines.Count -gt 0 -and $keptLines[$keptLines.Count - 1] -eq '') { $keptLines = @($keptLines | Select-Object -First ($keptLines.Count - 1)) }"
	const unmanagedTrim = "while ($unmanaged.Count -gt 0 -and $unmanaged[$unmanaged.Count - 1] -eq '') { $unmanaged = @($unmanaged | Select-Object -First ($unmanaged.Count - 1)) }"
	const configTrim = "while ($newLines.Count -gt 0 -and $newLines[$newLines.Count - 1] -eq '') { $newLines = @($newLines | Select-Object -First ($newLines.Count - 1)) }"
	const wantBlock = "@(('# BEGIN terraform windows_ssh_server user:' + $uname), $content, ('# END terraform windows_ssh_server user:' + $uname))"

	body := psSSHServerApplyBody
	if got := strings.Count(body, keptTrim); got != 1 {
		t.Errorf("apply shared-admin assembly must trim trailing '' from $keptLines exactly once (F15), got %d", got)
	}
	if got := strings.Count(body, unmanagedTrim); got != 1 {
		t.Errorf("apply per-user assembly must trim trailing '' from $unmanaged exactly once (F15), got %d", got)
	}
	if got := strings.Count(sshServerFullApplyScript(), keptTrim); got != 1 {
		t.Errorf("composed apply script must contain the $keptLines trailing-'' trim exactly once (F15), got %d", got)
	}
	if got := strings.Count(sshServerFullApplyScript(), unmanagedTrim); got != 1 {
		t.Errorf("composed apply script must contain the $unmanaged trailing-'' trim exactly once (F15), got %d", got)
	}

	// Per-user site: after the split loop builds $unmanaged, before the
	// if/elseif chain, the BEGIN append, and the non-empty join.
	unmanagedTrimIdx := strings.Index(body, unmanagedTrim)
	perUserSplitIdx := strings.Index(body, "foreach ($ln in ($prev -split \"\\r?\\n\"))")
	chainIdx := strings.Index(body, "if ($content -eq '' -and -not $sawManaged) {")
	firstBlockIdx := strings.Index(body, wantBlock)
	perUserJoinIdx := strings.Index(body, "$final = (($out -join [Environment]::NewLine).Trim())")
	if perUserSplitIdx < 0 || unmanagedTrimIdx <= perUserSplitIdx {
		t.Errorf("per-user $unmanaged trim (offset %d) must follow its split loop (offset %d, F15)", unmanagedTrimIdx, perUserSplitIdx)
	}
	if unmanagedTrimIdx < 0 || chainIdx <= unmanagedTrimIdx {
		t.Errorf("per-user $unmanaged trim (offset %d) must precede the if/elseif chain (offset %d, F15)", unmanagedTrimIdx, chainIdx)
	}
	if firstBlockIdx <= unmanagedTrimIdx || unmanagedTrimIdx < 0 {
		t.Errorf("per-user $unmanaged trim (offset %d) must precede the BEGIN block append (offset %d, F15)", unmanagedTrimIdx, firstBlockIdx)
	}
	if perUserJoinIdx <= unmanagedTrimIdx || unmanagedTrimIdx < 0 {
		t.Errorf("per-user $unmanaged trim (offset %d) must precede the per-user join (offset %d, F15)", unmanagedTrimIdx, perUserJoinIdx)
	}

	// Shared-admin site: after the kept-lines loop, before
	// $out = @($keptLines), the BEGIN append, the join, the
	// expected-count computation, and the split-back invariant.
	keptTrimIdx := strings.Index(body, keptTrim)
	adminSplitIdx := strings.Index(body, "foreach ($ln in ($existing -split \"\\r?\\n\"))")
	adminOutIdx := strings.Index(body, "$out = @($keptLines)")
	secondBlockIdx := strings.LastIndex(body, wantBlock)
	adminJoinIdx := strings.Index(body, "$joined = ($out -join [Environment]::NewLine)")
	expectedIdx := strings.Index(body, "foreach ($el in $out) { $expectedLines +=")
	adminInvIdx := strings.Index(body, "administrators_authorized_keys validation failed: joined content does not split back to the expected line count")
	if adminSplitIdx < 0 || keptTrimIdx <= adminSplitIdx {
		t.Errorf("admin $keptLines trim (offset %d) must follow the kept-lines split loop (offset %d, F15)", keptTrimIdx, adminSplitIdx)
	}
	if keptTrimIdx < 0 || adminOutIdx <= keptTrimIdx {
		t.Errorf("admin $keptLines trim (offset %d) must precede $out = @($keptLines) (offset %d, F15)", keptTrimIdx, adminOutIdx)
	}
	if secondBlockIdx <= keptTrimIdx || keptTrimIdx < 0 {
		t.Errorf("admin $keptLines trim (offset %d) must precede the BEGIN block append (offset %d, F15)", keptTrimIdx, secondBlockIdx)
	}
	if adminJoinIdx <= keptTrimIdx || keptTrimIdx < 0 {
		t.Errorf("admin $keptLines trim (offset %d) must precede the admin join (offset %d, F15)", keptTrimIdx, adminJoinIdx)
	}
	if expectedIdx <= keptTrimIdx || keptTrimIdx < 0 {
		t.Errorf("admin expected-count computation (offset %d) must follow the $keptLines trim (offset %d) so it counts the trimmed list (F15)", expectedIdx, keptTrimIdx)
	}
	if adminInvIdx <= expectedIdx || expectedIdx < 0 {
		t.Errorf("admin split-back invariant (offset %d) must follow the expected-count computation (offset %d, F15)", adminInvIdx, expectedIdx)
	}
	if !strings.Contains(body, "-ne $expectedLines") {
		t.Error("admin split-back invariant must compare against the $out-derived $expectedLines computed after the trim (F15)")
	}

	// Negatives (existing style): no trim on the assembled $out, no
	// whitespace-tolerant predicate (only exact '' tail elements drop;
	// interior/whitespace-only user lines stay), and no glued
	// unparenthesized managed-block emission (F14 form stays absent).
	for name, b := range map[string]string{"apply": body, "delete": psSSHServerDeleteBody} {
		if strings.Contains(b, "while ($out.Count") {
			t.Errorf("%s trailing-'' trim must sit on the pre-append lists, never on the assembled $out (F15)", name)
		}
		if strings.Contains(b, "$keptLines[$keptLines.Count - 1].Trim()") || strings.Contains(b, "$unmanaged[$unmanaged.Count - 1].Trim()") {
			t.Errorf("%s trailing-blank trim must drop only exact '' elements, not Trim()-empty lines (F15)", name)
		}
	}
	if strings.Contains(body, "@('# BEGIN") {
		t.Error("apply body must not open a managed-block array with the unparenthesized glued `@('# BEGIN` form (F14/F15)")
	}
	// F08 config trims remain at both config rewrite sites.
	if got := strings.Count(body, configTrim); got != 1 {
		t.Errorf("apply sshd_config rewrite must keep its F08 trailing-blank trim exactly once (F15), got %d", got)
	}
	if got := strings.Count(psSSHServerDeleteBody, configTrim); got != 1 {
		t.Errorf("delete sshd_config rewrite must keep its F08 trailing-blank trim exactly once (F15), got %d", got)
	}

	// Delete-strip mirror: trim $keptLines before the join/invariant
	// and the $final Trim(); the residue computation (non-empty
	// Trim() lines only) stays intact after the join, so trailing ''
	// removal cannot change residue/remove decisions.
	del := psSSHServerDeleteBody
	if got := strings.Count(del, keptTrim); got != 1 {
		t.Errorf("delete strip must trim trailing '' from $keptLines exactly once (F15 mirror), got %d", got)
	}
	if got := strings.Count(sshServerFullDeleteScript(), keptTrim); got != 1 {
		t.Errorf("composed delete script must contain the $keptLines trailing-'' trim exactly once (F15 mirror), got %d", got)
	}
	delTrimIdx := strings.Index(del, keptTrim)
	delJoinIdx := strings.Index(del, "$joined = ($keptLines -join [Environment]::NewLine)")
	delInvIdx := strings.Index(del, "administrators_authorized_keys validation failed: joined content does not split back to the expected line count")
	delFinalIdx := strings.Index(del, "$final = ($joined.Trim())")
	delResidueIdx := strings.Index(del, "$residue = @($keptLines | Where-Object { $_.Trim() -ne '' })")
	if delTrimIdx < 0 || delJoinIdx <= delTrimIdx {
		t.Errorf("delete $keptLines trim (offset %d) must precede the strip join (offset %d, F15 mirror)", delTrimIdx, delJoinIdx)
	}
	if delInvIdx <= delJoinIdx || delJoinIdx < 0 {
		t.Errorf("delete split-back invariant (offset %d) must follow the trimmed strip join (offset %d, F15 mirror)", delInvIdx, delJoinIdx)
	}
	if delFinalIdx <= delTrimIdx || delTrimIdx < 0 {
		t.Errorf("delete $keptLines trim (offset %d) must precede the $final Trim() (offset %d, F15 mirror)", delTrimIdx, delFinalIdx)
	}
	if delResidueIdx <= delJoinIdx || delJoinIdx < 0 {
		t.Errorf("delete residue computation (offset %d) must stay intact after the trimmed join (offset %d, F15 mirror)", delResidueIdx, delJoinIdx)
	}
}

// ---------------------------------------------------------------------------
// Enhanced surface (issue #520 gaps 2-5) — Phase 4 coverage
// ---------------------------------------------------------------------------

// sshServerTestStrPtr / sshServerTestI64Ptr are local pointer helpers for
// the enhanced-validation matrix (distinct names: the psparse corpus test
// file in this package defines its own psParse* helpers).
func sshServerTestStrPtr(s string) *string { return &s }
func sshServerTestI64Ptr(v int64) *int64   { return &v }

// sshServerEnhancedState returns a fully-populated enhanced observed state
// (every gap-4 field non-default) shared by the canonical-v2 and
// stateFromData pins.
func sshServerEnhancedState() *SSHServerState {
	return &SSHServerState{
		ID:                     SSHServerSingletonID,
		Port:                   2222,
		PasswordAuthentication: true,
		PubkeyAuthentication:   false,
		PermitEmptyPasswords:   false,
		StrictModes:            true,
		ServiceStartup:         SSHServerStartupAutomatic,
		ServiceState:           SSHServerStateRunning,
		FirewallEnabled:        true,
		AuthorizedKeys:         map[string]string{"alice": "ssh-ed25519 AAAA alice"},
		HostKeyFingerprints:    []string{"SHA256:abc123 (ED25519)"},
		ListenAddresses:        []string{"10.0.0.5", "192.168.1.5:2222"},
		AddressFamily:          SSHServerAddressFamilyInet6,
		Protocol:               SSHServerProtocol2,
		KexAlgorithms:          []string{"curve25519-sha256", "diffie-hellman-group14-sha256"},
		Ciphers:                []string{"aes256-gcm@openssh.com"},
		MACs:                   []string{"hmac-sha2-256"},
		HostKeyAlgorithms:      []string{"ssh-ed25519", "rsa-sha2-512"},
		AuthenticationMethods:  []string{"publickey,password", "keyboard-interactive"},
		LogLevel:               SSHServerLogLevelDebug1,
		SyslogFacility:         SSHServerSyslogFacilityLocal3,
		MaxAuthTries:           3,
		MaxSessions:            4,
		MaxStartups:            "5:30:60",
		LoginGraceTime:         30,
		ClientAliveInterval:    15,
		ClientAliveCountMax:    2,
		Subsystems: []SSHServerSubsystem{
			{Name: "sftp", Command: `C:\Windows\System32\OpenSSH\sftp-server.exe`},
			{Name: "testsub", Command: "cmd /c run"},
		},
		ExtraConfigLines: []string{"AcceptEnv LANG", "FooDirective bar"},
		MatchBlocks: []SSHServerMatchBlock{
			{Criteria: "Group administrators", Directives: map[string]string{"max_auth_tries": "3", "log_level": "VERBOSE"}},
			{Criteria: "User alice", Directives: map[string]string{"password_authentication": "no"}},
		},
		HostKeys: []SSHServerHostKey{
			{Type: "rsa", Bits: 3072, Path: `C:\ProgramData\ssh\ssh_host_rsa_key`, Fingerprint: "SHA256:rsa", PublicKey: "ssh-rsa AAAArsa"},
			{Type: "ed25519", Bits: 256, Path: `C:\ProgramData\ssh\ssh_host_ed25519_key`, Fingerprint: "SHA256:ed", PublicKey: "ssh-ed25519 AAAAed"},
		},
	}
}

func sshServerEnhancedHostKeyPaths() []string {
	return []string{`C:\ProgramData\ssh\ssh_host_rsa_key`, `C:\ProgramData\ssh\ssh_host_ed25519_key`}
}

// TestSSHServerCanonicalV2_EnhancedPin pins the full canonical_hash_v2
// string for a fully-populated enhanced state (spec: field separator
// \x1f, list separator \x1e, key/value separator \x1d, lists csv/space
// joined in rendered order, subsystems as name\x1dcommand, Match pairs
// sorted by directive key). This supersedes the delivered v1 pin (see
// TestSSHServerCanonical_Exact, kept for the legacy-compat helper) — the
// v2 VALUE differs by design once for every existing state.
func TestSSHServerCanonicalV2_EnhancedPin(t *testing.T) {
	st := sshServerEnhancedState()
	want := "Port=2222\x1f" +
		"PasswordAuthentication=yes\x1f" +
		"PubkeyAuthentication=no\x1f" +
		"PermitEmptyPasswords=no\x1f" +
		"StrictModes=yes\x1f" +
		"ListenAddress=10.0.0.5,192.168.1.5:2222\x1f" +
		"AddressFamily=inet6\x1f" +
		"Protocol=2\x1f" +
		"KexAlgorithms=curve25519-sha256,diffie-hellman-group14-sha256\x1f" +
		"Ciphers=aes256-gcm@openssh.com\x1f" +
		"MACs=hmac-sha2-256\x1f" +
		"HostKeyAlgorithms=ssh-ed25519,rsa-sha2-512\x1f" +
		"HostKey=C:\\ProgramData\\ssh\\ssh_host_rsa_key,C:\\ProgramData\\ssh\\ssh_host_ed25519_key\x1f" +
		"AuthenticationMethods=publickey,password keyboard-interactive\x1f" +
		"LogLevel=DEBUG1\x1f" +
		"SyslogFacility=LOCAL3\x1f" +
		"MaxAuthTries=3\x1f" +
		"MaxSessions=4\x1f" +
		"MaxStartups=5:30:60\x1f" +
		"LoginGraceTime=30\x1f" +
		"ClientAliveInterval=15\x1f" +
		"ClientAliveCountMax=2\x1f" +
		"Subsystem=sftp\x1dC:\\Windows\\System32\\OpenSSH\\sftp-server.exe\x1etestsub\x1dcmd /c run\x1f" +
		"ExtraConfigLines=AcceptEnv LANG\x1eFooDirective bar\x1f" +
		"ManagedMatchBlocks=Group administrators\x1dlog_level=VERBOSE\x1emax_auth_tries=3\x1eUser alice\x1dpassword_authentication=no"
	if got := sshServerCanonicalV2(st, sshServerEnhancedHostKeyPaths()); got != want {
		t.Errorf("canonical v2 mismatch:\n got %q\nwant %q", got, want)
	}
	sum := sha256.Sum256([]byte(want))
	wantHash := hex.EncodeToString(sum[:])
	if got := sshServerStateConfigHash(st, sshServerEnhancedHostKeyPaths()); got != wantHash {
		t.Errorf("config hash v2 = %q, want sha256 pin %q", got, wantHash)
	}

	// Determinism: Match directives are a Go map; the builder sorts keys,
	// so repeated hashing must be stable.
	base := sshServerStateConfigHash(st, sshServerEnhancedHostKeyPaths())
	for i := 0; i < 25; i++ {
		if got := sshServerStateConfigHash(st, sshServerEnhancedHostKeyPaths()); got != base {
			t.Fatalf("iteration %d: hash unstable across map ordering: %q vs %q", i, got, base)
		}
	}

	// Change signal: every enhanced field participates in the hash.
	mutations := []struct {
		name string
		mut  func(s *SSHServerState, paths *[]string)
	}{
		{"port", func(s *SSHServerState, _ *[]string) { s.Port = 22 }},
		{"listen_addresses cleared", func(s *SSHServerState, _ *[]string) { s.ListenAddresses = nil }},
		{"address_family", func(s *SSHServerState, _ *[]string) { s.AddressFamily = "any" }},
		{"kex appended", func(s *SSHServerState, _ *[]string) {
			s.KexAlgorithms = append(s.KexAlgorithms, "mlkem768x25519-sha256")
		}},
		{"ciphers cleared", func(s *SSHServerState, _ *[]string) { s.Ciphers = nil }},
		{"authentication_methods", func(s *SSHServerState, _ *[]string) { s.AuthenticationMethods = []string{"publickey"} }},
		{"log_level", func(s *SSHServerState, _ *[]string) { s.LogLevel = "INFO" }},
		{"max_startups", func(s *SSHServerState, _ *[]string) { s.MaxStartups = "10:30:100" }},
		{"login_grace_time", func(s *SSHServerState, _ *[]string) { s.LoginGraceTime = 120 }},
		{"subsystem command", func(s *SSHServerState, _ *[]string) { s.Subsystems[1].Command = "cmd /c other" }},
		{"extra line appended", func(s *SSHServerState, _ *[]string) {
			s.ExtraConfigLines = append(s.ExtraConfigLines, "BarDirective baz")
		}},
		{"match directive value", func(s *SSHServerState, _ *[]string) { s.MatchBlocks[0].Directives["log_level"] = "ERROR" }},
		{"hostkey paths swapped", func(s *SSHServerState, p *[]string) { *p = []string{(*p)[1], (*p)[0]} }},
		{"client_alive_count_max", func(s *SSHServerState, _ *[]string) { s.ClientAliveCountMax = 3 }},
	}
	for _, m := range mutations {
		clone := *st
		clone.Subsystems = append([]SSHServerSubsystem{}, st.Subsystems...)
		clone.MatchBlocks = make([]SSHServerMatchBlock, len(st.MatchBlocks))
		for i, b := range st.MatchBlocks {
			d := make(map[string]string, len(b.Directives))
			for k, v := range b.Directives {
				d[k] = v
			}
			clone.MatchBlocks[i] = SSHServerMatchBlock{Criteria: b.Criteria, Directives: d}
		}
		paths := sshServerEnhancedHostKeyPaths()
		m.mut(&clone, &paths)
		if got := sshServerStateConfigHash(&clone, paths); got == base {
			t.Errorf("mutation %q must change the v2 hash", m.name)
		}
	}

	// Default-equivalence stability (spec: scalar removal = set the sshd
	// default; canonical hash is default-based so no rewrite loop):
	// an empty string scalar canonicalizes to its sshd default, and an
	// empty-but-non-nil list canonicalizes to <absent> exactly like nil.
	clone := *st
	clone.AddressFamily = ""
	clone.LogLevel = ""
	clone.MaxStartups = ""
	clone.ListenAddresses = []string{}
	if got := sshServerCanonicalV2(&clone, sshServerEnhancedHostKeyPaths()); !strings.Contains(got, "AddressFamily=any\x1f") ||
		!strings.Contains(got, "LogLevel=INFO\x1f") || !strings.Contains(got, "MaxStartups=10:30:100\x1f") ||
		!strings.Contains(got, "ListenAddress=<absent>\x1f") {
		t.Errorf("empty scalars must canonicalize to sshd defaults and empty lists to <absent>, got %q", got)
	}
	// Nil vs empty host-key paths both mean <absent>.
	if a, b := sshServerStateConfigHash(st, nil), sshServerStateConfigHash(st, []string{}); a != b {
		t.Errorf("nil and empty HostKey paths must hash identically (%q vs %q)", a, b)
	}
}

// TestSSHServerCanonicalV2_PSHeaderTwinShape pins the PowerShell twin of
// canonical_hash_v2 (Get-CanonicalHash in the shared header) to the Go
// builder: same separators (chars 31/30/29), same <absent> sentinel, and
// the same field-label ORDER as the Go canonical string. Go unit tests
// cannot execute PowerShell, so this asserts the byte-identical claim as
// far as string shape allows (the psparse corpus additionally parses the
// header); live equality is proven by acceptance (apply write-gating
// compares the two hashes server-side on every apply).
func TestSSHServerCanonicalV2_PSHeaderTwinShape(t *testing.T) {
	header := psSSHServerHeader
	start := strings.Index(header, "function Get-CanonicalHash")
	end := strings.Index(header, "function Get-ServiceInfo")
	if start < 0 || end < 0 || end <= start {
		t.Fatalf("Get-CanonicalHash segment not locatable (start=%d end=%d)", start, end)
	}
	seg := header[start:end]
	for _, frag := range []string{
		"$fs = [string][char]31",
		"$rs = [string][char]30",
		"$us = [string][char]29",
		"return '<absent>'",
		"-join ','",
		"-join ' '",
		"$_.Name + $us + $_.Command", // subsystem name\x1dcommand
		"[string]$b.Criteria + $us + ($pairs -join $rs)",
		"($fields -join $fs)",
		"Sort-Object", // Match directive pairs sorted by key
	} {
		if !strings.Contains(seg, frag) {
			t.Errorf("PS Get-CanonicalHash must contain %q (byte-identical twin of the Go v2 builder)", frag)
		}
	}
	// Field order: PS labels and Go canonical field names must agree.
	goCanon := sshServerCanonicalV2(sshServerEnhancedState(), sshServerEnhancedHostKeyPaths())
	var goFields []string
	for _, f := range strings.Split(goCanon, "\x1f") {
		goFields = append(goFields, strings.SplitN(f, "=", 2)[0])
	}
	cursor := 0
	for _, name := range goFields {
		lbl := "'" + name + "='"
		rel := strings.Index(seg[cursor:], lbl)
		if rel < 0 {
			t.Fatalf("PS Get-CanonicalHash field %q missing or out of order after offset %d (Go field order: %v)", name, cursor, goFields)
		}
		cursor += rel + len(lbl)
	}
}

// TestSSHServerManagedTables pins the spec's managed-global-directive and
// Match-allowlist tables exactly (snake_case -> canonical keyword), since
// render stripping, reverse parsing, Delete strip set and extra-line
// rejection all derive from them.
func TestSSHServerManagedTables(t *testing.T) {
	wantGlobals := map[string]string{
		"port": "Port", "password_authentication": "PasswordAuthentication",
		"pubkey_authentication": "PubkeyAuthentication", "permit_empty_passwords": "PermitEmptyPasswords",
		"strict_modes": "StrictModes", "listen_addresses": "ListenAddress",
		"address_family": "AddressFamily", "protocol": "Protocol",
		"kex_algorithms": "KexAlgorithms", "ciphers": "Ciphers", "macs": "MACs",
		"host_key_algorithms": "HostKeyAlgorithms", "host_keys": "HostKey",
		"authentication_methods": "AuthenticationMethods", "log_level": "LogLevel",
		"syslog_facility": "SyslogFacility", "max_auth_tries": "MaxAuthTries",
		"max_sessions": "MaxSessions", "max_startups": "MaxStartups",
		"login_grace_time": "LoginGraceTime", "client_alive_interval": "ClientAliveInterval",
		"client_alive_count_max": "ClientAliveCountMax", "subsystems": "Subsystem",
	}
	if !reflect.DeepEqual(SSHServerManagedGlobalDirectives, wantGlobals) {
		t.Errorf("managed global directives table drifted:\n got %+v\nwant %+v", SSHServerManagedGlobalDirectives, wantGlobals)
	}
	if len(SSHServerMatchDirectiveNames) != 33 {
		t.Errorf("match directive allowlist must have 33 entries, got %d", len(SSHServerMatchDirectiveNames))
	}
	for snake, pascal := range map[string]string{
		"password_authentication": "PasswordAuthentication", "kbd_interactive_authentication": "KbdInteractiveAuthentication",
		"authorized_keys_file": "AuthorizedKeysFile", "force_command": "ForceCommand",
		"permit_root_login": "PermitRootLogin", "allow_tcp_forwarding": "AllowTcpForwarding",
		"x11_forwarding": "X11Forwarding", "accept_env": "AcceptEnv", "ip_qos": "IPQoS",
		"stream_local_bind_unmask": "StreamLocalBindUnmask",
	} {
		if got := SSHServerMatchDirectiveNames[snake]; got != pascal {
			t.Errorf("match directive %q = %q, want %q", snake, got, pascal)
		}
	}
	if _, ok := SSHServerMatchDirectiveNames["include"]; ok {
		t.Error("`include` must stay excluded from the Match allowlist (spec)")
	}
}

// TestValidateSSHServerInput_EnhancedMatrix is the winclient pre-flight
// matrix for gaps 2-4: every case must fail with invalid_config BEFORE
// any remote call (the Create/Update short-circuit tests pin the
// no-transport half). Valid controls pin the acceptance edges of each
// validator so the matrix cannot over-reject.
func TestValidateSSHServerInput_EnhancedMatrix(t *testing.T) {
	long65 := strings.Repeat("a", 65)
	token129 := strings.Repeat("v", 129)
	cases := []struct {
		name    string
		mod     func(*SSHServerInput)
		wantErr string // substring of the error; "" = must be valid
	}{
		{"address_family uppercase", func(i *SSHServerInput) { i.AddressFamily = sshServerTestStrPtr("ANY") }, "address_family"},
		{"address_family unknown", func(i *SSHServerInput) { i.AddressFamily = sshServerTestStrPtr("inet4") }, "address_family"},
		{"protocol 1", func(i *SSHServerInput) { i.Protocol = sshServerTestStrPtr("1") }, "protocol"},
		{"protocol empty ptr", func(i *SSHServerInput) { i.Protocol = sshServerTestStrPtr("") }, "protocol"},
		{"log_level lowercase", func(i *SSHServerInput) { i.LogLevel = sshServerTestStrPtr("info") }, "log_level"},
		{"log_level unknown", func(i *SSHServerInput) { i.LogLevel = sshServerTestStrPtr("TRACE") }, "log_level"},
		{"syslog_facility LOCAL8", func(i *SSHServerInput) { i.SyslogFacility = sshServerTestStrPtr("LOCAL8") }, "syslog_facility"},
		{"syslog_facility lowercase", func(i *SSHServerInput) { i.SyslogFacility = sshServerTestStrPtr("auth") }, "syslog_facility"},
		{"max_auth_tries 0", func(i *SSHServerInput) { i.MaxAuthTries = sshServerTestI64Ptr(0) }, "max_auth_tries"},
		{"max_auth_tries 1001", func(i *SSHServerInput) { i.MaxAuthTries = sshServerTestI64Ptr(1001) }, "max_auth_tries"},
		{"max_sessions 0", func(i *SSHServerInput) { i.MaxSessions = sshServerTestI64Ptr(0) }, "max_sessions"},
		{"max_sessions negative", func(i *SSHServerInput) { i.MaxSessions = sshServerTestI64Ptr(-1) }, "max_sessions"},
		{"login_grace_time negative", func(i *SSHServerInput) { i.LoginGraceTime = sshServerTestI64Ptr(-1) }, "login_grace_time"},
		{"login_grace_time 86401", func(i *SSHServerInput) { i.LoginGraceTime = sshServerTestI64Ptr(86401) }, "login_grace_time"},
		{"client_alive_interval 86401", func(i *SSHServerInput) { i.ClientAliveInterval = sshServerTestI64Ptr(86401) }, "client_alive_interval"},
		{"client_alive_count_max 1001", func(i *SSHServerInput) { i.ClientAliveCountMax = sshServerTestI64Ptr(1001) }, "client_alive_count_max"},
		{"max_startups four fields", func(i *SSHServerInput) { i.MaxStartups = sshServerTestStrPtr("10:30:100:5") }, "max_startups"},
		{"max_startups alpha", func(i *SSHServerInput) { i.MaxStartups = sshServerTestStrPtr("10:abc") }, "max_startups"},
		{"max_startups trailing colon", func(i *SSHServerInput) { i.MaxStartups = sshServerTestStrPtr("10:") }, "max_startups"},
		{"kex bad token space", func(i *SSHServerInput) { i.KexAlgorithms = []string{"bad token"} }, "kex_algorithms"},
		{"kex bad token slash", func(i *SSHServerInput) { i.KexAlgorithms = []string{"a/b"} }, "kex_algorithms"},
		{"kex leading dash", func(i *SSHServerInput) { i.KexAlgorithms = []string{"-bad"} }, "kex_algorithms"},
		{"kex token too long", func(i *SSHServerInput) { i.KexAlgorithms = []string{long65} }, "exceeds 64"},
		{"kex duplicate case-insensitive", func(i *SSHServerInput) {
			i.KexAlgorithms = []string{"Curve25519-SHA256", "curve25519-sha256"}
		}, "duplicate"},
		{"ciphers duplicate", func(i *SSHServerInput) { i.Ciphers = []string{"aes256-gcm@openssh.com", "aes256-gcm@openssh.com"} }, "duplicate"},
		{"macs bad char", func(i *SSHServerInput) { i.MACs = []string{"hmac!"} }, "macs"},
		{"host_key_algorithms bad token", func(i *SSHServerInput) { i.HostKeyAlgorithms = []string{"ssh ed25519"} }, "host_key_algorithms"},
		{"auth_methods uppercase", func(i *SSHServerInput) { i.AuthenticationMethods = []string{"Publickey"} }, "authentication_methods"},
		{"auth_methods trailing comma", func(i *SSHServerInput) { i.AuthenticationMethods = []string{"publickey,"} }, "authentication_methods"},
		{"auth_methods empty combo", func(i *SSHServerInput) { i.AuthenticationMethods = []string{"publickey,,password"} }, "authentication_methods"},
		{"auth_methods duplicate", func(i *SSHServerInput) { i.AuthenticationMethods = []string{"publickey", "publickey"} }, "duplicate"},
		{"auth_methods empty element", func(i *SSHServerInput) { i.AuthenticationMethods = []string{""} }, "authentication_methods"},
		{"listen bad token", func(i *SSHServerInput) { i.ListenAddresses = []string{"bad host!"} }, "listen_addresses"},
		{"listen slash", func(i *SSHServerInput) { i.ListenAddresses = []string{"host/path"} }, "listen_addresses"},
		{"listen duplicate", func(i *SSHServerInput) { i.ListenAddresses = []string{"10.0.0.1", "10.0.0.1"} }, "duplicate"},
		{"listen empty element", func(i *SSHServerInput) { i.ListenAddresses = []string{""} }, "listen_addresses"},
		{"subsystem bad name", func(i *SSHServerInput) { i.Subsystems = []SSHServerSubsystem{{Name: "-x", Command: "run"}} }, "subsystems[0].name"},
		{"subsystem name with space", func(i *SSHServerInput) { i.Subsystems = []SSHServerSubsystem{{Name: "a b", Command: "run"}} }, "subsystems[0].name"},
		{"subsystem duplicate name", func(i *SSHServerInput) {
			i.Subsystems = []SSHServerSubsystem{{Name: "sftp", Command: "a"}, {Name: "sftp", Command: "b"}}
		}, "duplicate name"},
		{"subsystem blank command", func(i *SSHServerInput) { i.Subsystems = []SSHServerSubsystem{{Name: "sftp", Command: "  "}} }, "command"},
		{"subsystem command leading whitespace", func(i *SSHServerInput) {
			i.Subsystems = []SSHServerSubsystem{{Name: "sftp", Command: " sftp-server.exe"}}
		}, "leading or trailing whitespace"},
		{"subsystem command trailing whitespace", func(i *SSHServerInput) {
			i.Subsystems = []SSHServerSubsystem{{Name: "sftp", Command: "sftp-server.exe "}}
		}, "leading or trailing whitespace"},
		{"subsystem command newline", func(i *SSHServerInput) { i.Subsystems = []SSHServerSubsystem{{Name: "sftp", Command: "a\nb"}} }, "command"},
		{"subsystem command non-ascii", func(i *SSHServerInput) { i.Subsystems = []SSHServerSubsystem{{Name: "sftp", Command: "café"}} }, "command"},
		{"extra blank", func(i *SSHServerInput) { i.ExtraConfigLines = []string{" "} }, "must not be blank"},
		{"extra Match line", func(i *SSHServerInput) { i.ExtraConfigLines = []string{"Match User alice"} }, "Match line"},
		{"extra match lowercase", func(i *SSHServerInput) { i.ExtraConfigLines = []string{"  match all"} }, "Match line"},
		{"extra marker extra_config", func(i *SSHServerInput) {
			i.ExtraConfigLines = []string{"# BEGIN terraform windows_ssh_server extra_config"}
		}, "marker-shaped"},
		{"extra marker user", func(i *SSHServerInput) {
			i.ExtraConfigLines = []string{"# END terraform windows_ssh_server user:alice"}
		}, "marker-shaped"},
		{"extra managed Port", func(i *SSHServerInput) { i.ExtraConfigLines = []string{"Port 22"} }, "managed keyword"},
		{"extra managed kex equals form", func(i *SSHServerInput) { i.ExtraConfigLines = []string{"KexAlgorithms=curve25519-sha256"} }, "managed keyword"},
		{"extra managed Subsystem", func(i *SSHServerInput) { i.ExtraConfigLines = []string{"Subsystem sftp x"} }, "managed keyword"},
		{"extra managed HostKey", func(i *SSHServerInput) { i.ExtraConfigLines = []string{`HostKey C:\ssh\key`} }, "managed keyword"},
		{"extra managed lowercase login grace", func(i *SSHServerInput) { i.ExtraConfigLines = []string{"logingracetime 30"} }, "managed keyword"},
		{"extra embedded newline", func(i *SSHServerInput) { i.ExtraConfigLines = []string{"FooBar a\nBaz"} }, "single printable-ASCII"},
		{"extra non-ascii", func(i *SSHServerInput) { i.ExtraConfigLines = []string{"FooBar café"} }, "single printable-ASCII"},
		{"match criteria blank", func(i *SSHServerInput) {
			i.MatchBlocks = []SSHServerMatchBlock{{Criteria: " ", Directives: map[string]string{"log_level": "VERBOSE"}}}
		}, "criteria"},
		{"match criteria starts with Match keyword", func(i *SSHServerInput) {
			i.MatchBlocks = []SSHServerMatchBlock{{Criteria: "Match User alice", Directives: map[string]string{"log_level": "VERBOSE"}}}
		}, "must not start with"},
		{"match criteria newline", func(i *SSHServerInput) {
			i.MatchBlocks = []SSHServerMatchBlock{{Criteria: "User alice\nGroup x", Directives: map[string]string{"log_level": "VERBOSE"}}}
		}, "criteria"},
		{"match criteria leading whitespace", func(i *SSHServerInput) {
			i.MatchBlocks = []SSHServerMatchBlock{{Criteria: " User alice", Directives: map[string]string{"log_level": "VERBOSE"}}}
		}, "leading or trailing whitespace"},
		{"match criteria trailing whitespace", func(i *SSHServerInput) {
			i.MatchBlocks = []SSHServerMatchBlock{{Criteria: "User alice ", Directives: map[string]string{"log_level": "VERBOSE"}}}
		}, "leading or trailing whitespace"},
		{"match duplicate normalized criteria", func(i *SSHServerInput) {
			i.MatchBlocks = []SSHServerMatchBlock{
				{Criteria: "User  alice", Directives: map[string]string{"log_level": "VERBOSE"}},
				{Criteria: "user alice", Directives: map[string]string{"log_level": "ERROR"}},
			}
		}, "duplicate criteria"},
		{"match empty directives", func(i *SSHServerInput) {
			i.MatchBlocks = []SSHServerMatchBlock{{Criteria: "User alice", Directives: map[string]string{}}}
		}, "non-empty"},
		{"match nil directives", func(i *SSHServerInput) {
			i.MatchBlocks = []SSHServerMatchBlock{{Criteria: "User alice"}}
		}, "non-empty"},
		{"match unknown directive include", func(i *SSHServerInput) {
			i.MatchBlocks = []SSHServerMatchBlock{{Criteria: "User alice", Directives: map[string]string{"include": "/etc/x"}}}
		}, "not an allowed Match directive"},
		{"match unknown directive key", func(i *SSHServerInput) {
			i.MatchBlocks = []SSHServerMatchBlock{{Criteria: "User alice", Directives: map[string]string{"foo_bar": "x"}}}
		}, "not an allowed Match directive"},
		{"match directive value blank", func(i *SSHServerInput) {
			i.MatchBlocks = []SSHServerMatchBlock{{Criteria: "User alice", Directives: map[string]string{"log_level": " "}}}
		}, "non-empty printable"},
		{"match directive value newline", func(i *SSHServerInput) {
			i.MatchBlocks = []SSHServerMatchBlock{{Criteria: "User alice", Directives: map[string]string{"banner": "a\nb"}}}
		}, "non-empty printable"},
		{"match directive value leading whitespace", func(i *SSHServerInput) {
			i.MatchBlocks = []SSHServerMatchBlock{{Criteria: "User alice", Directives: map[string]string{"banner": " /etc/banner"}}}
		}, "leading or trailing whitespace"},
		{"match directive value trailing whitespace", func(i *SSHServerInput) {
			i.MatchBlocks = []SSHServerMatchBlock{{Criteria: "User alice", Directives: map[string]string{"banner": "/etc/banner\t"}}}
		}, "leading or trailing whitespace"},
		{"hostkey bad type", func(i *SSHServerInput) { i.HostKeys = []SSHServerHostKeyInput{{Type: "dsa"}} }, "must be rsa, ecdsa or ed25519"},
		{"hostkey duplicate type", func(i *SSHServerInput) {
			i.HostKeys = []SSHServerHostKeyInput{{Type: "rsa"}, {Type: "rsa"}}
		}, "duplicate type"},
		{"hostkey duplicate path case-insensitive", func(i *SSHServerInput) {
			i.HostKeys = []SSHServerHostKeyInput{
				{Type: "rsa", Path: `C:\ssh\key`},
				{Type: "ed25519", Path: `c:\SSH\KEY`},
			}
		}, "duplicate path"},
		{"hostkey explicit path collides with earlier implicit default", func(i *SSHServerInput) {
			i.HostKeys = []SSHServerHostKeyInput{
				{Type: "rsa"},
				{Type: "ecdsa", Path: `C:\ProgramData\ssh\ssh_host_rsa_key`},
			}
		}, "duplicate resolved path"},
		{"hostkey explicit path collides with later implicit default case-insensitive", func(i *SSHServerInput) {
			i.HostKeys = []SSHServerHostKeyInput{
				{Type: "ed25519", Path: `c:\programdata\SSH\ssh_host_RSA_key`},
				{Type: "rsa"},
			}
		}, "duplicate resolved path"},
		{"hostkey ed25519 bits set", func(i *SSHServerInput) {
			i.HostKeys = []SSHServerHostKeyInput{{Type: "ed25519", Bits: sshServerTestI64Ptr(256)}}
		}, "must be unset for ed25519"},
		{"hostkey rsa bits too small", func(i *SSHServerInput) {
			i.HostKeys = []SSHServerHostKeyInput{{Type: "rsa", Bits: sshServerTestI64Ptr(2047)}}
		}, "rsa must be between 2048 and 16384"},
		{"hostkey rsa bits too large", func(i *SSHServerInput) {
			i.HostKeys = []SSHServerHostKeyInput{{Type: "rsa", Bits: sshServerTestI64Ptr(16385)}}
		}, "rsa must be between 2048 and 16384"},
		{"hostkey ecdsa bits 224", func(i *SSHServerInput) {
			i.HostKeys = []SSHServerHostKeyInput{{Type: "ecdsa", Bits: sshServerTestI64Ptr(224)}}
		}, "ecdsa must be 256, 384 or 521"},
		{"hostkey ecdsa bits 1024", func(i *SSHServerInput) {
			i.HostKeys = []SSHServerHostKeyInput{{Type: "ecdsa", Bits: sshServerTestI64Ptr(1024)}}
		}, "ecdsa must be 256, 384 or 521"},
		{"hostkey relative path", func(i *SSHServerInput) {
			i.HostKeys = []SSHServerHostKeyInput{{Type: "rsa", Path: "ssh_host_rsa_key"}}
		}, "absolute Windows path"},
		{"hostkey forward-slash path", func(i *SSHServerInput) {
			i.HostKeys = []SSHServerHostKeyInput{{Type: "rsa", Path: "C:/ssh/key"}}
		}, "absolute Windows path"},
		{"hostkey UNC path", func(i *SSHServerInput) {
			i.HostKeys = []SSHServerHostKeyInput{{Type: "rsa", Path: `\\host\share\key`}}
		}, "absolute Windows path"},
		{"hostkey pub path", func(i *SSHServerInput) {
			i.HostKeys = []SSHServerHostKeyInput{{Type: "rsa", Path: `C:\ssh\key.pub`}}
		}, "must not end in .pub"},
		{"hostkey dotdot segment", func(i *SSHServerInput) {
			i.HostKeys = []SSHServerHostKeyInput{{Type: "rsa", Path: `C:\ssh\..\key`}}
		}, `".." segment`},
		{"hostkey wildcard path", func(i *SSHServerInput) {
			i.HostKeys = []SSHServerHostKeyInput{{Type: "rsa", Path: `C:\ssh\*key`}}
		}, "absolute Windows path"},
		{"hostkey trailing separator", func(i *SSHServerInput) {
			i.HostKeys = []SSHServerHostKeyInput{{Type: "rsa", Path: `C:\ssh\`}}
		}, "absolute Windows path"},
		{"rotation token too long", func(i *SSHServerInput) { i.HostKeyRegenerateOnChange = token129 }, "at most 128"},
		{"rotation token tab", func(i *SSHServerInput) { i.HostKeyRegenerateOnChange = "a\tb" }, "printable ASCII"},
		{"rotation token non-ascii", func(i *SSHServerInput) { i.HostKeyRegenerateOnChange = "café" }, "printable ASCII"},
		// Valid acceptance edges (wantErr == "").
		{"valid scalars at range edges", func(i *SSHServerInput) {
			i.AddressFamily = sshServerTestStrPtr("inet")
			i.Protocol = sshServerTestStrPtr("2")
			i.LogLevel = sshServerTestStrPtr("DEBUG3")
			i.SyslogFacility = sshServerTestStrPtr("LOCAL7")
			i.MaxAuthTries = sshServerTestI64Ptr(1)
			i.MaxSessions = sshServerTestI64Ptr(1000)
			i.LoginGraceTime = sshServerTestI64Ptr(0)
			i.ClientAliveInterval = sshServerTestI64Ptr(86400)
			i.ClientAliveCountMax = sshServerTestI64Ptr(0)
			i.MaxStartups = sshServerTestStrPtr("10")
		}, ""},
		{"valid lists", func(i *SSHServerInput) {
			i.KexAlgorithms = []string{"curve25519-sha256", "diffie-hellman-group14-sha256"}
			i.AuthenticationMethods = []string{"publickey,password", "keyboard-interactive"}
			i.ListenAddresses = []string{"10.0.0.5", "[::1]:2222", "host.example:22"}
		}, ""},
		{"valid empty authoritative lists", func(i *SSHServerInput) {
			i.KexAlgorithms = []string{}
			i.AuthenticationMethods = []string{}
			i.ListenAddresses = []string{}
			i.Subsystems = []SSHServerSubsystem{}
			i.ExtraConfigLines = []string{}
			i.MatchBlocks = []SSHServerMatchBlock{}
			i.HostKeys = []SSHServerHostKeyInput{}
		}, ""},
		{"valid extra unmanaged lines incl key=value and comment", func(i *SSHServerInput) {
			i.ExtraConfigLines = []string{"AcceptEnv LANG", "FooDirective=value", "# a comment", "UnmanagedDirective something"}
		}, ""},
		{"valid match block", func(i *SSHServerInput) {
			i.MatchBlocks = []SSHServerMatchBlock{{Criteria: "Group administrators", Directives: map[string]string{"log_level": "VERBOSE", "max_auth_tries": "3"}}}
		}, ""},
		{"valid hostkeys full matrix", func(i *SSHServerInput) {
			i.HostKeys = []SSHServerHostKeyInput{
				{Type: "rsa", Bits: sshServerTestI64Ptr(3072), Path: `C:\ProgramData\ssh\ssh_host_rsa_key`},
				{Type: "ecdsa", Bits: sshServerTestI64Ptr(521)},
				{Type: "ed25519"},
			}
		}, ""},
		{"valid rotation token 128 chars", func(i *SSHServerInput) {
			i.HostKeyRegenerateOnChange = strings.Repeat("v", 128)
		}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := SSHServerInput{}
			tc.mod(&in)
			err := validateSSHServerInput(in)
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("expected valid, got %v", err)
				}
				return
			}
			if !IsSSHServerError(err, SSHServerErrorInvalidConfig) {
				t.Fatalf("expected invalid_config, got %v", err)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error %q must mention %q", err.Error(), tc.wantErr)
			}
		})
	}
}

// TestValidateSSHServerHostKeyAlgorithmsCrossCheck pins the
// host_key_algorithms x host_keys pre-flight (spec gap 2/4): only when
// BOTH are authoritative non-empty must every declared type map into the
// offered algorithm list.
func TestValidateSSHServerHostKeyAlgorithmsCrossCheck(t *testing.T) {
	cases := []struct {
		name    string
		hka     []string
		keys    []SSHServerHostKeyInput
		wantErr string // declared type that must be named; "" = valid
	}{
		{"ed25519-only list rejects rsa", []string{"ssh-ed25519"}, []SSHServerHostKeyInput{{Type: "rsa"}}, "rsa"},
		{"rsa-sha2 list rejects ecdsa", []string{"rsa-sha2-256"}, []SSHServerHostKeyInput{{Type: "ecdsa"}}, "ecdsa"},
		{"ssh-rsa list rejects ed25519", []string{"ssh-rsa"}, []SSHServerHostKeyInput{{Type: "ed25519"}}, "ed25519"},
		{"superset covers all types", []string{"rsa-sha2-512", "ecdsa-sha2-nistp384", "ssh-ed25519"},
			[]SSHServerHostKeyInput{{Type: "rsa"}, {Type: "ecdsa"}, {Type: "ed25519"}}, ""},
		{"any rsa alias satisfies rsa", []string{"ssh-rsa"}, []SSHServerHostKeyInput{{Type: "rsa"}}, ""},
		{"any ecdsa curve satisfies ecdsa", []string{"ecdsa-sha2-nistp521"}, []SSHServerHostKeyInput{{Type: "ecdsa"}}, ""},
		{"null host_key_algorithms skips check", nil, []SSHServerHostKeyInput{{Type: "rsa"}}, ""},
		{"empty host_key_algorithms skips check", []string{}, []SSHServerHostKeyInput{{Type: "rsa"}}, ""},
		{"null host_keys skips check", []string{"ssh-ed25519"}, nil, ""},
		{"empty host_keys skips check", []string{"ssh-ed25519"}, []SSHServerHostKeyInput{}, ""},
		{"offered tokens compared case-insensitively", []string{"SSH-ED25519"}, []SSHServerHostKeyInput{{Type: "ed25519"}}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateSSHServerInput(SSHServerInput{HostKeyAlgorithms: tc.hka, HostKeys: tc.keys})
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("expected valid, got %v", err)
				}
				return
			}
			if !IsSSHServerError(err, SSHServerErrorInvalidConfig) {
				t.Fatalf("expected invalid_config, got %v", err)
			}
			if !strings.Contains(err.Error(), "host_key_algorithms does not include") ||
				!strings.Contains(err.Error(), `"`+tc.wantErr+`"`) {
				t.Errorf("error must name the uncovered declared type %q, got %q", tc.wantErr, err.Error())
			}
		})
	}
}

// sshServerAssertOrder fails unless every fragment occurs in body at a
// strictly increasing offset (each searched from the previous hit).
func sshServerAssertOrder(t *testing.T, body string, frags ...string) {
	t.Helper()
	cursor := 0
	for _, frag := range frags {
		rel := strings.Index(body[cursor:], frag)
		if rel < 0 {
			t.Errorf("fragment %q not found in order after offset %d", frag, cursor)
			return
		}
		cursor += rel + len(frag)
	}
}

// sshServerSegment returns body[startFrag:endFrag] (endFrag may be "").
func sshServerSegment(t *testing.T, body, startFrag, endFrag string) string {
	t.Helper()
	start := strings.Index(body, startFrag)
	if start < 0 {
		t.Fatalf("segment start %q not found", startFrag)
	}
	seg := body[start:]
	if endFrag != "" {
		if rel := strings.Index(seg, endFrag); rel >= 0 {
			seg = seg[:rel]
		}
	}
	return seg
}

// TestSSHServerHostKeyHelpers_TempACLBackupSwapVerify pins gap 2's
// generation safety chain in the PS helpers: ssh-keygen writes only a
// temp path, the temp private key gets SYSTEM ownership + strict ACLs
// BEFORE any swap, rotation backs up the live pair before swapping,
// re-repairs + verifies with ssh-keygen -l after, and the restore path
// copies backups back with ACL repair (restore-ALL on failure).
func TestSSHServerHostKeyHelpers_TempACLBackupSwapVerify(t *testing.T) {
	helpers := psSSHServerHostKeyHelpers

	repair := sshServerSegment(t, helpers, "function Repair-OneHostKeyAcl", "function Invoke-HostKeyGenerate")
	sshServerAssertOrder(t, repair,
		"& icacls.exe $Priv /setowner 'SYSTEM'",
		"if ($LASTEXITCODE -ne 0) { throw",
		"Set-StrictKeyAcl $Priv @() -ThrowOnFailure",
	)
	// F23b purge-then-verify (after the strict grant): enumerate the
	// final ACL by SID, purge non-allowlisted ACEs (/remove:g, Deny via
	// /remove:d), then re-read and verify owner SYSTEM (S-1-5-18) +
	// SYSTEM/Administrators FullControl-only, throwing with the
	// offending SID/rights named. An extra explicit ACE (the rotated
	// RSA adminlocalecritel:(M) case) must be purged or fail loudly —
	// never pass on the icacls exit code alone.
	sshServerAssertOrder(t, repair,
		"Set-StrictKeyAcl $Priv @() -ThrowOnFailure",
		"Get-Acl -Path $Priv",
		"'/remove:g'",
		"$aclFinal = Get-Acl -Path $Priv",
		"host key ACL verification failed for ",
	)
	for _, frag := range []string{
		"$allowed = @{'S-1-5-18' = $true; 'S-1-5-32-544' = $true}",
		".Translate([System.Security.Principal.SecurityIdentifier]).Value",
		"$opt = '/remove:d'",
		"& icacls.exe $Priv $opt $purgeArg 2>&1",
		"if ($LASTEXITCODE -ne 0) { throw ('icacls ' + $opt + ' for non-allowlisted host key ACE failed for '",
		"if ($ownerSid -ne 'S-1-5-18') { throw ('host key ACL verification failed for '",
		"[string]$ace.FileSystemRights -ne 'FullControl'",
		"[string]$ace.AccessControlType -ne 'Allow'",
		"-or $ace.IsInherited",
		"non-allowlisted ACE(s) remain after purge: ",
		"missing required SYSTEM (S-1-5-18) and/or Administrators (S-1-5-32-544) FullControl ACE",
	} {
		if !strings.Contains(repair, frag) {
			t.Errorf("Repair-OneHostKeyAcl purge-then-verify must contain %q (F23b)", frag)
		}
	}
	// The strict grant variant must capture icacls output and throw
	// on a non-zero exit (mirroring the sshd_config repair), while
	// the default tolerant form stays for authorized_keys user grants.
	strictDef := sshServerSegment(t, psSSHServerHeader, "function Set-StrictKeyAcl", "function Repair-HostKeyAcls")
	for _, frag := range []string{
		"[switch]$ThrowOnFailure",
		"$aclOut = & icacls.exe $Path /inheritance:r /grant:r 'SYSTEM:(F)' /grant:r 'Administrators:(F)' 2>&1",
		"if ($LASTEXITCODE -ne 0) { throw ('icacls strict ACL repair failed for '",
	} {
		if !strings.Contains(strictDef, frag) {
			t.Errorf("Set-StrictKeyAcl strict variant must contain %q", frag)
		}
	}
	if strings.Contains(repair, "Out-Null") && strings.Contains(repair, "/setowner") &&
		strings.Contains(repair, "& icacls.exe $Priv /setowner 'SYSTEM' 2>&1 | Out-Null") {
		t.Error("Repair-OneHostKeyAcl must capture /setowner output for the throw, not discard it via Out-Null")
	}

	gen := sshServerSegment(t, helpers, "function Invoke-HostKeyGenerate", "function Ensure-HostKeyFile")
	sshServerAssertOrder(t, gen,
		"$tmpPriv = $Priv + '.tfgen-'",
		"$kgArgs += @('-f', $tmpPriv, '-N', '', '-C', '')",
		"& $Keygen @kgArgs",
		"Repair-OneHostKeyAcl $tmpPriv",
	)
	if strings.Contains(helpers, "'-f', $Priv") {
		t.Error("ssh-keygen must never be pointed at a live host-key path (temp-generate only)")
	}
	// Default bits: rsa 3072, ecdsa 256; ed25519 never gets -b.
	for _, frag := range []string{
		"if ($Type -ne 'ed25519')",
		"elseif ($Type -eq 'rsa') { $useBits = 3072 }",
		"else { $useBits = 256 }",
	} {
		if !strings.Contains(gen, frag) {
			t.Errorf("Invoke-HostKeyGenerate must contain %q (documented default bits)", frag)
		}
	}

	ensure := sshServerSegment(t, helpers, "function Ensure-HostKeyFile", "function Invoke-HostKeyRegenerate")
	sshServerAssertOrder(t, ensure,
		"if (Test-Path $Priv)",
		"Repair-OneHostKeyAcl $Priv",
		"Invoke-HostKeyGenerate $Keygen $Priv $Type $Bits",
		"Move-Item -Path $tmpPriv -Destination $Priv",
		"Repair-OneHostKeyAcl $Priv",
	)

	regen := sshServerSegment(t, helpers, "function Invoke-HostKeyRegenerate", "function Restore-HostKeyBackups")
	sshServerAssertOrder(t, regen,
		"Invoke-HostKeyGenerate $Keygen $Priv $Type $Bits",
		"Copy-Item -Path $Priv -Destination $bkPriv",
		"Repair-OneHostKeyAcl $bkPriv",
		"[void]$Backups.Add($rec)",
		"Move-Item -Path $tmpPriv -Destination $Priv",
		"Move-Item -Path $tmpPub -Destination ($Priv + '.pub')",
		"Repair-OneHostKeyAcl $Priv",
		"& $Keygen -l -f ($Priv + '.pub')",
	)

	restore := sshServerSegment(t, helpers, "function Restore-HostKeyBackups", "function Clear-HostKeyBackups")
	sshServerAssertOrder(t, restore,
		"Copy-Item -Path $rec.BackupPriv -Destination $rec.Priv",
		"Copy-Item -Path $rec.BackupPub -Destination $rec.Pub",
		"Repair-OneHostKeyAcl $rec.Priv",
		"$restored = $true",
		"if ($restored) {",
		"failed to restore host key backups",
	)
	// Restore must surface per-record failures (no catch {} swallow)
	// and delete a backup only inside the restored branch.
	for _, frag := range []string{"$failures += ('restore failed for '", "backups for failed restores were left in place"} {
		if !strings.Contains(restore, frag) {
			t.Errorf("Restore-HostKeyBackups must contain %q (loud restore failures)", frag)
		}
	}
	if strings.Contains(restore, "SilentlyContinue") || strings.Contains(restore, "catch {}") {
		t.Error("Restore-HostKeyBackups must not swallow failures with SilentlyContinue / catch {}")
	}
	clearSeg := sshServerSegment(t, helpers, "function Clear-HostKeyBackups", "")
	for _, frag := range []string{
		"Remove-Item -Path $bp -Force -ErrorAction Stop",
		"if (Test-Path $bp) { throw ('failed to remove host key backup file: '",
	} {
		if !strings.Contains(clearSeg, frag) {
			t.Errorf("Clear-HostKeyBackups must contain %q (verified loud removal)", frag)
		}
	}
	if strings.Contains(clearSeg, "SilentlyContinue") || strings.Contains(clearSeg, "catch {}") {
		t.Error("Clear-HostKeyBackups must not swallow removal failures")
	}
}

// TestSSHServerApply_HostKeyFlowOrder pins the apply-body sequencing:
// declared keys are ensured at their paths BEFORE the candidate config
// is written (so sshd -t never sees a missing/loose key), rotation /
// bits+type regeneration runs AFTER the write (a rejected candidate
// never rotates), and any rotation failure restores ALL backups of the
// apply. The legacy ssh-keygen -A path fires only when no key exists.
func TestSSHServerApply_HostKeyFlowOrder(t *testing.T) {
	body := psSSHServerApplyBody
	sshServerAssertOrder(t, body,
		"Ensure-HostKeyFile $Keygen $rk.Path $rk.Type $rk.Bits",
		"if ($configChanged) {",
		"Move-Item -Path $tmp -Destination $CfgPath",
		"Invoke-HostKeyRegenerate $Keygen $rg.Path $rg.Type $bitsToUse $hostKeyBackups",
		"Restore-HostKeyBackups $hostKeyBackups",
		"Clear-HostKeyBackups $hostKeyBackups",
	)
	// The restore call must sit in the rotation catch (before rethrow).
	if !strings.Contains(body, "Restore-HostKeyBackups $hostKeyBackups\n        throw") {
		t.Error("rotation failure must restore backups then rethrow (restore-ALL-on-failure)")
	}
	// Duplicate resolved host-key paths fail invalid_config after
	// default-path resolution and before any key ensure/rotation.
	dupIdx := strings.Index(body, "host_keys contains duplicate resolved path")
	ensureIdx := strings.Index(body, "Ensure-HostKeyFile $Keygen $rk.Path $rk.Type $rk.Bits")
	if dupIdx < 0 {
		t.Error("apply body must reject duplicate resolved host-key paths")
	} else if ensureIdx >= 0 && dupIdx > ensureIdx {
		t.Error("duplicate resolved path check must run before host-key ensure")
	}
	if !strings.Contains(body, "Emit-Err 'invalid_config'") {
		t.Error("duplicate resolved path failure must surface as invalid_config")
	}
	// Bits/type regeneration decision: explicit bits only, type mismatch wins.
	for _, frag := range []string{
		"if ($inf.Type -ne '' -and $inf.Type -ne $rk.Type) { $need = $true }",
		"if ($null -ne $rk.Bits -and $inf.Bits -gt 0 -and [int]$rk.Bits -ne $inf.Bits) { $need = $true }",
	} {
		if !strings.Contains(body, frag) {
			t.Errorf("apply bits/type regeneration must contain %q", frag)
		}
	}
	// Legacy -A only runs when no ssh_host_*_key exists, at exactly the
	// null-host_keys and empty-host_keys branches of the apply body.
	if got := strings.Count(body, "& $Keygen -A"); got != 2 {
		t.Errorf("apply must keep exactly two legacy ssh-keygen -A safeguard sites (null + empty host_keys), got %d", got)
	}
	if got := strings.Count(body, "if ($have.Count -eq 0)"); got != 2 {
		t.Errorf("legacy -A must be gated on 'no key files exist' at both sites, got %d gates", got)
	}
	// Rotation token with null host_keys rotates the default rsa/ecdsa/ed25519 set.
	if !strings.Contains(body, "foreach ($ht in @('rsa', 'ecdsa', 'ed25519'))") {
		t.Error("null host_keys + rotation token must target the default rsa/ecdsa/ed25519 set")
	}
	// The apply script carries the host-key helpers; the read script must not.
	if !strings.Contains(buildApplyScript(SSHServerInput{}), "function Invoke-HostKeyGenerate") {
		t.Error("composed apply script must include the host-key temp-generate helpers")
	}
	read := psSSHServerHeader + psSSHServerReadBody
	for _, frag := range []string{"Invoke-HostKeyGenerate", "Invoke-HostKeyRegenerate", "Restore-HostKeyBackups", "Ensure-HostKeyFile"} {
		if strings.Contains(read, frag) {
			t.Errorf("read script must not carry host-key write helpers, found %q", frag)
		}
	}
}

// TestSSHServerBuildManagedGlobals_OrderPresenceAndDefaults pins gap 4
// rendering: legacy five always first; gap-4 lines in the spec's fixed
// order; scalar lines presence-gated (so setting a scalar to its sshd
// default renders an equal-value line that the default-based canonical
// hash treats as unchanged — removal without a rewrite loop); list
// lines rendered only when non-empty (empty = strip).
func TestSSHServerBuildManagedGlobals_OrderPresenceAndDefaults(t *testing.T) {
	seg := sshServerSegment(t, psSSHServerHeader, "function Build-ManagedGlobalLines", "function Render-ManagedMatchLines")
	sshServerAssertOrder(t, seg,
		"('Port ' + $Eff.Port)",
		"('PasswordAuthentication ' + (& $yn $Eff.PasswordAuthentication))",
		"('PubkeyAuthentication ' + (& $yn $Eff.PubkeyAuthentication))",
		"('PermitEmptyPasswords ' + (& $yn $Eff.PermitEmptyPasswords))",
		"('StrictModes ' + (& $yn $Eff.StrictModes))",
		"foreach ($la in @($Eff.ListenAddresses)) { $lines += ('ListenAddress ' + [string]$la) }",
		"if ($Presence.ContainsKey('addressfamily')) { $lines += ('AddressFamily ' + $Eff.AddressFamily) }",
		"if ($Presence.ContainsKey('protocol')) { $lines += ('Protocol ' + $Eff.Protocol) }",
		"KexAlgorithms ' + ((@($Eff.KexAlgorithms)",
		"Ciphers ' + ((@($Eff.Ciphers)",
		"MACs ' + ((@($Eff.MACs)",
		"HostKeyAlgorithms ' + ((@($Eff.HostKeyAlgorithms)",
		"foreach ($hk in @($Eff.HostKeys)) { $lines += ('HostKey ' + [string]$hk) }",
		"AuthenticationMethods ' + ((@($Eff.AuthenticationMethods)",
		"if ($Presence.ContainsKey('loglevel')) { $lines += ('LogLevel ' + $Eff.LogLevel) }",
		"if ($Presence.ContainsKey('syslogfacility')) { $lines += ('SyslogFacility ' + $Eff.SyslogFacility) }",
		"if ($Presence.ContainsKey('maxauthtries')) { $lines += ('MaxAuthTries ' + $Eff.MaxAuthTries) }",
		"if ($Presence.ContainsKey('maxsessions')) { $lines += ('MaxSessions ' + $Eff.MaxSessions) }",
		"if ($Presence.ContainsKey('maxstartups')) { $lines += ('MaxStartups ' + $Eff.MaxStartups) }",
		"if ($Presence.ContainsKey('logingracetime')) { $lines += ('LoginGraceTime ' + $Eff.LoginGraceTime) }",
		"if ($Presence.ContainsKey('clientaliveinterval')) { $lines += ('ClientAliveInterval ' + $Eff.ClientAliveInterval) }",
		"if ($Presence.ContainsKey('clientalivecountmax')) { $lines += ('ClientAliveCountMax ' + $Eff.ClientAliveCountMax) }",
		"foreach ($s in @($Eff.Subsystems)) { $lines += ('Subsystem ' + $s.Name + ' ' + $s.Command) }",
	)
	// Every scalar render is presence-gated exactly once; every list
	// render is count-gated (empty strips the directive line).
	for _, kw := range []string{"addressfamily", "protocol", "loglevel", "syslogfacility", "maxauthtries", "maxsessions", "maxstartups", "logingracetime", "clientaliveinterval", "clientalivecountmax"} {
		if got := strings.Count(seg, "if ($Presence.ContainsKey('"+kw+"'))"); got != 1 {
			t.Errorf("scalar %s render must be presence-gated exactly once, got %d", kw, got)
		}
	}
	for _, kw := range []string{"KexAlgorithms", "Ciphers", "MACs", "HostKeyAlgorithms", "AuthenticationMethods"} {
		if got := strings.Count(seg, "@($Eff."+kw+").Count -gt 0"); got != 1 {
			t.Errorf("list %s render must be count-gated exactly once (empty strips), got %d", kw, got)
		}
	}
	// Apply body: a non-null desired scalar sets presence (renders even
	// when set to the sshd default); null desired leaves file presence.
	for _, kw := range []string{"addressfamily", "protocol", "loglevel", "syslogfacility", "maxauthtries", "maxsessions", "maxstartups", "logingracetime", "clientaliveinterval", "clientalivecountmax"} {
		if got := strings.Count(psSSHServerApplyBody, "$presence['"+kw+"'] = $true"); got != 1 {
			t.Errorf("apply must set presence for desired %s exactly once, got %d", kw, got)
		}
	}
}

// TestSSHServerApply_MatchExtraRenderOrder pins the rendered file layout
// (spec config_file_layout): kept globals, legacy+gap4 managed lines,
// extra_config marker block, managed Match marker blocks (sorted
// directives, unknown in-block lines preserved), then the unmanaged
// tail verbatim — and that a null match_blocks plan never re-renders
// the tail (original managed blocks stay verbatim inside it).
func TestSSHServerApply_MatchExtraRenderOrder(t *testing.T) {
	body := psSSHServerApplyBody
	sshServerAssertOrder(t, body,
		"$kept = @(Get-KeptGlobalLines @($parsed.Globals))",
		"$newLines = @($kept + $managed)",
		"if (@($targetExtra).Count -gt 0) {",
		"$newLines += '# BEGIN terraform windows_ssh_server extra_config'",
		"$newLines += '# END terraform windows_ssh_server extra_config'",
		"$finalTail = @($parsed.Tail)",
		"if ($null -ne $DesiredMatchBlocks) {",
		"$matchLines = @(Render-ManagedMatchLines @($targetMatch) @($parsed.ManagedMatchBlocks))",
		"$newLines += @($matchLines)",
		"$finalTail = @($parsed.UnmanagedTail)",
		"$newLines = @($newLines + $finalTail)",
	)
	render := sshServerSegment(t, psSSHServerHeader, "function Render-ManagedMatchLines", "function Test-IsAdminUser")
	sshServerAssertOrder(t, render,
		"$lines += '# BEGIN terraform windows_ssh_server match'",
		"$lines += ('Match ' + [string]$b.Criteria)",
		"foreach ($pc in ($pascales | Sort-Object))",
		"foreach ($ul in @($ex.UnknownLines)) { $lines += $ul }",
		"$lines += '# END terraform windows_ssh_server match'",
	)
	// Kept-lines helper strips the whole managed keyword set and skips
	// the prior extra_config marker block (re-rendered from target).
	kept := sshServerSegment(t, psSSHServerHeader, "function Get-KeptGlobalLines", "function Build-ManagedGlobalLines")
	for _, kw := range []string{"'port'", "'kexalgorithms'", "'hostkey'", "'subsystem'", "'clientalivecountmax'"} {
		if !strings.Contains(kept, kw) {
			t.Errorf("Get-KeptGlobalLines managed set must strip %s", kw)
		}
	}
	if !strings.Contains(kept, "if ($inExtra) { continue }") {
		t.Error("Get-KeptGlobalLines must skip lines inside the prior extra_config marker block")
	}
	// Unmanaged tail = tail minus marker-wrapped managed segments, verbatim.
	tail := sshServerSegment(t, psSSHServerHeader, "function Get-UnmanagedTailLines", "function Get-SSHGlobals")
	if !strings.Contains(tail, "$inSeg = $true") || !strings.Contains(tail, "if (-not $inSeg) { $out += $ln }") {
		t.Error("Get-UnmanagedTailLines must exclude marker segments and keep every other line verbatim")
	}
}

// TestSSHServerGlobals_BoundaryAtMatchBeginMarker pins the F35 fix:
// the globals/tail boundary in Get-SSHGlobals is the first line that
// is either a Match line OR a managed-match BEGIN marker (matching
// BEGIN alone stranded block 1's BEGIN in Globals, so block 1 parsed
// as unmanaged and dropped out of read-back, orphans accumulating on
// every rewrite); Get-KeptGlobalLines strips match markers and any
// in-segment lines; Parse-MatchBlocks resets its pending-managed
// state at END so back-to-back segments each parse as managed; and
// Delete strips all well-formed managed segments through the same
// kept-globals + unmanaged-tail path.
func TestSSHServerGlobals_BoundaryAtMatchBeginMarker(t *testing.T) {
	globals := sshServerSegment(t, psSSHServerHeader, "function Get-SSHGlobals", "function Get-EffectiveDirectives")
	sshServerAssertOrder(t, globals,
		`if ($lines[$i] -match '^\s*Match\b' -or $lines[$i] -match '^\s*# BEGIN terraform windows_ssh_server match\s*$') { $matchIdx = $i; break }`,
		"$allBlocks = @(Parse-MatchBlocks @($tail))",
		"$unmanagedTail = @(Get-UnmanagedTailLines @($tail))",
		"$extra = @(Get-ExtraMarkerLines @($globals))",
	)
	kept := sshServerSegment(t, psSSHServerHeader, "function Get-KeptGlobalLines", "function Build-ManagedGlobalLines")
	for _, frag := range []string{
		`if ($t -match '^# BEGIN terraform windows_ssh_server match$') { $inMatch = $true; continue }`,
		`if ($t -match '^# END terraform windows_ssh_server match$') { $inMatch = $false; continue }`,
		"if ($inMatch) { continue }",
	} {
		if !strings.Contains(kept, frag) {
			t.Errorf("Get-KeptGlobalLines must strip match markers/in-segment lines (F35), missing %q", frag)
		}
	}
	parse := sshServerSegment(t, psSSHServerHeader, "function Parse-MatchBlocks", "function Get-UnmanagedTailLines")
	sshServerAssertOrder(t, parse,
		`if ($t -match '^# BEGIN terraform windows_ssh_server match$') { $pendingManaged = $true; $inSeg = $true; continue }`,
		`if ($t -match '^# END terraform windows_ssh_server match$') {`,
		"$pendingManaged = $false",
		"$inSeg = $false",
	)
	// Delete (and apply) rewrite from kept globals + unmanaged tail;
	// with the BEGIN boundary every well-formed managed segment sits
	// in the tail and is excluded from traversal, so Delete strips
	// blocks 1..n alike with no Delete-specific rewrite.
	for name, body := range map[string]string{"apply": psSSHServerApplyBody, "delete": psSSHServerDeleteBody} {
		for _, frag := range []string{
			"$kept = @(Get-KeptGlobalLines @($parsed.Globals))",
			"$finalTail = @($parsed.UnmanagedTail)",
		} {
			if !strings.Contains(body, frag) {
				t.Errorf("%s body must rewrite via %q (F35)", name, frag)
			}
		}
	}
}

// TestSSHServerSshdValidate_BoundedAllSites pins the F36 fix: every
// sshd -t validation (apply candidate, apply live recheck, apply
// post-regeneration recheck, delete candidate) runs through the
// bounded Invoke-SshdValidate helper (Process.WaitForExit timeout,
// default 30s, taskkill /T + Kill on expiry, loud timeout throw),
// never as a bare native invocation that hangs the persistent
// session forever. The timeout message must classify invalid_config
// via the header classifier row (extracted like the F08/F18 pins,
// case-insensitive like PS -match) with no real-time sleep.
func TestSSHServerSshdValidate_BoundedAllSites(t *testing.T) {
	helper := sshServerSegment(t, psSSHServerHeader, "function Invoke-SshdValidate", "function Get-KeygenExePath")
	for _, frag := range []string{
		"function Invoke-SshdValidate([string]$Exe, [string]$Arguments, [string]$Label, [int]$TimeoutSeconds = 30) {",
		"$exited = $proc.WaitForExit($TimeoutSeconds * 1000)",
		"& taskkill.exe /PID $pidValue /T /F",
		"$proc.Kill()",
		"throw ('sshd -t validation timed out after ' + $TimeoutSeconds + ' seconds (' + $Label + '); validation process killed.')",
	} {
		if !strings.Contains(helper, frag) {
			t.Errorf("Invoke-SshdValidate must contain %q (F36)", frag)
		}
	}
	if got := strings.Count(psSSHServerApplyBody, "Invoke-SshdValidate $Sshd"); got != 3 {
		t.Errorf("apply must bound candidate + live + post-regeneration validations (3 sites), got %d", got)
	}
	if got := strings.Count(psSSHServerDeleteBody, "Invoke-SshdValidate $Sshd"); got != 1 {
		t.Errorf("delete must bound its candidate validation (1 site), got %d", got)
	}
	for name, script := range map[string]string{"header": psSSHServerHeader, "apply": psSSHServerApplyBody, "delete": psSSHServerDeleteBody} {
		if strings.Contains(script, "& $Sshd -t") {
			t.Errorf("%s script must not contain a bare unbounded sshd -t invocation (F36)", name)
		}
	}
	if !strings.Contains(psSSHServerApplyBody, "'candidate validation; live config untouched'") {
		t.Error("apply candidate validation must name the untouched live config on timeout (F36)")
	}
	if !strings.Contains(psSSHServerDeleteBody, "'candidate validation of restored config; live config untouched'") {
		t.Error("delete candidate validation must name the untouched live config on timeout (F36)")
	}
	// The timeout throw lands before Move-Item, inside the try whose
	// catch removes the temp candidate.
	sshServerAssertOrder(t, psSSHServerApplyBody,
		"Invoke-SshdValidate $Sshd ('-t -f",
		"Move-Item -Path $tmp -Destination $CfgPath",
	)
	// Classifier half: the timeout message matches the invalid_config
	// row, so the outer catch surfaces a loud invalid_config (never a
	// silent hang, never an orphaned validation child).
	var pat string
	for _, ln := range strings.Split(psSSHServerHeader, "\n") {
		if !strings.Contains(ln, "'invalid_config'") {
			continue
		}
		start := strings.Index(ln, "'")
		end := strings.Index(ln, "', 'invalid_config'")
		if start < 0 || end < 0 || end <= start {
			t.Fatalf("cannot extract invalid_config pattern from classifier row: %q", ln)
		}
		pat = ln[start+1 : end]
		break
	}
	if pat == "" {
		t.Fatal("invalid_config classifier row not found in psSSHServerHeader")
	}
	re := regexp.MustCompile("(?i)" + pat)
	timeoutMsg := "sshd -t validation timed out after 30 seconds (candidate validation; live config untouched); validation process killed."
	if !re.MatchString(timeoutMsg) {
		t.Errorf("timeout message must match the invalid_config classifier pattern %q: %q (F36)", pat, timeoutMsg)
	}
}

// TestSSHServerSshdValidateTimeout_MapsInvalidConfig is the Go-side
// seam twin of the bounded-validation pin: an invalid_config
// envelope carrying the timeout message surfaces as a loud
// SSHServerErrorInvalidConfig naming the timeout and the untouched
// live config, on Create/Update/Delete alike, with no hang and no
// sleep (the stub answers instantly).
func TestSSHServerSshdValidateTimeout_MapsInvalidConfig(t *testing.T) {
	const msg = "sshd -t validation timed out after 30 seconds (candidate validation; live config untouched); validation process killed."
	restore := stubSSHServerRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return sshServerErr(t, "invalid_config", msg), "", nil
	})
	defer restore()
	s := sshServerClient(t)
	ctx := context.Background()
	ops := map[string]func() error{
		"create": func() error { _, err := s.Create(ctx, SSHServerInput{}); return err },
		"update": func() error { _, err := s.Update(ctx, SSHServerInput{}); return err },
		"delete": func() error { _, err := s.Delete(ctx, false); return err },
	}
	for name, op := range ops {
		err := op()
		if !IsSSHServerError(err, SSHServerErrorInvalidConfig) {
			t.Errorf("%s: expected invalid_config, got %v", name, err)
			continue
		}
		if !strings.Contains(err.Error(), "timed out") || !strings.Contains(err.Error(), "live config untouched") {
			t.Errorf("%s: error must name the timeout and the untouched live config, got %v", name, err)
		}
	}
}

// TestSSHServerHostKeyFingerprints_TokenProjection pins the F37 fix:
// Get-HostKeyFingerprints projects the SHA256 token (parts[1], same
// parse as Get-HostKeyInfo) instead of the whole ssh-keygen -l line,
// so .pub comment-only drift no longer churns host_key_fingerprints.
// Unparseable lines are skipped (parts>=2 guard), never appended
// whole.
func TestSSHServerHostKeyFingerprints_TokenProjection(t *testing.T) {
	fps := sshServerSegment(t, psSSHServerHeader, "function Get-HostKeyFingerprints", "function Get-HostKeyInfo")
	for _, frag := range []string{
		`$parts = @($line -split '\s+' | Where-Object { $_ -ne '' })`,
		"if ($parts.Count -ge 2) { $out += [string]$parts[1] }",
	} {
		if !strings.Contains(fps, frag) {
			t.Errorf("Get-HostKeyFingerprints must project the SHA256 token, missing %q (F37)", frag)
		}
	}
	if strings.Contains(fps, "$out += $line") {
		t.Error("Get-HostKeyFingerprints must not append whole ssh-keygen -l lines (F37)")
	}
}

// TestSSHServerParse_FirstWinsMultiCollect pins the superseding parse
// semantics (spec baseline): first occurrence wins for singletons, all
// occurrences are collected for multi-value directives, `key=value` is
// accepted, LoginGraceTime formats convert to seconds, and Match
// directives keep first-wins + unknown lines.
func TestSSHServerParse_FirstWinsMultiCollect(t *testing.T) {
	header := psSSHServerHeader
	split := sshServerSegment(t, header, "function Split-ConfigLine", "function Get-MatchDirectiveMaps")
	if !strings.Contains(split, `'^([A-Za-z][A-Za-z0-9]*)\s*(?:=\s*|\s+)(.*)$'`) {
		t.Error("Split-ConfigLine must accept both space and key=value separators")
	}
	globals := sshServerSegment(t, header, "function Get-SSHGlobals", "function Get-EffectiveDirectives")
	sshServerAssertOrder(t, globals,
		"if (-not $vals.ContainsKey($lw)) { $vals[$lw] = $sp.Value",
		"$multi[$lw] += $sp.Value",
	)
	eff := sshServerSegment(t, header, "function Get-EffectiveDirectives", "function Get-CanonicalHash")
	for _, frag := range []string{
		"$portList[0]", // Port = FIRST occurrence
		"$port = ConvertTo-IntOrDefault ([string]$portList[0]) 22",
		"@(& $multiVal 'listenaddress')", // multi-collect
		"@(& $multiVal 'hostkey')",       // multi-collect
		"$multiVal 'subsystem'",
		"@(& $csvVal (& $firstVal 'kexalgorithms'))", // singleton: first wins
		"(ConvertTo-TimeSeconds (& $firstVal 'logingracetime') 120)",
		"(ConvertTo-TimeSeconds (& $firstVal 'clientaliveinterval') 0)",
		"if ($Parsed.ContainsKey('ExtraConfigLines'))",
		"if ($Parsed.ContainsKey('ManagedMatchBlocks'))",
	} {
		if !strings.Contains(eff, frag) {
			t.Errorf("Get-EffectiveDirectives must contain %q", frag)
		}
	}
	conv := sshServerSegment(t, header, "function ConvertTo-TimeSeconds", "function Normalize-Criteria")
	for _, frag := range []string{
		`'^(\d+[smhdw])+$'`,
		"'s' { $total += $num }",
		"'m' { $total += $num * 60 }",
		"'h' { $total += $num * 3600 }",
		"'d' { $total += $num * 86400 }",
		"'w' { $total += $num * 604800 }",
	} {
		if !strings.Contains(conv, frag) {
			t.Errorf("ConvertTo-TimeSeconds must contain %q (120 / 120s / 2m / 1h30m -> seconds)", frag)
		}
	}
	match := sshServerSegment(t, header, "function Parse-MatchBlocks", "function Get-UnmanagedTailLines")
	if !strings.Contains(match, "if (-not $cur.Directives.ContainsKey($sk)) { $cur.Directives[$sk] = $sp.Value }") {
		t.Error("Parse-MatchBlocks directives must be first-wins")
	}
	if !strings.Contains(match, "$cur.UnknownLines += $ln") {
		t.Error("Parse-MatchBlocks must keep unknown in-block lines verbatim")
	}
}

// TestSSHServerRestartGating_HashOrHostKeyChangeOnly pins idempotency
// gating: the apply writes only when the v2 hash changes, and schedules
// the detached restart only when the file was rewritten OR the host-key
// fingerprint set changed during this apply (rotation/bits regen), sshd
// is running, and no stop is being scheduled. Exactly one
// `$pendingRestart = $true` site may exist per body. Delete mirrors:
// defaults-as-removal effective set, hashed write gate, unmanaged tail
// preserved, key files never deleted.
func TestSSHServerRestartGating_HashOrHostKeyChangeOnly(t *testing.T) {
	body := psSSHServerApplyBody
	for frag, want := range map[string]int{
		"$configChanged = ($oldHash -ne $newHash)":                             1,
		"if ($configChanged) {":                                                1,
		"$hostKeyChanged = ($fpBefore -ne $fpAfter)":                           1,
		"if (($configChanged -or $hostKeyChanged) -and -not $stopScheduled) {": 1,
		"if ($nowStatus -eq 'Running' -and $DesiredState -ne 'stopped') {":     1,
		"$pendingRestart = $true":                                              1,
		"$pendingStop = $true":                                                 1,
	} {
		if got := strings.Count(body, frag); got != want {
			t.Errorf("apply body fragment %q occurs %d times, want %d", frag, got, want)
		}
	}

	del := psSSHServerDeleteBody
	for _, frag := range []string{
		"$eff.Port = 22",
		"$eff.PasswordAuthentication = $true",
		"$eff.PubkeyAuthentication = $true",
		"$eff.PermitEmptyPasswords = $false",
		"$eff.StrictModes = $true",
		"$eff.ListenAddresses = @()",
		"$eff.AddressFamily = 'any'",
		"$eff.Protocol = '2'",
		"$eff.KexAlgorithms = @()",
		"$eff.Ciphers = @()",
		"$eff.MACs = @()",
		"$eff.HostKeyAlgorithms = @()",
		"$eff.HostKeys = @()",
		"$eff.AuthenticationMethods = @()",
		"$eff.LogLevel = 'INFO'",
		"$eff.SyslogFacility = 'AUTH'",
		"$eff.MaxAuthTries = 6",
		"$eff.MaxSessions = 10",
		"$eff.MaxStartups = '10:30:100'",
		"$eff.LoginGraceTime = 120",
		"$eff.ClientAliveInterval = 0",
		"$eff.ClientAliveCountMax = 3",
		"$eff.Subsystems = @()",
		"$eff.ExtraConfigLines = @()",
		"$eff.MatchBlocks = @()",
		"$managed = @('Port 22', 'PasswordAuthentication yes', 'PubkeyAuthentication yes', 'PermitEmptyPasswords no', 'StrictModes yes')",
		"if ($oldHash -ne $newHash) {",
		"$finalTail = @($parsed.UnmanagedTail)",
		"Invoke-DetachedSshdRestart",
	} {
		if !strings.Contains(del, frag) {
			t.Errorf("delete body must contain %q (defaults-as-removal restore set)", frag)
		}
	}
	// Delete safeguard: default keys ensured BEFORE the candidate write.
	sshServerAssertOrder(t, del,
		"& $DelKeygen -A",
		"Repair-HostKeyAcls $SSHDir",
		"$tmp = Join-Path $SSHDir ('sshd_config.terraform.'",
	)
	if got := strings.Count(del, "$pendingRestart = $true"); got != 1 {
		t.Errorf("delete must set pendingRestart at exactly one gated site, got %d", got)
	}
	// Delete never deletes host-key files and never temp-rotates keys.
	for _, frag := range []string{"Remove-Item -Path $Priv", "Invoke-HostKeyRegenerate", "Uninstall"} {
		if strings.Contains(del, frag) {
			t.Errorf("delete must never contain %q (key files stay, never uninstalls)", frag)
		}
	}
}

// TestSSHServerDelegationHints_PS pins gap 1 at the script layer: both
// apply and delete not_found messages name the delegation target
// (windows_capability OpenSSH.Server~~~~0.0.1.0) — the resource never
// installs OpenSSH.
func TestSSHServerDelegationHints_PS(t *testing.T) {
	for name, body := range map[string]string{"apply": psSSHServerApplyBody, "delete": psSSHServerDeleteBody} {
		if got := strings.Count(body, "OpenSSH.Server~~~~0.0.1.0"); got != 2 {
			t.Errorf("%s body must carry the windows_capability delegation hint at both not_found sites (exe + service), got %d", name, got)
		}
		for _, frag := range []string{"windows_capability", "never installs or uninstalls OpenSSH", "'not_found'"} {
			if !strings.Contains(body, frag) {
				t.Errorf("%s body not_found message must contain %q", name, frag)
			}
		}
	}
}

// TestStateFromData_EnhancedDefaultsAndNilCollections pins the Go-side
// mapping: string scalars default-fill from sshd built-ins when the PS
// payload omits them; int scalars pass through exactly as emitted (the
// PS parse always emits effective ints — 0 is legitimate for
// ClientAliveInterval / explicit LoginGraceTime 0); every nil list/map
// normalizes to a non-nil empty collection (the provider then applies
// its null-vs-[] hint rules); nil Match directives become empty maps;
// ConfigHash is recomputed over the rendered HostKey paths exactly as
// emitted (explicit host_key_paths win; payload-absent and
// payload-empty both hash as "<absent>" with no discovered-path
// fallback, matching the PowerShell twin).
func TestStateFromData_EnhancedDefaultsAndNilCollections(t *testing.T) {
	st := stateFromData(&sshServerData{Port: 22})
	if st.AddressFamily != SSHServerDefaultAddressFamily || st.Protocol != SSHServerDefaultProtocol ||
		st.LogLevel != SSHServerDefaultLogLevel || st.SyslogFacility != SSHServerDefaultSyslogFacility ||
		st.MaxStartups != SSHServerDefaultMaxStartups {
		t.Errorf("string scalars must default-fill, got %q/%q/%q/%q/%q",
			st.AddressFamily, st.Protocol, st.LogLevel, st.SyslogFacility, st.MaxStartups)
	}
	for name, isNil := range map[string]bool{
		"KexAlgorithms": st.KexAlgorithms == nil, "Ciphers": st.Ciphers == nil,
		"MACs": st.MACs == nil, "HostKeyAlgorithms": st.HostKeyAlgorithms == nil,
		"AuthenticationMethods": st.AuthenticationMethods == nil, "ListenAddresses": st.ListenAddresses == nil,
		"Subsystems": st.Subsystems == nil, "ExtraConfigLines": st.ExtraConfigLines == nil,
		"MatchBlocks": st.MatchBlocks == nil, "AllMatchBlocks": st.AllMatchBlocks == nil,
		"HostKeys": st.HostKeys == nil, "HostKeyPaths": st.HostKeyPaths == nil, "HostPublicKeys": st.HostPublicKeys == nil,
		"HostKeyFingerprints": st.HostKeyFingerprints == nil,
		"AuthorizedKeys":      st.AuthorizedKeys == nil,
		"GlobalDirectives":    st.GlobalDirectives == nil,
		"AuthorizedKeysPaths": st.AuthorizedKeysPaths == nil,
	} {
		if isNil {
			t.Errorf("%s must be non-nil empty after stateFromData (nil->empty normalization)", name)
		}
	}
	// Int scalars pass through as emitted (no invented Go-side defaults).
	st2 := stateFromData(&sshServerData{Port: 22, MaxAuthTries: 0, LoginGraceTime: 0, ClientAliveInterval: 0})
	if st2.MaxAuthTries != 0 || st2.LoginGraceTime != 0 || st2.ClientAliveInterval != 0 {
		t.Errorf("int scalars must pass through as emitted (PS supplies effective values), got %+v", st2)
	}

	// Full enhanced round-trip through the JSON mirror structs.
	d := &sshServerData{
		Found: true, Port: 2222, PasswordAuth: true, PubkeyAuth: true, StrictModes: true,
		ServiceStartup: "Automatic", ServiceState: "running", FirewallEnabled: true,
		KexAlgorithms: []string{"curve25519-sha256"}, AddressFamily: "inet6", Protocol: "2",
		LogLevel: "VERBOSE", SyslogFacility: "USER", MaxAuthTries: 3, MaxSessions: 5,
		MaxStartups: "5:30:60", LoginGraceTime: 30, ClientAliveInterval: 15, ClientAliveCountMax: 2,
		Subsystems:          []sshServerSubsystemJSON{{Name: "sftp", Command: "sftp-server"}},
		ExtraConfigLines:    []string{"AcceptEnv LANG"},
		MatchBlocks:         []sshServerMatchBlockJSON{{Criteria: "User alice", Directives: nil}},
		AllMatchBlocks:      []sshServerMatchBlockJSON{{Criteria: "User alice", Directives: map[string]string{"log_level": "VERBOSE"}}},
		GlobalDirectives:    map[string]string{"Port": "2222"},
		EffectiveConfig:     "Port 2222\nMatch User alice",
		HostKeys:            []sshServerHostKeyJSON{{Type: "rsa", Bits: 3072, Path: `C:\ssh\k`, Fingerprint: "SHA256:x", PublicKey: "ssh-rsa AAAA"}},
		HostPublicKeys:      []string{"ssh-rsa AAAA"},
		AuthorizedKeysPaths: map[string]string{"alice": `C:\Users\alice\.ssh\authorized_keys`},
	}
	st3 := stateFromData(d)
	if len(st3.MatchBlocks) != 1 || st3.MatchBlocks[0].Directives == nil || len(st3.MatchBlocks[0].Directives) != 0 {
		t.Errorf("nil Match directives must normalize to an empty map, got %+v", st3.MatchBlocks)
	}
	if st3.EffectiveConfig != "Port 2222\nMatch User alice" || st3.GlobalDirectives["Port"] != "2222" {
		t.Errorf("datasource views (effective_config/global_directives) must round-trip, got %+v", st3)
	}
	if st3.AuthorizedKeysPaths["alice"] == "" || len(st3.HostKeys) != 1 || st3.HostKeys[0].Bits != 3072 {
		t.Errorf("host keys / authorized_keys_paths must round-trip, got %+v", st3)
	}
	// Payload-absent host_key_paths: the hash uses "<absent>" (the
	// PowerShell twin emits <absent> when no HostKey line exists);
	// discovered HostKeys paths are NOT folded in as a fallback.
	if st3.HostKeyPaths == nil || len(st3.HostKeyPaths) != 0 {
		t.Errorf("payload-absent host_key_paths must normalize to a non-nil empty list, got %v", st3.HostKeyPaths)
	}
	if want := sshServerStateConfigHash(st3, nil); st3.ConfigHash != want {
		t.Errorf("hash must use <absent> when host_key_paths absent (no discovered-path fallback): %q vs %q", st3.ConfigHash, want)
	}
	if st3.ConfigHash == sshServerStateConfigHash(st3, []string{`C:\ssh\k`}) {
		t.Error("discovered HostKeys paths must not feed the hash when host_key_paths is absent")
	}
	// Payload-empty host_key_paths hashes identically to payload-absent.
	d.HostKeyPaths = []string{}
	stEmpty := stateFromData(d)
	if stEmpty.ConfigHash != st3.ConfigHash {
		t.Errorf("payload-empty host_key_paths must hash like payload-absent (<absent>): %q vs %q", stEmpty.ConfigHash, st3.ConfigHash)
	}
	// Explicit host_key_paths win over discovered paths for the hash.
	d.HostKeyPaths = []string{`C:\custom\altkey`}
	st4 := stateFromData(d)
	if want := sshServerStateConfigHash(st4, []string{`C:\custom\altkey`}); st4.ConfigHash != want {
		t.Errorf("explicit host_key_paths must win for the hash: %q vs %q", st4.ConfigHash, want)
	}
	if st4.ConfigHash == st3.ConfigHash {
		t.Error("changing the rendered HostKey paths must change the hash")
	}
	if len(st4.HostKeyPaths) != 1 || st4.HostKeyPaths[0] != `C:\custom\altkey` {
		t.Errorf("explicit host_key_paths must round-trip onto state, got %v", st4.HostKeyPaths)
	}
}

// TestSSHServerRead_EnhancedPayload pins the envelope parse of the full
// gap-4/5 payload (fake transport), including ConfigHash recomputation
// in Go over the enhanced effective set.
func TestSSHServerRead_EnhancedPayload(t *testing.T) {
	restore := stubSSHServerRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return sshServerOK(t, sshServerPayload(map[string]any{
			"kex_algorithms":         []string{"curve25519-sha256"},
			"ciphers":                []string{"aes256-gcm@openssh.com"},
			"macs":                   []string{"hmac-sha2-256"},
			"host_key_algorithms":    []string{"ssh-ed25519"},
			"authentication_methods": []string{"publickey", "publickey,password"},
			"listen_addresses":       []string{"10.0.0.5"},
			"address_family":         "inet",
			"protocol":               "2",
			"log_level":              "VERBOSE",
			"syslog_facility":        "LOCAL1",
			"max_auth_tries":         3,
			"max_sessions":           5,
			"max_startups":           "5:30:60",
			"login_grace_time":       30,
			"client_alive_interval":  15,
			"client_alive_count_max": 2,
			"subsystems":             []map[string]any{{"name": "sftp", "command": "sftp-server"}},
			"extra_config_lines":     []string{"AcceptEnv LANG"},
			"match_blocks":           []map[string]any{{"criteria": "User alice", "directives": map[string]string{"log_level": "VERBOSE"}}},
			"all_match_blocks":       []map[string]any{{"criteria": "Group admins", "directives": map[string]string{"max_sessions": "2"}}},
			"global_directives":      map[string]string{"Port": "2222"},
			"effective_config":       "Port 2222",
			"host_keys":              []map[string]any{{"type": "ed25519", "bits": 256, "path": `C:\ProgramData\ssh\ssh_host_ed25519_key`, "fingerprint": "SHA256:ed", "public_key": "ssh-ed25519 AAAA"}},
			"host_public_keys":       []string{"ssh-ed25519 AAAA"},
			"host_key_paths":         []string{`C:\ProgramData\ssh\ssh_host_ed25519_key`},
			"authorized_keys_paths":  map[string]string{"alice": `C:\ssh\administrators_authorized_keys`},
		})), "", nil
	})
	defer restore()
	s := sshServerClient(t)
	st, err := s.Read(context.Background())
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !reflect.DeepEqual(st.KexAlgorithms, []string{"curve25519-sha256"}) ||
		!reflect.DeepEqual(st.AuthenticationMethods, []string{"publickey", "publickey,password"}) ||
		st.AddressFamily != "inet" || st.LogLevel != "VERBOSE" || st.SyslogFacility != "LOCAL1" ||
		st.MaxAuthTries != 3 || st.MaxSessions != 5 || st.MaxStartups != "5:30:60" ||
		st.LoginGraceTime != 30 || st.ClientAliveInterval != 15 || st.ClientAliveCountMax != 2 {
		t.Errorf("enhanced scalars/lists not mapped: %+v", st)
	}
	if len(st.Subsystems) != 1 || st.Subsystems[0].Name != "sftp" ||
		len(st.MatchBlocks) != 1 || st.MatchBlocks[0].Criteria != "User alice" ||
		len(st.AllMatchBlocks) != 1 || !reflect.DeepEqual(st.ListenAddresses, []string{"10.0.0.5"}) {
		t.Errorf("subsystems/match blocks not mapped: %+v", st)
	}
	if len(st.HostKeys) != 1 || st.HostKeys[0].Fingerprint != "SHA256:ed" ||
		st.AuthorizedKeysPaths["alice"] == "" || st.EffectiveConfig != "Port 2222" {
		t.Errorf("host keys / paths / effective_config not mapped: %+v", st)
	}
	if want := sshServerStateConfigHash(st, []string{`C:\ProgramData\ssh\ssh_host_ed25519_key`}); st.ConfigHash != want {
		t.Errorf("ConfigHash must be recomputed in Go over the enhanced set: %q vs %q", st.ConfigHash, want)
	}
	if st.ConfigHash == sshServerConfigHash(st.Port, st.PasswordAuthentication, st.PubkeyAuthentication, st.PermitEmptyPasswords, st.StrictModes) {
		t.Error("enhanced ConfigHash must differ from the legacy-only v1-style hash (v2 superseding pin)")
	}
}

// TestSSHServerRead_MalformedEnhancedField pins envelope robustness for
// the new payload fields: a wrong-typed enhanced field (string where a
// list belongs) surfaces unknown, never a partial state.
func TestSSHServerRead_MalformedEnhancedField(t *testing.T) {
	restore := stubSSHServerRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		return sshServerOK(t, sshServerPayload(map[string]any{
			"kex_algorithms": "curve25519-sha256",
		})), "", nil
	})
	defer restore()
	s := sshServerClient(t)
	st, err := s.Read(context.Background())
	if err == nil || st != nil {
		t.Fatalf("malformed enhanced field must error with nil state, got st=%+v err=%v", st, err)
	}
	if !IsSSHServerError(err, SSHServerErrorUnknown) {
		t.Errorf("malformed enhanced field must surface unknown, got %v", err)
	}
}

// TestSSHServerCreateUpdate_EnhancedValidationShortCircuits pins that
// enhanced pre-flight failures never reach the transport, on both ops.
func TestSSHServerCreateUpdate_EnhancedValidationShortCircuits(t *testing.T) {
	calls := 0
	restore := stubSSHServerRun(func(_ context.Context, _ *Client, _ string) (string, string, error) {
		calls++
		return sshServerOK(t, sshServerPayload(nil)), "", nil
	})
	defer restore()
	s := sshServerClient(t)

	_, err := s.Create(context.Background(), SSHServerInput{
		HostKeys: []SSHServerHostKeyInput{{Type: "ed25519", Bits: sshServerTestI64Ptr(256)}},
	})
	if !IsSSHServerError(err, SSHServerErrorInvalidConfig) || !strings.Contains(err.Error(), "ssh_server create") {
		t.Errorf("create ed25519-bits must be invalid_config with op prefix, got %v", err)
	}
	_, err = s.Update(context.Background(), SSHServerInput{
		ExtraConfigLines: []string{"Match User alice"},
	})
	if !IsSSHServerError(err, SSHServerErrorInvalidConfig) || !strings.Contains(err.Error(), "ssh_server update") {
		t.Errorf("update extra Match line must be invalid_config with op prefix, got %v", err)
	}
	if calls != 0 {
		t.Errorf("enhanced validation must short-circuit before any SSH call, got %d calls", calls)
	}
}

// TestBuildApplyScript_EnhancedNilEmptyAndQuoting pins the rendering
// contract for the new placeholders: nil -> $null (untouched), known
// empty -> @() (authoritative strip), values psQuote'd (single quotes
// doubled) for criteria/commands/paths/tokens, Match directives sorted
// by key, host-key bits null-vs-literal, rotation flag always literal.
func TestBuildApplyScript_EnhancedNilEmptyAndQuoting(t *testing.T) {
	nilScript := buildApplyScript(SSHServerInput{})
	for _, frag := range []string{
		"$DesiredKexAlgorithms = $null", "$DesiredCiphers = $null", "$DesiredMACs = $null",
		"$DesiredHostKeyAlgorithms = $null", "$DesiredAuthenticationMethods = $null",
		"$DesiredListenAddresses = $null", "$DesiredAddressFamily = $null", "$DesiredProtocol = $null",
		"$DesiredLogLevel = $null", "$DesiredSyslogFacility = $null", "$DesiredMaxAuthTries = $null",
		"$DesiredMaxSessions = $null", "$DesiredMaxStartups = $null", "$DesiredLoginGraceTime = $null",
		"$DesiredClientAliveInterval = $null", "$DesiredClientAliveCountMax = $null",
		"$DesiredSubsystems = $null", "$DesiredExtraConfigLines = $null",
		"$DesiredMatchBlocks = $null", "$DesiredHostKeys = $null",
		"$DesiredRotateHostKeys = $false",
	} {
		if !strings.Contains(nilScript, frag) {
			t.Errorf("nil enhanced input must render %q", frag)
		}
	}

	emptyScript := buildApplyScript(SSHServerInput{
		KexAlgorithms: []string{}, AuthenticationMethods: []string{}, ListenAddresses: []string{},
		Subsystems: []SSHServerSubsystem{}, ExtraConfigLines: []string{},
		MatchBlocks: []SSHServerMatchBlock{}, HostKeys: []SSHServerHostKeyInput{},
	})
	for _, frag := range []string{
		"$DesiredKexAlgorithms = @()", "$DesiredAuthenticationMethods = @()",
		"$DesiredListenAddresses = @()", "$DesiredSubsystems = @()",
		"$DesiredExtraConfigLines = @()", "$DesiredMatchBlocks = @()", "$DesiredHostKeys = @()",
	} {
		if !strings.Contains(emptyScript, frag) {
			t.Errorf("known-empty enhanced input must render authoritative %q (strip, not $null)", frag)
		}
	}
	if strings.Contains(emptyScript, "@@") {
		t.Error("empty enhanced script must not leave placeholders")
	}

	script := buildApplyScript(SSHServerInput{
		KexAlgorithms:    []string{"curve25519-sha256", "diffie-hellman-group14-sha256"},
		LogLevel:         sshServerTestStrPtr("VERBOSE"),
		MaxAuthTries:     sshServerTestI64Ptr(3),
		LoginGraceTime:   sshServerTestI64Ptr(0),
		Subsystems:       []SSHServerSubsystem{{Name: "sftp", Command: "run'evil"}},
		ExtraConfigLines: []string{"AcceptEnv O'VAR"},
		MatchBlocks: []SSHServerMatchBlock{{Criteria: "User o'brien", Directives: map[string]string{
			"max_auth_tries": "3", "log_level": "VERBOSE",
		}}},
		HostKeys: []SSHServerHostKeyInput{
			{Type: "rsa", Bits: sshServerTestI64Ptr(3072), Path: `C:\ssh\o'key`},
			{Type: "ed25519"},
		},
		RotateHostKeys: true,
	})
	for _, frag := range []string{
		"$DesiredKexAlgorithms = @('curve25519-sha256','diffie-hellman-group14-sha256')",
		"$DesiredLogLevel = 'VERBOSE'",
		"$DesiredMaxAuthTries = 3",
		"$DesiredLoginGraceTime = 0",
		"$DesiredRotateHostKeys = $true",
		"command = 'run''evil'",
		"'AcceptEnv O''VAR'",
		"criteria = 'User o''brien'",
		"type = 'rsa'; bits = 3072; path = 'C:\\ssh\\o''key'",
		"type = 'ed25519'; bits = $null; path = ''",
	} {
		if !strings.Contains(script, frag) {
			t.Errorf("enhanced apply script must contain psQuote'd %q", frag)
		}
	}
	if strings.Contains(script, "'run'evil'") || strings.Contains(script, "'User o'brien'") {
		t.Error("unescaped single quotes must never leak into the script (injection)")
	}
	// Match directives render sorted by snake_case key (log_level < max_auth_tries).
	li := strings.Index(script, "'log_level' = 'VERBOSE'")
	mi := strings.Index(script, "'max_auth_tries' = '3'")
	if li < 0 || mi < 0 || li > mi {
		t.Errorf("match directives must render sorted by key (log_level@%d, max_auth_tries@%d)", li, mi)
	}
	if strings.Contains(script, "@@") {
		t.Error("set enhanced script must not leave placeholders")
	}
	if sshServerExitRe.MatchString(script) {
		t.Error("enhanced apply script must not contain a bare `exit`")
	}
}
