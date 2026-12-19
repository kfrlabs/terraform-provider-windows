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
			rel := strings.Index(body[moveIdx:], "& $Sshd -t 2>&1 | Out-Null")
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
// The stop lands ~5 s after the call returns, so service_state=stopped is
// eventually consistent (returned state still says running until the
// detached stop lands; converges on the next refresh).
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
		fwRemoval := sshServerLineIndex(body, "Remove-NetFirewallRule -DisplayName $FwName")
		startSvc := sshServerLineIndex(body, "$cur = Get-Service -Name sshd")
		emit := sshServerLineIndex(body, "Emit-OK @{ deleted = $true }")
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
