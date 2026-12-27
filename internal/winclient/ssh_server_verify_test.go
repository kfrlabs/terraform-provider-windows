// Package winclient — F23a detached-action verification tests.
//
// These tests drive SSHServerClientImpl.Create/Update/Delete with the
// existing runSSHServerPowerShell stub (apply/delete envelopes) plus
// the verification seams on the impl (fake clock, fake fresh read,
// fake capture-only banner probe, drain counter) so no test sleeps
// real seconds or dials a network. They pin the F23a contract:
//
//	detached_action parsing (restart/stop/none, legacy fallback, Delete)
//	no poll for none; fuse-guarded first probe; sessions drained
//	T1 success-after-fuse returns the POST-restart read-back
//	T2 rotation tier (host-key failure + banner/fingerprint proof)
//	timeout -> loud Unknown SSHServerError naming the restart log
//	ctx expiry reported as context expiry, never sshd-down
//	stop inverse verification; port-change banner-only tier
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// sshServerFakeClock is a deterministic now/sleep seam: sleep records
// the duration and advances the fake now by it (honouring ctx).
type sshServerFakeClock struct {
	now    time.Time
	sleeps []time.Duration
}

func (f *sshServerFakeClock) nowFn() time.Time { return f.now }

func (f *sshServerFakeClock) sleepFn(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.sleeps = append(f.sleeps, d)
	f.now = f.now.Add(d)
	return nil
}

// sshServerVerifyImpl returns an impl with tiny verification bounds
// wired to fakes, plus counters for drains/banner calls. The apply /
// delete envelope itself is supplied per-test via stubSSHServerRun.
func sshServerVerifyImpl(t *testing.T) (*SSHServerClientImpl, *sshServerFakeClock, *int, *int) {
	t.Helper()
	s := sshServerClient(t)
	clock := &sshServerFakeClock{now: time.Unix(1700000000, 0)}
	drains := new(int)
	bannerCalls := new(int)
	s.verifyFuse = 5 * time.Millisecond
	s.verifyTimeout = 50 * time.Millisecond
	s.verifyStopTimeout = 40 * time.Millisecond
	s.verifyInterval = 10 * time.Millisecond
	s.verifyProbeTimeout = 5 * time.Millisecond
	s.verifyReadTimeout = 5 * time.Millisecond
	s.verifyNow = clock.nowFn
	s.verifySleep = clock.sleepFn
	s.verifyDrainIdle = func() { *drains++ }
	s.verifyBannerProbe = func(context.Context, string, time.Duration) (sshServerBannerProbeResult, error) {
		*bannerCalls++
		return sshServerBannerProbeResult{}, errors.New("dial tcp: connection refused")
	}
	return s, clock, drains, bannerCalls
}

var errSSHServerFakeRefused = errors.New("dial tcp win01:22: connect: connection refused")

func TestSSHServerDetachedAction_Parsing(t *testing.T) {
	cases := []struct {
		name      string
		action    string
		restarted bool
		want      string
	}{
		{"explicit restart", "restart", false, sshServerDetachedActionRestart},
		{"explicit stop", "stop", false, sshServerDetachedActionStop},
		{"explicit none beats legacy", "none", true, sshServerDetachedActionNone},
		{"legacy restarted fallback", "", true, sshServerDetachedActionRestart},
		{"legacy absent", "", false, sshServerDetachedActionNone},
		{"unknown falls back to restarted", "bogus", true, sshServerDetachedActionRestart},
		{"unknown falls back to none", "bogus", false, sshServerDetachedActionNone},
		{"case and space normalized", " Restart ", false, sshServerDetachedActionRestart},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := &sshServerData{DetachedAction: tc.action, Restarted: tc.restarted}
			if got := detachedActionOf(d); got != tc.want {
				t.Errorf("detachedActionOf(%q,%v)=%q, want %q", tc.action, tc.restarted, got, tc.want)
			}
		})
	}
	if got := detachedActionOf(nil); got != sshServerDetachedActionNone {
		t.Errorf("detachedActionOf(nil)=%q, want none", got)
	}
	// Delete: restart|none only (delete never stops sshd).
	delCases := []struct{ action, want string }{
		{"restart", sshServerDetachedActionRestart},
		{"stop", sshServerDetachedActionNone},
		{"none", sshServerDetachedActionNone},
		{"", sshServerDetachedActionNone},
	}
	for _, tc := range delCases {
		if got := detachedActionOfDeleteData(&sshServerDeleteData{Deleted: true, DetachedAction: tc.action}); got != tc.want {
			t.Errorf("detachedActionOfDeleteData(%q)=%q, want %q", tc.action, got, tc.want)
		}
	}
	// Envelope JSON round-trip (stateFromData path): the explicit
	// field must survive unmarshal next to the legacy bool, and
	// stateFromData must not clobber the observable state fields.
	payload := sshServerPayload(map[string]any{
		"port":            int64(22),
		"detached_action": "restart",
		"host_key_paths":  []string{`C:\ProgramData\ssh\ssh_host_rsa_key`},
	})
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	data, err := parseSSHServerData(&sshServerPSResponse{OK: true, Data: raw})
	if err != nil {
		t.Fatalf("parseSSHServerData: %v", err)
	}
	if got := detachedActionOf(data); got != sshServerDetachedActionRestart {
		t.Errorf("parsed detached action=%q, want restart", got)
	}
	st := stateFromData(data)
	if st.Port != 22 || st.ServiceState != "running" {
		t.Errorf("stateFromData clobbered observable state: port=%d state=%q", st.Port, st.ServiceState)
	}
}

func TestSSHServerVerifyDefaults_PinProductionBounds(t *testing.T) {
	s := sshServerClient(t)
	if s.verifyFuse != 7*time.Second {
		t.Errorf("verifyFuse=%s, want 7s (5s detached fuse + margin)", s.verifyFuse)
	}
	if s.verifyTimeout != 120*time.Second {
		t.Errorf("verifyTimeout=%s, want 120s", s.verifyTimeout)
	}
	if s.verifyStopTimeout != 60*time.Second {
		t.Errorf("verifyStopTimeout=%s, want 60s", s.verifyStopTimeout)
	}
	if s.verifyInterval != 2*time.Second {
		t.Errorf("verifyInterval=%s, want 2s", s.verifyInterval)
	}
	if s.verifyProbeTimeout != 5*time.Second {
		t.Errorf("verifyProbeTimeout=%s, want 5s dial/banner bound", s.verifyProbeTimeout)
	}
	if s.verifyReadTimeout != 30*time.Second {
		t.Errorf("verifyReadTimeout=%s, want 30s per-attempt authenticated read bound", s.verifyReadTimeout)
	}
}

// TestSSHServerVerifySettings_ZeroImplAndNilClientDefaults pins the
// production fallback path: a directly-constructed impl (no
// NewSSHServerClient, zero durations/nil seams) must still verify with
// the production bounds — never with test-shortened values leaking in
// or a zero (instant-fail) budget. Nil-client endpoint helpers fall
// back to port 22 / empty host rather than panicking.
func TestSSHServerVerifySettings_ZeroImplAndNilClientDefaults(t *testing.T) {
	st := (&SSHServerClientImpl{}).verifySettings()
	for name, got := range map[string]time.Duration{
		"fuse":         st.fuse,
		"timeout":      st.timeout,
		"stopTimeout":  st.stopTimeout,
		"interval":     st.interval,
		"probeTimeout": st.probeTimeout,
		"readTimeout":  st.readTimeout,
	} {
		want := map[string]time.Duration{
			"fuse":         sshServerVerifyFuseDefault,
			"timeout":      sshServerVerifyTimeoutDefault,
			"stopTimeout":  sshServerVerifyStopTimeoutDefault,
			"interval":     sshServerVerifyIntervalDefault,
			"probeTimeout": sshServerVerifyProbeTimeoutDefault,
			"readTimeout":  sshServerVerifyReadTimeoutDefault,
		}[name]
		if got != want {
			t.Errorf("zero-impl verifySettings().%s=%s, want production default %s", name, got, want)
		}
	}
	if st.now == nil || st.sleep == nil || st.read == nil || st.banner == nil || st.drain == nil {
		t.Errorf("zero-impl verifySettings must bind every func seam, got %+v", st)
	}
	if p := sshServerClientPort(nil); p != 22 {
		t.Errorf("sshServerClientPort(nil)=%d, want 22", p)
	}
	if h := sshServerClientHost(nil); h != "" {
		t.Errorf("sshServerClientHost(nil)=%q, want empty", h)
	}
}

// TestSSHServerVerifySleep_ProdSeam covers the production ctx-aware
// timer seam itself (all F23a poll tests inject a fake clock, so this
// seam otherwise runs at 0%): a completed sleep succeeds, an
// already-cancelled ctx fails immediately even for a long duration,
// and zero-duration sleeps honour ctx without waiting.
func TestSSHServerVerifySleep_ProdSeam(t *testing.T) {
	if err := sshServerVerifySleep(context.Background(), time.Millisecond); err != nil {
		t.Errorf("sleep(1ms)=%v, want nil", err)
	}
	if err := sshServerVerifySleep(context.Background(), 0); err != nil {
		t.Errorf("sleep(0)=%v, want nil", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sshServerVerifySleep(cancelled, time.Hour); !errors.Is(err, context.Canceled) {
		t.Errorf("sleep under cancelled ctx=%v, want context.Canceled", err)
	}
	if err := sshServerVerifySleep(cancelled, 0); !errors.Is(err, context.Canceled) {
		t.Errorf("sleep(0) under cancelled ctx=%v, want context.Canceled", err)
	}
}

func TestSSHServerVerifyRestart_SuccessAfterFuse_T1(t *testing.T) {
	s, clock, drains, bannerCalls := sshServerVerifyImpl(t)
	start := clock.now
	restore := stubSSHServerRun(func(context.Context, *Client, string) (string, string, error) {
		return sshServerOK(t, sshServerPayload(map[string]any{
			"port":            int64(22),
			"detached_action": "restart",
			"restarted":       true,
		})), "", nil
	})
	defer restore()

	reads := 0
	var firstReadAt time.Duration
	s.verifyRead = func(context.Context) (*SSHServerState, error) {
		reads++
		if reads == 1 {
			firstReadAt = clock.now.Sub(start)
		}
		if reads < 3 {
			return nil, errSSHServerFakeRefused
		}
		// Post-restart read-back: distinguishable marker fingerprints.
		return &SSHServerState{
			ID: SSHServerSingletonID, Port: 22, ServiceState: "running",
			HostKeyFingerprints: []string{"SHA256:postrestart"},
		}, nil
	}
	st, err := s.Create(context.Background(), SSHServerInput{})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if st == nil || len(st.HostKeyFingerprints) != 1 || st.HostKeyFingerprints[0] != "SHA256:postrestart" {
		t.Fatalf("T1 must return the post-restart read-back state, got %+v", st)
	}
	if reads != 3 {
		t.Errorf("verifyRead attempts=%d, want 3 (fail, fail, succeed)", reads)
	}
	if firstReadAt < s.verifyFuse {
		t.Errorf("first probe at +%s, before the %s fuse guard (would reach the old sshd)", firstReadAt, s.verifyFuse)
	}
	if *drains != 1 {
		t.Errorf("parked sessions drained=%d, want exactly 1 drain after the detached launch", *drains)
	}
	if *bannerCalls != 0 {
		t.Errorf("T2 banner tier ran %d times on a non-host-key failure; want 0", *bannerCalls)
	}
	if len(clock.sleeps) == 0 || clock.sleeps[0] != s.verifyFuse {
		t.Errorf("first sleep=%v, want the fuse wait %s first", clock.sleeps, s.verifyFuse)
	}
}

func TestSSHServerVerifyRestart_TimeoutIsLoud(t *testing.T) {
	s, _, drains, _ := sshServerVerifyImpl(t)
	restore := stubSSHServerRun(func(context.Context, *Client, string) (string, string, error) {
		return sshServerOK(t, sshServerPayload(map[string]any{
			"port":            int64(22),
			"detached_action": "restart",
		})), "", nil
	})
	defer restore()

	reads := 0
	s.verifyRead = func(context.Context) (*SSHServerState, error) {
		reads++
		return nil, errSSHServerFakeRefused
	}
	st, err := s.Create(context.Background(), SSHServerInput{})
	if err == nil {
		t.Fatal("Create must fail loudly when sshd never returns (F23a false-success regression)")
	}
	if st != nil {
		t.Errorf("state=%+v, want nil (provider persists no state on verification failure)", st)
	}
	if !errors.Is(err, errSSHServerFakeRefused) {
		t.Errorf("error must wrap the last transport error: %v", err)
	}
	var serr *SSHServerError
	if !errors.As(err, &serr) {
		t.Fatalf("error type %T, want *SSHServerError", err)
	}
	if serr.Kind != string(SSHServerErrorUnknown) {
		t.Errorf("kind=%q, want unknown (never invalid_config, whose diagnostic falsely claims not-restarted)", serr.Kind)
	}
	msg := err.Error()
	for _, frag := range []string{
		"ssh_server create",
		"detached sshd restart was launched",
		"did not return within",
		"verification window",
		"connection refused",
		`%SystemRoot%\Temp\terraform-windows_ssh_server-sshd-restart.log`,
		"no state was persisted",
	} {
		if !strings.Contains(msg, frag) {
			t.Errorf("loud error must contain %q, got: %s", frag, msg)
		}
	}
	if reads < 2 {
		t.Errorf("verifyRead attempts=%d, want a bounded poll (>=2)", reads)
	}
	if *drains != 1 {
		t.Errorf("drains=%d, want 1", *drains)
	}
}

func TestSSHServerVerifyRestart_UpdateTimeoutIsLoud(t *testing.T) {
	s, _, _, _ := sshServerVerifyImpl(t)
	restore := stubSSHServerRun(func(context.Context, *Client, string) (string, string, error) {
		return sshServerOK(t, sshServerPayload(map[string]any{
			"port":            int64(22),
			"detached_action": "restart",
		})), "", nil
	})
	defer restore()
	s.verifyRead = func(context.Context) (*SSHServerState, error) {
		return nil, errSSHServerFakeRefused
	}
	st, err := s.Update(context.Background(), SSHServerInput{})
	if err == nil || st != nil {
		t.Fatalf("Update st=%v err=%v, want nil state + loud error", st, err)
	}
	if !strings.Contains(err.Error(), "ssh_server update") {
		t.Errorf("error must carry the update op prefix: %v", err)
	}
}

func TestSSHServerVerifyRestart_CtxExpiryIsNotSshdDown(t *testing.T) {
	s, clock, _, _ := sshServerVerifyImpl(t)
	restore := stubSSHServerRun(func(context.Context, *Client, string) (string, string, error) {
		return sshServerOK(t, sshServerPayload(map[string]any{
			"port":            int64(22),
			"detached_action": "restart",
		})), "", nil
	})
	defer restore()

	ctx, cancel := context.WithCancel(context.Background())
	sleeps := 0
	s.verifySleep = func(ctx context.Context, d time.Duration) error {
		sleeps++
		if sleeps == 2 {
			// Fuse sleep (1) done; interval sleep (2) dies with ctx.
			cancel()
			return ctx.Err()
		}
		return clock.sleepFn(ctx, d)
	}
	s.verifyRead = func(context.Context) (*SSHServerState, error) {
		return nil, errSSHServerFakeRefused
	}
	st, err := s.Create(ctx, SSHServerInput{})
	if err == nil || st != nil {
		t.Fatalf("st=%v err=%v, want nil + ctx error", st, err)
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error must wrap context.Canceled: %v", err)
	}
	if strings.Contains(err.Error(), "did not return within") {
		t.Errorf("ctx expiry must not be misreported as sshd-down: %v", err)
	}
	if !strings.Contains(err.Error(), "context finished") {
		t.Errorf("error must name the context expiry: %v", err)
	}
}

func TestSSHServerVerifyRestart_T2RotationTier(t *testing.T) {
	s, _, drains, bannerCalls := sshServerVerifyImpl(t)
	restore := stubSSHServerRun(func(context.Context, *Client, string) (string, string, error) {
		return sshServerOK(t, sshServerPayload(map[string]any{
			"port":                  int64(22),
			"detached_action":       "restart",
			"host_key_fingerprints": []string{"3072 SHA256:newkey (RSA)"},
			"host_keys": []map[string]any{{
				"type": "rsa", "bits": int64(3072),
				"path": `C:\ProgramData\ssh\ssh_host_rsa_key`, "fingerprint": "SHA256:newkey",
			}},
		})), "", nil
	})
	defer restore()

	hostKeyErr := errors.New("winclient: HOST KEY MISMATCH for win01:22: the server presented ssh-rsa key SHA256:newkey, " +
		"which does not match the entry in known_hosts. This may be a man-in-the-middle attack.")
	s.verifyRead = func(context.Context) (*SSHServerState, error) {
		return nil, hostKeyErr
	}
	// T2 probe: refused once (sshd still starting), then banner +
	// fingerprint matching the envelope disk key.
	calls := 0
	s.verifyBannerProbe = func(context.Context, string, time.Duration) (sshServerBannerProbeResult, error) {
		*bannerCalls++
		calls++
		if calls == 1 {
			return sshServerBannerProbeResult{}, errSSHServerFakeRefused
		}
		return sshServerBannerProbeResult{Banner: "SSH-2.0-OpenSSH_for_Windows_10.0p1", Fingerprint: "SHA256:newkey", KeyType: "ssh-rsa"}, nil
	}
	s.verifyProbeTimeout = 5 * time.Millisecond
	st, err := s.Create(context.Background(), SSHServerInput{})
	if err != nil {
		t.Fatalf("Create via T2: %v", err)
	}
	if st == nil || len(st.HostKeyFingerprints) == 0 || !strings.Contains(st.HostKeyFingerprints[0], "SHA256:newkey") {
		t.Fatalf("T2 must return the envelope disk state, got %+v", st)
	}
	if calls < 2 {
		t.Errorf("banner probe calls=%d, want >=2 (refused then fingerprint proof)", calls)
	}
	if *drains != 1 {
		t.Errorf("drains=%d, want 1", *drains)
	}
}

func TestSSHServerVerifyRestart_T2FingerprintMismatchNeverPasses(t *testing.T) {
	s, _, _, _ := sshServerVerifyImpl(t)
	restore := stubSSHServerRun(func(context.Context, *Client, string) (string, string, error) {
		return sshServerOK(t, sshServerPayload(map[string]any{
			"port":                  int64(22),
			"detached_action":       "restart",
			"host_key_fingerprints": []string{"3072 SHA256:newkey (RSA)"},
		})), "", nil
	})
	defer restore()
	s.verifyRead = func(context.Context) (*SSHServerState, error) {
		return nil, errors.New("winclient: HOST KEY MISMATCH for win01:22")
	}
	s.verifyBannerProbe = func(context.Context, string, time.Duration) (sshServerBannerProbeResult, error) {
		// A different key on the wire is NOT proof our sshd returned.
		return sshServerBannerProbeResult{Banner: "SSH-2.0-OpenSSH_for_Windows_10.0p1", Fingerprint: "SHA256:someoneelse", KeyType: "ssh-rsa"}, nil
	}
	st, err := s.Create(context.Background(), SSHServerInput{})
	if err == nil || st != nil {
		t.Fatalf("st=%v err=%v, want loud failure on fingerprint mismatch", st, err)
	}
	if !strings.Contains(err.Error(), "does not match any envelope") {
		t.Errorf("error must name the fingerprint mismatch: %v", err)
	}
}

func TestSSHServerHostKeyVerificationError_Classification(t *testing.T) {
	cases := []struct {
		err  string
		want bool
	}{
		{"winclient: HOST KEY MISMATCH for h:22: the server presented ssh-rsa key SHA256:x, which does not match the entry in /kh. This may be a man-in-the-middle attack.", true},
		{"winclient: host h:22 has no ssh-rsa entry in /kh (it offered ssh-rsa key SHA256:x)", true},
		{"winclient: host h:22 is not present in /kh (it offered ssh-rsa key SHA256:x)", true},
		{"dial tcp h:22: connect: connection refused", false},
		{"winclient: ssh handshake: Permission denied (publickey,password)", false},
		{"", false},
	}
	for _, tc := range cases {
		var e error
		if tc.err != "" {
			e = errors.New(tc.err)
		}
		if got := isSSHServerHostKeyVerificationError(e); got != tc.want {
			t.Errorf("isSSHServerHostKeyVerificationError(%q)=%v, want %v", tc.err, got, tc.want)
		}
	}
	if isSSHServerHostKeyVerificationError(nil) {
		t.Error("nil error must not classify as host-key verification")
	}
}

func TestSSHServerVerifyNone_NoPoll(t *testing.T) {
	for _, tc := range []struct {
		name     string
		payload  map[string]any
		explicit bool
	}{
		{"explicit none", map[string]any{"detached_action": "none"}, true},
		{"legacy absent", map[string]any{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, clock, drains, bannerCalls := sshServerVerifyImpl(t)
			restore := stubSSHServerRun(func(context.Context, *Client, string) (string, string, error) {
				return sshServerOK(t, sshServerPayload(tc.payload)), "", nil
			})
			defer restore()
			reads := 0
			s.verifyRead = func(context.Context) (*SSHServerState, error) {
				reads++
				return nil, errSSHServerFakeRefused
			}
			st, err := s.Create(context.Background(), SSHServerInput{})
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			if st == nil {
				t.Fatal("none must return the envelope state")
			}
			if reads != 0 || *bannerCalls != 0 || *drains != 0 || len(clock.sleeps) != 0 {
				t.Errorf("none must not poll: reads=%d banner=%d drains=%d sleeps=%v", reads, *bannerCalls, *drains, clock.sleeps)
			}
		})
	}
}

func TestSSHServerVerifyDelete_RestartVerifiedAndNoneSkips(t *testing.T) {
	t.Run("restart succeeds via T1", func(t *testing.T) {
		s, _, drains, _ := sshServerVerifyImpl(t)
		restore := stubSSHServerRun(func(context.Context, *Client, string) (string, string, error) {
			return sshServerOK(t, map[string]any{"deleted": true, "detached_action": "restart"}), "", nil
		})
		defer restore()
		reads := 0
		s.verifyRead = func(context.Context) (*SSHServerState, error) {
			reads++
			if reads < 2 {
				return nil, errSSHServerFakeRefused
			}
			return &SSHServerState{ID: SSHServerSingletonID, Port: 22, ServiceState: "running"}, nil
		}
		if _, err := s.Delete(context.Background(), false); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if reads < 2 || *drains != 1 {
			t.Errorf("reads=%d drains=%d, want verified post-restart (>=2 reads, 1 drain)", reads, *drains)
		}
	})
	t.Run("restart never returns is loud", func(t *testing.T) {
		s, _, _, _ := sshServerVerifyImpl(t)
		restore := stubSSHServerRun(func(context.Context, *Client, string) (string, string, error) {
			return sshServerOK(t, map[string]any{"deleted": true, "detached_action": "restart"}), "", nil
		})
		defer restore()
		s.verifyRead = func(context.Context) (*SSHServerState, error) {
			return nil, errSSHServerFakeRefused
		}
		_, err := s.Delete(context.Background(), false)
		if err == nil {
			t.Fatal("Delete must fail loudly when the post-restore restart never lands")
		}
		for _, frag := range []string{"ssh_server delete", "did not return within", `%SystemRoot%\Temp\terraform-windows_ssh_server-sshd-restart.log`} {
			if !strings.Contains(err.Error(), frag) {
				t.Errorf("delete error must contain %q: %v", frag, err)
			}
		}
	})
	t.Run("none skips verification", func(t *testing.T) {
		s, _, drains, _ := sshServerVerifyImpl(t)
		restore := stubSSHServerRun(func(context.Context, *Client, string) (string, string, error) {
			return sshServerOK(t, map[string]any{"deleted": true, "detached_action": "none"}), "", nil
		})
		defer restore()
		reads := 0
		s.verifyRead = func(context.Context) (*SSHServerState, error) {
			reads++
			return nil, errSSHServerFakeRefused
		}
		if _, err := s.Delete(context.Background(), false); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if reads != 0 || *drains != 0 {
			t.Errorf("none must not poll: reads=%d drains=%d", reads, *drains)
		}
	})
}

func TestSSHServerVerifyStop_InverseVerification(t *testing.T) {
	t.Run("stop lands", func(t *testing.T) {
		s, clock, drains, _ := sshServerVerifyImpl(t)
		start := clock.now
		restore := stubSSHServerRun(func(context.Context, *Client, string) (string, string, error) {
			return sshServerOK(t, sshServerPayload(map[string]any{
				"port":            int64(22),
				"detached_action": "stop",
			})), "", nil
		})
		defer restore()
		reads := 0
		s.verifyRead = func(context.Context) (*SSHServerState, error) {
			reads++
			return nil, errSSHServerFakeRefused
		}
		calls := 0
		var firstProbeAt time.Duration
		s.verifyBannerProbe = func(context.Context, string, time.Duration) (sshServerBannerProbeResult, error) {
			calls++
			if calls == 1 {
				firstProbeAt = clock.now.Sub(start)
				return sshServerBannerProbeResult{Banner: "SSH-2.0-OpenSSH_for_Windows_10.0p1"}, nil
			}
			return sshServerBannerProbeResult{}, errSSHServerFakeRefused
		}
		st, err := s.Create(context.Background(), SSHServerInput{ServiceState: "stopped"})
		if err != nil {
			t.Fatalf("Create stop: %v", err)
		}
		if st == nil || st.ServiceState != "stopped" {
			t.Fatalf("verified stop must report stopped, got %+v", st)
		}
		if reads != 0 {
			t.Errorf("stop verification must never run the restart read tier (reads=%d)", reads)
		}
		if *drains != 1 {
			t.Errorf("drains=%d, want 1", *drains)
		}
		if firstProbeAt < s.verifyFuse {
			t.Errorf("first stop probe at +%s, before the %s fuse guard (would reach the pre-stop sshd)", firstProbeAt, s.verifyFuse)
		}
	})
	t.Run("stop never lands is loud", func(t *testing.T) {
		s, _, _, _ := sshServerVerifyImpl(t)
		restore := stubSSHServerRun(func(context.Context, *Client, string) (string, string, error) {
			return sshServerOK(t, sshServerPayload(map[string]any{
				"port":            int64(22),
				"detached_action": "stop",
			})), "", nil
		})
		defer restore()
		s.verifyBannerProbe = func(context.Context, string, time.Duration) (sshServerBannerProbeResult, error) {
			return sshServerBannerProbeResult{Banner: "SSH-2.0-OpenSSH_for_Windows_10.0p1"}, nil
		}
		st, err := s.Create(context.Background(), SSHServerInput{ServiceState: "stopped"})
		if err == nil || st != nil {
			t.Fatalf("st=%v err=%v, want loud failure", st, err)
		}
		for _, frag := range []string{"detached sshd stop was launched", "still answering", `%SystemRoot%\Temp\terraform-windows_ssh_server-sshd-restart.log`} {
			if !strings.Contains(err.Error(), frag) {
				t.Errorf("stop error must contain %q: %v", frag, err)
			}
		}
		var serr *SSHServerError
		if !errors.As(err, &serr) || serr.Kind != string(SSHServerErrorUnknown) {
			t.Errorf("stop failure kind=%+v, want Unknown SSHServerError", serr)
		}
	})
}

func TestSSHServerVerifyRestart_PortChangeBannerTierOnly(t *testing.T) {
	s, _, _, _ := sshServerVerifyImpl(t)
	restore := stubSSHServerRun(func(context.Context, *Client, string) (string, string, error) {
		// Envelope port 2223 != cfg port 22: authenticated tier must
		// not run (endpoint severed by design); banner+fingerprint
		// on the NEW port proves return.
		return sshServerOK(t, sshServerPayload(map[string]any{
			"port":                  int64(2223),
			"detached_action":       "restart",
			"host_key_fingerprints": []string{"3072 SHA256:newkey (RSA)"},
		})), "", nil
	})
	defer restore()
	reads := 0
	s.verifyRead = func(context.Context) (*SSHServerState, error) {
		reads++
		return &SSHServerState{ServiceState: "running"}, nil
	}
	var gotAddr string
	s.verifyBannerProbe = func(_ context.Context, addr string, _ time.Duration) (sshServerBannerProbeResult, error) {
		gotAddr = addr
		return sshServerBannerProbeResult{Banner: "SSH-2.0-OpenSSH_for_Windows_10.0p1", Fingerprint: "SHA256:newkey"}, nil
	}
	st, err := s.Create(context.Background(), SSHServerInput{})
	if err != nil {
		t.Fatalf("Create port-change: %v", err)
	}
	if st == nil || st.Port != 2223 {
		t.Fatalf("banner-tier success returns envelope state, got %+v", st)
	}
	if reads != 0 {
		t.Errorf("authenticated tier ran %d times on a port-change endpoint; want 0", reads)
	}
	if gotAddr != "win01:2223" {
		t.Errorf("banner probe addr=%q, want win01:2223 (envelope port on cfg host)", gotAddr)
	}
}

func TestSSHServerVerify_ScriptPinsDetachedAction(t *testing.T) {
	apply := psSSHServerApplyBody
	for _, frag := range []string{
		"$data['detached_action'] = $detachedAction",
		"if ($pendingStop) { $detachedAction = 'stop' } elseif ($pendingRestart) { $detachedAction = 'restart' }",
	} {
		if !strings.Contains(apply, frag) {
			t.Errorf("apply body must contain %q (F23a explicit intent)", frag)
		}
	}
	del := psSSHServerDeleteBody
	for _, frag := range []string{
		"if ($pendingRestart) { $detachedAction = 'restart' }",
		"Emit-OK @{ deleted = $true; detached_action = $detachedAction; legacy_firewall_removed = @($legacyFwRemoved) }",
	} {
		if !strings.Contains(del, frag) {
			t.Errorf("delete body must contain %q (F23a explicit intent)", frag)
		}
	}
	// Delete: intent computed BEFORE the dispatch (only the closing
	// brace may stand between invocation and Emit-OK, R2 pin).
	if strings.Index(del, "$detachedAction = 'restart'") > strings.Index(del, "Invoke-DetachedSshdRestart") {
		t.Error("delete detached_action must be computed before the invocation line")
	}
}

func TestSSHServerBannerRecorder_BannerLine(t *testing.T) {
	rec := &sshServerBannerRecorder{}
	rec.record([]byte("SSH-2.0-OpenSSH_for_Windows_10.0p1"))
	if got := rec.banner(); got != "SSH-2.0-OpenSSH_for_Windows_10.0p1" {
		// No newline seen yet: whole buffer is the (partial) banner.
		if got != "SSH-2.0-OpenSSH_for_Windows_10.0p1" {
			t.Errorf("banner=%q", got)
		}
	}
	rec.record([]byte("\r\n\x00\x00binary-kex"))
	if got := rec.banner(); got != "SSH-2.0-OpenSSH_for_Windows_10.0p1" {
		t.Errorf("banner after CRLF=%q, want first line only", got)
	}
	if tok := sshServerFingerprintToken("3072 SHA256:abcDEF (RSA)"); tok != "SHA256:abcDEF" {
		t.Errorf("fingerprint token=%q", tok)
	}
	if tok := sshServerFingerprintToken("SHA256:abcDEF="); tok != "SHA256:abcDEF" {
		t.Errorf("padding-normalized token=%q", tok)
	}
	if tok := sshServerFingerprintToken("no fingerprint here"); tok != "" {
		t.Errorf("empty token=%q, want \"\"", tok)
	}
}

// TestSSHServerFingerprintToken_CommentDriftStable pins the F37
// token semantics on the Go side: whole ssh-keygen -l lines that
// differ only in the .pub comment (bits/token/(TYPE) identical)
// normalize to the same token as the bare token itself, so comment
// drift neither churns host_key_fingerprints nor changes the F23
// expected-fingerprint set. Legacy whole-line envelopes stay
// tolerated (defense in depth) alongside the new token shape.
func TestSSHServerFingerprintToken_CommentDriftStable(t *testing.T) {
	const before = "256 SHA256:fHEuXampleToken system@WIN-EXAMPLE (ED25519)"
	const drifted = "256 SHA256:fHEuXampleToken tfacc-2612200339-03drift (ED25519)"
	const token = "SHA256:fHEuXampleToken"
	for _, s := range []string{before, drifted, token} {
		if tok := sshServerFingerprintToken(s); tok != token {
			t.Errorf("sshServerFingerprintToken(%q) = %q, want %q", s, tok, token)
		}
	}
	want := map[string]bool{token: true}
	for name, st := range map[string]*SSHServerState{
		"token":      {HostKeyFingerprints: []string{token}},
		"whole-line": {HostKeyFingerprints: []string{drifted}},
		"per-key":    {HostKeys: []SSHServerHostKey{{Fingerprint: token}}},
	} {
		if got := sshServerExpectedFingerprints(st); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: expected fingerprints = %v, want %v", name, got, want)
		}
	}
	// A real key-material change must still produce a different set.
	changed := sshServerExpectedFingerprints(&SSHServerState{HostKeyFingerprints: []string{"SHA256:OtherToken"}})
	if reflect.DeepEqual(changed, want) {
		t.Error("a different SHA256 token must not normalize to the same expected set")
	}
}

func TestSSHServerDefaultBannerProbe_Refused(t *testing.T) {
	s := sshServerClient(t)
	// 127.0.0.1:1 is closed in practice: dial must fail fast and loud.
	_, err := s.defaultBannerProbe(context.Background(), "127.0.0.1:1", time.Second)
	if err == nil {
		t.Fatal("probe to a closed port must error")
	}
	if !strings.Contains(err.Error(), "banner probe dial") {
		t.Errorf("error=%v, want banner probe dial context", err)
	}
}

// TestSSHServerDefaultBannerProbe_CapturesHostKeyAgainstTestServer
// exercises the production capture-only probe against the in-process
// SSH test server (F23a T2/port-change tier): the probe must record
// the server banner, capture (then reject) the offered host key and
// report its SHA256 fingerprint + type — and it must never
// authenticate (the captured key is never used for transport, trust
// is never relaxed).
func TestSSHServerDefaultBannerProbe_CapturesHostKeyAgainstTestServer(t *testing.T) {
	// A password auth method must be configured or x/crypto refuses
	// the server handshake before any banner/host key is exchanged;
	// the probe rejects at the host-key stage, so it is never used.
	srv := startTestServer(t, testServerOptions{password: "probe-never-authenticates"})
	s := sshServerClient(t)
	res, err := s.defaultBannerProbe(context.Background(), srv.Addr, 5*time.Second)
	if err != nil {
		t.Fatalf("defaultBannerProbe against test server: %v (banner=%q fingerprint=%q keyType=%q)", err, res.Banner, res.Fingerprint, res.KeyType)
	}
	if !strings.HasPrefix(res.Banner, "SSH-") {
		t.Errorf("banner=%q, want an SSH- banner line", res.Banner)
	}
	if want := ssh.FingerprintSHA256(srv.HostKey); res.Fingerprint != want {
		t.Errorf("fingerprint=%q, want the offered host key %q", res.Fingerprint, want)
	}
	if res.KeyType != srv.HostKey.Type() {
		t.Errorf("key type=%q, want %q", res.KeyType, srv.HostKey.Type())
	}
	srv.mu.Lock()
	authAttempts := append([]string(nil), srv.authAttempts...)
	srv.mu.Unlock()
	if len(authAttempts) != 0 {
		t.Errorf("capture-only probe must never authenticate, server saw auth attempts %v", authAttempts)
	}
}
