// Package winclient: windows_ssh_server detached-action verification
// (F23a).
//
// The apply/delete PowerShell scripts launch the sshd restart/stop as a
// detached CIM grandchild ~5 s before speaking again would kill the
// transport (Invoke-DetachedSshdRestart, F02/F07), immediately before
// Emit-OK. The envelope therefore arrives BEFORE the detached action
// has even fired, and the same-script read-back reflects the validated
// on-disk config regardless of whether the grandchild later succeeds.
// Before F23a Create/Update returned that pre-restart read-back
// directly, so an apply whose detached restart failed to start sshd
// still exited 0 with service_state=running persisted over a dead
// sshd — the sole management channel destroyed with no way to destroy
// the resource in-band.
//
// This file closes that false-success path winclient-side (no
// provider-layer poll: the provider has no transport seam and its
// error handling already persists no state when Create/Update/Delete
// return an error). After an OK envelope whose detached_action is
// restart|stop, Create/Update/Delete verify — bounded (120 s restart /
// 60 s stop budgets from the envelope, capped by the operation ctx),
// ctx-aware, ~2 s poll interval — that the detached action actually
// landed before reporting success:
//
//   - Fuse guard: the first probe runs only after the detached 5 s
//     fuse plus margin (>=7 s after the envelope). A probe inside the
//     fuse window would reach the OLD sshd listener, and the parked
//     persistent session (client.go probe/borrow) would succeed
//     pre-restart — both false proofs.
//   - Session invalidation: idle parked persistent sessions are
//     drained right after the envelope (before the fuse wait), so the
//     verification read can never ride the pre-restart session; it is
//     a fresh authenticated dial (drained-then-redialed).
//   - T1 (preferred, restart): a fresh authenticated Read succeeds and
//     reports service_state=running; THAT post-restart read-back
//     replaces the pre-restart envelope state as the returned state.
//   - T2 (rotation-trust tier, restart): the authenticated read fails
//     ONLY at host-key verification (expected after a mono host-key
//     rotation with a stale known_hosts) while a capture-only probe
//     proves sshd returned: raw TCP + SSH banner read plus a
//     handshake host-key fingerprint capture compared against the
//     envelope (on-disk) fingerprints. The capture connection rejects
//     the key and closes — it is NEVER used for authenticated
//     transport and never relaxes trust. On T2 success the envelope
//     disk state is returned, corroborated by transport proof; the
//     next Terraform Read still fails closed until the operator
//     refreshes known_hosts (by design, F24 procedure).
//   - Stop: inverse verification — success is the banner probe NO
//     LONGER answering within the stop budget; the returned state then
//     reports stopped.
//   - Endpoint: the envelope effective Port (fallback 22) on the client
//     host. The authenticated tier runs only when the envelope port
//     equals the (immutable) client cfg port; a port-change apply is
//     endpoint-severing by design, so only the banner/fingerprint tier
//     proves return on the new port.
//   - detached_action=none: no verification, behavior unchanged.
//
// Failure is a loud *SSHServerError (Unknown kind — never
// invalid_config, whose provider diagnostic falsely claims the config
// was untouched/not restarted) naming the launched detached action,
// the elapsed verification window, the last transport/banner error and
// the grandchild outcome log
// %SystemRoot%\Temp\terraform-windows_ssh_server-sshd-restart.log
// (+ .err). There is no auto-rollback: rollback needs the very
// transport that is down; console recovery plus the next in-band apply
// re-converge from disk. A ctx that expires mid-verification is
// reported as a context expiry, never as sshd-down.
package winclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Detached actions carried in the apply/delete envelopes (F23a).
const (
	sshServerDetachedActionNone    = "none"
	sshServerDetachedActionRestart = "restart"
	sshServerDetachedActionStop    = "stop"
)

// Production verification bounds (F23a fix contract point 7). The
// restart budget covers the 5 s detached fuse plus Restart-Service and
// sshd start; per-attempt dial/banner probes are bounded separately.
const (
	// sshServerVerifyFuseDefault is the minimum delay from envelope to
	// the first verification probe: the detached grandchild sleeps 5 s
	// before acting, so probing earlier could only reach the old sshd.
	sshServerVerifyFuseDefault = 7 * time.Second
	// sshServerVerifyTimeoutDefault bounds restart verification from
	// the envelope.
	sshServerVerifyTimeoutDefault = 120 * time.Second
	// sshServerVerifyStopTimeoutDefault bounds stop verification from
	// the envelope.
	sshServerVerifyStopTimeoutDefault = 60 * time.Second
	// sshServerVerifyIntervalDefault is the poll interval between
	// verification attempts.
	sshServerVerifyIntervalDefault = 2 * time.Second
	// sshServerVerifyProbeTimeoutDefault bounds each banner/handshake
	// probe attempt (dial + banner + capture handshake).
	sshServerVerifyProbeTimeoutDefault = 5 * time.Second
	// sshServerVerifyReadTimeoutDefault bounds each authenticated
	// read-back attempt (cold PowerShell session establishment needs
	// more than the raw dial budget; the cfg handshake timeout applies
	// inside the dial as well).
	sshServerVerifyReadTimeoutDefault = 30 * time.Second
)

// sshServerRestartLogPath is the detached grandchild outcome log named
// in loud verification errors (absolute SystemRoot path, F07).
const sshServerRestartLogPath = `%SystemRoot%\Temp\terraform-windows_ssh_server-sshd-restart.log`

// sshServerRestartErrLogPath is the matching unhandled-error log.
const sshServerRestartErrLogPath = `%SystemRoot%\Temp\terraform-windows_ssh_server-sshd-restart.err`

// sshServerDeleteData mirrors the delete envelope payload
// (@{deleted=true; detached_action=...; legacy_firewall_removed=...}).
type sshServerDeleteData struct {
	Deleted        bool   `json:"deleted"`
	DetachedAction string `json:"detached_action"`
	// LegacyFirewallRemoved carries the issue-#654 sweep descriptors
	// captured before removal (empty when the sweep gate was off).
	LegacyFirewallRemoved []sshServerLegacyFirewallRuleRemovedJSON `json:"legacy_firewall_removed"`
}

// sshServerBannerProbeResult is one successful capture-only probe: the
// SSH banner line and the SHA256 fingerprint / type of the host key
// offered during the handshake (captured, then rejected — never
// trusted for authenticated transport).
type sshServerBannerProbeResult struct {
	Banner      string
	Fingerprint string
	KeyType     string
}

// sshServerVerifySettings is the resolved verification configuration:
// impl fields with production defaults filled in, func seams bound.
type sshServerVerifySettings struct {
	fuse         time.Duration
	timeout      time.Duration
	stopTimeout  time.Duration
	interval     time.Duration
	probeTimeout time.Duration
	readTimeout  time.Duration
	now          func() time.Time
	sleep        func(ctx context.Context, d time.Duration) error
	read         func(ctx context.Context) (*SSHServerState, error)
	banner       func(ctx context.Context, addr string, timeout time.Duration) (sshServerBannerProbeResult, error)
	drain        func()
}

// verifySettings resolves the impl's verification seams, filling
// production defaults for any zero/nil field (direct struct
// construction without NewSSHServerClient still verifies correctly).
func (s *SSHServerClientImpl) verifySettings() sshServerVerifySettings {
	st := sshServerVerifySettings{
		fuse:         s.verifyFuse,
		timeout:      s.verifyTimeout,
		stopTimeout:  s.verifyStopTimeout,
		interval:     s.verifyInterval,
		probeTimeout: s.verifyProbeTimeout,
		readTimeout:  s.verifyReadTimeout,
		now:          s.verifyNow,
		sleep:        s.verifySleep,
		read:         s.verifyRead,
		banner:       s.verifyBannerProbe,
		drain:        s.verifyDrainIdle,
	}
	if st.fuse <= 0 {
		st.fuse = sshServerVerifyFuseDefault
	}
	if st.timeout <= 0 {
		st.timeout = sshServerVerifyTimeoutDefault
	}
	if st.stopTimeout <= 0 {
		st.stopTimeout = sshServerVerifyStopTimeoutDefault
	}
	if st.interval <= 0 {
		st.interval = sshServerVerifyIntervalDefault
	}
	if st.probeTimeout <= 0 {
		st.probeTimeout = sshServerVerifyProbeTimeoutDefault
	}
	if st.readTimeout <= 0 {
		st.readTimeout = sshServerVerifyReadTimeoutDefault
	}
	if st.now == nil {
		st.now = time.Now
	}
	if st.sleep == nil {
		st.sleep = sshServerVerifySleep
	}
	if st.read == nil {
		st.read = func(ctx context.Context) (*SSHServerState, error) {
			return s.Read(ctx)
		}
	}
	if st.banner == nil {
		st.banner = s.defaultBannerProbe
	}
	if st.drain == nil {
		st.drain = func() {
			if s.c != nil {
				s.c.drainIdle()
			}
		}
	}
	return st
}

// sshServerVerifySleep is the production sleep seam: a ctx-aware timer
// (no busy spin, no goroutine leak — the timer is always stopped).
func sshServerVerifySleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			return nil
		}
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// detachedActionOf normalizes the apply envelope's detached intent. An
// explicit restart/stop/none wins; absent/unknown values fall back to
// the legacy restarted bool (old payloads), which predates the
// explicit field.
func detachedActionOf(d *sshServerData) string {
	if d == nil {
		return sshServerDetachedActionNone
	}
	switch strings.ToLower(strings.TrimSpace(d.DetachedAction)) {
	case sshServerDetachedActionRestart, sshServerDetachedActionStop, sshServerDetachedActionNone:
		return strings.ToLower(strings.TrimSpace(d.DetachedAction))
	}
	if d.Restarted {
		return sshServerDetachedActionRestart
	}
	return sshServerDetachedActionNone
}

// detachedActionOfDeleteData normalizes the delete envelope's detached
// intent. Delete never stops sshd (it leaves it running), so only
// restart|none are meaningful; anything else is none.
func detachedActionOfDeleteData(d *sshServerDeleteData) string {
	if d == nil {
		return sshServerDetachedActionNone
	}
	if strings.EqualFold(strings.TrimSpace(d.DetachedAction), sshServerDetachedActionRestart) {
		return sshServerDetachedActionRestart
	}
	return sshServerDetachedActionNone
}

// sshServerClientPort returns the client's effective configured port
// (cfg is immutable after New; 0 defensively means 22).
func sshServerClientPort(c *Client) int64 {
	if c == nil || c.cfg.Port == 0 {
		return 22
	}
	return int64(c.cfg.Port)
}

// sshServerClientHost returns the client's configured host ("" for a
// nil client — verification probes then fail loudly rather than
// dialing anywhere).
func sshServerClientHost(c *Client) string {
	if c == nil {
		return ""
	}
	return c.cfg.Host
}

// verifyDetachedAction verifies a launched detached restart/stop
// actually landed, per the tiered contract in the file header.
// envelope is the pre-restart read-back state (nil for Delete);
// restart success returns the T1 post-restart state when available,
// else the envelope state corroborated by T2; stop success returns a
// copy of the envelope state reporting stopped. Any failure is a
// *SSHServerError (Unknown) and callers must not persist state.
func (s *SSHServerClientImpl) verifyDetachedAction(ctx context.Context, op, action string, envelope *SSHServerState) (*SSHServerState, error) {
	switch action {
	case sshServerDetachedActionRestart:
		return s.verifyDetachedRestart(ctx, op, envelope)
	case sshServerDetachedActionStop:
		return s.verifyDetachedStop(ctx, op, envelope)
	default:
		return envelope, nil
	}
}

// verifyFuseWait sleeps until the detached fuse has fired (first probe
// at envelope + fuse). The wait is capped by the verification budget;
// a ctx expiry during the fuse is reported as a context expiry, never
// as sshd-down.
func verifyFuseWait(ctx context.Context, cfg sshServerVerifySettings, op, action string, budget time.Duration) error {
	if err := ctx.Err(); err != nil {
		return sshServerVerifyContextError(op, action, err)
	}
	wait := cfg.fuse
	if wait > budget {
		wait = budget
	}
	if wait <= 0 {
		return nil
	}
	if err := cfg.sleep(ctx, wait); err != nil {
		if ctx.Err() != nil {
			return sshServerVerifyContextError(op, action, ctx.Err())
		}
		return sshServerVerifyContextError(op, action, err)
	}
	if err := ctx.Err(); err != nil {
		return sshServerVerifyContextError(op, action, err)
	}
	return nil
}

// sshServerVerifyMaxAttempts caps poll iterations defensively so a
// frozen injected clock can never spin the loop forever.
func sshServerVerifyMaxAttempts(budget, interval time.Duration) int {
	if interval <= 0 {
		interval = sshServerVerifyIntervalDefault
	}
	n := int(budget/interval) + 3
	if n < 1 {
		n = 1
	}
	return n
}

// verifyDetachedRestart polls T1 (fresh authenticated post-restart
// read) and T2 (host-key-verification failure + capture-only
// banner/fingerprint proof) until sshd verifiably returns or the
// restart budget expires.
func (s *SSHServerClientImpl) verifyDetachedRestart(ctx context.Context, op string, envelope *SSHServerState) (*SSHServerState, error) {
	const action = sshServerDetachedActionRestart
	cfg := s.verifySettings()
	// Drain parked pre-restart sessions immediately: verification must
	// never be served by a session established before the restart.
	if cfg.drain != nil {
		cfg.drain()
	}
	start := cfg.now()
	deadline := start.Add(cfg.timeout)
	if err := verifyFuseWait(ctx, cfg, op, action, cfg.timeout); err != nil {
		return nil, err
	}
	host := sshServerClientHost(s.c)
	cfgPort := sshServerClientPort(s.c)
	envelopePort := int64(22)
	if envelope != nil && envelope.Port > 0 {
		envelopePort = envelope.Port
	}
	// Authenticated tier only on the client's own endpoint: a
	// port-change apply already severed it by design.
	authTier := s.c != nil && envelopePort == cfgPort
	addr := net.JoinHostPort(host, strconv.FormatInt(envelopePort, 10))
	expected := sshServerExpectedFingerprints(envelope)

	var lastErr error
	for attempt := 1; attempt <= sshServerVerifyMaxAttempts(cfg.timeout, cfg.interval); attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, sshServerVerifyContextError(op, action, err)
		}
		if !cfg.now().Before(deadline) {
			break
		}
		if authTier {
			attemptTimeout := cfg.readTimeout
			if remaining := deadline.Sub(cfg.now()); remaining > 0 && remaining < attemptTimeout {
				attemptTimeout = remaining
			}
			readCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
			st, rerr := cfg.read(readCtx)
			cancel()
			switch {
			case rerr == nil && st != nil && strings.EqualFold(st.ServiceState, SSHServerStateRunning):
				// T1: fresh authenticated post-restart read-back
				// replaces the pre-restart envelope state.
				return st, nil
			case rerr == nil && st != nil:
				lastErr = fmt.Errorf("post-restart read-back reports service_state=%q, want %q", st.ServiceState, SSHServerStateRunning)
			case rerr == nil:
				lastErr = errors.New("post-restart read-back returned no state")
			default:
				lastErr = rerr
				if isSSHServerHostKeyVerificationError(rerr) {
					// T2: rotation-trust tier — sshd answered but
					// known_hosts is stale for the rotated key.
					// Banner + handshake fingerprint proof against
					// the envelope disk fingerprints corroborates
					// return; the envelope state may then be
					// returned (never trust-relaxed transport).
					if berr := verifyBannerTier(ctx, cfg, addr, expected); berr == nil {
						return envelope, nil
					} else {
						lastErr = fmt.Errorf("%w (banner/fingerprint tier: %w)", rerr, berr)
					}
				}
				if err := ctx.Err(); err != nil {
					return nil, sshServerVerifyContextError(op, action, err)
				}
			}
		} else {
			// Port-change endpoint: only the capture-only tier can
			// prove return on the new port.
			if berr := verifyBannerTier(ctx, cfg, addr, expected); berr == nil {
				return envelope, nil
			} else {
				lastErr = berr
			}
			if err := ctx.Err(); err != nil {
				return nil, sshServerVerifyContextError(op, action, err)
			}
		}
		if !cfg.now().Before(deadline) {
			break
		}
		wait := cfg.interval
		if remaining := deadline.Sub(cfg.now()); remaining > 0 && remaining < wait {
			wait = remaining
		}
		if wait > 0 {
			if err := cfg.sleep(ctx, wait); err != nil {
				if ctx.Err() != nil {
					return nil, sshServerVerifyContextError(op, action, ctx.Err())
				}
				return nil, sshServerVerifyContextError(op, action, err)
			}
		}
	}
	return nil, sshServerVerifyTimeoutError(op, action, cfg.timeout, lastErr)
}

// verifyDetachedStop polls until sshd no longer answers on the client
// endpoint (inverse verification) or the stop budget expires. On
// success the returned state reports stopped (a copy; the envelope
// state is never mutated).
func (s *SSHServerClientImpl) verifyDetachedStop(ctx context.Context, op string, envelope *SSHServerState) (*SSHServerState, error) {
	const action = sshServerDetachedActionStop
	cfg := s.verifySettings()
	if cfg.drain != nil {
		cfg.drain()
	}
	start := cfg.now()
	deadline := start.Add(cfg.stopTimeout)
	if err := verifyFuseWait(ctx, cfg, op, action, cfg.stopTimeout); err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(sshServerClientHost(s.c), strconv.FormatInt(sshServerClientPort(s.c), 10))

	var lastErr error
	for attempt := 1; attempt <= sshServerVerifyMaxAttempts(cfg.stopTimeout, cfg.interval); attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, sshServerVerifyContextError(op, action, err)
		}
		if !cfg.now().Before(deadline) {
			break
		}
		probeCtx, cancel := context.WithTimeout(ctx, cfg.probeTimeout)
		res, perr := cfg.banner(probeCtx, addr, cfg.probeTimeout)
		cancel()
		if perr != nil {
			if err := ctx.Err(); err != nil {
				return nil, sshServerVerifyContextError(op, action, err)
			}
			// Inverse proof: sshd no longer answers (connection
			// refused / handshake dead) after the fuse.
			if envelope == nil {
				return nil, nil
			}
			stopped := *envelope
			stopped.ServiceState = SSHServerStateStopped
			return &stopped, nil
		}
		lastErr = fmt.Errorf("sshd still answering on %s (banner %q)", addr, truncateSSHServerBanner(res.Banner))
		if !cfg.now().Before(deadline) {
			break
		}
		wait := cfg.interval
		if remaining := deadline.Sub(cfg.now()); remaining > 0 && remaining < wait {
			wait = remaining
		}
		if wait > 0 {
			if err := cfg.sleep(ctx, wait); err != nil {
				if ctx.Err() != nil {
					return nil, sshServerVerifyContextError(op, action, ctx.Err())
				}
				return nil, sshServerVerifyContextError(op, action, err)
			}
		}
	}
	return nil, sshServerVerifyTimeoutError(op, action, cfg.stopTimeout, lastErr)
}

// verifyBannerTier runs one capture-only banner/fingerprint probe and
// requires: a real SSH banner, and — when the envelope carries disk
// fingerprints — an offered host-key fingerprint matching one of them.
// A nil return is transport proof sshd returned; the proof is never
// usable for authenticated transport (the probe connection is closed
// by the probe itself).
func verifyBannerTier(ctx context.Context, cfg sshServerVerifySettings, addr string, expected map[string]bool) error {
	probeCtx, cancel := context.WithTimeout(ctx, cfg.probeTimeout)
	defer cancel()
	res, err := cfg.banner(probeCtx, addr, cfg.probeTimeout)
	if err != nil {
		return fmt.Errorf("banner probe: %w", err)
	}
	banner := strings.TrimSpace(res.Banner)
	if !strings.HasPrefix(banner, "SSH-") {
		return fmt.Errorf("banner probe: unexpected banner %q from %s", truncateSSHServerBanner(banner), addr)
	}
	if len(expected) > 0 {
		tok := sshServerFingerprintToken(res.Fingerprint)
		if tok == "" {
			return fmt.Errorf("banner probe: no host-key fingerprint captured from %s (expected the envelope fingerprint)", addr)
		}
		if !expected[tok] {
			return fmt.Errorf("banner probe: offered host-key fingerprint %s from %s does not match any envelope (on-disk) fingerprint", tok, addr)
		}
	}
	return nil
}

// isSSHServerHostKeyVerificationError reports whether an authenticated
// read-back failed ONLY at host-key verification (known_hosts
// mismatch / unlisted key type / unknown host — the auth.go
// explainKnownHostsError wordings and x/crypto's mismatch error).
// Transport refusals, auth failures and envelope errors are not
// host-key failures and must not unlock the T2 tier.
func isSSHServerHostKeyVerificationError(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "host key mismatch"):
		return true
	case strings.Contains(s, "does not match the entry in"):
		return true
	case strings.Contains(s, "is not present in"):
		return true
	case strings.Contains(s, "has no ") && strings.Contains(s, "entry in"):
		return true
	}
	return false
}

// sshServerExpectedFingerprints collects the normalized SHA256
// fingerprint tokens the envelope proves are on disk (bare tokens
// in host_key_fingerprints since F37, plus per-key fingerprints;
// legacy whole ssh-keygen -l lines are still token-normalized).
func sshServerExpectedFingerprints(st *SSHServerState) map[string]bool {
	out := map[string]bool{}
	if st == nil {
		return out
	}
	add := func(s string) {
		if tok := sshServerFingerprintToken(s); tok != "" {
			out[tok] = true
		}
	}
	for _, fp := range st.HostKeyFingerprints {
		add(fp)
	}
	for _, k := range st.HostKeys {
		add(k.Fingerprint)
	}
	return out
}

// sshServerFingerprintToken extracts and normalizes a SHA256:
// fingerprint token (padding-insensitive) from a bare fingerprint or
// a whole ssh-keygen -l line. "" when none is present.
func sshServerFingerprintToken(s string) string {
	for _, f := range strings.Fields(s) {
		if strings.HasPrefix(f, "SHA256:") {
			return strings.TrimRight(f, "=")
		}
	}
	return ""
}

// truncateSSHServerBanner bounds a banner for error messages.
func truncateSSHServerBanner(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

// sshServerVerifyTimeoutError builds the loud verification-failure
// error: Unknown kind (never invalid_config), naming the launched
// detached action, the elapsed window, the last transport/banner
// error, and the grandchild outcome log pointer.
func sshServerVerifyTimeoutError(op, action string, window time.Duration, lastErr error) error {
	last := ""
	if lastErr != nil {
		last = lastErr.Error()
	} else {
		last = "no verification attempt completed"
	}
	var msg string
	switch action {
	case sshServerDetachedActionStop:
		msg = fmt.Sprintf("detached sshd stop was launched but sshd is still answering after the %s verification window (last error: %s); the detached outcome is logged at %s (and %s) — recover sshd out-of-band (console) if it is still up; no state was persisted for this %s operation",
			window, last, sshServerRestartLogPath, sshServerRestartErrLogPath, op)
	default:
		msg = fmt.Sprintf("detached sshd restart was launched but sshd did not return within the %s verification window (last error: %s); the detached outcome is logged at %s (and %s) — recover sshd out-of-band (console) if it is still down; the on-disk config/host keys were already applied and no state was persisted for this %s operation",
			window, last, sshServerRestartLogPath, sshServerRestartErrLogPath, op)
	}
	return NewSSHServerError(SSHServerErrorUnknown, msg, lastErr, map[string]string{"op": op, "detached_action": action})
}

// sshServerVerifyContextError builds the ctx-expiry verification
// error, explicitly distinguished from sshd-down: the operation
// context finished before verification completed, so sshd may already
// have returned (or stopped).
func sshServerVerifyContextError(op, action string, ctxErr error) error {
	msg := fmt.Sprintf("detached sshd %s was launched but post-action verification was aborted: the operation context finished (%v) before verification completed — this is a context expiry, not proof sshd %s; check %s (and %s) and refresh state",
		action, ctxErr, map[bool]string{true: "stopped", false: "returned"}[action == sshServerDetachedActionStop], sshServerRestartLogPath, sshServerRestartErrLogPath)
	return NewSSHServerError(SSHServerErrorUnknown, msg, ctxErr, map[string]string{"op": op, "detached_action": action})
}

// ---------------------------------------------------------------------------
// Capture-only banner/fingerprint probe (production)
// ---------------------------------------------------------------------------

// errSSHServerBannerProbeCaptured is returned by the probe's host-key
// callback once the offered key has been recorded: the connection is
// rejected and closed, never used for authenticated transport.
var errSSHServerBannerProbeCaptured = errors.New("winclient: ssh_server banner probe captured host key, closing")

// sshServerBannerRecorder records the first line (the SSH banner)
// passing through a connection, capped.
type sshServerBannerRecorder struct {
	buf []byte
}

func (r *sshServerBannerRecorder) record(p []byte) {
	if len(r.buf) >= 512 {
		return
	}
	r.buf = append(r.buf, p...)
	if len(r.buf) > 512 {
		r.buf = r.buf[:512]
	}
}

func (r *sshServerBannerRecorder) banner() string {
	s := string(r.buf)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimRight(s, "\r\n")
}

// sshServerRecordingConn tees the server banner line out of a live
// connection without consuming it (the handshake still reads it).
type sshServerRecordingConn struct {
	net.Conn
	rec *sshServerBannerRecorder
}

func (c *sshServerRecordingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.rec.record(b[:n])
	}
	return n, err
}

// defaultBannerProbe dials addr, records the SSH banner as the
// handshake reads it, and captures (then rejects) the offered host
// key. Success requires reaching the host-key stage with an SSH
// banner — proof sshd is answering — and yields the offered key's
// SHA256 fingerprint for comparison against the envelope disk
// fingerprints. The probe never authenticates and never relaxes host
// verification: its callback always rejects. The whole attempt is
// bounded by timeout and ctx (deadline + close-on-cancel, mirroring
// Client.dial).
func (s *SSHServerClientImpl) defaultBannerProbe(ctx context.Context, addr string, timeout time.Duration) (sshServerBannerProbeResult, error) {
	if timeout <= 0 {
		timeout = sshServerVerifyProbeTimeoutDefault
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return sshServerBannerProbeResult{}, fmt.Errorf("banner probe dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return sshServerBannerProbeResult{}, fmt.Errorf("banner probe set deadline %s: %w", addr, err)
	}
	handshakeDone := make(chan struct{})
	defer close(handshakeDone)
	stopWatch := context.AfterFunc(ctx, func() {
		select {
		case <-handshakeDone:
		default:
			_ = conn.Close()
		}
	})
	defer stopWatch()

	rec := &sshServerBannerRecorder{}
	var capturedKey ssh.PublicKey
	probeCfg := &ssh.ClientConfig{
		User:    "winclient-ssh-server-probe",
		Timeout: timeout,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			capturedKey = key
			return errSSHServerBannerProbeCaptured
		},
	}
	wrapped := &sshServerRecordingConn{Conn: conn, rec: rec}
	_, _, _, herr := ssh.NewClientConn(wrapped, addr, probeCfg)
	res := sshServerBannerProbeResult{Banner: rec.banner()}
	if capturedKey != nil {
		res.Fingerprint = ssh.FingerprintSHA256(capturedKey)
		res.KeyType = capturedKey.Type()
		if strings.HasPrefix(res.Banner, "SSH-") {
			return res, nil
		}
		return res, fmt.Errorf("banner probe %s: captured host key but banner %q is not an SSH banner", addr, truncateSSHServerBanner(res.Banner))
	}
	if herr != nil {
		return res, fmt.Errorf("banner probe handshake %s: %w", addr, herr)
	}
	return res, fmt.Errorf("banner probe %s: handshake completed without host-key capture", addr)
}

var _ io.Reader = (*sshServerRecordingConn)(nil)
