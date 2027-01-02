// Package winclient provides an SSH client wrapper.
package winclient

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"

	"github.com/hashicorp/terraform-plugin-log/tflog"

	"golang.org/x/crypto/ssh"
)

// Client wraps an SSH connection and exposes helpers to run PowerShell
// scripts against the configured Windows host (via its OpenSSH Server,
// with PowerShell as the invoked command).
//
// A Client keeps up to MaxSessions persistent PowerShell sessions open at
// a time (issue #180): calls borrow an idle session or dial a new one up
// to the limit, and wait otherwise (honouring ctx). A broken session is
// discarded, never shared. Calls no longer hold a global lock while they
// run — the lock only guards the idle list — so up to MaxSessions calls
// proceed concurrently against one host.
//
// The persistent session requires PowerShell 7 (`pwsh.exe`): repeated stdin
// writes to a reused `powershell.exe` (5.1) session stall server-side in
// Win32-OpenSSH — the second or third request is accepted on the channel
// but never reaches the child, which blocks in its stdin read forever with
// no EOF (see ADR-0010). When no `pwsh.exe` is available the client falls
// back, permanently for its lifetime, to one `powershell.exe` process per
// call (the pre-#81 transport): slower (cold module import per call) but
// sound: the one-shot stdin payload is delivered over an explicit
// StdinPipe (see writeOneShotStdin) with the base64 script framed as
// <=6144-char lines terminated by an empty line (see
// composeOneShotStdin and oneShotBootstrap, F06 attempt 3). Lab triage
// (run 2701012237, F12) showed the Go writer never blocks — every
// channel Write returns in <1ms in healthy and stalled calls alike,
// accepting the full ~101KB payload in ~300ms — while a single >64KB
// [Console]::In.ReadLine() in the bootstrap stalls entry-parked; the
// split-line framing discriminated clean (56/56 raw probes, interleaved
// against the single-line form). The paced 8KB/2ms chunking is retained
// unchanged from attempt 2 as delivery hygiene isolating that framing
// change, not as the cure: write-delay and slower-pacing probes still
// stalled 0/8. The one-shot path borrows the same pool slot, so it
// is bounded by MaxSessions too (option A). Lab triage run 2701012324
// (F13) found a residual stall downstream of the writer — parked in
// the bootstrap's ReadToEnd (remainder/EOF delivery) at after-readline
// with the writer complete in every case — which framing does not cure;
// both one-shot bootstraps therefore emit an EOF-confirmation sentinel
// on stderr once ReadToEnd returns (see oneShotEOFSentinel). Packet
// tracing (run 2701020031, F13) exonerated the client writer, channel
// EOF and window grants — the park sits in Win32-OpenSSH session stdin
// forwarding downstream of the SSH channel — so runOneShot latches the
// sentinel streaming at receipt and, only under the precondition in
// runOneShot, retries a pre-sentinel parked attempt on a fresh
// connection (bounded, maxAttempts=5 with full-jitter exponential
// backoff between attempts; see ADR-0016, F15). The sentinel is
// never a success gate: success remains proven by the envelope/exit.
//
// Lifetime: the provider builds one shared Client in Configure and never
// closes it — there is no framework shutdown hook, and closing it would
// break every resource sharing the pool (see ADR-0014). Do not wire a
// close path; process exit reclaims TCP.
type Client struct {
	cfg     Config
	sshCfg  *ssh.ClientConfig
	address string

	// sem bounds concurrent calls to MaxSessions (issue #180). Both the
	// persistent and the one-shot paths hold one slot while they run.
	sem chan struct{}
	// mu guards idle, oneShot and closed only — never held while
	// a call runs. Each borrowed *persistentSession is used by exactly one
	// caller at a time, which is what makes concurrent sessions safe.
	mu     sync.Mutex
	idle   []*persistentSession
	closed bool
	// oneShot, once true, pins this client to one powershell.exe process
	// per call (see above). Set when establishing a persistent session
	// fails; only touched with mu held.
	oneShot bool
	// probeTimeout bounds the liveness probe sent to a parked session
	// before it is reused (#342). Set to defaultProbeTimeout by New.
	probeTimeout time.Duration
	// agentGuard owns the ssh-agent socket dialled by agentAuthMethod
	// and bounds/serialises every agent round-trip (#573). It stays
	// open across dials and retries (every handshake reuses it) and is
	// closed exactly once by Close. Nil when no agent is used.
	agentGuard *agentConnGuard
}

// New creates and validates a new SSH Client from the given Config. It does
// not open a network connection until the first RunPowerShell call.
// The provider intentionally never closes the returned Client (shared
// pooled lifetime; see ADR-0014).
func New(cfg Config) (*Client, error) {
	if cfg.Host == "" {
		return nil, fmt.Errorf("winclient: host is required")
	}
	if cfg.Username == "" {
		return nil, fmt.Errorf("winclient: username is required")
	}
	if cfg.Port == 0 {
		cfg.Port = 22
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return nil, fmt.Errorf("winclient: port must be between 1 and 65535, got %d", cfg.Port)
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.Timeout < 0 {
		return nil, fmt.Errorf("winclient: timeout must be positive, got %s", cfg.Timeout)
	}
	if cfg.MaxSessions == 0 {
		cfg.MaxSessions = DefaultMaxSessions
	}
	if cfg.MaxSessions < 1 || cfg.MaxSessions > MaxMaxSessions {
		return nil, fmt.Errorf("winclient: max_sessions must be between 1 and %d, got %d", MaxMaxSessions, cfg.MaxSessions)
	}
	if err := cfg.ActiveDirectory.Validate(); err != nil {
		return nil, fmt.Errorf("winclient: invalid active_directory configuration: %w", err)
	}

	auth, agentGuard, err := buildAuthMethods(cfg)
	if err != nil {
		return nil, err
	}
	hostKeys, hostKeyAlgos, err := hostKeyCallback(cfg)
	if err != nil {
		if agentGuard != nil {
			_ = agentGuard.Close()
		}
		return nil, err
	}

	sshCfg := &ssh.ClientConfig{
		User:              cfg.Username,
		Auth:              auth,
		Timeout:           cfg.Timeout,
		HostKeyCallback:   hostKeys,
		HostKeyAlgorithms: hostKeyAlgos,
	}

	return &Client{
		cfg:          cfg,
		sshCfg:       sshCfg,
		address:      net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)),
		sem:          make(chan struct{}, cfg.MaxSessions),
		probeTimeout: defaultProbeTimeout,
		agentGuard:   agentGuard,
	}, nil
}

// Config returns a shallow copy of the client configuration (password
// included — callers must not log it).
func (c *Client) Config() Config { return c.cfg }

// Close tears down every idle pooled session and marks the pool closed, so
// sessions still borrowed are closed on return instead of being re-pooled.
// It also closes the ssh-agent socket, if any. It drains the idle pool and
// agentGuard only; the provider intentionally never calls it (shared pooled
// lifetime — do not wire a close path; see ADR-0014). Safe to call on a Client
// that never ran a command, and safe to call more than once.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	var errs []error
	for _, ps := range c.idle {
		if err := ps.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	c.idle = nil
	if c.agentGuard != nil {
		if err := c.agentGuard.Close(); err != nil {
			errs = append(errs, err)
		}
		c.agentGuard = nil
	}
	return errors.Join(errs...)
}

// RunPowerShell executes the given PowerShell script on the remote host and
// returns its stdout and stderr. It honours the provided context for
// cancellation.
//
// The script is not placed on the command line: only a fixed bootstrap is
// passed via -EncodedCommand, and the real script (UTF-16LE base64) is
// streamed on stdin, so the command line stays a constant ~600 chars
// regardless of script size. This keeps us under Windows' ~8191-char
// command-line limit (#39) while preserving exact UTF-16LE fidelity for
// non-ASCII values.
func (c *Client) RunPowerShell(ctx context.Context, script string) (string, string, error) {
	return c.run(ctx, script, "")
}

// RunPowerShellWithInput executes the given PowerShell script with the
// supplied stdin string piped to the process. This allows sensitive data
// (e.g. passwords) to be injected via stdin rather than the script body, so
// the plaintext never appears in the encoded command or SSH session logs.
func (c *Client) RunPowerShellWithInput(ctx context.Context, script, stdin string) (string, string, error) {
	return c.run(ctx, script, stdin)
}

// RunPowerShell5WithInput executes the given PowerShell script with the
// supplied stdin string piped to the process in a one-shot Windows
// PowerShell 5.1 process (powershell.exe), bypassing the persistent
// session entirely. It exists for engines that only exist in 5.1 —
// Invoke-DscResource / PSDesiredStateConfiguration 1.1, whose inbox module
// is not discoverable from the persistent pwsh 7 session. The one-shot
// bootstrap rebinds [Console]::In the same way as the persistent session,
// so multi-line stdin documents work unmodified; see oneShotBootstrap.
func (c *Client) RunPowerShell5WithInput(ctx context.Context, script, stdin string) (string, string, error) {
	if c == nil {
		return "", "", fmt.Errorf("winclient: nil client")
	}
	if err := c.acquire(ctx); err != nil {
		return "", "", err
	}
	defer c.release()
	return c.runOneShot(ctx, script, stdin)
}

// run sends one request to the persistent PowerShell session, establishing
// it first if needed, and retries exactly once against a freshly
// re-established session only when the request is known not to have reached
// the REPL (the write failed, or the session was dead before sending). That
// keeps a stale session (remote crash, dropped TCP connection, idle
// timeout) from permanently failing every subsequent call, without replaying
// a script that may already have run on the target (#171).
//
// A transport failure after the request bytes were written has an unknown
// outcome — the script may have run fully, partially, or not at all — so it
// is reported without replaying, and the dead session is torn down so the
// next call starts fresh. A cancelled/expired context is returned directly
// without redialing: redialing with an already-done context can never
// succeed and only masks the real cause.
//
// When no pwsh.exe is available the persistent session cannot be
// established at all; the client then pins itself to the one-shot fallback
// (one powershell.exe process per call) for the rest of its lifetime — and
// only then: transport-level failures (dial, handshake, cancelled context)
// are returned as-is without changing the client mode, so a transient blip
// on the first call does not silently slow every later one (#170).
// A non-FullLanguage PowerShell (WDAC/AppLocker CLM, JEA restricted endpoint)
// never falls back: it returns the *replLanguageModeError immediately,
// unpinned, because the one-shot transport requires FullLanguage too.
func (c *Client) run(ctx context.Context, script, secret string) (string, string, error) {
	if c == nil {
		return "", "", fmt.Errorf("winclient: nil client")
	}

	// Bound concurrent calls to MaxSessions (issue #180, option A): the
	// same slot covers the persistent and the one-shot paths.
	if err := c.acquire(ctx); err != nil {
		return "", "", err
	}
	defer c.release()

	if c.inOneShot() {
		return c.runOneShot(ctx, script, secret)
	}

	ps := c.borrow()
	if ps != nil {
		// A parked session may have been dropped while idle (sshd
		// ClientAlive*, NAT/firewall idle timeout, host reboot). Probe it
		// before writing: no byte of the request has been sent yet, so
		// replacing a dead session here is always safe (#342).
		if err := ps.probe(ctx, c.probeTimeout); err != nil {
			_ = ps.Close()
			ps = nil
			if ctx.Err() != nil {
				return "", "", fmt.Errorf("winclient: powershell call aborted: %w", ctx.Err())
			}
			// Parked sessions share the host's fate: after a reboot or a
			// network cut they are all dead, and probing each one in turn
			// would cost up to probeTimeout per session.
			discarded := c.drainIdle()
			tflog.Debug(ctx, "Parked PowerShell session failed its liveness probe, reconnecting", map[string]interface{}{
				"reason":           err.Error(),
				"discarded_parked": discarded,
			})
		}
	}
	if ps == nil {
		var err error
		ps, err = newPersistentSession(ctx, c)
		if err != nil {
			// A constrained language mode fails closed without fallback:
			// the one-shot transport requires FullLanguage too, so
			// pinning it would only hide the cause. Return unpinned.
			var langErr *replLanguageModeError
			if errors.As(err, &langErr) {
				return "", "", err
			}
			// Fall back to one-shot only when the failure positively
			// indicates that pwsh.exe is unavailable: the SSH connection
			// is healthy but the remote end did not speak the REPL
			// bootstrap (see replHandshakeError). Transport-level
			// failures (dial, handshake, cancelled/expired ctx) are
			// returned as-is: pinning one-shot on a transient blip would
			// silently pay a fresh SSH connection plus a cold
			// powershell.exe start on every later call, and the original
			// error is what diagnoses the failure when the operator sees
			// it (instead of whatever the fallback then reports).
			var hsErr *replHandshakeError
			if ctx.Err() == nil && errors.As(err, &hsErr) {
				c.pinOneShot()
				tflog.Warn(ctx, "Persistent PowerShell session unavailable, falling back to one-shot transport", map[string]interface{}{
					"reason": hsErr.Error(),
				})
				return c.runOneShot(ctx, script, secret)
			}
			return "", "", err
		}
	}

	stdout, stderr, err := ps.run(ctx, substituteSessionPort(script, sessionSourcePort(ps.localAddr)), secret)
	if !isSessionBroken(err) {
		c.park(ps)
		return stdout, stderr, err
	}

	// Transport failure or cancellation: the session is unusable, drop it
	// so the next borrower starts fresh.
	_ = ps.Close()

	// A cancelled/expired context is returned directly without redialing
	// (#171): a redial with an already-done context can never succeed and
	// only produces a misleading "session dropped" wrapper.
	if ctx.Err() != nil {
		return stdout, stderr, fmt.Errorf("winclient: powershell call aborted: %w", ctx.Err())
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return stdout, stderr, fmt.Errorf("winclient: powershell call aborted: %w", err)
	}

	// Retry exactly once only when the request is known not to have reached
	// the REPL (write failed before any byte was accepted). After a
	// successful write the outcome is unknown — the script may have run —
	// so report without replaying to avoid double side effects on
	// non-idempotent operations (Rename-Computer, local user creation,
	// firewall changes, legacy installs).
	var writeErr *replWriteError
	if !errors.As(err, &writeErr) {
		return stdout, stderr, fmt.Errorf("winclient: session dropped after request was sent (outcome unknown, script was not retried): %w", err)
	}

	sess, dialErr := newPersistentSession(ctx, c)
	if dialErr != nil {
		return stdout, stderr, fmt.Errorf("winclient: session dropped and could not be re-established: %w (original error: %w)", dialErr, err)
	}
	stdout2, stderr2, err2 := sess.run(ctx, substituteSessionPort(script, sessionSourcePort(sess.localAddr)), secret)
	if isSessionBroken(err2) {
		_ = sess.Close()
		return stdout2, stderr2, err2
	}
	c.park(sess)
	return stdout2, stderr2, err2
}

// acquire holds one pool slot, honouring ctx: beyond MaxSessions callers
// wait here instead of dialling into sshd's MaxStartups throttle.
func (c *Client) acquire(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case c.sem <- struct{}{}:
		return nil
	}
}

// release frees one pool slot.
func (c *Client) release() { <-c.sem }

// sessionSourcePort returns the TCP source port of the given local address,
// or 0 when it carries none. Each persistent session records its own dial
// address (see persistentSession.localAddr); the management-path probe is
// rendered with the executing session's port at execution time, never from a
// shared snapshot, so concurrent probes cannot observe each other's ports and
// the first probe on a fresh client still has a real port (issue #230).
func sessionSourcePort(a net.Addr) int {
	if a == nil {
		return 0
	}
	_, port, err := net.SplitHostPort(a.String())
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(port)
	if err != nil || p <= 0 || p > 65535 {
		return 0
	}
	return p
}

// substituteSessionPort renders the management-path local-port placeholder
// (mgmtPathLocalPortPlaceholder, emitted by buildMgmtPathScript) with the
// source port of the session executing this call. The replacement is
// scoped to the probe's exact assignment line
// (mgmtPathLocalPortAssignment, #564): a bare @@LOCALPORT@@ token in
// user data embedded in an unrelated script is never rewritten.
// Scripts without the probe assignment pass through unchanged.
func substituteSessionPort(script string, port int) string {
	return strings.ReplaceAll(script, mgmtPathLocalPortAssignment, "\n  $localPort = "+strconv.Itoa(port)+"\n")
}

// borrow pops an idle session, or reports none. The caller owns the
// returned session until park or Close.
func (c *Client) borrow() *persistentSession {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.oneShot || len(c.idle) == 0 {
		return nil
	}
	ps := c.idle[len(c.idle)-1]
	c.idle = c.idle[:len(c.idle)-1]
	return ps
}

// park returns a healthy session to the pool. Sessions returning to a
// closed or one-shot-pinned pool are torn down instead.
func (c *Client) park(ps *persistentSession) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.oneShot {
		_ = ps.Close()
		return
	}
	c.idle = append(c.idle, ps)
}

// drainIdle closes every parked session and reports how many were dropped.
func (c *Client) drainIdle() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(c.idle)
	for _, ps := range c.idle {
		_ = ps.Close()
	}
	c.idle = nil
	return n
}

// pinOneShot permanently switches the client to the fallback transport and
// drains idle sessions; borrowed ones are torn down on return.
func (c *Client) pinOneShot() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.oneShot = true
	for _, ps := range c.idle {
		_ = ps.Close()
	}
	c.idle = nil
}

// inOneShot reports whether the client is pinned to the fallback transport.
func (c *Client) inOneShot() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.oneShot
}

// oneShotEOFSentinel is the fixed line both one-shot bootstraps write to
// stderr (via [Console]::Error.WriteLine, immediately followed by
// [Console]::Error.Flush() inside the same try/catch) immediately after
// [Console]::In.ReadToEnd() returns and before ScriptBlock::Create — the
// F13 delivery-confirmation sentinel (#615 resume, attempt 1; F13 option
// 1 attribution step). It is spelled as a literal inside both bootstrap
// scripts; TestOneShotBootstrapEOFSentinelShape pins that literal to this
// const, so the client-side scan below can never drift from the wire
// token. The line travels on the stderr channel only: it must never
// pollute stdout, where the JSON envelope lives. The Flush() forces it
// onto the wire mid-process — mirroring the persistent REPL bootstrap's
// post-marker flushes (session.go) — so it surfaces even if the process
// then hangs after ReadToEnd, which is exactly the attribution case the
// sentinel exists for. runOneShot additionally latches it streaming at
// receipt (oneShotStreamLatches, F14): the latch — never the post-hoc
// capped-buffer scan — is the safety-relevant read for the bounded
// retry precondition, because the grace-expiry abort path deliberately
// never reads the buffers and the 16MiB tail can evict an early
// sentinel (see oneShotStreamLatches).
const oneShotEOFSentinel = "tfwinclient-eof-confirmed"

// Attribution tokens surfaced beside the correlation id in runOneShot
// abort/delivery-failure errors (text only: the %w chain, and therefore
// every errors.Is match downstream, is unchanged by the token).
const (
	oneShotEOFConfirmed   = "eof-confirmed"
	oneShotEOFUnconfirmed = "eof-unconfirmed"
)

// oneShotEOFToken classifies captured stderr for the abort/delivery
// attribution token: eof-confirmed when the remote bootstrap demonstrably
// got past ReadToEnd (its sentinel arrived), eof-unconfirmed otherwise —
// including the empty-stderr case, which is exactly the F13 pre-sentinel
// park. The token is attribution, not a safety claim: eof-confirmed only
// proves stdin delivery completed; the script may then have been
// legitimately executing when the abort fired.
//
// POST-HOC SCAN ONLY (F14): this helper is retained solely to classify
// a captured buffer on paths where session teardown has already
// synchronised with the copy goroutines (buffer-stable reads). It must
// NEVER gate the retry precondition: on the grace-expiry abort path
// the buffers are deliberately unread (token would hard-default to
// eof-unconfirmed) and the 16MiB capped tail can evict an early
// sentinel. The safety read is the streaming latch below; where both
// exist the latch wins (see oneShotStreamLatches.token).
func oneShotEOFToken(capturedStderr string) string {
	if strings.Contains(capturedStderr, oneShotEOFSentinel) {
		return oneShotEOFConfirmed
	}
	return oneShotEOFUnconfirmed
}

// oneShotMaxAttempts bounds the sentinel-gated retry in runOneShot
// (F13 attempt 2, ADR-0016; depth raised 3 -> 5 by F15 attempt 3):
// the initial attempt plus four retries, each on a fresh
// dial/session/correlation id, the caller's semaphore slot held
// across all of them. A retry is permitted only when
// canRetryAttempt's precondition holds (see its safety argument);
// blind or unconditional retry remains banned (deep-dive 5.5 as
// narrowly superseded by ADR-0016).
const oneShotMaxAttempts = 5

// oneShotRetryBackoffBase and oneShotRetryBackoffCap bound the
// full-jitter exponential backoff slept in runOneShot before retry
// attempt k>=2 (F15): the delay is drawn Uniform[0, bound(k)) with
// bound(k) = min(oneShotRetryBackoffCap, oneShotRetryBackoffBase *
// 2^(k-2)) — attempt 2 [0,5s), attempt 3 [0,10s), attempts 4 and 5
// [0,20s). The jitter is not politeness: without it, attempts
// stalled in the same synchronized first wave (near-deterministic
// ~20.4s cost each) re-dial in lockstep waves and recreate the
// simultaneous-delivery condition that stalled them (conditional
// stall 83-86% pooled, run 2701020131 F15); full jitter destroys
// that simultaneity so retries execute as singleton deliveries.
const (
	oneShotRetryBackoffBase = 5 * time.Second
	oneShotRetryBackoffCap  = 20 * time.Second
)

// oneShotRetryBackoffCapForAttempt returns the exclusive upper bound
// of the full-jitter delay before attempt nextAttempt (1-based): the
// production draw lands in [0, bound), never returning the bound
// itself; 0 for the initial attempt, otherwise min(cap, base*2^(k-2))
// doubling from the base and saturating at the cap — no shift, so a
// large k cannot overflow.
func oneShotRetryBackoffCapForAttempt(nextAttempt int) time.Duration {
	if nextAttempt < 2 {
		return 0
	}
	bound := oneShotRetryBackoffBase
	for k := 2; k < nextAttempt && bound < oneShotRetryBackoffCap; k++ {
		bound *= 2
	}
	if bound > oneShotRetryBackoffCap {
		bound = oneShotRetryBackoffCap
	}
	return bound
}

// oneShotRetryBackoffForAttempt draws the production pre-retry delay
// for attempt nextAttempt: Uniform[0, bound(nextAttempt)) from
// crypto/rand (the bound is in nanoseconds, far inside int64). An
// entropy failure falls back to an immediate retry rather than
// failing an otherwise retryable call — a documented degradation
// that only re-exposes the lockstep risk on a host whose OS entropy
// source is broken.
func oneShotRetryBackoffForAttempt(nextAttempt int) time.Duration {
	bound := oneShotRetryBackoffCapForAttempt(nextAttempt)
	if bound <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(bound)))
	if err != nil {
		return 0
	}
	return time.Duration(n.Int64())
}

// oneShotRetryBackoff is the seam runOneShot consults before every
// retry; it is a var (not a const func) solely so tests can pin
// deterministic delays (zero, recorded, or a ctx-blocking hour)
// instead of sleeping through production-scale jitter, mirroring
// oneShotDeliveryTimeout below. Production value:
// oneShotRetryBackoffForAttempt. Implementations must return a
// non-negative duration.
var oneShotRetryBackoff = oneShotRetryBackoffForAttempt

// oneShotDeliveryTimeout bounds, per attempt, how long runOneShot
// waits after the stdin writer completes (all payload bytes accepted
// + pipe CloseWrite/EOF sent) for the EOF sentinel to latch. It is a
// var (not a const) solely as a test seam, mirroring
// replMaxRetainedBytes: transport tests shorten it to milliseconds
// and restore it with defer. Production value justification (pktprobe
// run 2701020031, n=77 OK calls): EOF->sentinel receipt latency max
// 802ms (medians 353-733ms by cell), so 15s is >18x the max observed
// and also covers a cold powershell.exe start recorded in the same
// traces. The timer is pre-sentinel only: once the sentinel (or any
// stdout byte) latches, delivery expiry disarms instead of aborting
// and post-sentinel execution is governed by ctx plus the existing
// 60s IIS idle watchdog (see runOneShotAttempt for precedence).
var oneShotDeliveryTimeout = 15 * time.Second

// oneShotFailKind classifies how a one-shot attempt failed, for the
// retry precondition: only the delivery-watchdog and idle-watchdog
// aborts can ever be retryable (and then only under the full
// precondition in canRetryAttempt); ctx aborts, remote exits and
// writer/delivery failures on the success path are never retried.
type oneShotFailKind int

const (
	oneShotFailNone oneShotFailKind = iota
	oneShotFailDeliveryWatchdog
	oneShotFailIdleWatchdog
	oneShotFailContext
	oneShotFailOther
)

// oneShotStreamLatches is the streaming, per-attempt latch pair that
// replaces the post-hoc captured-stderr scan for every SAFETY
// decision (F14): the stderr stream is scanned as bytes arrive and
// sentinelSeen latches the moment the sentinel byte sequence passes,
// with a carry tail of len(sentinel)-1 bytes so a token split across
// chunk boundaries still matches; stdoutSeen latches on any stdout
// byte. State is bounded (one bool per latch plus the carry tail) —
// the stderr stream itself is never retained for this; the existing
// 16MiB capped tail buffers keep serving diagnostics only. Both
// latches are readable safely on every abort path, including grace
// expiry where the buffers are deliberately unread: the sentinel
// bool is atomic and the stderr scanner's tail is mutex-guarded
// (the x/crypto copy goroutine feeding stderr is the only writer in
// production, but the mutex keeps the type correct under any
// concurrent Write). A latch, once set, is never cleared within the
// attempt, so post-sentinel stderr volume cannot evict the proof the
// way the capped tail evicts the sentinel bytes.
type oneShotStreamLatches struct {
	sentinelLatched atomic.Bool
	stdoutLatched   atomic.Bool

	mu   sync.Mutex
	tail []byte // last len(oneShotEOFSentinel)-1 stderr bytes seen
}

// newOneShotStreamLatches returns empty per-attempt latches.
func newOneShotStreamLatches() *oneShotStreamLatches {
	return &oneShotStreamLatches{}
}

// noteStderr scans one arrived stderr chunk for the EOF sentinel,
// carrying the last len-1 bytes across chunk boundaries so a token
// split between writes still latches. Once latched it returns
// immediately: the proof is recorded and no further scanning (or
// copying) is needed for the safety decision.
func (l *oneShotStreamLatches) noteStderr(p []byte) {
	if l == nil || len(p) == 0 || l.sentinelLatched.Load() {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sentinelLatched.Load() {
		return
	}
	combined := make([]byte, 0, len(l.tail)+len(p))
	combined = append(combined, l.tail...)
	combined = append(combined, p...)
	if bytes.Contains(combined, []byte(oneShotEOFSentinel)) {
		l.sentinelLatched.Store(true)
		l.tail = l.tail[:0]
		return
	}
	keep := len(oneShotEOFSentinel) - 1
	if len(combined) > keep {
		l.tail = append(l.tail[:0], combined[len(combined)-keep:]...)
	} else {
		l.tail = append(l.tail[:0], combined...)
	}
}

// noteStdout records that at least one stdout byte arrived: stdout
// is produced only by the user script after ScriptBlock::Create, so
// its presence proves execution may have started (retry must never
// fire). Empty writes prove nothing and do not latch.
func (l *oneShotStreamLatches) noteStdout(p []byte) {
	if l == nil || len(p) == 0 {
		return
	}
	l.stdoutLatched.Store(true)
}

// sentinelSeen reports whether the EOF sentinel has latched.
func (l *oneShotStreamLatches) sentinelSeen() bool {
	return l != nil && l.sentinelLatched.Load()
}

// stdoutSeen reports whether any stdout byte has latched.
func (l *oneShotStreamLatches) stdoutSeen() bool {
	return l != nil && l.stdoutLatched.Load()
}

// token derives the abort/delivery attribution token (see
// oneShotEOFToken): the streaming latch wins on every path —
// including grace expiry, where buffersReadable is false and the
// captured stderr must not be read at all (F14: there the latch is
// the ONLY safe source, and it is correct because it latched at
// receipt, not at scan time). The post-hoc scan runs only when the
// caller guarantees the buffers are stable (readable=true) as a
// belt-and-braces fallback for attribution text.
func (l *oneShotStreamLatches) token(capturedStderr string, buffersReadable bool) string {
	if l.sentinelSeen() {
		return oneShotEOFConfirmed
	}
	if buffersReadable {
		return oneShotEOFToken(capturedStderr)
	}
	return oneShotEOFUnconfirmed
}

// canRetryAttempt is the EXACT retry precondition (F13 attempt 2;
// ADR-0016 supersedes deep-dive 5.5 only for this precondition —
// blind retry remains banned). An attempt may be retried IFF:
//
//   - it failed by delivery-watchdog expiry OR idle-watchdog abort
//     (kind), AND
//   - the stdin writer completed without error (writerReported &&
//     writerErr == nil: every payload byte accepted + CloseWrite/EOF
//     sent), AND
//   - sentinelSeen is false — rechecked by the caller AFTER session
//     teardown drain (or grace expiry), so a sentinel packet still
//     in flight at abort time latches before this is consulted, AND
//   - stdoutSeen is false.
//
// The loop in runOneShot adds: attempt < oneShotMaxAttempts AND
// ctx.Err() == nil. Markers are deliberately NOT part of this
// production precondition (WINDOWS_BOOTSTRAP_MARKERS is lab
// diagnostics only); the two streaming latches are the
// production-usable proof.
//
// Safety argument: in both bootstraps the sentinel is emitted after
// [Console]::In.ReadToEnd() returns and before ScriptBlock::Create.
// Latch-absent at abort therefore proves Create was not reached —
// no user-script mutation can have run — and stdoutSeen=false
// corroborates (the script's first possible output is after Create).
// writerOK proves the retry re-sends a payload the first attempt
// demonstrably finished delivering to a peer that parked before
// executing it. Re-issuing on a fresh connection therefore cannot
// double-apply.
//
// Residual false-negative modes, stated honestly (F13/F14): (1) the
// sentinel WriteLine+Flush is try/catch-guarded in the bootstrap —
// a write/flush failure swallowed while the channel stays alive
// would leave the latch unset although Create was reached; observed
// surfacing on completed calls was 386/386 (309 diagnostic-run OK +
// 77 pktprobe OK, 0 misses, emission-to-receipt <=802ms vs the >=15s
// decision delay), so this mode needs a stderr-channel failure that
// somehow spares later stdout — possible in principle, unobserved.
// (2) A latch scan miss (e.g. a split token lost across a chunk
// boundary) — the carry tail exists precisely to close this, and it
// is unit-tested byte-at-a-time. (3) 16MiB tail eviction and (4) the
// grace-expiry unread-buffers path — both are post-hoc-scan defects
// that the streaming latch is immune to by construction. Every
// DETECTABLE doubt fails safe: sentinel or stdout latched, any
// writer error, a dead ctx, or a failure cause outside the two
// watchdog kinds each independently block the retry (unknown-outcome
// no-replay semantics are preserved for exactly those cases).
func (l *oneShotStreamLatches) canRetryAttempt(kind oneShotFailKind, writerReported bool, writerErr error) bool {
	if kind != oneShotFailDeliveryWatchdog && kind != oneShotFailIdleWatchdog {
		return false
	}
	if !writerReported || writerErr != nil {
		return false
	}
	if l.sentinelSeen() || l.stdoutSeen() {
		return false
	}
	return true
}

// latchWriter feeds arrived stream bytes to the per-attempt latches
// before forwarding them unchanged to the next writer (the probe /
// capped-tail writers): byte counts, watchdog activity signals and
// diagnostics are exactly as before. It is safe for the concurrent
// use x/crypto/ssh makes of a session's Stdout/Stderr writers (one
// copy goroutine per stream; latch state is atomic/mutex-guarded).
type latchWriter struct {
	next         io.Writer
	latches      *oneShotStreamLatches
	stderrStream bool
}

// Write notes p on the latches, then forwards it to the next writer.
func (w *latchWriter) Write(p []byte) (int, error) {
	if w.stderrStream {
		w.latches.noteStderr(p)
	} else {
		w.latches.noteStdout(p)
	}
	return w.next.Write(p)
}

// oneShotBootstrap is the constant script for the fallback transport: one
// powershell.exe process per call. It reads the base64 (UTF-16LE) script
// from stdin as successive <=6144-char lines (see composeOneShotStdin),
// accumulating them until an empty-line terminator, decodes the
// concatenated base64 to the real script, and executes it. EOF (a null
// ReadLine) before the terminator throws instead of executing a
// truncated script. Short lines are the F06 attempt-3 stall fix (lab
// triage run 2701012237, F12): a single >64KB ReadLine line parks
// entry-phase while the client writer has already completed every byte
// (<1ms per Write in healthy and stalled calls alike), whereas the
// repeated short-line ReadLine loop never stalled in 56 probes. Because the
// large payload travels on stdin rather than the command line, the command
// line stays fixed and small — well under Windows' ~8191-char limit (#39).
// The stdin remainder (any caller-supplied input) is buffered and rebound
// onto [Console]::In via [Console]::SetIn backed by a MemoryStream —
// mirroring the persistent session's secret stream (session.go) — so the
// script's own [Console]::In.ReadLine() / ReadToEnd() calls observe the full
// input even on PowerShell 5.1, where a second read from the live pipe does
// not reliably observe the remainder (#101).
//
// The rebind carries the decoded string re-encoded as UTF-8 bytes behind an
// explicitly UTF-8 StreamReader, and — the F01 fix — [Console]::InputEncoding
// is pinned to BOM-less UTF-8 before the first stdin read. Go writes the
// stdin payload as raw UTF-8 bytes (composeOneShotStdin), but with a
// redirected stdin [Console]::In decodes with the OEM code page (ibm850 on
// the campaign target), so every multi-byte UTF-8 sequence was decoded
// byte-by-byte in cp850 (U+00E8 -> U+251C U+00BF) before JSON ever saw it.
// The JSON framing itself is pure ASCII, so no error was raised and the
// mojibake was silently written through. The script lines are base64
// (pure ASCII), so UTF-8 decoding is identity for them — pinning is
// ASCII-safe.
// Scripts work unmodified under both transports. A fresh process performs a bounded stdin read sequence
// (the short-line framing loop, then ReadToEnd, then invoke), which is
// why this path is not subject to the Win32-OpenSSH multi-write stdin
// stall that affects reused powershell.exe (5.1) sessions (see ADR-0010);
// the framing loop itself must nevertheless stay short-line, because the
// single-long-line form stalls even in a fresh process (F12 above).
//
// Delivery-confirmation sentinel (F13 option 1; #615 resume attempt 1
// attribution, attempt 2 retry precondition per ADR-0016):
// immediately after ReadToEnd returns — i.e. after stdin EOF was
// consumed — and before ScriptBlock::Create, the bootstrap writes the
// oneShotEOFSentinel line to stderr and immediately flushes stderr
// ([Console]::Error.Flush(), inside the same try/catch), mirroring the
// persistent REPL bootstrap's post-marker flushes (session.go). The
// flush matters: the sentinel must surface while the process may still
// hang afterwards (the hang-after-ReadToEnd attribution case), not sit
// buffered until process exit. Lab triage run 2701012324 (F13)
// isolated the residual stall to this ReadToEnd/remainder locus
// (after-readline parks; the client writer completes all bytes +
// CloseWrite in every case), and packet tracing (run 2701020031)
// placed it downstream of the SSH channel in Win32-OpenSSH session
// stdin forwarding. runOneShot therefore latches the sentinel
// streaming at receipt (oneShotStreamLatches): on an abort the latch
// (latch-or-scan on buffer-stable paths) reports eof-confirmed vs
// eof-unconfirmed beside the correlation id, and — under the full
// precondition in canRetryAttempt — gates the bounded retry of a
// pre-sentinel parked attempt. The sentinel is never a success gate
// and not a stall fix: success remains proven by the JSON envelope
// alone, and its presence or absence never gates finish(nil) (see
// runOneShotAttempt). The write and its flush are try/catch-guarded
// like the encoding pins above: a broken stderr must degrade to
// missing attribution (the documented residual false-negative mode
// in canRetryAttempt), never fail an otherwise healthy call. The
// const bootstrap carries no marker write between decode and
// ReadToEnd — the after-decode phase exists only in the diagnostic
// marker variant (oneShotBootstrapWithMarkers).
//
// The first statements after $ErrorActionPreference force the console
// encoding to UTF-8 (#102, F01). Every response byte reaches Go through
// [Console]::Out.WriteLine (see the Emit-OK emitters), and with a redirected
// stdout [Console]::OutputEncoding is the OEM/ANSI code page on powershell.exe
// 5.1, not UTF-8 — so non-ASCII text (a windows_service or
// windows_local_group description, for instance) was destroyed on that hop
// before encoding/json ever saw it. All three knobs are set on the
// one-shot bootstrap (OutputEncoding, $OutputEncoding, InputEncoding):
// [Console]::OutputEncoding for what PowerShell writes to the console
// (and the decoding of native exes' stdout),
// $OutputEncoding for the outbound pipe, plus [Console]::InputEncoding so
// the stdin bytes Go writes as UTF-8 are decoded as UTF-8 instead of the
// OEM code page (F01). New-Object Text.UTF8Encoding $false is the BOM-less encoder — NOT
// the [Text.Encoding]::UTF8 static property, which emits a BOM on redirected
// stdout that would prefix the JSON line. The assignments run before [Console]::In is
// touched and before anything is written, since [Console]::Out builds its
// writer from the encoding in force when it is first used. They are guarded
// because $ErrorActionPreference is 'Stop': a host that refuses them must
// degrade to the previous behaviour instead of failing every call.
const oneShotBootstrap = `$ErrorActionPreference='Stop'
$__wcUtf8NoBom = New-Object Text.UTF8Encoding $false
try { [Console]::OutputEncoding = $__wcUtf8NoBom } catch { }
try { $OutputEncoding = $__wcUtf8NoBom } catch { }
try { [Console]::InputEncoding = $__wcUtf8NoBom } catch { }
$b64=''
while ($true) {
  $ln=[Console]::In.ReadLine()
  if ($null -eq $ln) { throw 'winclient one-shot bootstrap: EOF before base64 terminator' }
  if ($ln -eq '') { break }
  $b64+=$ln
}
$code=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($b64))
$__wcSecret=[Console]::In.ReadToEnd()
try { [Console]::Error.WriteLine('tfwinclient-eof-confirmed'); [Console]::Error.Flush() } catch { }
if ($null -eq $__wcSecret) { $__wcSecret='' }
$__wcSecretBytes=[Text.Encoding]::UTF8.GetBytes($__wcSecret)
$__wcSecretStream=New-Object IO.MemoryStream(,$__wcSecretBytes)
$__wcSecretReader=New-Object IO.StreamReader($__wcSecretStream,$__wcUtf8NoBom)
$__wcPrevIn=[Console]::In
[Console]::SetIn($__wcSecretReader)
try { & ([ScriptBlock]::Create($code)) } finally { [Console]::SetIn($__wcPrevIn) }`

// oneShotCommand builds the fixed powershell.exe invocation for the
// fallback transport. It does not depend on the script being run, so its
// length is constant.
func oneShotCommand() string {
	return fmt.Sprintf("powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand %s", encodePowerShell(oneShotBootstrap))
}

// ---------------------------------------------------------------------------
// Bootstrap sub-phase markers + per-call correlation (F06, #615 deep-dive)
// ---------------------------------------------------------------------------
//
// oneShotBootstrapMarkersEnv gates the diagnostic marker variant of the
// one-shot bootstrap. The pre-header stall (11 bytes, then silence) sits
// somewhere inside the bootstrap sequence — process start, the
// [Console]::In.ReadLine framing loop, ReadToEnd, ScriptBlock::Create —
// and the wire carries nothing that distinguishes those points. When the
// env var is set to "1" or "true" (WINDOWS_* convention, cf.
// WINDOWS_USE_AGENT), runOneShot renders oneShotBootstrapWithMarkers
// instead of the const bootstrap: the variant appends best-effort
// `phase=<name> pid=<pid> corr=<id> ts=<utc>` lines to
// $env:TEMP\tfbootstrap-<corr>-<pid>.marker at entry / after-readline /
// after-decode / after-readtoend / before-create / after-create
// (heartbeat-file conventions, iis_heartbeat.go), where after-readline
// means the empty-line terminator was consumed and the full base64
// script is accumulated (an EOF before the terminator throws before
// that marker, so a last phase of entry still localises a framing
// stall), after-decode means the FromBase64String decode completed
// (a last phase of after-decode therefore parks the process inside
// the following ReadToEnd — the F13 option-2 granularity that formally
// splits decode vs ReadToEnd in stall censuses), and after-readtoend
// means ReadToEnd returned (stdin EOF consumed; the stderr
// EOF-confirmation sentinel is emitted and flushed at that same point,
// in both bootstrap variants). It removes
// the file best-effort when the script completes (a hung or aborted call
// never reaches the removal, so its marker file keeps the last sub-phase
// reached — exactly the F06 census evidence the lab factorial matrix
// collects). When unset (the default) the const bootstrap is used:
// zero marker writes and no marker-variant protocol change.
const oneShotBootstrapMarkersEnv = "WINDOWS_BOOTSTRAP_MARKERS"

// oneShotBootstrapMarkersEnabled reports whether bootstrap sub-phase
// markers are enabled for this process (WINDOWS_BOOTSTRAP_MARKERS=1/true).
// Read per call: the diagnostic is toggled by the lab harness between
// runs, never mid-flight-critical, and os.Getenv is cheap at call rates.
func oneShotBootstrapMarkersEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(oneShotBootstrapMarkersEnv)))
	return v == "1" || v == "true"
}

// oneShotCorrSeq feeds the per-call correlation id (atomic: parallel
// one-shot calls race here by design under load).
var oneShotCorrSeq uint64

// newOneShotCorrelationID returns a short per-call correlation id for one
// runOneShot invocation (low 24 bits of unix nanos plus a 16-bit atomic
// sequence, hex — same honest uniqueness class as iisHeartbeatNewSuffix,
// not a GUID). It is ALWAYS generated: watchdog/ctx abort errors carry it
// ("one-shot aborted (correlation <id>, <eof-token>)") so a lab orphan census can
// match a leftover powershell.exe to the aborted call via the marker
// file name/content (pid= lines, <corr> in the file name) when markers
// are enabled, and via the abort error text alone otherwise. The id is
// hex+dash only, so it is safe inside a psQuote literal and a file name.
func newOneShotCorrelationID() string {
	n := atomic.AddUint64(&oneShotCorrSeq, 1)
	return fmt.Sprintf("os-%x-%x", uint64(time.Now().UnixNano())&0xffffff, n&0xffff)
}

// oneShotBootstrapWithMarkers renders the marker variant of
// oneShotBootstrap for correlation id corr (diagnostic only; see
// oneShotBootstrapMarkersEnv). It mirrors the const bootstrap statement
// for statement (same stdin protocol: short-line ReadLine loop until the
// empty-line terminator, EOF throws -> decode -> ReadToEnd -> rebind ->
// ScriptBlock::Create -> invoke) with best-effort file-only marker
// writes between the sub-phases, in protocol order: 'entry' before the
// framing loop; 'after-readline' once after the loop (terminator
// consumed, full script accumulated); 'after-decode' after the
// FromBase64String decode and before ReadToEnd, so a husk whose last
// phase is after-decode is formally parked in ReadToEnd, never in
// decode (F13 option 2); the oneShotEOFSentinel stderr line (written and
// flushed, in the same try/catch) immediately after ReadToEnd returns,
// before the 'after-readtoend' marker (the sentinel is emitted by both
// variants and is not a marker phase);
// 'after-readtoend' (EOF consumed); 'before-create'; the ScriptBlock
// bound to $wcSb and created; 'after-create' recorded after creation
// but before invocation. Marker writes never touch stdout/stderr (the
// JSON envelope bytes are untouched) and are all try/catch-guarded
// under $ErrorActionPreference='Stop'. corr is interpolated only via
// psQuote.
func oneShotBootstrapWithMarkers(corr string) string {
	return fmt.Sprintf(`$ErrorActionPreference='Stop'
$__wcUtf8NoBom = New-Object Text.UTF8Encoding $false
try { [Console]::OutputEncoding = $__wcUtf8NoBom } catch { }
try { $OutputEncoding = $__wcUtf8NoBom } catch { }
try { [Console]::InputEncoding = $__wcUtf8NoBom } catch { }
$wcCorr = %s
$wcMarkerFile = Join-Path $env:TEMP ('tfbootstrap-' + $wcCorr + '-' + $PID + '.marker')
function Write-BootstrapMarker([string]$Phase) {
  try {
    $mkLine = ('phase=' + $Phase + ' pid=' + $PID + ' corr=' + $wcCorr + ' ts=' + (Get-Date -Format o))
    Add-Content -Path $wcMarkerFile -Value $mkLine -ErrorAction Stop
  } catch {}
}
try { Write-BootstrapMarker 'entry' } catch {}
$b64=''
while ($true) {
  $ln=[Console]::In.ReadLine()
  if ($null -eq $ln) { throw 'winclient one-shot bootstrap: EOF before base64 terminator' }
  if ($ln -eq '') { break }
  $b64+=$ln
}
try { Write-BootstrapMarker 'after-readline' } catch {}
$code=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($b64))
try { Write-BootstrapMarker 'after-decode' } catch {}
$__wcSecret=[Console]::In.ReadToEnd()
try { [Console]::Error.WriteLine('tfwinclient-eof-confirmed'); [Console]::Error.Flush() } catch {}
try { Write-BootstrapMarker 'after-readtoend' } catch {}
if ($null -eq $__wcSecret) { $__wcSecret='' }
$__wcSecretBytes=[Text.Encoding]::UTF8.GetBytes($__wcSecret)
$__wcSecretStream=New-Object IO.MemoryStream(,$__wcSecretBytes)
$__wcSecretReader=New-Object IO.StreamReader($__wcSecretStream,$__wcUtf8NoBom)
$__wcPrevIn=[Console]::In
[Console]::SetIn($__wcSecretReader)
try { Write-BootstrapMarker 'before-create' } catch {}
$wcSb = [ScriptBlock]::Create($code)
try { Write-BootstrapMarker 'after-create' } catch {}
try { & $wcSb } finally { [Console]::SetIn($__wcPrevIn) }
try { Remove-Item -Path $wcMarkerFile -Force -ErrorAction Stop } catch {}`, psQuote(corr))
}

// oneShotCommandFor builds the powershell.exe invocation for one call:
// the const bootstrap when markers are disabled (byte-identical to
// oneShotCommand), the marker variant carrying corr when enabled.
func oneShotCommandFor(corr string, markers bool) string {
	bootstrap := oneShotBootstrap
	if markers {
		bootstrap = oneShotBootstrapWithMarkers(corr)
	}
	return fmt.Sprintf("powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand %s", encodePowerShell(bootstrap))
}

// oneShotScriptLineSize bounds each base64 line of the framed one-shot
// stdin payload (F06 attempt 3, issue #615). 6144 is the line size the
// lab raw probes validated (run 2701012237, F12): repeated ReadLine()
// calls over lines of at most this size never stalled (56/56 probes,
// interleaved against the single-line form), while one >64KB ReadLine
// line stalls entry-parked even though the client writer completes
// every byte. It is a framing bound, not a channel-write bound — the
// paced writer below may split or coalesce these lines arbitrarily on
// the wire; only the bootstrap's ReadLine boundaries see them.
const oneShotScriptLineSize = 6144

// composeOneShotStdin lays out the stdin stream the one-shot bootstrap
// expects: the base64 (UTF-16LE) script split into lines of at most
// oneShotScriptLineSize chars, each terminated by "\n", followed by an
// empty-line terminator (a bare "\n"), then any caller-supplied input
// byte-identical as the remainder. The bootstrap loops ReadLine()
// accumulating lines until the empty terminator (EOF before it throws),
// decodes the concatenation, then ReadToEnd()s the remainder — so the
// secret bytes after the terminator are exactly input, including an
// empty secret and a secret starting with "\n". The empty-script edge
// frames as just the terminator ("\n"+input): zero script lines, the
// first ReadLine sees the empty line, and the remainder is still input
// byte-identical (emitting "\n\n"+input there would leak one newline
// into the secret). base64 uses the standard alphabet (no newlines), so
// no encoded line can be empty or contain a line break of its own. The
// payload is returned as a string so runOneShot can stream it via
// writeOneShotStdin; secrets still travel only on stdin, after the
// terminator, exactly as the caller supplied them.
func composeOneShotStdin(script, input string) string {
	b64 := encodePowerShell(script)
	if b64 == "" {
		return "\n" + input
	}
	var sb strings.Builder
	sb.Grow(len(b64) + (len(b64)+oneShotScriptLineSize-1)/oneShotScriptLineSize + 1 + len(input))
	for i := 0; i < len(b64); i += oneShotScriptLineSize {
		end := min(i+oneShotScriptLineSize, len(b64))
		sb.WriteString(b64[i:end])
		sb.WriteByte('\n')
	}
	// Empty-line terminator: the bootstrap's loop breaks on the next
	// (empty) ReadLine, and its ReadToEnd then starts exactly at input.
	sb.WriteByte('\n')
	sb.WriteString(input)
	return sb.String()
}

// oneShotStdinChunkSize bounds each SSH channel write of the one-shot
// stdin payload. It is retained unchanged from F06 attempt 2 (issue
// #615) as delivery hygiene — attempt-3 triage (run 2701012237, F12)
// refuted the original channel-window rationale: raw-probe
// instrumentation showed every StdinPipe Write returning in <1ms and
// the writer completing all 101,389 bytes in ~300ms in stalled calls
// exactly as in healthy ones, so client write size/rate cannot be the
// stall locus (delayed and slower-pacing probes stalled 0/8). Keeping
// the attempt-2 chunking isolates the attempt-3 split-line framing as
// the single changed variable; pacing is not claimed as the cure.
const oneShotStdinChunkSize = 8 << 10

// oneShotStdinPace is the pause between consecutive stdin chunks in
// writeOneShotStdin, retained unchanged from F06 attempt 2 as delivery
// hygiene, not as the stall cure. Attempt-2 triage hypothesized that a
// full-speed burst exceeding the server channel window parked the
// bootstrap in its single ReadLine; attempt-3 triage (run 2701012237,
// F12) refuted that mechanism: the writer completes every byte in
// <1ms-per-Write in stalled calls too, a 1s write-start delay stalled
// 0/8, and 1KB/10ms pacing stalled 0/8, while the identical payload
// framed as <=6144-char ReadLine lines never stalled (56/56, pace0
// included). The discriminated locus is the child's single >64KB
// ReadLine itself, so the fix is the split-line framing in
// composeOneShotStdin/oneShotBootstrap. Pacing 8KB chunks by 2ms adds
// ~25ms on a 100KB binding-create payload — noise against the ~0.75s
// healthy call — and keeping it isolates framing as the single variable
// versus the attempt-2 code. Honest limit: the in-process sshtest tier
// proves byte-exact framed delivery, never the Win32-OpenSSH stall; the
// lab harness ladder (37KB/48KB script, serial + conc4, >=20 calls per
// phase) is the validator, and a stall there is the ADR-escalation
// trigger recorded in F12.
const oneShotStdinPace = 2 * time.Millisecond

// writeOneShotStdin streams payload to w (the session StdinPipe) in
// bounded paced chunks and closes w exactly once — the close is the
// channel EOF (CloseWrite) the bootstrap's ReadToEnd depends on, sent
// only after every payload byte was accepted. Payload secrecy is
// unchanged: the framed script lines and any secret remainder travel
// on stdin exactly as composeOneShotStdin laid them out; nothing is
// added to the command line or logged here.
//
// stop aborts delivery between chunks (runOneShot closes it on the
// ctx/idle-watchdog abort path; a nil stop disables that case). A write
// already blocked inside the SSH channel (waiting on the peer window)
// is not interrupted by stop — it unblocks when the abort path tears
// the session/connection down, which runOneShot's defers guarantee.
func writeOneShotStdin(w io.WriteCloser, payload string, ctx context.Context, stop <-chan struct{}) error {
	defer func() { _ = w.Close() }()
	for i := 0; i < len(payload); {
		end := min(i+oneShotStdinChunkSize, len(payload))
		if _, err := io.WriteString(w, payload[i:end]); err != nil {
			return err
		}
		i = end
		if i >= len(payload) {
			break
		}
		select {
		case <-stop:
			return fmt.Errorf("winclient: one-shot stdin delivery aborted: %w", context.Canceled)
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(oneShotStdinPace):
		}
	}
	return nil
}

// oneShotCancelGrace bounds how long runOneShot waits for the remote
// session to wind down after the context fires before reporting the
// timeout anyway. session.Close asks the server to terminate the channel,
// but a server that keeps the channel open (observed live: an orphaned
// remote process holding it after a wedged Invoke-DscResource) would make
// session.Run never return, and the documented per-resource timeout would
// never surface. After the grace period the timeout is reported without
// the buffers: reading them while the session's copy goroutines may still
// be writing is a data race (issue #172), and every caller discards output
// on timeout anyway (the envelope maps it to a timeout stage).
const oneShotCancelGrace = 5 * time.Second

// iisOneShotIdleTimeout is the idle-byte budget for IIS one-shot calls
// (F01/F02, issue #615 acceptance): runOneShot aborts a call that emits no
// byte on stdout or stderr for this long, instead of parking until the
// operation deadline while holding the global IIS write lock (a binding
// write that emitted only the 11-byte CLIXML prologue then silence parked a
// full 10m budget and starved every queued writer).
//
// Justification for 60s: healthy IIS envelopes finish in seconds (bindings
// 2-9s in passing cycles); the longest legitimate silent stretches in the
// IIS scripts are a cold powershell.exe + WebAdministration import and the
// bounded Start-Sleep loops (app-pool restart stabilisation 6x500ms,
// binding Save sleeps of 500ms*attempt) — seconds, not tens of seconds. The
// silent app-pool Start/Stop state enforcement emits no output but has no
// sleep loop and completes in seconds when the host is alive; if it ever
// exceeds this window it is indistinguishable from the stall this watchdog
// exists to cut. 60s is therefore >2x the in-lock heartbeat probe bound
// (iisHeartbeatProbeTimeout, <=30s, whose own 30s ctx stays below this
// window so the probe is governed by its own timeout), >> every observed
// legitimate silence, and 10x below the 10m default operation deadline.
//
// Scoping is the safety property: this budget is carried in ctx and set
// ONLY by the three IIS envelope runners (runBindingEnvelope,
// runSiteEnvelope, runAppPoolEnvelope/runAppPoolEnvelopeWithInput). It is
// never a runOneShot/run default, so the pinOneShot fallback serving every
// other resource (windows_feature installs, Invoke-DscResource, winget —
// legitimately silent for many minutes under 10-30m timeouts) is
// untouched. The abort reuses the one-shot session.Close + grace path: the
// session is per-call here, so #81/ADR-0010 persistent-session semantics
// are preserved and no script exit/kill is ever injected.
const iisOneShotIdleTimeout = 60 * time.Second

// oneShotIdleTimeoutKey is the context key carrying the idle-byte budget
// for runOneShot (mirror of timingProbeKey in envelope.go).
type oneShotIdleTimeoutKey struct{}

// withOneShotIdleTimeout returns a derived context carrying idle budget d
// for the one-shot transport. A non-positive d disables the watchdog.
func withOneShotIdleTimeout(ctx context.Context, d time.Duration) context.Context {
	if d <= 0 {
		return ctx
	}
	return context.WithValue(ctx, oneShotIdleTimeoutKey{}, d)
}

// oneShotIdleTimeoutFromContext returns the idle budget carried by ctx, or
// 0 when the caller set none (the overwhelmingly common case: every
// non-IIS one-shot call, including the pinOneShot fallback).
func oneShotIdleTimeoutFromContext(ctx context.Context) time.Duration {
	if ctx == nil {
		return 0
	}
	d, _ := ctx.Value(oneShotIdleTimeoutKey{}).(time.Duration)
	if d < 0 {
		return 0
	}
	return d
}

// probeWriter counts remote bytes at the byte-read level for the F14
// timingProbe (2026-12-12, campagne acc-cycles 2612120347, CYCLE=5): the
// first Write stamps the first-byte transition and every Write accumulates
// bytes_before_stall, so the timing survives even when runOneShot discards
// its buffers on grace expiry. Diagnostic-only: the returned strings are
// unchanged.
//
// When activity is non-nil (an idle watchdog is armed), every Write also
// signals it non-blockingly: one pending signal is enough to reset the
// timer, so a burst of writes coalesces instead of queueing.
type probeWriter struct {
	buf      io.Writer
	probe    *timingProbe
	activity chan struct{}
}

func (w *probeWriter) Write(p []byte) (int, error) {
	if w.probe != nil && len(p) > 0 {
		w.probe.markBytes(len(p))
	}
	if w.activity != nil && len(p) > 0 {
		select {
		case w.activity <- struct{}{}:
		default:
		}
	}
	return w.buf.Write(p)
}

// oneShotAttemptOutcome is one runOneShotAttempt's result: the
// stdout/stderr strings and error exactly as the pre-retry transport
// returned them, plus whether the loop may retry it (the intrinsic
// precondition evaluated inside the attempt, after teardown drain;
// see canRetryAttempt) and its correlation id for logging. On a
// retry the outcome is discarded except for the final attempt's,
// whose error (correlation id + eof token + attempt count) is the
// one surfaced to callers.
type oneShotAttemptOutcome struct {
	stdout    string
	stderr    string
	err       error
	retryable bool
	corrID    string
}

// runOneShot runs the one-shot transport with the bounded
// sentinel-gated retry (F13 attempt 2, ADR-0016; F15 attempt 3 adds
// the inter-attempt backoff): up to oneShotMaxAttempts total
// attempts, each a fresh dial/session/correlation id via
// runOneShotAttempt, retrying IFF the attempt's precondition holds
// (canRetryAttempt, evaluated after teardown drain) AND attempt <
// oneShotMaxAttempts AND ctx.Err() == nil. Before attempt k>=2 the
// loop sleeps the full-jitter delay from oneShotRetryBackoff(k) on a
// timer selecting ctx.Done: a ctx cancelled before the seam is
// consulted, during the delay, or by the time a zero delay completes
// returns the PREVIOUS attempt's outcome promptly instead of
// proceeding to the next attempt (ctx.Err() rechecks cover the
// pre-consult point, the fire/cancel race, and the zero-delay path).
// A cancellation landing after the final recheck still races the
// next attempt's dial — which is itself ctx-bound — so the rechecks
// narrow, but cannot wholly close, that check-to-dial window.
// The caller's semaphore slot — acquired by run /
// RunPowerShell5WithInput before runOneShot and released by their
// defers — is HELD across the whole loop, delay included: never
// re-acquired between attempts (with MaxSessions=1 a re-acquire
// would deadlock against itself), so slot release happens exactly
// once, on the final exit, in the caller.
// Success on any attempt returns through the normal envelope path,
// indistinguishable to callers except timing; the error surfaced
// after exhaustion is the LAST attempt's abort/delivery error, with
// errors.Is chains unchanged. Each stalled attempt may leave one
// parked pre-Create powershell.exe husk on the target (session.Close
// does not kill the remote process; pre-existing F06 orphan hygiene,
// see ADR-0016): worst case one leaked husk per retried attempt.
//
// This loop is the ONLY retry layer for the one-shot path: no
// pacing/framing change, no runner/envelope duplication. The
// persistent REPL transport (session.go) is untouched and never
// reaches this code.
func (c *Client) runOneShot(ctx context.Context, script, secret string) (string, string, error) {
	for attempt := 1; ; attempt++ {
		out := c.runOneShotAttempt(ctx, script, secret, attempt)
		if out.err == nil {
			return out.stdout, out.stderr, nil
		}
		if !out.retryable || attempt >= oneShotMaxAttempts {
			return out.stdout, out.stderr, out.err
		}
		nextAttempt := attempt + 1
		// Pre-consult recheck, immediately before the seam: the
		// retryable/max-attempt legs above do not observe a
		// cancellation that lands after they pass, and a cancelled
		// ctx must not consult the seam at all.
		if ctx.Err() != nil {
			return out.stdout, out.stderr, out.err
		}
		delay := oneShotRetryBackoff(nextAttempt)
		tflog.Debug(ctx, "One-shot attempt parked before EOF sentinel; retrying on a fresh connection after jittered backoff", map[string]interface{}{
			"attempt":      attempt,
			"next_attempt": nextAttempt,
			"max_attempts": oneShotMaxAttempts,
			"backoff":      delay.String(),
			"correlation":  out.corrID,
			"eof_token":    oneShotEOFUnconfirmed,
		})
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return out.stdout, out.stderr, out.err
			case <-timer.C:
			}
		}
		// Post-delay recheck, unconditional: it covers the
		// timer-fire/cancel race above AND the zero-delay path
		// (a jitter draw of 0, the entropy-fallback 0, or a test
		// seam returning 0 after cancelling ctx), where no timer
		// ever runs. Returning the previous outcome here is
		// exactly the positive-delay cancel path's behaviour.
		if ctx.Err() != nil {
			return out.stdout, out.stderr, out.err
		}
	}
}

// runOneShotAttempt dials a fresh SSH connection, opens a session running the
// fixed one-shot bootstrap command with the script piped on stdin, and
// returns its stdout/stderr. Used when no pwsh.exe is available for the
// persistent session. When ctx carries an idle budget (see
// iisOneShotIdleTimeout, set only by the IIS envelope runners) a silent
// peer is aborted through the same session.Close + grace path as ctx
// expiry, with a DeadlineExceeded-derived error. attempt (1-based)
// only labels errors (attempt N/oneShotMaxAttempts) and evaluates
// nothing: the retry decision itself lives in runOneShot +
// canRetryAttempt. The deferred session/client closes run at this
// function's return, so between attempts the failed attempt's
// connection is explicitly torn down before the next dial.
func (c *Client) runOneShotAttempt(ctx context.Context, script, secret string, attempt int) oneShotAttemptOutcome {
	client, localAddr, err := c.dial(ctx)
	if err != nil {
		return oneShotAttemptOutcome{err: fmt.Errorf("winclient: one-shot dial (attempt %d/%d): %w", attempt, oneShotMaxAttempts, err)}
	}
	defer func() { _ = client.Close() }()
	// Render the management-path placeholder with this connection's own
	// source port: the probe executes on this connection while it is still
	// established, so the TCP fallback matches the in-flight session.
	script = substituteSessionPort(script, sessionSourcePort(localAddr))

	session, err := client.NewSession()
	if err != nil {
		return oneShotAttemptOutcome{err: fmt.Errorf("winclient: new ssh session (attempt %d/%d): %w", attempt, oneShotMaxAttempts, err)}
	}
	defer func() { _ = session.Close() }()

	// #572: capped tail buffers bound one-shot output memory the same
	// way the REPL reader does; truncation is reported on the stderr
	// return so diagnostics stay honest.
	var stdout, stderr cappedTailBuffer
	finish := func(err error) (string, string, error) {
		o, e := stdout.String(), stderr.String()
		// Notes prepended (#572 review): diagnostics render only the
		// head of stderr, so an appended note on a >cap stderr would
		// never be visible.
		var notes string
		if stdout.dropped > 0 {
			notes += fmt.Sprintf("[winclient: stdout truncated, first %d bytes dropped (cap %d bytes)]\n", stdout.dropped, replMaxRetainedBytes)
		}
		if stderr.dropped > 0 {
			notes += fmt.Sprintf("[winclient: stderr truncated, first %d bytes dropped (cap %d bytes)]\n", stderr.dropped, replMaxRetainedBytes)
		}
		return o, notes + e, err
	}
	// F14 (2026-12-12, campagne acc-cycles 2612120347, CYCLE=5): stamp the
	// request-written transition and count remote bytes at the writer level
	// so TTFB/bytes survive the post-cancel grace discard. The returned
	// strings and the grace semantics are unchanged.
	probe := probeFromContext(ctx)
	if probe != nil {
		probe.markRequestWritten("oneshot")
	}
	// Idle-byte watchdog (F01/F02): armed only when ctx carries a budget
	// (the IIS envelope runners set iisOneShotIdleTimeout; see the const).
	// The timer starts at markRequestWritten above and resets on every
	// probeWriter Write on either stream. With no budget both channels
	// stay nil and this select behaves exactly as before — the pinOneShot
	// fallback for feature/DSC/winget ops, legitimately silent for many
	// minutes, is never cut off by it.
	idleTimeout := oneShotIdleTimeoutFromContext(ctx)
	var activity chan struct{}
	if idleTimeout > 0 {
		activity = make(chan struct{}, 1)
	}
	stdoutW := io.Writer(&stdout)
	stderrW := io.Writer(&stderr)
	if probe != nil || activity != nil {
		stdoutW = &probeWriter{buf: &stdout, probe: probe, activity: activity}
		stderrW = &probeWriter{buf: &stderr, probe: probe, activity: activity}
	}
	// Streaming sentinel/stdout latches (F14, ADR-0016): outermost
	// writers, so the safety proof latches at receipt — before the
	// capped tail/probe plumbing, and independently of whether the
	// buffers are ever readable on an abort path. Forwarding is
	// unchanged (byte counts, activity signals, diagnostics).
	latches := newOneShotStreamLatches()
	stdoutW = &latchWriter{next: stdoutW, latches: latches}
	stderrW = &latchWriter{next: stderrW, latches: latches, stderrStream: true}
	session.Stdout = stdoutW
	session.Stderr = stderrW
	// F06 (#615): deliver stdin over an explicit StdinPipe instead of
	// session.Stdin + session.Run, so delivery failures surface on the
	// writer path below instead of inside x/crypto/ssh's copy. The
	// payload is the attempt-3 split-line framing (composeOneShotStdin:
	// <=6144-char base64 lines + empty-line terminator + secret
	// remainder; the bootstrap loops ReadLine over them): lab triage
	// run 2701012237 (F12) discriminated that framing — not write
	// pacing, which it refuted (writer completes every byte <1ms/Write
	// in stalled calls too; delay/slow probes 0/8) — as the stall fix.
	// The pipe writer below therefore keeps the attempt-2 paced 8KB
	// chunking unchanged as delivery hygiene and half-closes
	// (CloseWrite) after the last byte, started only once Start reports
	// the exec accepted, mirroring the ordering the old copyFuncs had.
	// Secrets still travel only on stdin, after the terminator.
	stdinPipe, err := session.StdinPipe()
	if err != nil {
		return oneShotAttemptOutcome{err: fmt.Errorf("winclient: one-shot stdin pipe (attempt %d/%d): %w", attempt, oneShotMaxAttempts, err)}
	}
	payload := composeOneShotStdin(script, secret)

	// Per-call correlation id (F06, #615): always generated so abort
	// errors below are attributable in an orphan census; consumed by
	// the bootstrap only when sub-phase markers are enabled
	// (WINDOWS_BOOTSTRAP_MARKERS) — disabled keeps oneShotCommand()'s
	// const bootstrap byte-identical.
	corrID := newOneShotCorrelationID()
	oneShotCmd := oneShotCommandFor(corrID, oneShotBootstrapMarkersEnabled())

	// stopStdin is closed by abort() to halt a pacing stdin writer
	// between chunks; started gates the writer on the exec request
	// being accepted (channel data must not precede it). stdinDone is
	// buffered so the writer goroutine can never block on exit, even
	// when runOneShotAttempt has already returned via the grace path.
	stopStdin := make(chan struct{})
	// closeStopStdin fires the stop exactly once: abort() and the
	// Start-error path below both need it (a failed Start never closes
	// started, and without the stop the writer goroutine would park on
	// the gate forever), and they can race each other.
	var stopStdinOnce sync.Once
	closeStopStdin := func() { stopStdinOnce.Do(func() { close(stopStdin) }) }
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		if err := session.Start(oneShotCmd); err != nil {
			closeStopStdin()
			done <- err
			return
		}
		close(started)
		done <- session.Wait()
	}()
	stdinDone := make(chan error, 1)
	go func() {
		select {
		case <-started:
			stdinDone <- writeOneShotStdin(stdinPipe, payload, ctx, stopStdin)
		case <-stopStdin:
			// Aborted before the exec was accepted: still half-close
			// exactly once (the writer owns the pipe close on every
			// path) and report the abort; abort() tears the session
			// down regardless.
			_ = stdinPipe.Close()
			stdinDone <- fmt.Errorf("winclient: one-shot stdin delivery aborted: %w", context.Canceled)
		}
	}()

	var idleTimer *time.Timer
	var idleC <-chan time.Time
	if idleTimeout > 0 {
		idleTimer = time.NewTimer(idleTimeout)
		defer idleTimer.Stop()
		idleC = idleTimer.C
	}

	// Writer outcome, recorded by the main loop below as stdinDone
	// reports arrive (and by the done-nil branch's grace wait). Only
	// this goroutine touches the vars; abort() runs in it too.
	writerReported := false
	var writerErr error
	// retryableAttempt is set by abort() after teardown drain (see
	// evalRetry) and read by the loop cases that return through it.
	retryableAttempt := false
	// evalRetry evaluates the retry precondition at the last safe
	// moment: after abort()'s teardown drain (or grace expiry), so a
	// sentinel/stdout byte still in flight at abort time has latched
	// before the decision. A writer result already buffered in
	// stdinDone but not yet received by the loop (both channels ready
	// when a watchdog fired) is drained non-blockingly first — a
	// completed writer must not be misread as unreported. Any doubt
	// (unreported/failed writer, latched stream, wrong failure kind)
	// fails safe: canRetryAttempt returns false.
	evalRetry := func(kind oneShotFailKind) bool {
		if !writerReported {
			select {
			case werr := <-stdinDone:
				writerReported = true
				writerErr = werr
			default:
			}
		}
		return latches.canRetryAttempt(kind, writerReported, writerErr)
	}
	// tokenFor derives the attribution token: latch first (correct on
	// every path, grace expiry included), post-hoc buffer scan only
	// when the caller guarantees buffer stability.
	tokenFor := func(buffersReadable bool) string {
		if buffersReadable {
			return latches.token(stderr.String(), true)
		}
		return latches.token("", false)
	}
	ret := func(o, se string, err error) oneShotAttemptOutcome {
		return oneShotAttemptOutcome{stdout: o, stderr: se, err: err, corrID: corrID}
	}

	// abort tears the per-call session down exactly as the ctx.Done path
	// always has (session.Close, then a bounded grace wait) and reports
	// err. It is shared by ctx expiry and both watchdog expiries so all
	// surface identically downstream (a DeadlineExceeded-derived error
	// maps to EnvelopeStageTimeout in runEnvelope, probe context
	// intact). Replay happens ONLY through runOneShot's loop and ONLY
	// when evalRetry's precondition holds after teardown (kind, writer
	// completion, and both latches rechecked there; the loop adds the
	// attempt bound and ctx liveness): a timed-out write whose outcome
	// is unknown (sentinel or stdout latched — the script may have
	// run) is never retried, preserving the unknown-outcome no-replay
	// semantics for exactly those cases (reads keep their F15 retry).
	abort := func(err error, kind oneShotFailKind) (string, string, error) {
		// Correlation + EOF-confirmation attribution (F06/F13, #615):
		// every abort — ctx expiry or idle watchdog — names the
		// per-call correlation id, so the lab can match this call to
		// leftover marker files (tfbootstrap-<corr>-<pid>.marker) and
		// leftover powershell.exe processes after a watchdog abort.
		// Beside it, the eof-confirmed/eof-unconfirmed token attributes
		// whether the remote bootstrap got past ReadToEnd before the
		// abort: the flag reflects reality at abort time — a confirmed
		// call may have been legitimately executing its script. The
		// token TEXT is attribution; the retry SAFETY decision reads
		// the streaming latches (evalRetry below), never this text and
		// never a post-hoc buffer scan (F14). The session is closed
		// here (unchanged): session.Close asks the server to terminate
		// the channel, and the deferred client/session closes above
		// remain the backstop — abort never leaves the session open.
		//
		// The latch is evaluated only after the teardown below
		// synchronises with the session's copy goroutines (the done
		// receive — the same point finish may read the buffers), or
		// after grace expiry where the latch (atomic, fed at receipt
		// by the still-running copy goroutine) remains the only safe
		// source. That post-teardown recheck is what makes
		// latch-absent a proof at decision time rather than at
		// watchdog-fire time.
		// Halt a pacing stdin writer between chunks (F06 attempt 2):
		// it also owns the single pipe Close on its own exit paths, so
		// abort never closes the pipe itself. A writer blocked inside
		// a channel Write is released by the session/connection
		// teardown below and by runOneShotAttempt's deferred closes; its
		// result goes to the buffered stdinDone, never to the buffers
		// read here, so no new race opens on this path.
		closeStopStdin()
		_ = session.Close()
		// Wait briefly for Start/Wait to return before reading the
		// buffers: Wait's stdout/stderr copy goroutines may still be
		// writing to them, and reading concurrently is a data race
		// (also risks truncated output). Close normally unblocks
		// Wait, so this waits only for the local copies to drain, not
		// for the remote command. done is buffered, so this is
		// immediate if Wait already finished. Its own error is
		// irrelevant here: after Close it only reports the teardown,
		// while the caller needs the abort error.
		//
		// The wait is bounded by oneShotCancelGrace: a server that
		// never closes the channel (orphaned remote process) must not
		// wedge the documented per-resource timeout. On grace expiry
		// the buffers are deliberately not read (concurrent write
		// hazard); the timeout error carries no output, which every
		// caller already expects on this path.
		timer := time.NewTimer(oneShotCancelGrace)
		defer timer.Stop()
		select {
		case <-done: //nolint:errcheck // receive synchronises with the copy goroutines; the value is intentionally discarded
			// Copy goroutines have finished (see above), so the
			// captured stderr is stable and the latch is final:
			// evaluate the precondition now (post-teardown recheck).
			retryableAttempt = evalRetry(kind)
			err = fmt.Errorf("winclient: one-shot aborted (correlation %s, %s, attempt %d/%d): %w", corrID, tokenFor(true), attempt, oneShotMaxAttempts, err)
			return finish(err)
		case <-timer.C:
			// Grace expiry: the buffers are deliberately not read
			// (concurrent-write hazard, see above). The token and
			// the precondition both read the streaming latch (F14),
			// which is safe to consult here — unlike the buffers it
			// was fed at receipt under atomic/mutex guard — and the
			// correlation id remains the orphan-census key.
			retryableAttempt = evalRetry(kind)
			err = fmt.Errorf("winclient: one-shot aborted (correlation %s, %s, attempt %d/%d): %w", corrID, tokenFor(false), attempt, oneShotMaxAttempts, err)
			return "", "", err
		}
	}

	// Post-writer delivery watchdog (F13 attempt 2, ADR-0016): armed
	// when the stdin writer reports success (every payload byte
	// accepted + CloseWrite/EOF sent) and the sentinel has not
	// latched yet; fires oneShotDeliveryTimeout later. It is a
	// pre-sentinel-only guard: at expiry, a latched sentinel OR any
	// stdout byte disarms it (execution demonstrably reached or may
	// have reached ScriptBlock::Create) and the call continues under
	// ctx + idle watchdog alone. Precedence vs the 60s IIS idle
	// watchdog: the two compose, neither double-teeth — delivery
	// (15s post-writer, pre-sentinel) fires first for the F13
	// pre-sentinel park under the production 60s idle budget, while
	// idle (any-byte silence, armed only by the IIS runners) remains
	// the only guard for a post-sentinel silent script; in tests
	// with a shortened idle budget idle may fire first, and both
	// paths evaluate the identical precondition in abort(). When no
	// idle budget is armed, delivery is the sole stall detector for
	// a writer-complete/sentinel-absent park.
	var deliveryTimer *time.Timer
	var deliveryC <-chan time.Time
	defer func() {
		if deliveryTimer != nil {
			deliveryTimer.Stop()
		}
	}()
	armDelivery := func() {
		if deliveryTimer == nil && writerReported && writerErr == nil && !latches.sentinelSeen() {
			deliveryTimer = time.NewTimer(oneShotDeliveryTimeout)
			deliveryC = deliveryTimer.C
		}
	}
	disarmDelivery := func() {
		if deliveryTimer != nil {
			deliveryTimer.Stop()
			deliveryTimer = nil
			deliveryC = nil
		}
	}

	for {
		select {
		case <-ctx.Done():
			o, se, aerr := abort(ctx.Err(), oneShotFailContext)
			out := ret(o, se, aerr)
			out.retryable = retryableAttempt
			return out
		case <-idleC:
			// Silence for the whole idle budget: the remote is parked
			// (pre-execution stall or wedged script), not merely slow —
			// any byte on either stream would have reset this timer.
			o, se, aerr := abort(fmt.Errorf("winclient: one-shot call idle (no remote byte) for %s: %w", idleTimeout, context.DeadlineExceeded), oneShotFailIdleWatchdog)
			out := ret(o, se, aerr)
			out.retryable = retryableAttempt
			return out
		case <-deliveryC:
			// Writer completed oneShotDeliveryTimeout ago with no
			// sentinel. Bail out through abort() ONLY if neither
			// latch proves execution may have started; otherwise
			// disarm permanently for this attempt and let ctx/idle
			// govern the (possibly legitimately executing) script.
			deliveryTimer = nil
			deliveryC = nil
			if latches.sentinelSeen() || latches.stdoutSeen() {
				continue
			}
			o, se, aerr := abort(fmt.Errorf("winclient: one-shot delivery unconfirmed (no EOF sentinel within %s): %w", oneShotDeliveryTimeout, context.DeadlineExceeded), oneShotFailDeliveryWatchdog)
			out := ret(o, se, aerr)
			out.retryable = retryableAttempt
			return out
		case werr := <-stdinDone:
			// Record the writer outcome for the precondition and the
			// success path, and arm the delivery watchdog on a clean
			// completion. A writer error alone does not abort here:
			// existing semantics surface it only once the remote
			// exits (done case below) or a watchdog/ctx abort fires.
			writerReported = true
			writerErr = werr
			armDelivery()
			continue
		case <-activity:
			// Remote bytes arrived: restart the silence window. The
			// timer is owned by this goroutine, so the standard
			// Stop/drain/Reset sequence cannot race a concurrent fire.
			if !idleTimer.Stop() {
				select {
				case <-idleTimer.C:
				default:
				}
			}
			idleTimer.Reset(idleTimeout)
			// Execution proof arriving opportunistically disarms the
			// delivery watchdog early; the expiry case rechecks the
			// latches regardless (activity is nil without an idle
			// budget, so this is only the fast path).
			if latches.sentinelSeen() || latches.stdoutSeen() {
				disarmDelivery()
			}
			continue
		case runErr := <-done:
			if runErr == nil {
				// Surface a stdin delivery failure the remote
				// outlived (F06 attempt 2, attempt-2 test
				// correction #615): session.Wait no longer collects
				// a stdin copy error (StdinPipe has no copyFunc),
				// so the writer's result is the only surface for a
				// pure delivery failure. A zero exit status does
				// NOT imply the writer finished: an exit-0 remote
				// that exited without consuming stdin returns from
				// Wait while the paced writer is still between
				// chunks (or blocked in a Write) and has not yet
				// failed on the closed channel — polling stdinDone
				// non-blockingly there reported success for a
				// script that never ran. The success path therefore
				// waits for the writer's report before succeeding:
				// its next chunk (or blocked Write) fails promptly
				// on the closed channel, and when the remote
				// consumed everything the writer reports right
				// after its final CloseWrite, so the buffered
				// result arrives promptly with no polling. In the
				// normal shape the writer finished long before
				// Wait returned (the bootstrap executes only after
				// the writer's CloseWrite EOF) and the fast path
				// below takes it without waiting — also ahead of an
				// already-fired ctx, since delivery and exit are
				// then both confirmed. The slow path is bounded by
				// ctx and by oneShotCancelGrace (the same grace
				// abort() uses): a writer wedged past the grace
				// leaves delivery unconfirmed, so the call fails
				// rather than reporting a success whose payload may
				// never have arrived. runErr != nil keeps the
				// previous behaviour — no wait: the remote/transport
				// error already explains the failure, and the
				// ctx/watchdog abort paths above never reach here.
				// The EOF sentinel plays no part in this success
				// decision: finish(nil) below stays gated only on
				// the writer report and the exit status — the
				// envelope remains the success proof — and the
				// sentinel token appears solely in this branch's
				// delivery-failure errors. A writer failure here is
				// NEVER retryable (writerErr != nil fails the
				// precondition): the remote exited, so the failure
				// cause is outside the two watchdog kinds.
				if !writerReported {
					select {
					case writerErr = <-stdinDone:
						writerReported = true
					default:
					}
				}
				if !writerReported {
					timer := time.NewTimer(oneShotCancelGrace)
					select {
					case writerErr = <-stdinDone:
						writerReported = true
						timer.Stop()
					case <-ctx.Done():
						timer.Stop()
						closeStopStdin()
						// Buffer-stable token (Wait already returned
						// above; latch wins): see abort()'s
						// attribution comment. Text only — ctx.Err()
						// still wraps, and kind is context (never
						// retried).
						o, se, ferr := finish(fmt.Errorf("winclient: one-shot aborted (correlation %s, %s, attempt %d/%d): %w", corrID, tokenFor(true), attempt, oneShotMaxAttempts, ctx.Err()))
						return ret(o, se, ferr)
					case <-timer.C:
						closeStopStdin()
						o, se, ferr := finish(fmt.Errorf("winclient: one-shot stdin delivery (correlation %s, %s, attempt %d/%d): writer did not report within %s (delivery unconfirmed after remote exit 0): %w", corrID, tokenFor(true), attempt, oneShotMaxAttempts, oneShotCancelGrace, context.DeadlineExceeded))
						return ret(o, se, ferr)
					}
				}
				if writerErr != nil {
					o, se, ferr := finish(fmt.Errorf("winclient: one-shot stdin delivery (correlation %s, %s, attempt %d/%d): %w", corrID, tokenFor(true), attempt, oneShotMaxAttempts, writerErr))
					return ret(o, se, ferr)
				}
				o, se, ferr := finish(nil)
				return ret(o, se, ferr)
			}
			if runErr != nil {
				var exitErr *ssh.ExitError
				if errors.As(runErr, &exitErr) {
					o, se, ferr := finish(fmt.Errorf("winclient: powershell exited with code %d", exitErr.ExitStatus()))
					return ret(o, se, ferr)
				}
				o, se, ferr := finish(fmt.Errorf("winclient: powershell run: %w", runErr))
				return ret(o, se, ferr)
			}
			o, se, ferr := finish(nil)
			return ret(o, se, ferr)
		}
	}
}

// isSessionBroken reports whether err indicates the persistent session
// itself is unusable (closed pipe, dropped connection, protocol framing
// lost, cancelled context) as opposed to the script it just ran having
// failed on a healthy session, which surfaces as a *replScriptError and must
// be reported without tearing the session down: the failure is
// deterministic, so a retry would only repeat its side effects.
func isSessionBroken(err error) bool {
	if err == nil {
		return false
	}
	var scriptErr *replScriptError
	return !errors.As(err, &scriptErr)
}

// replWriteError reports that the REPL request bytes were never accepted by
// the remote end (stdin write failed before a single byte was written).
// The script is known not to have started, so retrying on a fresh session
// is safe. A failure after a partial write is NOT this error (#565): the
// host may have received and executed a truncated request, so it is
// classified by replPartialWriteError instead.
type replWriteError struct{ err error }

func (e *replWriteError) Error() string {
	return "winclient: write REPL request: " + e.err.Error()
}

func (e *replWriteError) Unwrap() error { return e.err }

// replPartialWriteError reports that the REPL request write failed after
// some bytes were already accepted by the remote end (#565). The outcome
// is ambiguous: the bootstrap may have executed the script with
// truncated stdin (e.g. a base64-aligned cut), so the request must NOT
// be replayed — the caller reports it as an unknown-outcome failure
// inviting refresh/reconciliation instead.
type replPartialWriteError struct {
	err     error
	written int
	total   int
}

func (e *replPartialWriteError) Error() string {
	return fmt.Sprintf("winclient: REPL request partially written (%d of %d bytes) before failure; the host may have executed it with truncated stdin, so the outcome is unknown and the request was not retried: %v", e.written, e.total, e.err)
}

func (e *replPartialWriteError) Unwrap() error { return e.err }

// replTransportError reports that the request was written but the response
// never arrived (connection dropped mid-response, framing lost). The outcome
// is unknown — the script may have run fully or partially — so the caller
// must report without replaying it.
type replTransportError struct{ err error }

func (e *replTransportError) Error() string {
	return "winclient: REPL response lost after request was sent: " + e.err.Error()
}

func (e *replTransportError) Unwrap() error { return e.err }

// dialFailureContextError decides which context error, if any, a failed
// TCP dial or SSH handshake should surface so callers can match on
// context.Canceled / context.DeadlineExceeded (F10).
//
// boundIsCtxDeadline records the provenance of the socket deadline that
// bounded the attempt: it is true only when the ctx deadline was strictly
// earlier than the cfg.Timeout bound, so the socket deadline was set to
// the ctx deadline itself. When it is false the error is a pure
// connect-budget expiry and must stay a plain transport error.
//
// When the ctx deadline is the bound, the netpoller socket timer and the
// context timer are set to the same instant and race: if the socket timer
// wins, the failure wraps os.ErrDeadlineExceeded (a net i/o timeout does
// not wrap context.DeadlineExceeded) while ctx.Err() may still be nil
// because the context timer has not been scheduled yet. Classifying only
// on ctx.Err() therefore made the timeout-vs-transport outcome a
// scheduling coin flip. Two further facts, both observable without
// waiting, prove the ctx deadline had been reached in that race: the
// socket reported its own deadline expiry (errors.Is(err,
// os.ErrDeadlineExceeded)) under the ctx-derived bound, or the wall
// clock at classification time is at/past the bound. Either fact wraps
// context.DeadlineExceeded deterministically instead of depending on
// which timer a loaded scheduler ran first. No grace period is added:
// the check is instantaneous at the failure point.
//
// A non-nil ctx.Err() takes precedence as before (explicit cancel, or a
// deadline that really has been marked by the context): that preserves
// the existing cancelled-vs-deadline distinction. Errors that arrive
// before the bound (auth refusal, host-key mismatch, connection
// refused, EOF) keep the plain wrap and their existing classification.
func dialFailureContextError(ctx context.Context, err error, bound time.Time, boundIsCtxDeadline bool, now time.Time) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if boundIsCtxDeadline && (errors.Is(err, os.ErrDeadlineExceeded) || !now.Before(bound)) {
		return context.DeadlineExceeded
	}
	return nil
}

// dial opens a new SSH connection to the configured host. It returns the
// client alongside the connection's local address so callers can bind
// per-session state (e.g. the persistent session's source port for the
// management-path TCP fallback) to the connection that actually executes a
// probe, instead of a client-global snapshot. The whole connect phase
// (TCP dial plus SSH handshake and auth) is bounded by the earlier of the
// configured timeout and the context deadline, and cancelling ctx aborts a
// stalled handshake promptly. When the ctx deadline is the earlier bound,
// a failure at that bound is reported as aborted wrapping the context
// error (see dialFailureContextError, F10); a cfg-only expiry stays the
// plain transport wrap.
//
// ssh.ClientConfig.Timeout is only honoured by ssh.Dial, not by the
// NewClientConn used here, and ctx is not consulted after the TCP connect —
// so without the deadline below, a host that accepts TCP but stalls during
// key exchange/auth (overloaded sshd, half-open middlebox, wrong service on
// the port, MaxStartups throttling) would hang until the per-resource
// timeouts fire, or forever on code paths that dial before racing ctx.
//
// #573: the agent guard is likewise noted with this dial's context
// bound before the handshake, so a wedged agent's Signers/Sign
// round-trips expire with the handshake instead of hanging past it.
func (c *Client) dial(ctx context.Context) (*ssh.Client, net.Addr, error) {
	// Snapshot the agent guard under mu (#573 review): Close writes
	// the field under mu, and reading it here unsynchronised would be
	// a data race. Both defers below run at dial return, after the
	// handshake — agent ops only happen during it.
	c.mu.Lock()
	guard := c.agentGuard
	c.mu.Unlock()
	if guard != nil {
		undoAgentBound := guard.noteDialContext(ctx)
		defer undoAgentBound()
		stopAgentWatch := context.AfterFunc(ctx, guard.interrupt)
		defer stopAgentWatch()
	}
	d := net.Dialer{Timeout: c.cfg.Timeout}
	// Provenance of the TCP bound, mirroring the handshake bound below:
	// the same F10 race applies here (DialContext expires at the earlier
	// of its own timeout and the ctx deadline), so classify at this
	// stage too instead of leaving a ctx-deadline expiry during connect
	// to lose the race against the socket timer.
	dialStart := time.Now()
	dialCtxDeadline, hasDialCtxDeadline := ctx.Deadline()
	dialBoundIsCtx := hasDialCtxDeadline && dialCtxDeadline.Before(dialStart.Add(c.cfg.Timeout))
	conn, err := d.DialContext(ctx, "tcp", c.address)
	if err != nil {
		if ctxErr := dialFailureContextError(ctx, err, dialCtxDeadline, dialBoundIsCtx, time.Now()); ctxErr != nil {
			return nil, nil, fmt.Errorf("winclient: dial aborted (%w): %w", err, ctxErr)
		}
		return nil, nil, fmt.Errorf("winclient: dial: %w", err)
	}
	// Capture the local address for the caller: the management-path probe
	// matches it against the server-side TCP table. LocalAddr stays valid
	// after Close, so the net.Addr value (not the conn) is sufficient.
	localAddr := conn.LocalAddr()
	// Bound every handshake byte by the earlier of the configured timeout
	// and the context deadline.
	handshakeDeadline := time.Now().Add(c.cfg.Timeout)
	handshakeCtxDeadline, hasHandshakeCtxDeadline := ctx.Deadline()
	handshakeBoundIsCtx := hasHandshakeCtxDeadline && handshakeCtxDeadline.Before(handshakeDeadline)
	if handshakeBoundIsCtx {
		handshakeDeadline = handshakeCtxDeadline
	}
	if err := conn.SetDeadline(handshakeDeadline); err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("winclient: set handshake deadline: %w", err)
	}
	// NewClientConn does not watch ctx, so close the connection from a
	// goroutine while the handshake runs; the blocked handshake then fails
	// immediately. The done channel keeps a late cancellation from closing
	// a connection the handshake has already handed off.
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
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, c.address, c.sshCfg)
	if err != nil {
		_ = conn.Close()
		// Surface the context error so callers can match on
		// context.Canceled/DeadlineExceeded; the handshake failure is
		// attached for diagnosis. dialFailureContextError (F10) makes the
		// ctx-deadline case deterministic even when the socket deadline
		// fired before the context timer was scheduled; a cfg-only
		// expiry (handshakeBoundIsCtx == false) keeps the plain wrap.
		if ctxErr := dialFailureContextError(ctx, err, handshakeDeadline, handshakeBoundIsCtx, time.Now()); ctxErr != nil {
			return nil, nil, fmt.Errorf("winclient: ssh handshake aborted (%w): %w", err, ctxErr)
		}
		return nil, nil, fmt.Errorf("winclient: ssh handshake: %w", err)
	}
	// The handshake completed: lift the connect-phase deadline so later I/O
	// on the connection is governed by ctx and the per-call logic again,
	// not by the dial budget.
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("winclient: clear handshake deadline: %w", err)
	}
	return ssh.NewClient(sshConn, chans, reqs), localAddr, nil
}

// replScriptError reports an uncaught PowerShell error from a healthy
// persistent session (REPL status != 0, see readReplResponse). It is a
// distinct type so Client.run can tell "the script failed" apart from "the
// session is dead": only the latter justifies tearing the session down and
// retrying on a fresh one. Retrying a deterministically failing script
// would repeat its partial side effects and misreport the cause if the
// redial itself failed.
type replScriptError struct{}

func (e *replScriptError) Error() string {
	return "winclient: powershell script raised an uncaught error"
}

// replHandshakeError reports that the SSH connection itself is healthy but
// the remote end did not speak the persistent-session REPL bootstrap: the
// command exited (or answered something unexpected) before printing the
// ready marker. Against a reachable host that positively indicates pwsh.exe
// is unavailable (ADR-0010) — as opposed to a transport-level failure
// (dial, handshake, cancelled context) — so Client.run falls back to the
// one-shot transport only for this error kind.
type replHandshakeError struct{ err error }

func (e *replHandshakeError) Error() string {
	return "winclient: REPL handshake failed: " + e.err.Error()
}

func (e *replHandshakeError) Unwrap() error { return e.err }

// persistentSession wraps one SSH connection running the REPL bootstrap. It
// is not safe for concurrent use; the pool hands each session to exactly one
// borrower at a time, which is what makes that safe in practice.
type persistentSession struct {
	sshClient *ssh.Client
	session   *ssh.Session
	stdin     io.WriteCloser
	stdout    *bufio.Reader
	stderr    *bufio.Reader
	marker    string
	// localAddr is the connection's local address at dial time, used to
	// render the management-path TCP fallback with the executing
	// session's own source port (see substituteSessionPort).
	localAddr net.Addr
}

// newPersistentSession dials, starts the REPL bootstrap and waits for its
// ready handshake before handing the session back.
func newPersistentSession(ctx context.Context, c *Client) (*persistentSession, error) {
	sshClient, localAddr, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}

	session, err := sshClient.NewSession()
	if err != nil {
		_ = sshClient.Close()
		return nil, fmt.Errorf("winclient: new ssh session: %w", err)
	}

	stdin, err := session.StdinPipe()
	if err != nil {
		_ = session.Close()
		_ = sshClient.Close()
		return nil, fmt.Errorf("winclient: stdin pipe: %w", err)
	}
	stdoutPipe, err := session.StdoutPipe()
	if err != nil {
		_ = session.Close()
		_ = sshClient.Close()
		return nil, fmt.Errorf("winclient: stdout pipe: %w", err)
	}
	stderrPipe, err := session.StderrPipe()
	if err != nil {
		_ = session.Close()
		_ = sshClient.Close()
		return nil, fmt.Errorf("winclient: stderr pipe: %w", err)
	}

	if err := session.Start(replBootstrapCommand()); err != nil {
		_ = session.Close()
		_ = sshClient.Close()
		return nil, fmt.Errorf("winclient: start powershell REPL: %w", err)
	}

	ps := &persistentSession{
		sshClient: sshClient,
		session:   session,
		stdin:     stdin,
		stdout:    bufio.NewReader(stdoutPipe),
		stderr:    bufio.NewReader(stderrPipe),
		localAddr: localAddr,
	}

	type readyResult struct {
		marker string
		err    error
	}
	done := make(chan readyResult, 1)
	go func() {
		marker, err := readReplReady(ps.stdout)
		done <- readyResult{marker, err}
	}()

	select {
	case <-ctx.Done():
		_ = ps.Close()
		return nil, ctx.Err()
	case r := <-done:
		if r.err != nil {
			_ = ps.Close()
			return nil, r.err
		}
		ps.marker = r.marker
		return ps, nil
	}
}

// run sends one request and waits for its framed response, honouring ctx
// for cancellation. A zero-byte write failure is returned as a
// *replWriteError (safe to retry: the script never started); a partial
// write is returned as a *replPartialWriteError (#565: bytes reached the
// host, truncated execution is possible, outcome unknown, never
// replayed); a failure after a successful write is returned as a
// *replTransportError (outcome unknown: the script may have run, so it
// must not be replayed). An uncaught script error on a healthy session
// is returned as a *replScriptError so the caller reports it immediately
// without a pointless retry (the failure is deterministic).
func (ps *persistentSession) run(ctx context.Context, script, secret string) (string, string, error) {
	type result struct {
		stdout, stderr string
		status         int
		err            error
	}
	// Fast path for an already-done context: return without spawning the
	// writer goroutine. Starting a Write concurrent with the teardown Close
	// races inside x/crypto/ssh (channel Write vs CloseWrite), and no I/O
	// on a dead context can succeed anyway. The caller tears the session
	// down.
	if ctx.Err() != nil {
		return "", "", ctx.Err()
	}
	// F14 (2026-12-12, campagne acc-cycles 2612120347, CYCLE=5): own the
	// probe as "repl" before the write so a cancel that discards the
	// response still reports "unknown (repl-discard)" instead of an
	// invented elapsed value. The request-written stamp is taken after the
	// write succeeds (TTFB origin); first-byte/bytes are stamped at the
	// line-read level in readReplResponseWithProbe. Return values and the
	// no-retry semantics are unchanged.
	probe := probeFromContext(ctx)
	if probe != nil {
		probe.markTransport("repl")
	}
	done := make(chan result, 1)
	go func() {
		encoded := encodeReplRequest(script, secret)
		n, err := io.WriteString(ps.stdin, encoded)
		if err == nil && n < len(encoded) {
			err = io.ErrShortWrite
		}
		if err != nil {
			// #565: only a zero-byte write failure proves the request
			// never reached the REPL and may be retried. Any accepted
			// byte makes the outcome ambiguous (the bootstrap can
			// execute a truncated, still-decodable request), so a
			// partial write is reported, never replayed.
			if n == 0 {
				done <- result{err: &replWriteError{err: err}}
			} else {
				done <- result{err: &replPartialWriteError{err: err, written: n, total: len(encoded)}}
			}
			return
		}
		if probe != nil {
			probe.markRequestWritten("repl")
		}
		stdout, stderr, status, err := readReplResponseWithProbe(ps.stdout, ps.stderr, ps.marker, probe)
		if err != nil {
			done <- result{stdout: stdout, stderr: stderr, err: &replTransportError{err: err}}
			return
		}
		done <- result{stdout, stderr, status, err}
	}()

	select {
	case <-ctx.Done():
		_ = ps.Close()
		return "", "", ctx.Err()
	case r := <-done:
		if r.err != nil {
			return r.stdout, r.stderr, r.err
		}
		if r.status != 0 {
			return r.stdout, r.stderr, &replScriptError{}
		}
		return r.stdout, r.stderr, nil
	}
}

// keepaliveRequest is the channel request used as a liveness probe. OpenSSH
// (Win32-OpenSSH included) answers an unknown channel request that wants a
// reply with SSH_MSG_CHANNEL_FAILURE, which still proves the channel is
// alive; sshd itself sends the same request on session channels for
// ClientAliveInterval.
const keepaliveRequest = "keepalive@openssh.com"

// defaultProbeTimeout bounds the liveness probe of a parked session (#342).
const defaultProbeTimeout = 5 * time.Second

// probe checks that the session's channel is still open before it is
// reused. The request goes on the session channel rather than the
// connection: a channel closed by the server (crashed pwsh, idle drop of
// the channel only) must fail the probe too. SSH messages are ordered on a
// connection, so a close sent by the server before the reply is processed
// first, which makes the probe deterministic. A server that stays silent
// (half-open connection) fails it after timeout. On error the caller must
// Close the session, which also unblocks the pending request.
func (ps *persistentSession) probe(ctx context.Context, timeout time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		_, err := ps.session.SendRequest(keepaliveRequest, true, nil)
		done <- err
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("winclient: session liveness probe failed: %w", err)
		}
		return nil
	case <-timer.C:
		return fmt.Errorf("winclient: session liveness probe got no reply within %s", timeout)
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close ends the REPL loop by closing stdin (read as EOF by
// [Console]::In.ReadLine()) and tears down the SSH session and connection.
func (ps *persistentSession) Close() error {
	var errs []error
	if err := ps.stdin.Close(); err != nil {
		errs = append(errs, err)
	}
	if err := ps.session.Close(); err != nil && !errors.Is(err, io.EOF) {
		errs = append(errs, err)
	}
	if err := ps.sshClient.Close(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// encodePowerShell encodes a script as UTF-16LE base64, matching the
// format expected by powershell.exe -EncodedCommand.
func encodePowerShell(script string) string {
	runes := utf16.Encode([]rune(script))
	buf := new(bytes.Buffer)
	_ = binary.Write(buf, binary.LittleEndian, runes)
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}
