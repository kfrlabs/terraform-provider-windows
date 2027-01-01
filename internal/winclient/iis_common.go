// Package winclient: shared IIS prerequisites for the windows_iis_* resources.
//
// This file owns Deliverable A of issue #283: the PowerShell prelude injected
// in every IIS script, the shared Classify-IIS fragment, and the Go helpers
// for IIS TimeSpan conversion, pool-name validation and the
// applicationHost.config concurrent-writer retry.
//
// Security invariants:
//   - User-supplied values are interpolated only through psQuote
//     (single-quoted PS literal). Cmdlet -Name parameters that accept
//     wildcards are never fed raw user input: lookups filter with
//     Where-Object { $_.Name -eq <psQuote> } (same rule as
//     windows_net_ip_address). App-pool names additionally cannot contain
//     wildcard characters (* ? [ ]) per ValidateIISAppPoolName, so a -Name
//     use after a literal lookup cannot expand — but a legal backtick is
//     doubled at -Name selections (#555).
//   - Secrets (SpecificUser passwords) travel on stdin via
//     RunPowerShellWithInput and never appear in script text, error messages
//     or diagnostic context.
package winclient

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// psIISHeader is prepended to every IIS script. It pins the session culture
// to InvariantCulture so enum .ToString() values stay English regardless of
// the host locale, and defines the shared Emit-OK / Emit-Err / Classify-IIS
// helpers plus Ensure-IIS.
//
// Ensure-IIS detects the IIS installation (W3SVC/WAS services plus the
// WebAdministration module) and imports the module idempotently: the
// persistent session (#81) may already have it loaded. A missing IIS emits
// an iis_not_installed envelope with a hint pointing at windows_feature
// (Web-Server, plus Web-Mgmt-Console / Web-Scripting-Tools for the module on
// Server Core) and returns $false instead of exiting the process, so the
// shared session survives. Callers must check the return value and stop.
//
// NOTE: this constant uses a Go raw string (backtick-delimited). PowerShell
// backtick escape sequences (`n, `t) MUST NOT appear in this body.
const psIISHeader = psEnvelopePrelude + psClassifyPrelude + psIISHeaderRemainder

// psIISHeaderRemainder Shared IIS header: Classify-IIS + Ensure-IIS stay here; envelope emitters come from the prelude. Emit depth 10->8: app-pool/site payloads are flat dicts.
const psIISHeaderRemainder = `
function Classify-IIS([string]$Msg) {
  return (Classify-ByPatterns $Msg @(
    @('0x8007052e|unknown user name or bad password|Logon failure', 'invalid_identity'),
    @('Access is denied|AccessDenied|UnauthorizedAccess|0x80070005', 'access_denied'),
    @('0x800700b7|already exists', 'already_exists'),
    @('0x80070002|was not found|Cannot find path', 'not_found'),
    @('0x80070021|locked|Cannot read configuration file', 'config_locked')
  ))
}

function Ensure-IIS {
  # Returns $false (after Emit-Err) instead of exiting the process: since
  # #81 scripts may run inside a long-lived, reused PowerShell session,
  # where "exit" would kill that session instead of just this call. Callers
  # must check the return value and stop rather than fall through to the
  # WebAdministration cmdlets, which would otherwise overwrite the JSON
  # envelope already emitted here with a second, less specific error.
  $hint = 'IIS is not installed on this host. Install it with the windows_feature resource (Web-Server; add Web-Mgmt-Console / Web-Scripting-Tools for the WebAdministration module on Server Core).'
  $svc = Get-Service W3SVC,WAS -ErrorAction SilentlyContinue
  if (-not $svc -or @($svc).Count -lt 2) {
    Emit-Err 'iis_not_installed' $hint @{ reason = 'missing_service' }
    return $false
  }
  if (-not (Get-Module -ListAvailable WebAdministration)) {
    Emit-Err 'iis_not_installed' ($hint + ' The WebAdministration module was not found.') @{ reason = 'missing_module' }
    return $false
  }
  try {
    Import-Module WebAdministration -ErrorAction Stop
  } catch {
    Emit-Err 'iis_not_installed' ($hint + ' Import-Module WebAdministration failed: ' + [string]$_.Exception.Message) @{ reason = 'import_failed' }
    return $false
  }
  return $true
}
`

// runIISPowerShell is the package-level indirection used by the IIS clients.
// Tests may override it; production code must not. It always runs in a
// one-shot Windows PowerShell 5.1 process: the WebAdministration module (and
// its IIS: drive) is not discoverable from the persistent pwsh 7 session, so
// on any host with pwsh installed every IIS call would otherwise fail with
// iis_not_installed/missing_module despite IIS being present (same class of
// limitation as Invoke-DscResource, see RunPowerShell5WithInput).
var runIISPowerShell = func(ctx context.Context, c *Client, script, stdin string) (string, string, error) {
	return c.RunPowerShell5WithInput(ctx, script, stdin)
}

// ---------------------------------------------------------------------------
// IIS TimeSpan <-> Terraform minutes
// ---------------------------------------------------------------------------

// iisTimeSpanRe parses IIS TimeSpan strings: [d.]hh:mm:ss[.fffffff], the
// format .NET serialises TimeSpan values in (e.g. "00:20:00", "1.00:00:00").
var iisTimeSpanRe = regexp.MustCompile(`^(?:(\d+)\.)?(\d{1,2}):(\d{2}):(\d{2})(?:\.\d+)?$`)

// IISTimeSpanToMinutes parses an IIS TimeSpan string ([d.]hh:mm:ss) into
// whole Terraform minutes. Sub-minute remainders truncate toward zero:
// server-side reads normalise through this same rule, so a value IIS reports
// with seconds (e.g. a schedule-adjacent "00:19:59") maps deterministically.
func IISTimeSpanToMinutes(s string) (int64, error) {
	m := iisTimeSpanRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return 0, fmt.Errorf("invalid IIS TimeSpan %q: want [d.]hh:mm:ss", s)
	}
	days, _ := strconv.ParseInt(m[1], 10, 64)
	hours, _ := strconv.ParseInt(m[2], 10, 64)
	mins, _ := strconv.ParseInt(m[3], 10, 64)
	secs, _ := strconv.ParseInt(m[4], 10, 64)
	if hours > 23 {
		return 0, fmt.Errorf("invalid IIS TimeSpan %q: hours out of range", s)
	}
	return days*24*60 + hours*60 + mins + secs/60, nil
}

// IISMinutesToTimeSpan renders whole Terraform minutes as an IIS TimeSpan
// string the WebAdministration provider accepts ([d.]hh:mm:ss). Values of
// 24h or more carry the day component (e.g. 1500 minutes -> "1.01:00:00").
func IISMinutesToTimeSpan(minutes int64) string {
	if minutes < 0 {
		minutes = 0
	}
	d := minutes / (24 * 60)
	h := (minutes % (24 * 60)) / 60
	m := minutes % 60
	if d > 0 {
		return fmt.Sprintf("%d.%02d:%02d:00", d, h, m)
	}
	return fmt.Sprintf("%02d:%02d:00", h, m)
}

// ---------------------------------------------------------------------------
// Pool-name validation (defence in depth; the provider schema enforces this
// at plan time first)
// ---------------------------------------------------------------------------

// iisAppPoolForbiddenChars are the characters IIS rejects in pool names and
// the wildcard characters PowerShell -Name parameters would expand, plus
// '{' and '}' which the WebAdministration IIS: provider path and
// Remove-WebAppPool cannot parse (FormatException, F01) even though
// New-WebAppPool accepts them.
const iisAppPoolForbiddenChars = `/\[]:;,?*"<>|{}`

// isControlRune reports whether r is a C0 control or DEL: characters that
// can never appear in an IIS, DNS or NTP name and that would truncate (NUL)
// or corrupt (CR/LF in XML config) the value if they reached the host.
func isControlRune(r rune) bool {
	return r < 0x20 || r == 0x7f
}

// ValidateIISAppPoolName rejects names IIS cannot carry: anything outside
// 1-64 characters, the forbidden / \ [ ] : ; , ? * " < > | { } set (which also
// keeps wildcard expansion impossible, but a legal backtick is doubled at
// -Name selections (#555); '{' '}' are rejected because the
// WebAdministration IIS: provider path and Remove-WebAppPool throw
// FormatException on them, F01), leading/trailing spaces, and control
// characters (NUL/CR/LF would truncate or corrupt the applicationHost.config
// XML entry at apply time, so they fail fast here instead).
func ValidateIISAppPoolName(name string) error {
	if len(name) < 1 || len(name) > 64 {
		return fmt.Errorf("invalid IIS application pool name %q: must be 1-64 characters", name)
	}
	if strings.TrimSpace(name) != name {
		return fmt.Errorf("invalid IIS application pool name %q: must not have leading or trailing spaces", name)
	}
	if strings.ContainsAny(name, iisAppPoolForbiddenChars) {
		return fmt.Errorf("invalid IIS application pool name %q: must not contain any of / \\ [ ] : ; , ? * \" < > | { }", name)
	}
	if strings.IndexFunc(name, isControlRune) >= 0 {
		return fmt.Errorf("invalid IIS application pool name %q: must not contain control characters", name)
	}
	return nil
}

// psEscapeWildcard prefixes PowerShell wildcard characters with the
// backtick escape so a user value can be passed to a -Name parameter that
// accepts wildcards without expansion. App-pool names cannot contain
// * ? [ ] (ValidateIISAppPoolName), but a legal backtick must itself be
// doubled: unescaped, the wildcard matcher would consume it as the escape
// for the following character (e.g. the pool "a`b" would match "ab", #555).
var psWildcardEscaper = strings.NewReplacer(
	"`", "``",
	"[", "`[",
	"]", "`]",
	"*", "`*",
	"?", "`?",
)

// psEscapeWildcard escapes the PowerShell wildcard characters in s.
func psEscapeWildcard(s string) string { return psWildcardEscaper.Replace(s) }

// ---------------------------------------------------------------------------
// applicationHost.config concurrent-writer retry
// ---------------------------------------------------------------------------

// IISConfigChangedOnDisk reports whether a remote failure message is the
// known applicationHost.config concurrent-writer flake ("Cannot commit
// configuration changes because the file has changed on disk"). Both halves
// of the signature are required (case-insensitive): matching on the
// "file has changed on disk" tail alone would let a pool name containing
// that phrase (interpolated into the message) trigger a spurious retry.
// Only this specific error is retried; every other failure surfaces
// immediately.
func IISConfigChangedOnDisk(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "cannot commit configuration changes") &&
		strings.Contains(lower, "file has changed on disk")
}

// IISConcurrentWriteNullReference reports whether a remote failure message is
// the known applicationHost.config concurrent-writer NullReference flake
// ("Object reference not set to an instance of an object") raised
// transiently by the WebAdministration cmdlets when concurrent one-shot
// powershell.exe writers race on the file (F08). The match is
// case-insensitive; the IIS NullReference carries no second signature half,
// so callers must additionally require the unknown error kind (a pool
// literally named like the phrase surfaces as already_exists with the name
// interpolated, never as unknown) and must only consult this on write paths,
// so a genuine read-side null-ref still surfaces instead of being retried as
// config_locked.
func IISConcurrentWriteNullReference(msg string) bool {
	return strings.Contains(strings.ToLower(msg), "object reference not set to an instance of an object")
}

// iisWriteMaxAttempts bounds the retry loop for IIS writes.
const iisWriteMaxAttempts = 3

// iisGlobalWriteLocks serialises ALL IIS mutating calls process-wide (F16,
// #615): site create/update/delete (runSiteWrite), binding
// create/update/delete (runBindingWrite) and app-pool create/update/delete
// (runAppPoolWrite, #615) each hold the host's mutex for the whole operation,
// including Go-side retries. Concurrent WebAdministration writers race on
// the single applicationHost.config (plus the shared ServerManager object:
// NullReference on parallel creates of DISTINCT sites, already_exists
// TOCTOU when two creates pass the $found guard together, disposed
// ServerManager on parallel deletes), so per-site serialisation alone
// cannot fix cross-site races — only a global writer lock can.
//
// Keying: one mutex per normalised target host (lower-cased, trimmed;
// port excluded: same host + different sshd port still share the one
// applicationHost.config). In production the provider builds one shared
// *Client per process so the map collapses to a single entry (equivalent
// to a global unique mutex); host keying only avoids head-of-line blocking
// across hosts in multi-client processes (tests, multi-provider binaries)
// where the configs are independent. An empty host collapses to one bucket
// (safe over-serialisation, never under-serialisation).
//
// Lock ordering (deadlock rule, F16, #615): GLOBAL first, PER-SITE second,
// never the reverse. runBindingWrite remains the ONLY place that acquires
// both (delete path: global, then iisBindingLockSite). Site writes and
// app-pool writes (runAppPoolWrite) take only the global — no inversion is
// possible on either path. Coexists with the F08/F10 per-site mutex (same-site
// deletes still serialise per-site; script-side verify-after-delete and XML
// Save retries unchanged). No write path calls another write path while
// holding a lock (each Create/Update/Delete calls its runner once; runners
// call only the lock-free runSiteEnvelope/runBindingEnvelope/
// runAppPoolEnvelope/runAppPoolEnvelopeWithInput), so the order is a strict
// partial order with no cycle.
//
// Lock-wait budgeting (F01/F02, #615 acceptance): providers create the
// operation ctx (WithTimeout, 10m default) BEFORE the client call, so one
// budget used to pay for queue time AND execution — a queued writer whose
// holder parked ran its envelope on the seconds left after acquiring, and
// timed out mid-write. iisLockGlobalWrite therefore captures the remaining
// budget at runner entry, bounds only the wait by it, then hands the caller
// a fresh execution context carrying the same budget (see that func). The
// timeouts{} value becomes an execution budget with queue time extra;
// worst-case wall time is ~wait(budget)+exec(budget), i.e. ~2x the
// configured value. An explicit context.Canceled always aborts the wait
// promptly regardless of the captured budget, and — via an AfterFunc
// bridge on the execution context — also aborts EXECUTION promptly after
// acquisition (a bare WithoutCancel would strip it); the parent DEADLINE
// is deliberately not bridged, because the fresh per-acquisition budget
// supersedes it (execution is still bounded, by that fresh timer).
//
// Fairness (#615 amplification fix): waiting is FIFO per host — waiters
// are served in arrival order instead of racing on TryLock polls, which
// under parallel load could starve a writer indefinitely while later
// arrivals re-polled first. A cancelled/expired waiter leaves the queue
// promptly (same typed error as before) and never blocks its neighbours.
// Different hosts keep fully independent queues (parallelism unchanged).
var iisGlobalWriteLocks sync.Map // normalised host -> *iisFairMutex

// iisFairWaiter is one queued lock waiter. ch is closed exactly once when
// ownership is granted to this waiter; granted is set under the owning
// mutex's guard before the close, so an abandoning waiter can tell
// whether it already owns the lock (and must hand it on) or is still a
// passive queue entry (and must simply unlink itself).
type iisFairWaiter struct {
	ch      chan struct{}
	granted bool
}

// iisFairMutex is a strictly FIFO mutex: holders release to the
// longest-waiting queued waiter, never to a fresh arrival. It replaces
// the previous TryLock-poll loop on a plain sync.Mutex (unfair under
// contention: a lucky re-poll could repeatedly beat a waiter that had
// been queued for most of its budget). No goroutine or timer is spawned
// per acquisition: waiters block on their own channel plus the caller's
// contexts in iisLockGlobalWrite.
type iisFairMutex struct {
	mu     sync.Mutex
	locked bool
	queue  []*iisFairWaiter
}

// grantNextLocked hands ownership to the head waiter, or marks the mutex
// free when the queue is empty. Caller must hold m.mu and the mutex must
// currently be owned (locked == true, or being released by an abandoning
// grantee).
func (m *iisFairMutex) grantNextLocked() {
	if len(m.queue) == 0 {
		m.locked = false
		return
	}
	w := m.queue[0]
	m.queue[0] = nil
	if len(m.queue) == 1 {
		m.queue = nil
	} else {
		m.queue = m.queue[1:]
	}
	w.granted = true
	close(w.ch)
	// locked stays true: ownership transferred to w.
}

// unlock releases the mutex to the next FIFO waiter (or frees it).
func (m *iisFairMutex) unlock() {
	m.mu.Lock()
	m.grantNextLocked()
	m.mu.Unlock()
}

// iisGlobalWriteMutex returns the canonical global write mutex for host
// (case-insensitive: DNS names compare case-insensitively; IPs are
// unaffected by lower-casing).
func iisGlobalWriteMutex(host string) *iisFairMutex {
	key := strings.ToLower(strings.TrimSpace(host))
	m := &iisFairMutex{}
	actual, _ := iisGlobalWriteLocks.LoadOrStore(key, m)
	if mu, ok := actual.(*iisFairMutex); ok {
		return mu
	}
	return m
}

// iisLockGlobalWrite acquires the host's global IIS write mutex with
// bounded, ctx-aware FIFO waiting: waiters queue per host and are granted
// ownership strictly in arrival order; a cancelled/expired wait unlinks
// the waiter promptly and ownership passes to the next in line. The
// caller must call the returned unlock func (defer unlock()); unlock also
// cancels the returned execution context and stops its cancel bridge.
//
// Budgeting (F01/F02): the caller's remaining budget (time until the ctx
// deadline, present in production because providers build the timeout ctx
// before the client call) is captured HERE, at write-runner entry — the
// runners call this first. The wait runs on a WithoutCancel-derived context
// bounded by that captured budget. An explicit parent context.Canceled is
// distinguished from DeadlineExceeded and aborts the wait promptly even
// with budget to spare; parent deadline expiry coincides with wait-budget
// expiry and ends the wait as DeadlineExceeded. On acquisition the caller
// gets a FRESH execCtx = WithTimeout(WithoutCancel(ctx), capturedBudget),
// so queue time already spent waiting does not consume the execution
// budget (envelope + retries run on execCtx), bridged back to an explicit
// parent cancel by context.AfterFunc so a Terraform cancellation during
// execution still aborts promptly instead of being stripped by the bare
// WithoutCancel (the parent DEADLINE is not bridged: the fresh budget
// supersedes it, and the execCtx timer still bounds execution). Worst-case
// wall: wait(budget) + exec(budget) ≈ 2x the timeouts{} value. With no
// deadline on ctx (unit tests, Background) there is no budget to capture:
// the wait is unbounded except for explicit cancellation, and execCtx is
// ctx itself (cancellation preserved as before).
//
// On wait failure returns ctx.Err() (or the wait budget's
// DeadlineExceeded) so the caller can wrap it in its typed error kind —
// unchanged from the pre-FIFO polling implementation.
func iisLockGlobalWrite(ctx context.Context, host string) (func(), context.Context, error) {
	mu := iisGlobalWriteMutex(host)

	// Capture the remaining budget at runner entry. Providers create the
	// WithTimeout ctx before the client call, so this is the operation
	// budget minus any pre-runner time (e.g. the binding ManagementPath
	// probe, which runs before runBindingWrite by design).
	budget, hasBudget := time.Duration(0), false
	if deadline, ok := ctx.Deadline(); ok {
		budget, hasBudget = time.Until(deadline), true
	}

	// Fast path: free mutex with nobody queued (invariant: an unowned
	// mutex never has a queue, because unlock grants the head waiter
	// synchronously). The queue check is belt-and-braces fairness.
	mu.mu.Lock()
	if !mu.locked && len(mu.queue) == 0 {
		mu.locked = true
		mu.mu.Unlock()
		execCtx, unlock := iisGlobalWriteAcquired(ctx, mu, budget, hasBudget)
		return unlock, execCtx, nil
	}
	waiter := &iisFairWaiter{ch: make(chan struct{})}
	mu.queue = append(mu.queue, waiter)
	mu.mu.Unlock()

	// Wait context: WithoutCancel strips the parent deadline/cancel, then
	// the captured budget bounds the queue wait alone. Without a budget
	// the wait context never fires and only explicit parent cancellation
	// (selected on ctx below) ends the wait.
	waitBase := context.WithoutCancel(ctx)
	var waitCtx context.Context
	var waitCancel context.CancelFunc
	if hasBudget {
		waitCtx, waitCancel = context.WithTimeout(waitBase, budget)
	} else {
		waitCtx, waitCancel = context.WithCancel(waitBase)
	}
	defer waitCancel()

	// abandon unlinks a failed waiter from the queue. If the grant raced
	// with the failure (the previous holder already transferred ownership
	// to this waiter), the waiter owns the lock and must hand it straight
	// to the next in line — ownership is never dropped on the floor.
	abandon := func() {
		mu.mu.Lock()
		if waiter.granted {
			mu.grantNextLocked()
		} else {
			for i, w := range mu.queue {
				if w == waiter {
					mu.queue = append(mu.queue[:i], mu.queue[i+1:]...)
					break
				}
			}
		}
		mu.mu.Unlock()
	}

	select {
	case <-waiter.ch:
		// Granted in FIFO order (ownership already transferred under mu).
	case <-ctx.Done():
		abandon()
		if errors.Is(ctx.Err(), context.Canceled) {
			// Explicit cancellation aborts promptly, budget or not.
			return nil, nil, context.Canceled
		}
		return nil, nil, ctx.Err()
	case <-waitCtx.Done():
		abandon()
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, waitCtx.Err()
	}

	execCtx, unlock := iisGlobalWriteAcquired(ctx, mu, budget, hasBudget)
	return unlock, execCtx, nil
}

// iisGlobalWriteAcquired builds the (execCtx, unlock) pair handed to a
// lock holder; both acquisition sites (fast path and FIFO grant) build it
// here so the cancellation bridge and its teardown exist in exactly one
// place:
//
//   - With a captured budget: execCtx is a fresh
//     WithTimeout(WithoutCancel(parent), budget) — queue time is excluded
//     — with an AfterFunc bridge that cancels it ONLY on an explicit
//     parent context.Canceled (parent deadline expiry is the old,
//     superseded budget and must not cut the fresh one; the execCtx timer
//     itself still bounds execution). unlock stops the bridge (no
//     goroutine retained past the critical section), cancels execCtx, and
//     releases the mutex to the next FIFO waiter. The bridge is what the
//     previous bare-WithoutCancel execCtx lacked: an explicit Terraform
//     cancellation during EXECUTION (after the wait) now aborts promptly
//     instead of running to the fresh budget's end.
//   - Without a budget: execCtx is the parent ctx itself (cancellation
//     and values preserved verbatim, as before this budgeting existed);
//     unlock only releases the mutex.
//
// unlock is idempotent (sync.Once): a double release on a FIFO mutex
// would silently grant ownership twice, where the old sync.Mutex panicked
// loudly — the guard keeps the failure mode safe without changing the
// defer-unlock() contract.
func iisGlobalWriteAcquired(ctx context.Context, mu *iisFairMutex, budget time.Duration, hasBudget bool) (context.Context, func()) {
	execCtx := ctx
	execCancel := context.CancelFunc(func() {})
	stopBridge := func() bool { return true }
	if hasBudget {
		execCtx, execCancel = context.WithTimeout(context.WithoutCancel(ctx), budget)
		stopBridge = context.AfterFunc(ctx, func() {
			if errors.Is(ctx.Err(), context.Canceled) {
				execCancel()
			}
		})
	}
	var once sync.Once
	unlock := func() {
		once.Do(func() {
			stopBridge()
			execCancel()
			mu.unlock()
		})
	}
	return execCtx, unlock
}

// iisRetryBackoff is the pause before retry attempt n (1-based). A variable
// so unit tests can stub it to zero; production backoff stays short.
var iisRetryBackoff = func(attempt int) time.Duration {
	return time.Duration(attempt) * 200 * time.Millisecond
}
