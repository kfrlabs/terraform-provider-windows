package winclient

// F14 heartbeat-file phase markers (2026-12-12, campagne acc-cycles
// 2612120534, CYCLE=6, RUN_ID=2612120534): fail-loud diagnosis for the
// silent mid-script IIS hangs.
//
// Context: the TTFB diagnostic (run 2612120534, first live emissions:
// TTFB ~600-750 ms + 11 bytes `#< CLIXML` then silence until the op
// deadline) localised the hang to POST-STARTUP, mid-script, on the
// cmdlet/IIS side — but not to WHICH step. The transport reports nothing
// while a script hangs, so a FILE bypasses the transport: the IIS wrapper
// scripts append `phase=<name> ts=<utc>` lines to a per-operation file in
// $env:TEMP and delete it on success. After an envelope timeout the Go
// side issues ONE separate read-only probe of that file (never a retry of
// the mutation) and attaches `last_phase` (+ `phase_ts`) to the error
// context. The next F14 occurrence therefore names its last live phase
// instead of staying silent.
//
// Lifecycle: header (prelude) -> get/mutate/save/verify (one-liner
// markers at the real script steps; site writes have no direct
// applicationHost.config Save step, so they emit header/get/mutate/
// verify/envelope) -> envelope+delete (trailer, best-effort). Reads only
// emit header/envelope (no intermediate markers; out of the F14 write
// scope). A hung operation never reaches the trailer, so its file keeps
// the last phase reached; completed operations (success AND remote-error
// fall-through paths) run the trailer and leave no residue. Early-return
// guard paths (already_exists/already_absent/not_found/site_not_found/
// Ensure-IIS refusal) return BEFORE the trailer, so each such op leaves
// its ~100-byte `.phase` file behind even on green runs. No in-repo TEMP
// sweep exists: cleanup is manual (`$env:TEMP\tfacc-*.phase`, campaign
// runbook).
//
// last_phase reading guide (TTFB x phase, F14 cycle 6):
//   absent = script never started (or pre-execution stall: TTFB ~= op
//            deadline, zero remote bytes).
//   header = process started, then stalled before the first step marker;
//            reads emit header/envelope ONLY, so a hung read (site or
//            binding) surfaces as header.
//   get    = scan/target-resolution in progress on a WRITE path (binding
//            create/update scan fragment, delete target resolution, site
//            existence check); reads emit no get marker, so a hung read
//            never reports get.
// A hung write therefore reports the last phase its own path actually
// reached — never a phase from another path.
//
// Locking: the probe runs INSIDE the caller's critical section —
// runBindingWrite/runSiteWrite hold the global IIS write mutex while the
// envelope runner issues the probe after a timeout (moving the probe out
// would require restructuring the retry loops, so the bound below is the
// mitigation, not the move). Worst case per op: deadline + <=30 s with
// the global lock retained; reads (F15 retry) up to ~2x(deadline+30 s).
//
// Retry rule: NO retry-after-timeout, ever. The probe is a separate
// read-only file read (Test-Path + Get-Content only); it never re-issues
// the mutation, never changes the error stage/message/cause — it only
// adds context keys. On probe failure or probe timeout the error keeps
// `last_phase=unreadable` and is otherwise byte-identical.
//
// Honest limits (do NOT over-claim):
//   - The post-timeout probe itself runs on the same transport and can
//     hang the same way; it is bounded by iisHeartbeatProbeTimeout
//     (~30 s) and best-effort. A slow error return (deadline + <=30 s)
//     after a timeout is the probe bound, not a second hang.
//   - This change does NOT decide the eager/lazy CLIXML question (header
//     emitted up-front on redirected stderr vs start of an error
//     serialisation). It only names the last script phase reached.
//
// Security: the site name comes from user input, so the file name is
// built from strictly sanitised tokens ([A-Za-z0-9_-] only, everything
// else `_`, truncated) — no `..`, no separator, no subexpression can
// survive. The file name is still interpolated through psQuote
// (defence in depth). Marker writes are best-effort
// (`try { ... } catch {}`), file-only, never stdout: the JSON envelope
// bytes are untouched. A Go-side guid suffix (not $PID) keeps the name
// unique across parallel one-shot powershell.exe processes AND
// predictable Go-side so the post-timeout probe can address the same
// file; RUN_ID comes from TFACC_RUN_ID (else "norun") so concurrent
// campaigns never share a name. The suffix itself is NOT a GUID (see
// iisHeartbeatNewSuffix): intra-process uniqueness via the atomic
// counter, inter-process separation via the RUN_ID+op+site prefix
// (one Terraform process per campaign) plus time bits — a negligible
// collision risk at campaign scale, honest and sufficient for per-op
// phase files.

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// iisHeartbeatProbeTimeout bounds the post-timeout phase-file probe
// (F14 heartbeat, 2026-12-12). The probe runs on the same transport that
// just timed out, so it can hang the same way: this bound plus its
// best-effort semantics keeps a timeout error fail-loud instead of
// trading one unbounded wait for another. A variable so unit tests can
// shrink it; production stays at ~30 s per the diagnosis plan.
var iisHeartbeatProbeTimeout = 30 * time.Second

// iisHeartbeatSeq feeds the per-call uniqueness suffix (atomic: parallel
// creates/updates/deletes race here by design under the global write
// mutex, and reads never take it).
var iisHeartbeatSeq uint64

// sanitizeIISHeartbeatToken maps s to [A-Za-z0-9_-] (everything else
// becomes `_`), truncated to maxLen, never empty. Dots, slashes,
// backslashes, backticks, `$()` and `..` cannot survive: hostile site
// names such as `..\..\foo` collapse to a flat inert token, so the
// heartbeat path can never escape $env:TEMP.
func sanitizeIISHeartbeatToken(s string, maxLen int) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
		if b.Len() >= maxLen {
			break
		}
	}
	if b.Len() == 0 {
		return "x"
	}
	return b.String()
}

// iisHeartbeatRunID returns the campaign run id for the heartbeat file
// name (TFACC_RUN_ID, sanitised and truncated; "norun" when unset so
// local runs still get a unique predictable name).
func iisHeartbeatRunID() string {
	for _, k := range []string{"TFACC_RUN_ID", "RUN_ID"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return sanitizeIISHeartbeatToken(v, 16)
		}
	}
	return "norun"
}

// iisHeartbeatNewSuffix returns a short per-call unique suffix (low
// 24 bits of the unix nanos plus a 16-bit atomic sequence, hex). This is
// NOT a GUID and claims no cryptographic uniqueness: intra-process
// uniqueness comes from the atomic counter; across processes it leans on
// the nanos plus the RUN_ID+op+site file-name prefix (one Terraform
// process per campaign), so collisions stay negligible at campaign
// scale. Sufficient for per-op $env:TEMP phase files addressed Go-side
// by exact name; reach for crypto/rand only if multi-process same-nanos
// callers ever share a prefix.
func iisHeartbeatNewSuffix() string {
	n := atomic.AddUint64(&iisHeartbeatSeq, 1)
	return fmt.Sprintf("%x-%x", uint64(time.Now().UnixNano())&0xffffff, n&0xffff)
}

// iisHeartbeatFileName builds the unique phase-file name for one
// operation: tfacc-<runid>-<op>-<sanitised-site>-<suffix>.phase. Every
// token is sanitised; op is a fixed verb (create/update/delete/read) and
// is sanitised defensively anyway.
func iisHeartbeatFileName(op, site string) string {
	return fmt.Sprintf("tfacc-%s-%s-%s-%s.phase",
		iisHeartbeatRunID(),
		sanitizeIISHeartbeatToken(op, 8),
		sanitizeIISHeartbeatToken(site, 32),
		iisHeartbeatNewSuffix())
}

// iisHeartbeatPrelude renders the PowerShell prelude shared by the IIS
// envelope runners (runBindingEnvelope/runSiteEnvelope/runAppPoolEnvelope
// incl. its stdin variant, #615): it pins
// $HeartbeatFile, defines the best-effort Write-Heartbeat helper and
// records the `header` phase (proof the script process started). It
// returns the prelude and the file name the Go probe must read after a
// timeout. No backtick appears in this body (Go raw-string literal);
// all writes are file-only, never stdout.
//
// NOTE: this prelude must stay a plain string fragment, never a
// `function Emit-OK`/`function Emit-Err` definition: the envelope guard
// test (TestPSEnvelopePrelude_NoNewDefinitions) forbids new envelope
// definitions outside psEnvelopePrelude.
func iisHeartbeatPrelude(op, site string) (string, string) {
	fileName := iisHeartbeatFileName(op, site)
	ps := `
$HeartbeatFile = Join-Path $env:TEMP ` + psQuote(fileName) + `
function Write-Heartbeat([string]$Phase) {
  try {
    $hbLine = ('phase=' + $Phase + ' ts=' + (Get-Date -Format o))
    Add-Content -Path $HeartbeatFile -Value $hbLine -ErrorAction Stop
  } catch {}
}
try { Write-Heartbeat 'header' } catch {}
`
	return ps, fileName
}

// iisHeartbeatTrailer renders the PowerShell trailer appended after the
// operation script by the IIS envelope runners: record the `envelope`
// phase, then delete the phase file best-effort (zero residue when the
// script runs to completion). Hung operations never reach the trailer,
// so their file keeps the last phase reached for the post-timeout probe.
func iisHeartbeatTrailer() string {
	return `
try { Write-Heartbeat 'envelope' } catch {}
try { Remove-Item -Path $HeartbeatFile -Force -ErrorAction Stop } catch {}
`
}

// parseIISHeartbeatLastPhase parses probe stdout into (phase, ts).
// The probe prints the last `phase=<name> ts=<ts>` line, `HEARTBEAT:
// ABSENT` when the file is gone, or `HEARTBEAT:UNREADABLE` when it
// cannot be read. Anything else (probe noise, envelope-shaped output
// from a confused stub) maps to unreadable — never to a forged phase.
func parseIISHeartbeatLastPhase(output string) (phase, ts string) {
	lines := strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		t := strings.TrimSpace(lines[i])
		if strings.HasPrefix(t, "phase=") {
			rest := strings.TrimPrefix(t, "phase=")
			if idx := strings.Index(rest, " ts="); idx >= 0 {
				return strings.TrimSpace(rest[:idx]), strings.TrimSpace(rest[idx+4:])
			}
			if fields := strings.Fields(rest); len(fields) > 0 {
				return fields[0], ""
			}
			return "unreadable", ""
		}
		if t == "HEARTBEAT:ABSENT" {
			return "absent", ""
		}
		if t == "HEARTBEAT:UNREADABLE" {
			return "unreadable", ""
		}
	}
	if strings.Contains(output, "HEARTBEAT:ABSENT") {
		return "absent", ""
	}
	return "unreadable", ""
}

// iisHeartbeatProbeScript renders the read-only probe script for one
// phase file: Test-Path to detect a never-started script, else the last
// `phase=` line via Get-Content. File reads ONLY — never a retry of the
// timed-out mutation, never a write, never an exit.
func iisHeartbeatProbeScript(fileName string) string {
	return fmt.Sprintf(`
$hbProbePath = Join-Path $env:TEMP %s
if (-not (Test-Path -LiteralPath $hbProbePath)) {
  Write-Output 'HEARTBEAT:ABSENT'
} else {
  try {
    $hbLines = @(Get-Content -Path $hbProbePath -ErrorAction Stop | Where-Object { $_ -match '^phase=' })
    if ($hbLines.Count -eq 0) { Write-Output 'HEARTBEAT:UNREADABLE' }
    else { Write-Output ([string]$hbLines[-1]) }
  } catch {
    Write-Output 'HEARTBEAT:UNREADABLE'
  }
}
`, psQuote(fileName))
}

// iisHeartbeatProbeRun issues the post-timeout phase-file probe: one
// separate read-only call (Test-Path + Get-Content only — never a retry
// of the timed-out mutation) bounded by iisHeartbeatProbeTimeout on a
// detached context (the parent just timed out, so deriving from it
// would expire immediately). Any transport error, probe timeout or
// unparsable output yields ("unreadable", ""). A variable so unit tests
// can stub the transport without touching runIISPowerShell call counts.
//
// Honest limit: the probe runs on the same transport that just timed
// out and can hang the same way; the timeout bound plus best-effort
// semantics is the whole mitigation.
var iisHeartbeatProbeRun = func(ctx context.Context, c *Client, fileName string) (phase, ts string) {
	probeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), iisHeartbeatProbeTimeout)
	defer cancel()
	script := iisHeartbeatProbeScript(fileName)
	stdout, _, err := runIISPowerShell(probeCtx, c, script, "")
	if err != nil {
		return "unreadable", ""
	}
	return parseIISHeartbeatLastPhase(stdout)
}

// iisHeartbeatProbeAndAttach runs the post-timeout probe and attaches
// `last_phase` (+ `phase_ts` when present) to contextMap. It is called
// for EnvelopeStageTimeout ONLY: every other stage keeps its context
// untouched. The original error (stage/message/cause) is never modified;
// a nil client or nil map degrades to unreadable instead of panicking.
func iisHeartbeatProbeAndAttach(ctx context.Context, c *Client, fileName string, contextMap map[string]string) {
	if contextMap == nil {
		return
	}
	if c == nil {
		contextMap["last_phase"] = "unreadable"
		return
	}
	phase, ts := iisHeartbeatProbeRun(ctx, c, fileName)
	if phase == "" {
		phase = "unreadable"
	}
	contextMap["last_phase"] = phase
	if ts != "" {
		contextMap["phase_ts"] = ts
	}
}
