# ADR-0016 — Sentinel-gated bounded retry for the one-shot transport

- Status: Accepted (implementation in `internal/winclient/client.go`;
  lab ladder validation pending — see Validation below)
- Date: 2027-01-02
- Issue: #615 (residual transport stall F13/F14)
- Updates: ADR-0010 (one-shot `powershell.exe` fallback transport)
- Supersedes: deep-dive §5.5 (pre-header retry ban) — narrowly, only
  under the precondition below. Blind/unconditional retry remains banned.

## Context

The one-shot fallback transport (ADR-0010, 2026-10-03 amendment) delivers
the framed script on stdin to a fresh `powershell.exe` per call. Split-line
framing cured the >64KB single-`ReadLine` entry stall at gate payload
sizes, but a residual stall persists: the child parks in
`[Console]::In.ReadToEnd()` (after-readline/after-decode markers,
`cpuDelta=0`, never reaching `ScriptBlock::Create`) although the client
writer completes every byte and the channel EOF in stalled and healthy
calls alike.

Packet-level tracing (run 2701020031, 85 calls, 8 stalls, forked
`x/crypto/ssh` with per-packet logging) exonerated every client-side
property:

- OUT `SSH_MSG_CHANNEL_EOF` was emitted at writerDone+0..1ms in 8/8
  stalls, identical to OK calls; OUT data was complete in 8/8.
- Total IN `WINDOW_ADJUST` sum was identical (2207744 =
  2097152+8192+102400) in 85/85 OK and STALL calls; the writer was
  never window-blocked.
- Zero inbound packets of any type arrived after the `adj=102400`
  packet in 8/8 stalls, whereas OK calls receive the EOF-sentinel
  extended-data packet 36–81ms later. EOF→sentinel latency on OK calls:
  max 802ms (n=77).

Conclusion: the park sits downstream of the SSH channel, in
Win32-OpenSSH session stdin forwarding / pipe-EOF propagation to the
child on LAB 203 (Server 2025 build 26100, PS 5.1.26100.33438). No
client-side pacing, framing, EOF-handling or window change can prevent
it — verified again by the same trace (each candidate was refuted in
earlier attempts). Stall anatomy observed in 100% of cases across all
runs: pre-`ScriptBlock::Create`, `cpuDelta=0`, no sentinel, no stdout,
zero target mutation (app pools/sites census always clean). Rates:
gate-shape payloads (≤101KB framed, empty remainder) 0 stalls in
pooled samples (95% upper bound ≈1.9%); 131KB empty-remainder ≈0.5%;
≥16KB stdin remainder 15–25% conc4 / ≈5% serial (no current IIS op has
such a remainder; DSC stdin is the unbounded-remainder surface).

The bootstraps already emit a delivery-confirmation sentinel on stderr
after `ReadToEnd` returns and before `ScriptBlock::Create` (flushed,
both variants). Completed-call surfacing was 386/386 (309 diagnostic-run
OK + 77 pktprobe OK, 0 misses). However, the attempt-1 **post-hoc**
capped-buffer scan is unsafe as a safety gate (F14): the grace-expiry
abort path deliberately never reads buffers, the 16MiB tail can evict
an early sentinel, and the sentinel write itself is try/catch-guarded.

## Decision

Inside `runOneShot` only (persistent REPL untouched), per attempt:

1. **Streaming latches** (`oneShotStreamLatches`): stderr is scanned as
   bytes arrive; `sentinelSeen` latches when the sentinel byte sequence
   passes, with a `len(sentinel)-1` carry tail so a token split across
   chunk boundaries still matches. `stdoutSeen` latches on any stdout
   byte. Bounded memory (two bools + tail); the 16MiB capped buffers
   remain for diagnostics only. Both latches are readable on every abort
   path, grace expiry included. The post-hoc scan survives only as
   attribution text on buffer-stable paths; the latch wins on conflict.
2. **Post-writer delivery watchdog**: when the stdin writer reports
   success (all bytes accepted + pipe `CloseWrite`/EOF sent), a 15s
   timer (`oneShotDeliveryTimeout`; >18× the max observed
   EOF→sentinel latency) waits for the sentinel. At expiry, a latched
   sentinel or any stdout byte disarms it permanently for the attempt —
   post-sentinel execution stays governed by ctx and the existing 60s
   IIS idle watchdog. Precedence: whichever of delivery/idle fires
   first aborts; both evaluate the same precondition. In production
   (idle 60s) delivery fires first for the pre-sentinel park; the idle
   watchdog remains the only guard once the sentinel has latched.
3. **Bounded retry**: `oneShotMaxAttempts = 3` total attempts, fresh
   dial/session/correlation id per attempt, the caller's semaphore slot
   held across the loop (acquired once by `run()` /
   `RunPowerShell5WithInput` — re-acquiring would self-deadlock at
   `MaxSessions=1`). The final error after exhaustion is the last
   attempt's abort/delivery error (its correlation id, latch-derived
   eof token, attempt count); `errors.Is` chains are unchanged.

**Precondition (exact).** Retry an attempt IFF all of: `attempt <
maxAttempts`; `ctx.Err() == nil` (rechecked in the loop); the attempt
failed by delivery-watchdog expiry **or** idle-watchdog abort; the
writer completed without error; `sentinelSeen == false` **rechecked
after session teardown drain** (or grace expiry); `stdoutSeen ==
false`. Markers are not part of the production precondition
(`WINDOWS_BOOTSTRAP_MARKERS` is lab diagnostics only).

**Safety argument.** In both bootstraps the sentinel is written after
`ReadToEnd` returns and before `ScriptBlock::Create`. Latch-absent plus
no stdout at abort therefore proves `Create` was not reached — no user
script mutation ran — so re-issuing cannot double-apply. This is the
narrow grounds on which deep-dive §5.5 (which banned pre-header retry
at ~40% stall rates with no non-execution proof) is superseded:
unconditional retry stays banned; retry exists only under this proof.

**DSC coverage.** By construction: DSC routes stdin through
`RunPowerShell5WithInput` → `runOneShot` (per-host serialised), so the
sentinel/watchdog/retry applies unchanged; the kb32-serial lab cells
are the proxy evidence. No DSC-specific code.

## Consequences and residual risks

- The retry works **around** the Win32-OpenSSH forwarding park; it does
  not cure sshd. The per-attempt stall rate is expected unchanged —
  stalls become transparent (fresh connection succeeds), so the metric
  that matters is the **final-error rate**: at gate-shape rates
  (≤1.9% upper bound per attempt) residual ≈0.001% worst-case bounded;
  kb32 conc4 (p≈0.15–0.20) residual ≤p³ ≈0.3–0.8% independent,
  ≈0.02% estimated once first-wave contention drains.
- Added wall per stalled attempt ≈20s (15s delivery timeout
  (`oneShotDeliveryTimeout`) + 5s abort grace (`oneShotCancelGrace`);
  `session.Close` only sends channel-close and a parked server sends
  no close, so stall teardown normally burns the full grace), plus
  dial time; 3 stalled attempts ≈60s plus 3 dials, all inside the
  caller's ctx and — for IIS writes — inside the bridged `timeouts{}`
  budget while the lock and semaphore slot are held. A stalling
  write's lock hold drops from ~60s (idle-watchdog fail) to ≈20s for
  the stalled attempt plus dial and the successful retry's execution
  time (delivery fail + successful retry).
- **Husk accounting:** `session.Close` does not kill the remote process,
  so each stalled attempt may leak one parked pre-Create
  `powershell.exe` husk on the target (pre-existing F06 orphan hygiene);
  a successful retry exits cleanly and leaks none: 1 leaked husk on an
  operation that succeeds after one stall, 2 after two stalls, 3 on
  exhaustion. They are provably non-mutating (pre-Create).
- **Residual false-negative modes.** (1) The sentinel `WriteLine`+`Flush`
  is try/catch-guarded: a write failure swallowed while the channel
  stays alive would leave the latch unset although `Create` was reached
  — needs a stderr-channel failure that spares later stdout; unobserved
  in 386/386 completed calls and bounded by the ≥15s decision delay vs
  ≤802ms observed emission-to-receipt. (2) Latch scan miss — closed by
  the cross-chunk carry tail (unit-tested byte-at-a-time). (3) Tail
  eviction and (4) grace-expiry unread buffers — post-hoc-scan defects
  the streaming latch is immune to by construction. Every *detectable*
  doubt fails safe: sentinel/stdout latched, any writer error, dead
  ctx, or a failure cause outside the two watchdog kinds each block
  the retry and preserve unknown-outcome no-replay semantics.

## Alternatives considered

- **EOF-handling fix without retry:** refuted — packet trace shows no
  client EOF defect exists (EOF at writerDone+0..1ms, 8/8).
- **Chunk-ack beyond the sentinel:** rejected — the ack that matters is
  `ReadToEnd` completion, which is exactly the sentinel; per-chunk acks
  all succeed before the park locus.
- **Binding-update payload shrink:** deprioritised — 77KB class was
  0/40 in the diagnostic run, it is not a gate op, and the retry
  precondition also covers the 206KB entry-recurrence class; revisit
  only on a post-retry final error there.
- **OpenSSH CLI transport / alternative SSH library:** deprioritised —
  same sshd locus (CLI single-line stalled 3/8 in F12), plus
  auth/host-key/binary parity costs.
- **Pacing/framing changes:** refuted again by the packet trace; the
  8KB/2ms pacing and ≤6144-char split-line framing stay unchanged.

## Validation

Lab ladder on the new HEAD (harness rebuilt via provider path,
`BURST_CTX_S=60` so retries have budget), **pending at adoption**:
required 0 *final* errors — trivial serial+conc4 20ea; 37KB
serial+conc4 markers-OFF 20ea + ON 20ea (gate shape); 48KB empty
serial ON 20 + conc4 ON ≥40 + conc4 OFF ≥20; 77KB serial+conc4 20ea
(206KB class); kb32-remainder cells 48KB+32KB conc4 ON+OFF 20ea +
serial 20, 37KB+32KB conc4 ON 20 (attempt-stall counts reported from
husk census, not STOP-triggering — final errors are). Phase-1 STOP
iff (1) any final (retry-exhausted) error in any cell, or (2) any
stall husk marker reaches `before-create`/`after-create` (a
precondition breach — safety stop regardless of final outcome).
The unchanged C3 gate (10 create/empty-plan/destroy cycles, zero
`config_locked`/`already_exists`/aborted/timeout, zero ghost delta,
`.phase=0`) follows. Unit tier: latch split/eviction/grace unit tests
plus sshtest shapes (hang-first→retry-ok, hang-all→exhaustion,
hang-after-sentinel→no retry, stdout-seen→no retry, ctx-cancel and
writer-error→no retry).
