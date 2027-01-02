# ADR-0016 — Sentinel-gated bounded retry for the one-shot transport

- Status: Accepted (implementation in `internal/winclient/client.go`;
  attempt-2 lab ladder STOPped on correlated retry exhaustion (F15);
  attempt-3 parameters below validated on the lab in rerun
  2701020228 at tested commit `57dae97` — see Validation below)
- Date: 2027-01-02
- Amended: 2027-01-02 (F15, attempt 3): `oneShotMaxAttempts` 3 → 5 and
  full-jitter exponential backoff between attempts. The original
  drained-contention residual estimate (first version of
  Consequences) is **superseded and refuted** — see Context and
  Consequences. Everything else (precondition, latches, 15s delivery
  watchdog, 5s grace, pacing/framing, slot-held semantics) is
  unchanged and was lab-verified at gate shapes in run 2701020131.
- Issue: #615 (residual transport stall F13/F14, exhaustion F15)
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

**Attempt-2 lab evidence — correlated lockstep exhaustion (F15, run
2701020131, HEAD `b1260dc`, triage of the attempt-2 rerun).** The
attempt-2 retry (maxAttempts=3, immediate re-dial) was final-clean at
every gate shape (37KB empty-remainder OFF 40/40; 48KB empty 80/80,
one internal stall recovered; sentinel latched on 178/178 completed
non-final ladder calls, 215/215 pooled with probes) but STOPped in
the kb32-remainder conc4 cell with 2 final errors at attempt 3/3,
replicated independently by a triage probe (3 finals). The mechanism
is measured, not inferred: (a) stall probability rises sharply with
*concurrent delivery overlap* — first simultaneous waves stalled
6/8 pooled (retry era; 6/12=50% vs 5/48=10% later dials pre-retry,
hypergeometric p=0.005) while later singly-dispatched deliveries
stalled 1/32 and fully serial deliveries 2/80 pooled; (b) a stalled
attempt costs a near-deterministic ~20.4s (15s watchdog + 5s grace +
~0.4s dial/writer), so same-wave calls re-dialled attempt 2 within
1.5–43ms of each other and attempt 3 ~20.4s later — the retry waves
**recreated** the simultaneous-delivery condition that stalled them
(spreads ≤4.7ms intra-wave), giving conditional stall 6/7=86% on
attempt 2 and 5/6=83% on attempt 3 pooled (independence at p=0.175
predicts 0.54% finals; observed 5/40=12.5%, P(≥5)≈2.5e-06). The sole
singleton retry in the ladder (attempt 2 delivered alone while other
slots sat in watchdog wait) succeeded. This refutes the original
assumption below that "retries execute after first-wave contention
drains": slots are held across attempts by design, and identical
watchdog+grace timers synchronise the parked calls. Fresh dial per
attempt already happens and did not decorrelate anything (pktprobe
fresh-dial replicas stalled identically) — **temporal**
decorrelation is the missing lever. Husk accumulation (one leaked
pre-Create process per stalled attempt) is a secondary confounder:
the highest stall rate is the first wave at zero husks, and the
singleton retry succeeded with 4 husks present; a husk-present
singleton rate is carried as the ps=0.25 stress bound below. No
precondition breach occurred in any of the 18 pooled stalled
attempts (all pre-sentinel, `cpuDelta=0`, zero target mutation).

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
3. **Bounded retry**: `oneShotMaxAttempts = 5` total attempts
   (initial + 4 retries; raised from 3 by F15 attempt 3), fresh
   dial/session/correlation id per attempt, the caller's semaphore slot
   held across the loop (acquired once by `run()` /
   `RunPowerShell5WithInput` — re-acquiring would self-deadlock at
   `MaxSessions=1`). The final error after exhaustion is the last
   attempt's abort/delivery error (its correlation id, latch-derived
   eof token, attempt count); `errors.Is` chains are unchanged. A ctx
   cancelled while the loop sleeps between attempts returns the
   previous attempt's outcome with its error chain intact.
4. **Full-jitter exponential backoff between attempts (F15)**: before
   attempt k≥2, sleep Uniform[0, min(20s, 5s·2^(k−2))) — attempt 2
   [0,5s), attempt 3 [0,10s), attempts 4 and 5 [0,20s) — drawn from
   `crypto/rand` behind the `oneShotRetryBackoff` var seam (tests pin
   it deterministically; production bounds are pinned in
   `TestOneShotRetryBackoffBounds`). The wait is a timer selecting on
   `ctx.Done`; cancellation returns the previous attempt's error and
   starts **no new dial**. The semaphore slot — and, for IIS writes,
   the global write lock — remain **held across the delay** (same
   design as the attempts themselves; the delay is inside the
   caller's ctx/lock budget). Purpose: destroy the lockstep
   simultaneity measured in run 2701020131 so retries execute as
   singleton deliveries, where the conditional stall rate is 3–10%,
   not the 83–86% of synchronised waves. Depth alone (5 attempts,
   no jitter) was rejected: at ~0.85 conditional stall per
   synchronised wave the ladder still fails with near-certainty.

**Precondition (exact).** Retry an attempt IFF all of: `attempt <
maxAttempts`; `ctx.Err() == nil` (rechecked in the loop); the attempt
failed by delivery-watchdog expiry **or** idle-watchdog abort; the
writer completed without error; `sentinelSeen == false` **rechecked
after session teardown drain** (or grace expiry); `stdoutSeen ==
false`. Markers are not part of the production precondition
(`WINDOWS_BOOTSTRAP_MARKERS` is lab diagnostics only). If ctx dies
during the backoff following a retryable attempt, the previous
attempt's outcome is returned unchanged and no further dial is made
(Decision 4).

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
  that matters is the **final-error rate**. **Superseding the original
  estimate:** "≈0.02% once first-wave contention drains" is refuted by
  run 2701020131 — immediate retries re-synchronise in lockstep waves
  (conditional stall 83–86%, finals 5/40=12.5% at kb32 conc4; see
  Context). The attempt-3 model assumes full jitter drops retries to
  the **singleton conditional regime** ps: serial pooled 0.033,
  later-wave conc4 0.03–0.10 (conservative range ps=0.033–0.10, with
  ps=0.25 as a husk-confounded stress bound). Final rate per call at
  attempt 5 is then p1·ps⁴: at gate-shape rates (≤1.9% upper bound per
  attempt) residual is negligible even correlated; for the mixed
  80-call kb32 ladder shape (4 first-wave calls at p1=0.5 + 16 later
  at 0.10 per conc4 cell, 20 serial at 0.025) P(≥1 final) ≈0.01% at
  ps=0.05, ≈0.11% at ps=0.10, and 4.3% even at ps=0.25 stress.
  Attempt 4 + jitter (0.14–1.1%, 16% stress) is the named fallback if
  the wall/husk cost of depth 5 is judged unacceptable; attempt 3 +
  jitter (2.8–10.7%) and attempt 5 without jitter (lockstep
  conditional ~0.85 persists) are rejected. These were projections
  under the stated ps assumptions before the attempt-3 rerun; run
  2701020228 (tested commit `57dae97`) superseded that prospective
  state with 0 finals in 320 ladder calls (see Validation), but the
  projections remain a model, not a proof of a zero residual final
  rate: 0/80 kb32 finals bounds the per-call rate at <3.7% (95%,
  rule of three), and the per-attempt park itself persists.
- Added wall per stalled attempt ≈20.4s measured (15s delivery timeout
  (`oneShotDeliveryTimeout`) + 5s abort grace (`oneShotCancelGrace`) +
  ~0.4s dial/writer; `session.Close` only sends channel-close and a
  parked server sends no close, so stall teardown normally burns the
  full grace), plus jitter before attempts 2–5 (max 5+10+20+20=55s,
  expected sum 27.5s). Worst all-stall wall at attempt 5 ≈ 5×20.4s +
  55s ≈ **157s**; success on attempt 5 after four stalls ≈138s. All
  inside the caller's ctx and — for IIS writes — inside the bridged
  `timeouts{}` budget while the lock and semaphore slot are held: the
  IIS default budget (600s) fits with ≥440s margin, at the accepted
  tradeoff that a stalling write's lock hold rises from ~60s
  (idle-watchdog fail) to ≤~160s worst case, on stalled ops only.
  User `timeouts{}` below ~180s truncate retries safely via the
  ctx-alive precondition and the backoff `ctx.Done` select. DSC
  defaults (30m create/update/delete, 10m read) fit trivially, and
  DSC retries are singleton by per-host serialisation. Short-ctx
  callers (heartbeat-class probes) are unaffected: backoff aborts on
  `ctx.Done` and returns the previous attempt's error.
- **Husk accounting:** `session.Close` does not kill the remote process,
  so each stalled attempt may leak one parked pre-Create
  `powershell.exe` husk on the target (pre-existing F06 orphan hygiene);
  a successful retry exits cleanly and leaks none: 1 leaked husk on an
  operation that succeeds after one stall, 4 after four stalls, **5 on
  exhaustion** (attempt-2 accounting was 1/2/3 at depth 3). They are
  provably non-mutating (pre-Create). Production husk reaping remains
  out of scope: there is no safe correlation→pid mapping in production
  (markers are lab-only) and census-kill is dangerous.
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
- **More attempts without jitter (clustered immediate retry):**
  rejected — measured conditional stall ~0.85 per synchronised wave
  (run 2701020131) means depth 5 alone still exhausts ~52% of
  attempt-1-stalled calls that stay wave-synchronised; the wave must
  be *decorrelated*, not merely deepened. Superseded attempt-2
  rationale ("clusters execute after contention drains") is refuted
  by the wave timestamps in Context.
- **Attempt 3 or 4 + jitter instead of 5:** evaluated in the rate
  model above; attempt 4 + jitter (0.14–1.1% ladder failure) is the
  documented fallback if depth-5 wall (~157s worst) or husk cost (≤5
  per exhausted op) becomes unacceptable; attempt 3 + jitter
  (2.8–10.7%) is too thin for the mandatory kb32 ladder.
- **Shortening the 15s delivery watchdog or 5s grace:** rejected —
  erodes the in-flight-sentinel safety margin (observed EOF→sentinel
  max 802ms vs ≥20s decision delay is the safety proof) and the
  grace dominates the per-attempt cycle anyway.
- **Releasing the semaphore slot / IIS lock between attempts:**
  rejected — re-acquisition semantics (self-deadlock at
  `MaxSessions=1`, starvation/order inversion under the global IIS
  write lock) are exactly what the slot-held design avoids; the
  delay is charged to the caller's existing ctx budget instead.
- **Production husk reaping:** rejected — markers are lab-only, there
  is no safe correlation→pid mapping in production, and census-kill
  risks unrelated processes; husk lifecycle design was follow-up
  scope only if the attempt-3 ladder STOPped again. It did not in
  run 2701020228 (see Validation), so production reaping remains out
  of scope and the per-stalled-attempt husk leak above is the
  accounted residual.

## Validation

**Attempt 2 (depth 3, no backoff) DID NOT PASS**: run 2701020131
STOPped in Phase 1 (f05a kb32 conc4: 2 finals at attempt 3/3;
gate shapes final-clean; Phases 2–4 not executed, C3 `not_proven`).
**Attempt 3 (this amendment, maxAttempts=5 + full-jitter backoff)
PASSED its lab validation in rerun 2701020228 at tested commit
`57dae97`.** Phase 1 completed 15/15 cells and 320/320 calls with
sentinel=true on 320/320 and 0 *final* errors (306 OK, 14 SLOW
retried-recovered). The only stalled attempts were in the
kb32-remainder cells: 80 calls, 17 stalled attempts (husks) in 14
recovered calls (max 2 stalls per call), 0 finals; the trivial,
37KB gate-shape, 48KB-empty and 77KB cells were clean with
0 stalls. All 12 markers-ON husks were `after-decode`
(pre-`ScriptBlock::Create`, `cpuDelta=0`), never
`before-create`/`after-create`; no tfacc mismatch and no
timeout-kill occurred. Phase 2 C3 gate on the clean rerun was
10/10 tf-clean (the first gate attempt was runner-contaminated —
launcher/census `infra_error`, preserved in logs and excluded
from the tally, not a provider outcome); one internal
markers-OFF husk in cycle 4 was recovered transparently and
reaped guarded between cycles with no TF-visible signature.
Phase 3 serial was 3/3 tf-clean.

**Outcome boundaries.** The per-attempt park is mitigated, not
eliminated: retries recovered every stalled attempt within
budget, while the per-stalled-attempt production husk leak
accounted in Consequences remains. The 77KB cells are
binding-update-size harness payloads, not an executed
binding-UPDATE Terraform operation, and DSC coverage remains by
construction plus the serial kb32 proxy cell (f05c) — no direct
DSC-shaped Terraform scenario with ≥32KB remainder ran. The
validated criteria resources remain app pools, sites and
bindings; 0/80 kb32 finals bounds the per-call final rate at
<3.7% (95%, rule of three), so no zero-rate claim is made.

**Protocol applied (retained for the record).** Lab ladder on
the new HEAD (harness rebuilt via provider path,
`BURST_CTX_S=240` for all Phase-1 cells so an attempt-5 success
(~138s) or exhaustion (~157s) fits the per-call ctx; harness
ceiling 900s for kb32 conc4 cells, 600s elsewhere): required
0 *final* errors — trivial serial+conc4 20ea; 37KB serial+conc4
markers-OFF 20ea + ON 20ea (gate shape); 48KB empty serial ON 20
+ conc4 ON ≥40 + conc4 OFF ≥20; 77KB serial+conc4 20ea (206KB
class, never executed on a retry HEAD at that point —
mandatory); kb32-remainder cells 48KB+32KB conc4 ON+OFF 20ea +
serial 20, 37KB+32KB conc4 ON 20 (**kb32 cells remained
mandatory** — demoting them would have required an explicit
criteria+ADR amendment and would have rested C3 on gate shapes
alone). Attempt-stall counts were reported from the husk census
as data, not STOP-triggering — final errors were. Phase-1 STOP
iff (1) any final (retry-exhausted) error in any cell, (2) any
stall husk marker reaches `before-create`/`after-create` (a
precondition breach — safety stop regardless of final outcome),
(3) any tfacc mismatch, (4) baseline ghost delta ≠ [] after reap
or any baseline PID missing, or (5) any timeout-kill
(`infra_error` — finish cell census only if safe, then stop);
none triggered. The unchanged C3 gate (10
create/empty-plan/destroy cycles, zero
`config_locked`/`already_exists`/aborted/timeout, zero ghost
delta, `tfacc` present-then-absent, `.phase=0`) followed only
after the fully clean Phase 1; with the conditional-rate
mechanism that gate is the C3 proof within its text — not the
ladder alone. Had the ladder STOPped on any final error, no
attempt 4 would have followed in that invocation; the named
follow-up scope was a husk-present singleton probe (bounds the
husk confounder), production husk-lifecycle design,
binding-update payload shrink to the ≤131KB class, and
DSC-shaped evidence with ≥32KB remainder.
Unit tier: latch split/eviction/grace tests, precondition matrix,
production pins (delivery 15s, maxAttempts=5, backoff bounds/jitter
draws), plus sshtest shapes (hang-first→retry-ok, hang-all→
exhaustion at attempt 5/5 with backoff consulted for attempts
2,3,4,5, ctx-cancel-during-backoff→previous error with no new dial,
hang-after-sentinel→no retry, stdout-seen→no retry, ctx-cancel and
writer-error→no retry). Retry-exercising tests pin the backoff seam
to zero/recorded values so the suite never sleeps production-scale
jitter.
