# Regression regress-615-stall-serial-s1p1 — fully serial control stalls too (concurrency exonerated)

## Context

Issue #615, run `2701011849` (tested commit `422ef9a`). Diagnosis
matrix cell `06-diag-s1p1` ran this stack shape with
`WINDOWS_MAX_SESSIONS=1`, `-parallelism=1` and
`WINDOWS_BOOTSTRAP_MARKERS=1`: **3/3 cycles stalled** (4 aborted
one-shot ops), every husk marker-stopped at `phase=entry` with
CPU delta ≈ 0. The sibling cells behaved the same
(s4p10 3/5, s1p10 3/5, s4p1 1/3), and the transport-only burst
harness reproduced the stall serially with a binding-create-sized
stdin payload (≈100 KB) while trivial payloads never stalled.
This scenario is the versioned serial control: if it stalls, the
cause is per-call stdin delivery (payload size), not session or
parallelism concurrency — thread/queue theories are excluded by
construction.

## Steps

Run against a lab target (`provider.tf` targets 172.18.122.203;
adapt host/port/key for other targets). Objects are `tfacc-`
prefixed via `var.name_prefix` (default `tfacc-615stall1p1`);
binding ports via `var.port_base` (default 18711, stacks use
+0..+3). No `timeouts{}` blocks in the configuration; env/flags
below are the cell definition, not workarounds.

Set for every terraform invocation in the cycle, then repeat
3 cycles:

```powershell
$env:WINDOWS_MAX_SESSIONS = "1"
$env:WINDOWS_BOOTSTRAP_MARKERS = "1"
terraform apply   -parallelism=1 -auto-approve
terraform plan    -parallelism=1 -detailed-exitcode   # expect 0
terraform destroy -parallelism=1 -auto-approve
```

Per cycle, before destroy, census the target TEMP dir
(`tfbootstrap-*.marker`) and `powershell.exe` processes:
pre-fix stalls leave one `phase=entry` marker + one parked
husk per aborted op (correlation id in the terraform log
`one-shot aborted (correlation os-…)` matches the marker).
Entry-parked husks are safe to reap after recording
pid/corr/cpu evidence; never reap the pre-run baseline PIDs.

## Expected outcome

- Pre-fix (commit `422ef9a`): intermittent exit-1 applies even
  fully serial (observed 3/3 cycles), stall signature
  `bytes_before_stall=11`, `last_phase=absent`, marker last phase
  `entry`, husk CPU frozen. Destroy/recovery still converges and
  husks never mutate IIS (script never created).
- Post-fix pass criteria: 3/3 cycles exit 0 (apply/empty-plan/
  destroy), zero forbidden log patterns
  (`one-shot aborted`, `idle (no remote byte)`,
  `bytes_before_stall=11`, `timed out or was cancelled`,
  `config_locked`, `already_exists`), zero leftover marker
  files, zero ghost-`powershell.exe` delta. This control passing
  while `regress-615-stall-default-par10` still stalls would
  re-point the cause at concurrency; both are expected to pass
  only with the transport delivery fix.

## References

- Findings: run `2701011849` `findings.yaml` F06 (burst ladder:
  0/5 stalls ≤66 KB stdin, 2/5 at ≈101 KB serial, markers on/off
  alike; CLI delivery of the same payload 6/6 clean).
- Deep-dive plan: issue #615 comment 8282094462, sections 5.2/6.
- No secrets, no state committed; names `tfacc-` prefixed and
  parameterizable via variables.
