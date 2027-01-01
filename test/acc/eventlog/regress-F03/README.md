# regress-F03 — C3: policy-nonconverging destroy must fail and keep state for retry (#621)

## Context

Run `2701011307` (LAB 201 → LAB 203, tested commit `fbddd64`),
scenario `04-c3-policy-nonconverging-destroy`, criterion C3 of #621:
"Destroy with restore_on_destroy against a non-converging host fails
and keeps the resource (and snapshot) in state for retry."

What the run proved live:

- Policy simulation live: `MaxSize=49152` (KB) under
  `HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\System` took
  effect only after one EventLog restart (probe1 NOT-YET `67108864` →
  `gpupdate` probe2 NOT-YET → restart probe3 LIVE `50331648`).
- Destroy #1: exit 1,
  `event log change did not take effect: requested maximum_size_bytes 20971520, host reports 50331648`,
  Context `log=System, policy_override=true`.
- Retention: resource present in `state pull`/`show -json` after the
  failed destroy, private snapshot blob byte-identical (sha256 before
  == after), next plan `will be updated in-place` (not created), DS
  `policy_override=true`.
- Retry failure (design flaw, finding F03): remediation removed the
  policy value/key only (`policy-key-exists=False` verified), but the
  retry destroy still exited 1 with the same mismatch
  (`policy_override=false`) because the EventLog service keeps the
  policy-effective size cached until a restart. State+private were
  retained again (sha256 unchanged after retry; retry reused the
  snapshot: provenance warning "Restoring values captured at
  2027-01-01T13:14:31Z (create)").
- Triage read-only probe after the run: effective System
  `50331648` (cached), but the persisted channel store
  `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\System`
  `MaxSize=20971520` — Restore's `SaveChanges` write landed at the
  snapshot value; only the in-service effective cache was stale.
  Application exact baseline, both policy keys absent, EventLog
  Running/Automatic.

## Cause (fixed provider behavior)

`EventLogClient.Restore` (`internal/winclient/eventlog.go:696-727`)
normalizes the snapshot size, re-applies it via the guarded restore
block + `SaveChanges` (`elRestoreBody`, lines 236-272; assignments at
line 360), re-reads the log, and verifies the read-back with
`verifyEventLogRestore` → `verifyEventLogState` (lines 521-528,
582-598): a mismatch is an `unknown` error naming requested vs
reported, with `policy_override` in Context (from the registry
presence check in `Read-EventLogState`, lines 106-116). The provider
`Delete`
(`internal/provider/resource_windows_eventlog.go:707-773`) surfaces
that as an error diagnostic only, so the framework keeps the resource
and its private snapshot in state for retry.

This regression must distinguish fixed from unfixed code:

- **Post-fix (expected step 7 below):** destroy #1 exit 1 with the
  verify mismatch above; resource+snapshot retained; retry after
  remediation exit 0; host exactly at baseline.
- **Pre-fix (expected per the #621 root cause; not replayed in
  triage):** `Restore` returned the unchecked read-back, so destroy
  #1 exited 0, removed the resource, and discarded the snapshot
  while the host stayed at the policy-effective `50331648`. No retry
  is possible because nothing is retained.

## Steps

Preconditions on LAB 203 (all read-only; STOP if any differs):
System effective `20971520/Circular/enabled`, path
`%SystemRoot%\System32\Winevt\Logs\System.evtx`; Application
`1073741824/AutoBackup/enabled`; both EventLog policy keys absent;
EventLog service `Running/Automatic`. Also record the channel store
read-only (`...Services\EventLog\System` `MaxSize`) — it differs from
the effective size while the service cache is stale, and the
distinction is diagnostic (steps 8–9).

1. `terraform init -input=false` → exit 0.
2. `terraform apply -auto-approve -input=false -no-color` → exit 0.
   Host System becomes `67108864/Circular/enabled`; private snapshot
   captures the `20971520` baseline at create. (The folded DS reads at
   plan time, so apply-time DS outputs are the pre-apply baseline —
   expected; do not assert DS == resource here. A first
   `plan -detailed-exitcode` may exit 2 with an outputs-only DS diff
   and no resource changes; that is expected, not a failure.)
3. External, on 203 only, guarded: if the System policy key already
   exists, ABORT untouched (never delete a pre-existing key). Else set
   only `MaxSize` (REG_DWORD) `49152` under
   `HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\System`
   (= 50331648 bytes; no GPO object, no AD write — 203 is WORKGROUP).
4. Effectiveness probe, in order: immediate read →
   `gpupdate /force` + re-read (≤300 s) → ONE
   `Restart-Service EventLog -Force` (wait Running ≤60 s, verify
   Running/Automatic) + re-read. Proceed only on LIVE:
   effective/`wevtutil gl System` maxSize `50331648`. If never LIVE,
   ABORT branch: remove the policy value+key this scenario created,
   destroy (exit 0), verify baseline, report trigger-ineffective —
   C3 is not proven.
5. Capture before destroy: `terraform state pull` (save A),
   sha256 of the `windows_eventlog.sys` private blob,
   `terraform show -json` (resource present,
   `restore_snapshot_captured=true`).
6. Destroy #1: `terraform destroy -auto-approve -input=false -no-color`
   → **expected post-fix exit 1** with
   `did not take effect: requested maximum_size_bytes 20971520, host reports 50331648`
   and Context `policy_override=true`.
   Branches: exit 0 = trigger-ineffective-at-restore (remove policy,
   verify baseline, C3 not proven); a SaveChanges/envelope error
   instead of the verify mismatch = retention-only evidence (still
   assert step 7 retention, but do not claim C3).
7. Retention asserts after destroy #1: resource still present in
   `state pull`/`show -json`; private blob sha256 byte-identical to
   step 5 (do not assert outputs — Terraform clears them on destroy
   error); a plain plan shows `will be updated in-place` (drift to
   config `67108864`), never `will be created`; DS
   `policy_override=true`. Independent probe: effective size is NOT
   the snapshot `20971520`.
8. Remediation (amended — the run 2701011307 design flaw was omitting
   the restart): remove only the `MaxSize` value this scenario set,
   then the now-empty key; verify `policy-key-exists=False`. Then ONE
   guarded EventLog restart (wait Running ≤60 s; assert
   Running/Automatic), then probe effective + `wevtutil gl System` +
   read-only channel store. Expected: effective releases to the
   stored `20971520` (as verified read-only in triage). If it instead
   shows `67108864` with the read-only channel store still
   `MaxSize=20971520`, the destroy-#1 write was policy-masked and only
   the policy-absent retry write persisted — record it; still proceed
   to step 9. Restart here is remediation/release only, never the
   trigger, and the service is never left stopped. Max one
   remediation restart; if the probe shows any other effective size
   (neither `20971520` nor the documented
   `67108864`-with-store-`20971520` case), STOP and report (do not
   loop).
9. Retry destroy → **expected exit 0**. It reuses the retained
   snapshot; postconditions: `state pull`/`show -json` no longer
   contain `windows_eventlog.sys`.
10. Verify on 203: System `20971520/Circular/enabled/%SystemRoot%`
    path (`wevtutil gl`: retention false, autoBackup false,
    maxSize 20971520); Application untouched
    `1073741824/AutoBackup/enabled`; both policy keys absent;
    EventLog Running/Automatic; channel store `MaxSize=20971520`.

Cleanup in every branch: remove only the policy value/key this
scenario provably created (step 3 guard), leave System at baseline,
Application untouched, service Running/Automatic, no `tfacc-*` host
objects (singleton log tuned in place).

## Notes

- Singleton: `System` always exists; never deleted/disabled;
  `restore_on_destroy = true` is mandatory and the original state is
  verified on the host after destroy. `var.name_prefix` (default
  `tfacc`) is unused, following the singleton convention of
  `regress-F01`. No secrets, no state files in this folder.
- Forbidden shapes stay forbidden (scenario 99 in run 2701011307):
  GPO object creation/linking, channel deletion before destroy,
  race loops, stopping the EventLog service as the trigger,
  SaveChanges blockers as C3 proof.
- DS timing (run 2701011307 finding F02): a data source with a known
  `name` is read at plan/refresh time, before a sibling resource is
  applied in the same run. Assert DS equality only at a later
  plan/refresh (after a no-op apply), never at first apply.
- If step 9 exits 1 with the same mismatch after step 8 verified
  effective `20971520` pre-destroy, STOP: do not loop restarts.
  Capture state (expect retained) and escalate as a new provider
  bug — that outcome would contradict the green happy-path destroys.
