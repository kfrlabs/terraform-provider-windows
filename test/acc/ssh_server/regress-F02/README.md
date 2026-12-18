# regress-F02 — Restarting sshd must not kill the reported result

## Scenario metadata (lab-runner readable; repo convention keeps it in README)

```yaml
id: regress-F02
category: lifecycle # update-in-place with service restart; no taint
targets: [resource]
risk: guarded # restarts sshd; connection-safe pins only, always converges back
timeout_minutes: 30
description: >
  Record the sshd listener PID+StartTime and the detached-restart log, apply
  a strict_modes flip (transport-safe lever: no port/auth/service change),
  then prove the restart LANDED after each flip (sleep >=7s; PID AND
  StartTime changed AND a new succeeded line in the SystemRoot restart log)
  with an own-line StrictModes assert per flip. Empty re-plans prove no
  taint. Destroy from the converged state restores StrictModes yes; config
  ACL strictness (F08) is asserted post-destroy. Key login must keep working
  throughout (proven by every provider command authenticating).
steps:
  - {action: external, on: lab203, ps: record_baseline_pid_starttime_log, expect: {exit: 0}}
  - {action: apply, file_set: ., vars: {strict_modes: false}, expect: {exit: 0}}
  - {action: external, on: lab203, ps: assert_restart_landed_1+ownline_strictmodes_no, expect: {exit: 0}}
  - {action: plan, expect: {detailed_exit: 0}}
  - {action: apply, file_set: ., vars: {strict_modes: true}, expect: {exit: 0}}
  - {action: external, on: lab203, ps: assert_restart_landed_2+ownline_strictmodes_yes, expect: {exit: 0}}
  - {action: plan, expect: {detailed_exit: 0}}
  - {action: destroy, expect: {exit: 0}}
  - {action: external, on: lab203, ps: verify_sshd_healthy+config_acl_strict, expect: {exit: 0}}
verify_ps: verify_sshd_healthy (sshd -t/-T effective baseline + StrictModes yes own-line + config ACL strict + Running/Automatic + restart-log tail; hashes observed only)
cleanup_ps: none needed (destroy restores Port 22 + pubkey defaults and leaves sshd running; optional delete-twin exercise is a separate run - see Notes)
```

## Context

F02 (run 2612152200, scenario `01-lifecycle`): `apply` (StrictModes yes→no)
exited 1 after ~10 s with no state, and `destroy` exited 1 — consistent with
an inline `Restart-Service sshd` killing the persistent `powershell.exe`
session the provider reads its envelope from, losing the result and tainting
state even though the remote work succeeded. The companion residual (F07,
cycle 2) was a detached restart that never landed at all: green envelopes
with no actual restart.

Current mechanism (live-validated cycle 2 rerun3–rerun5 and cycle 3): the
restart is dispatched as a detached CIM process immediately before the
result envelope is emitted, logging its outcome to
`C:\Windows\Temp\terraform-windows_ssh_server-sshd-restart.log`
(`%SystemRoot%\Temp\...`). A green exit alone therefore never proves the
restart landed — only a changed listener PID+StartTime plus a new
`succeeded` log line after the recorded baseline does. That landed-proof is
mandatory after EACH flip in this scenario (sleep ≥7 s first; the detached
fuse is ~5 s), with the baseline record updated only on success so flip 2 is
judged against flip 1's landed state. Per-step logs are captured uniquely
(F03 harness fix is in place), so the apply envelopes are on record.

Related fixed findings exercised here: F05 (real-CRLF config joins — own-line
asserts below fail on any glued config), F08 (config-install ACL repair —
strict config ACL asserted after flips and post-destroy), F12
(`config_hash` is known-after-apply on updates, so the flip-back UPDATE
converges instead of failing inconsistent), F09 (own-line / leading-whitespace
Match-tail patterns in the config gate).

## Hard safety (non-negotiable)

- Port stays 22: `port` is null (untouched). Never set another port.
- Both auth methods stay on: `password_authentication = true`,
  `pubkey_authentication = true`, `permit_empty_passwords = false`.
- sshd is never stopped by config: `service_state = "running"`. The only
  service action is the provider's own restart-on-config-change.
- `firewall_enabled` is never `false`: it stays null (untouched).
- Object prefix: `tfacc-2612152200` (no Windows object is created; the only
  lever is `strict_modes`). The historic run id is retained so this README
  matches the unchanged `main.tf`; substitute one run-id token consistently
  on reuse under a new run id.
- Do NOT run until key login from 201 works. The step-1 baseline gate fails
  the scenario if the semantic baseline is not met (config gate, effective
  baseline, strict config ACL, keys baseline-10 spot-check); repair the lab
  baseline outside this scenario first — one-time cycle-2 prestate lab
  repairs are not part of this versioned scenario.

## Steps

1. On 203, record baseline (external, exit 0): listener PID + StartTime
   (the services.exe-parented `sshd.exe` listener preferred), restart-log
   existence/count/tail and the `.err` sibling state, and `RECORDED_AT`,
   saved to `%TEMP%\tfacc-2612152200-regress-F02-baseline.txt` on 203
   (never in repo); plus the semantic config gate: ≥8 config lines recorded
   actual (exact count not asserted — the provider may rewrite/reorder),
   each baseline directive exactly once at line start in globals,
   `Match Group Administrators` exactly once with its AuthorizedKeysFile
   tail immediately following, `sshd -t` clean, `sshd -T -C
   user=adminlocalecritel,...` effective baseline, config owner recorded in
   `{BUILTIN\Administrators, NT AUTHORITY\SYSTEM}`, `icacls` only
   `SYSTEM:(F)` + `Administrators:(F)` with no `(I)`; hash observed-only.
   If baseline `StrictModes` is already `no`, flip the order below (apply
   `true` first) so the FIRST apply always exercises the restart path.
2. `terraform init` → exit 0.
3. `terraform apply -auto-approve -input=false -no-color
   -var="strict_modes=false"` → exit 0 with a clean state (before the F02
   fix: exit 1, tainted state).
4. On 203, restart-landed #1 (external, exit 0): sleep ≥7 s, then loop
   (≤30 s) until ALL of: listener PID changed vs baseline, StartTime
   changed vs baseline, and a NEW `succeeded` line timestamped after
   `RECORDED_AT` exists in
   `C:\Windows\Temp\terraform-windows_ssh_server-sshd-restart.log`
   (log count > baseline count). **FAIL if absent** — a green apply without
   a landed restart is an F07 regression, not a pass. Then own-line asserts:
   `(?m)^StrictModes no\s*$` present (FAIL if absent or only glued
   mid-line), zero literal `\r\n` glue, Match tail intact, config ≥8 lines
   recorded. Update the baseline txt (new PID/StartTime/log count) ONLY on
   success. If the landing restart drops this SSH session before
   `ASSERT_OK` (exit 255), retry the identical idempotent step once.
5. `terraform plan -detailed-exitcode -input=false -no-color
   -var="strict_modes=false"` → detailed-exit 0 (empty: the flip converged,
   no taint — a tainted state would force a replacement diff).
6. `terraform apply -auto-approve -input=false -no-color
   -var="strict_modes=true"` (second restart, UPDATE) → exit 0, clean
   state. F12: `config_hash` is planned unknown on this update
   (known-after-apply), so the server-side landed hash is accepted — the
   assertion is exit 0 + the empty re-plan in step 8, not hash stability.
7. On 203, restart-landed #2 (external, exit 0): identical to step 4,
   judged against the baseline updated by step 4, with own-line
   `(?m)^StrictModes yes\s*$` (FAIL if absent/glued), Match tail intact.
8. `terraform plan -detailed-exitcode -input=false -no-color
   -var="strict_modes=true"` → detailed-exit 0.
9. `terraform destroy -auto-approve -input=false -no-color` → exit 0
   (restores defaults: `StrictModes yes`; already converged, so no destroy
   restart is expected or asserted in THIS scenario — see Notes for the
   optional delete-twin companion run).
10. On 203, final health (external, exit 0): `sshd -t` clean,
    `sshd -T -C` effective baseline with own-line `StrictModes yes`,
    sshd Running/Automatic, restart-log tail shown, keys spot-check
    (baseline-10, 0 markers — this scenario omits `authorized_keys`), AND
    config ACL strict assert post-destroy (F08): owner recorded in
    `{BUILTIN\Administrators, NT AUTHORITY\SYSTEM}`, `icacls` only
    `SYSTEM:(F)` + `Administrators:(F)`, no `(I)`, no Authenticated Users
    ACE. Hashes observed-only.
11. Throughout: key login from 201 AND OpenChamber keeps working (every
    provider command above authenticates with the lab key — no extra live
    SSH session needed).

## verify_ps (read-only)

Baseline + final health (`record_baseline_pid_starttime_log` /
`verify_sshd_healthy`), condensed — the config gate asserts each baseline
directive exactly once at line start in globals (Port 22,
PasswordAuthentication yes, PubkeyAuthentication yes, PermitEmptyPasswords
no, StrictModes `<expected>`, global `AuthorizedKeysFile
.ssh/authorized_keys`, Subsystem, AllowGroups), Match exactly once with its
tail immediately following (`^\s*` patterns tolerate the indented tail):

```powershell
$log = Join-Path $env:SystemRoot 'Temp\terraform-windows_ssh_server-sshd-restart.log'
$allProcs = @(Get-CimInstance Win32_Process -Filter "Name='sshd.exe'" | Sort-Object CreationDate)
if ($allProcs.Count -eq 0) { Write-Output 'FAIL no sshd.exe process found'; exit 1 }
$svcPid = (Get-CimInstance Win32_Process -Filter "Name='services.exe'" | Select-Object -First 1).ProcessId
$listeners = @($allProcs | Where-Object { $_.ParentProcessId -eq $svcPid })
if ($listeners.Count -gt 0) { $listener = $listeners[0] } else { $listener = $allProcs[0] }
try { $listenerStart = ([datetime](Get-Process -Id $listener.ProcessId -ErrorAction Stop).StartTime).ToString('o') } catch { $listenerStart = [string]$listener.CreationDate }
Write-Output "LISTENER pid=$($listener.ProcessId) start=$listenerStart log=$(if (Test-Path $log) { @(Get-Content $log).Count } else { '(absent)' }) lines"
$CfgPath = Join-Path $env:ProgramData 'ssh\sshd_config'
$cfgRaw = Get-Content -Path $CfgPath -Raw
if ($cfgRaw.Contains('\r\n')) { Write-Output 'FAIL literal glue in sshd_config'; exit 1 }
Write-Output ("CFG_SHA256_OBSERVED=" + (Get-FileHash $CfgPath -Algorithm SHA256).Hash + " (recorded only)")
$cfgOwner = (Get-Acl -Path $CfgPath).Owner
Write-Output "CFG_OWNER=$cfgOwner"
if ($cfgOwner -notin @('BUILTIN\Administrators','NT AUTHORITY\SYSTEM')) { Write-Output "FAIL cfg owner $cfgOwner"; exit 1 }
$cfgIc = (& icacls.exe $CfgPath 2>&1 | Out-String)
Write-Output $cfgIc
if ($cfgIc -notmatch 'SYSTEM:\(F\)') { Write-Output 'FAIL cfg icacls lacks SYSTEM:(F)'; exit 1 }
if ($cfgIc -notmatch 'Administrators:\(F\)') { Write-Output 'FAIL cfg icacls lacks Administrators:(F)'; exit 1 }
if ($cfgIc -match '\(I\)') { Write-Output 'FAIL cfg icacls inherited ACEs'; exit 1 }
if ($cfgIc -match 'Authenticated Users') { Write-Output 'FAIL cfg icacls Authenticated Users ACE present'; exit 1 }
if ($cfgRaw -notmatch '(?m)^StrictModes yes\s*$') { Write-Output 'FAIL own-line StrictModes yes missing (final) / absent-or-glued (per flip)'; exit 1 }
& ((Get-Command sshd.exe).Source) -t; if ($LASTEXITCODE -ne 0) { Write-Error 'sshd -t failed'; exit 1 }
if ((Get-Service sshd).Status -ne 'Running') { Write-Error 'sshd not running'; exit 1 }
```

The per-flip restart-landed steps (4 and 7) additionally compare the live
listener PID+StartTime and the restart-log count/tail against the recorded
baseline txt (sleep ≥7 s, loop ≤30 s, new `succeeded` line timestamped
after `RECORDED_AT`); the baseline txt is rewritten only on success. Final
health additionally asserts `StrictModes yes` own-line is effective
(destroy restored the default) and the config ACL strictness above.

## cleanup_ps

None needed: `terraform destroy` restores Port 22 + pubkey defaults,
removes the managed firewall rule, and leaves sshd running. If destroy
itself failed, do NOT hand-repair `sshd_config` from memory — capture
`sshd_config`, the state file, the baseline txt and the full destroy log,
then escalate.

## Notes

- No secret, no state versioned. Same connection-safe pins as regress-F01;
  only `strict_modes` moves (`var.strict_modes`, default false so the first
  apply from a Delete-restored baseline exercises the restart).
- `config_hash` changes on every flip by design (it hashes the effective
  directives) and is known-after-apply on updates (F12 fix: no
  `UseStateForUnknown` on the computed hash) — the flip-back UPDATE must
  converge with exit 0 + empty re-plan; asserting hash *stability* would
  be asserting the old bug's contract.
- A tainted state shows up as `tainted: true` in `terraform show -json` and
  forces replacement on the next plan — step 5/8 detailed-exit 0 fails if
  taint is present.
- Optional companion (do not fold into this scenario): destroy directly
  from `strict_modes=false` exercises the delete-side config-install twin
  (trim + join + install + ACL repair + restart dispatch, F08 delete twin —
  cycle-3 scenario 01 PASS, restart landed on delete). Run it as a separate
  pass if that path needs a witness; this scenario's destroy stays
  converged.
- Green apply alone never counts as proof here (F07): both flips require
  the PID+StartTime change AND the new `succeeded` restart-log line.
