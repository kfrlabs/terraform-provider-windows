# regress-F02 — Restarting sshd must not kill the reported result

## Scenario metadata (lab-runner readable; repo convention keeps it in README)

```yaml
id: regress-F02
category: lifecycle # update-in-place with service restart; no taint
targets: [resource]
risk: guarded # restarts sshd; connection-safe pins only, always converges back
timeout_minutes: 30
description: >
  Apply a strict_modes flip (transport-safe lever: no port/auth/service change)
  so the apply restarts sshd inline, and assert a clean apply (exit 0, no
  tainted state) plus an empty follow-up plan. Repeat the flip back, then
  destroy cleanly. Key login must keep working throughout (proven by every
  provider command authenticating).
steps:
  - {action: external, on: lab203, ps: record_baseline_strictmodes, expect: {exit: 0}}
  - {action: apply, file_set: ., vars: {strict_modes: false}, expect: {exit: 0}}
  - {action: plan, expect: {detailed_exit: 0}}
  - {action: apply, file_set: ., vars: {strict_modes: true}, expect: {exit: 0}}
  - {action: plan, expect: {detailed_exit: 0}}
  - {action: destroy, expect: {exit: 0}}
  - {action: external, on: lab203, ps: verify_sshd_healthy, expect: {exit: 0}}
verify_ps: verify_sshd_healthy (sshd -t + Get-Service + StrictModes back at default)
cleanup_ps: none needed (destroy restores Port 22 + pubkey defaults and leaves sshd running)
```

## Context

F02 (run 2612152200, scenario `01-lifecycle`): `apply` (StrictModes yes→no,
so `configChanged = true`) exited 1 after ~10 s with no state, and
`destroy` (restoring defaults, also restarting) exited 1 — both consistent
with `Restart-Service sshd -Force` running inline inside the same
persistent `powershell.exe` session the provider reads `Emit-OK` from
(`internal/winclient/ssh_server.go` lines 738-744 Apply, 823-825 Delete;
see ADR-0010 2026-08-28 amendment: `exit`/restart kills the shared session).
The in-flight envelope is lost, the client reports a transport error, and
Terraform marks the state tainted even though the remote work succeeded.
Exact provider error text was lost to the F03 harness log-clobber bug.
Lab 203 was unreachable at triage time (`reproduced: false`).

## Hard safety (non-negotiable)

- Port stays 22: `port` is null (untouched). Never set another port.
- Both auth methods stay on: `password_authentication = true`,
  `pubkey_authentication = true`, `permit_empty_passwords = false`.
- sshd is never stopped by config: `service_state = "running"`. The only
  service action is the provider's own restart-on-config-change.
- `firewall_enabled` is never `false`: it stays null (untouched).
- Object prefix: `tfacc-2612152200` (no Windows object is created; the only
  lever is `strict_modes`).
- Do NOT run until 203 console recovery is confirmed AND key login from 201
  works again.

## Steps

1. On 203, record baseline (external, read-only, exit 0): effective
   `StrictModes` from `sshd_config`, `Get-Service sshd` (Running),
   `sshd -t` clean. If baseline is already `no`, flip the order below
   (apply `true` first) so the FIRST apply always exercises the restart path.
2. `terraform init` → exit 0.
3. `terraform apply -auto-approve -input=false -no-color
   -var="strict_modes=false"` → exit 0 with a clean state, `restarted=true`
   in the full per-step log (before fix: exit 1, tainted state). The F03
   harness log-clobber bug must be fixed first so this log is captured.
4. `terraform plan -detailed-exitcode -input=false -no-color` → exit 0
   (empty: the flip converged, no taint).
5. `terraform apply -auto-approve -input=false -no-color
   -var="strict_modes=true"` (second restart) → exit 0, clean state.
6. `terraform plan -detailed-exitcode -input=false -no-color` → exit 0.
7. `terraform destroy -auto-approve -input=false -no-color` → exit 0
   (restores defaults: `StrictModes yes`; no restart if step 5 converged).
8. Throughout: key login from 201 AND OpenChamber keeps working (every
   provider command above authenticates with the lab key — no extra live
   SSH session needed), `sshd -t` clean, `Get-Service sshd` Running.

## verify_ps (read-only)

Baseline + final health (`record_baseline_strictmodes` /
`verify_sshd_healthy`):

```powershell
$cfg = Join-Path $env:ProgramData 'ssh\sshd_config'
Select-String -Path $cfg -Pattern '^(Port|PasswordAuthentication|PubkeyAuthentication|PermitEmptyPasswords|StrictModes)\s' -AllMatches | ForEach-Object { $_.Line }
& ((Get-Command sshd.exe).Source) -t; if ($LASTEXITCODE -ne 0) { Write-Error 'sshd -t failed'; exit 1 }
if ((Get-Service sshd).Status -ne 'Running') { Write-Error 'sshd not running'; exit 1 }
```

Final health additionally asserts `StrictModes yes` is effective (destroy
restored the default).

## cleanup_ps

None needed: `terraform destroy` restores Port 22 + pubkey defaults, removes
the managed firewall rule, and leaves sshd running. If destroy itself
failed, do NOT hand-repair `sshd_config` from memory — capture
`sshd_config`, the state file, and the full destroy log, then escalate.

## Notes

- No secret, no state versioned. Same connection-safe pins as regress-F01;
  only `strict_modes` moves (`var.strict_modes`, default false so the first
  apply from a Delete-restored baseline exercises the restart).
- `config_hash` changes on every flip by design (it hashes the effective
  directives); the assertion is exit 0 + empty re-plan, not hash stability.
- A tainted state shows up as `tainted: true` in `terraform show -json` and
  forces replacement on the next plan — step 4/6 fail if taint is present.
