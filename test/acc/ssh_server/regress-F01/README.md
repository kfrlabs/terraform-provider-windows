# regress-F01 — Delete/apply must never lock out pre-existing admin key auth

## Scenario metadata (lab-runner readable; repo convention keeps it in README)

```yaml
id: regress-F01
category: lifecycle # delete-preservation of the shared admin key file
targets: [resource]
risk: guarded # touches the shared administrators_authorized_keys; never deletes real keys
timeout_minutes: 30
description: >
  Pre-provision one UNMANAGED simulated admin key line (no markers) in
  administrators_authorized_keys, manage one tfacc-2612152200 key for the lab
  admin account, apply, then destroy. The unmanaged line must survive both
  byte-identical with strict SYSTEM/Administrators ACLs, and key auth must keep
  working (proven by every further provider/verify command authenticating).
steps:
  - {action: external, on: lab203, ps: gate+baseline+provision, expect: {exit: 0}}
  - {action: apply, file_set: ., vars: {strict_modes: <live value>}, expect: {exit: 0}}
  - {action: plan, expect: {detailed_exit: 0}}
  - {action: external, on: lab203, ps: verify_both_lines_strict, expect: {exit: 0}}
  - {action: destroy, expect: {exit: 0}}
  - {action: external, on: lab203, ps: verify_unmanaged_survives_strict, expect: {exit: 0}}
  - {action: external, on: lab203, ps: cleanup_simulated_line, expect: {exit: 0}}
verify_ps: verify_unmanaged_survives_strict (Get-Content + icacls + sshd -t + Get-Service)
cleanup_ps: cleanup_simulated_line (removes ONLY the simulated line; never repairs ACLs)
```

## Context

F01 (run 2612152200, scenario `01-lifecycle`, cycle 1 `blocked`): the first
`apply` (connection-safe values, `strict_modes = false`, `authorized_keys`
omitted) exited 1, the follow-up `destroy` exited 1, and since 22:08:07 UTC
203 rejects ALL lab keys (`Permission denied
(publickey,password,keyboard-interactive)`) from both OpenChamber and 201
while sshd still answers on port 22. The tainted 01 state shows
`strict_modes = true` with `config_hash`
`1f2de3698e74ed9a...` — the hash of the BASELINE effective values — so the
five managed directives never changed on disk: the break is in the
key-file/ownership layer, not in directive values.

Cause hypothesis (`internal/winclient/ssh_server.go`): the provider-layer
`Delete` first clears managed users via `Update` (empty content strips the
managed block through the Apply path, which DOES repair ACLs at line 712),
then the client `Delete` (lines 829-845) re-strips BEGIN/END blocks and, when
unmanaged lines remain, runs `Set-Content` at line 843 with NO
`Set-StrictKeyAcl` repair. `Set-Content` as the SSH user flips the file owner
away from SYSTEM; under the just-restored `StrictModes=yes`, sshd then
rejects the admin key. An empty read deletes the file (lines 840-841). Lab
203 was unreachable at triage time, so this is NOT live-verified
(`reproduced: false` in findings.yaml).

This versioned scenario isolates exactly that path: unlike the cycle-1
config (keys omitted), it manages one tfacc key in the SAME shared file so
both the Apply marker-merge (lines 678-713) and the Delete strip (lines
829-845) run against a live unmanaged line.

## Hard safety (non-negotiable)

- Port stays 22: `port` is null (untouched) in `main.tf`. Never set another port.
- Both auth methods stay on: `password_authentication = true`,
  `pubkey_authentication = true`, `permit_empty_passwords = false`.
- sshd is never stopped: `service_state = "running"`; no `service_startup` pin.
- `firewall_enabled` is never `false`: it stays null (untouched).
- Object prefix: `tfacc-2612152200` (key comments only — no Windows object is created).
- Do NOT run until 203 console recovery is confirmed AND key login from 201
  works again. Gate step 1 fails the scenario (`scenario_error`, not a
  provider bug) if `adminlocalecritel` is not in local `Administrators`
  (then its keys would land in a per-user file and this regression would
  prove nothing about the shared file).

## Steps

1. On 203, gate + baseline + provision (external, exit 0):
   - Fail fast if `adminlocalecritel` is not an admin (scenario N/A).
   - Record baseline: `(Get-Acl $AdminKeys).Owner`, `icacls.exe` output,
     file sha256, line count. Store in the scenario log on 201 (never in repo).
   - Append ONE unmanaged simulated line (no BEGIN/END markers), then restore
     strict ownership/ACLs so the file matches real lab state (SYSTEM-owned,
     `SYSTEM:(F)` + `Administrators:(F)`, no inheritance).
2. `terraform init` → exit 0.
3. `terraform apply -auto-approve -input=false -no-color
   -var="strict_modes=<live StrictModes>"` → exit 0 with a clean state.
   Default `true` matches the Delete-restored default; passing the live value
   keeps the apply restart-free so this scenario stays independent of the
   regress-F02 restart bug. (Before fix for the restart bug only: an apply
   that also flips a directive exits 1 with a tainted state — that is F02,
   not this scenario.)
4. `terraform plan -detailed-exitcode -input=false -no-color` → exit 0
   (empty: managed block converged, unmanaged line invisible to state).
5. On 203, verify both lines + strict ACLs (external, exit 0): file contains
   the `unmanaged-admin-sim-2612152200` line AND the
   `# BEGIN terraform windows_ssh_server user:adminlocalecritel` block,
   owner is SYSTEM (or Administrators), ACLs strict, `sshd -t` clean,
   `Get-Service sshd` Running.
6. `terraform destroy -auto-approve -input=false -no-color` → exit 0.
7. On 203, verify unmanaged survival (external, exit 0): simulated line still
   present byte-identical, NO `BEGIN terraform` markers remain, owner/ACLs
   still strict, `sshd -t` clean, sshd Running. Key login still works —
   proven implicitly: every provider/verify command above authenticates with
   the lab key; no extra live SSH session is needed.
8. On 203, cleanup (external, exit 0): remove ONLY the simulated line (exact
   match), leave every other line untouched, do NOT touch ACLs, then report
   `icacls` read-only. If ACLs/owner are broken at this point the bug is
   reproduced — escalate, do NOT silently repair.

## verify_ps (read-only except where noted)

Post-apply (`verify_both_lines_strict`):

```powershell
$AdminKeys = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
$c = Get-Content -Path $AdminKeys -Raw
if ($c -notmatch 'unmanaged-admin-sim-2612152200') { Write-Error 'MISSING unmanaged line'; exit 1 }
if ($c -notmatch '# BEGIN terraform windows_ssh_server user:adminlocalecritel') { Write-Error 'MISSING managed block'; exit 1 }
(Get-Acl $AdminKeys).Owner
icacls.exe $AdminKeys
& ((Get-Command sshd.exe).Source) -t; if ($LASTEXITCODE -ne 0) { Write-Error 'sshd -t failed'; exit 1 }
if ((Get-Service sshd).Status -ne 'Running') { Write-Error 'sshd not running'; exit 1 }
```

Post-destroy (`verify_unmanaged_survives_strict`): same file, but the
simulated line MUST be present and NO line may match
`BEGIN terraform windows_ssh_server` (managed block stripped).

Gate + baseline + provision (step 1, the only mutating external step):

```powershell
$AdminKeys = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
$m = @(Get-LocalGroupMember -Group 'Administrators' | ForEach-Object { ($_.Name -split '\\')[-1] })
if ($m -notcontains 'adminlocalecritel') { Write-Error 'NOT-ADMIN: scenario N/A'; exit 1 }
(Get-Acl $AdminKeys).Owner; icacls.exe $AdminKeys; (Get-FileHash $AdminKeys -Algorithm SHA256).Hash
Add-Content -Path $AdminKeys -Value 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJVudW1hbmFnZWQtYWRtaW4tc2ltdWxhdGlvbi1vbmx5 unmanaged-admin-sim-2612152200' -Encoding ascii
icacls.exe $AdminKeys /setowner 'SYSTEM'
icacls.exe $AdminKeys /inheritance:r /grant:r 'SYSTEM:(F)' /grant:r 'Administrators:(F)'
Get-Content -Path $AdminKeys -Raw
```

## cleanup_ps (removes only what this scenario added)

```powershell
$AdminKeys = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
$lines = Get-Content -Path $AdminKeys | Where-Object { $_ -notmatch 'unmanaged-admin-sim-2612152200|tfacc-2612152200' }
Set-Content -Path $AdminKeys -Value ($lines -join "`r`n") -Encoding ascii -Force
icacls.exe $AdminKeys
```

(The `tfacc-2612152200` alternative is belt-and-braces: a correct destroy
already stripped the managed block. Never repair ACLs here — a broken
owner/ACL at this point IS the finding.)

## Notes

- Both key strings are dummies with no private counterpart; they are never
  used for login and carry no secret. The real lab admin keys are never
  modified, only read for baseline comparison.
- `authorized_keys` is authoritative for managed users only: `Read` imports
  solely marker-block content, so the unmanaged line never enters state and
  a correct destroy cannot delete it — that is the contract under test.
- Run regress-F02 green first (or keep `strict_modes` converged): any
  directive flip restarts sshd inline and currently surfaces the F02
  transport error, which would mask this scenario.
