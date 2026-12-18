# regress-F18 — Fake-marker content lines must be rejected cleanly, pre-write

## Scenario metadata (lab-runner readable; repo convention keeps it in README)

```yaml
id: regress-F18
category: adversarial # fake provider marker lines inside managed content
targets: [resource]
risk: guarded # full apply expecting failure; rejection is pre-transport by design, but a validation regression would write a nested-marker block to the shared keys file
timeout_minutes: 30
description: >
  Apply one inert dummy key for adminlocalecritel whose content contains a
  nested fake marker pair ("# BEGIN terraform windows_ssh_server
  user:fake" / "# END ... user:fake") between dummy key lines. Must exit 1
  with an invalid_config diagnostic containing "must not contain a
  terraform windows_ssh_server marker line", write nothing (keys file
  unchanged vs the recorded pre-apply baseline, zero fakemarker fragments),
  and leave no state, so destroy is a no-op. Run-id substitution:
  var.prefix defaults to tfacc-2612181945; on reuse pass
  -var prefix=tfacc-<RUN> and substitute the same token below.
steps:
  - {action: external, on: lab203, ps: record_preapply_baseline, expect: {exit: 0}}
  - {action: apply, file_set: ., expect: {exit: 1, error_contains: "must not contain a terraform windows_ssh_server marker line"}}
  - {action: external, on: lab203, ps: assert_unchanged_no_fragments, expect: {exit: 0}}
  - {action: destroy, expect: {exit: 0}}
  - {action: external, on: lab203, ps: cleanup_noop_reassert, expect: {exit: 0}}
verify_ps: semantic singleton baseline (config directives once + Match tail, effective baseline via sshd -t/-T, keys baseline-10 multiset, strict ACLs, Running/Automatic; hashes observed only)
cleanup_ps: noop_reassert (strict no-write re-assert vs recorded pre-apply baseline, then remove the baseline txt; failing here means the rejection regressed to write-then-fail - escalate, do not strip)
```

## Context

F18 (cycle 3, run 2612181945, scenario `31-adversarial-fake-marker-content`,
live on the pre-fix binary): `terraform apply` failed exit 1:

```text
Error: Provider produced inconsistent result after apply
.authorized_keys: element "adminlocalecritel" has vanished.
Error: Provider produced inconsistent result after apply
.authorized_keys: new element "fake" has appeared.
```

Mechanism: the file landed on disk as BEGIN(adminlocalecritel) / top /
BEGIN(fake) / inner / END(fake) / tail / END(adminlocalecritel) (17 lines,
baseline intact), but `Read-ManagedKeys` treated the nested BEGIN as opening
a new block — overwriting the current user and resetting the buffer — so
read-back was `{fake: inner}` instead of the planned
`{adminlocalecritel: content}`.

Fix, two halves: (1) primary — content-line validation pre-transport
rejects any line matching the marker grammar
(`(?i)^\s*#\s+(BEGIN|END)\s+terraform\s+windows_ssh_server\s+user:\s*\S`)
with `invalid_config` (`must not contain a terraform windows_ssh_server
marker line: ...`); a valid key line never starts with that grammar, and
mid-line marker text after a blob remains allowed. (2) defense-in-depth —
`Read-ManagedKeys` guards (admin + per-user) ignore a nested BEGIN while a
block is open and only close on a user-matching END. Precisely: the
validation half is live-proven by this scenario; the guard half is
unit-pinned and its live path was **not** exercised post-validation
(validation prevents any provider-written nested file — no live nested
parse is claimed here). Contract change: marker-shaped content lines are
rejected instead of hijacking read-back. Live pin (rerun2, scenario 31
PASS): apply exit 1 `Invalid sshd configuration during Create` naming the
`# BEGIN terraform windows_ssh_server user:fake` line, baseline
unchanged, no block/fragments written, `sshd -t` clean.

## Hard safety (non-negotiable)

- Port stays 22: `port` is omitted (null) in the resource in `main.tf`.
  Never set another port.
- Both auth methods stay on: `password_authentication = true`,
  `pubkey_authentication = true`, `permit_empty_passwords = false`.
- sshd is never stopped: `service_state = "running"`, `strict_modes = true`
  converged at the live baseline (restart-free), no `service_startup` pin.
- `firewall_enabled` is never `false`: it stays omitted (null, untouched).
- Dummy keys only: three inert dummy blobs (no private counterpart) for
  `adminlocalecritel` only. The `fake` "user" exists solely as text inside
  the rejected content — no Windows user is created, no per-user file is
  ever written or probed.
- Singleton baseline restore: this scenario writes nothing by design; the
  destroy is a no-op and the semantic baseline (config directives once +
  Match tail, keys baseline-10 multiset, strict ACLs, sshd Running) is
  asserted at entry and verify. The pre/post identity check compares
  against a baseline **recorded at entry on 203** (hash + comment
  sequence + owner + one-line `icacls`, in a `%TEMP%` txt file, never in
  the repo) — no hash value is hard-coded or versioned here.
- Run-id substitution: `tfacc-2612181945` is the cycle-3 run id from the
  repro source. On reuse, substitute one `tfacc-<RUN>` token consistently
  (`-var prefix=tfacc-<RUN>`, PowerShell blocks, baseline filenames). No
  secret and no state is versioned in this directory.

## Steps

1. On 203, record the pre-apply baseline (external, exit 0): assert entry
   state (10-line unmanaged keys, 0 markers of any user, 0
   `tfacc-2612181945` residue, baseline-10 comment multiset, strict ACL,
   `sshd -t` clean), then record SHA256 + full comment sequence + owner +
   one-line `icacls` output to
   `%TEMP%\tfacc-2612181945-fake-marker-baseline.txt` on 203 (never in the
   repo).
2. `terraform init` → exit 0.
3. `terraform apply -auto-approve -input=false -no-color` → **exit 1**
   with an `Invalid sshd configuration during Create` diagnostic whose
   (whitespace-normalized) text contains:
   `must not contain a terraform windows_ssh_server marker line`
   Terraform may wrap the diagnostic across lines; matchers must
   whitespace-normalize before substring matching (rerun2 harness lesson).
   Exit 0, or an inconsistent-result error, is a FAIL — both mean the
   rejection regressed (pre-fix: a 17-line nested-marker file on disk).
4. On 203, post-rejection assert (external, exit 0): keys file unchanged
   vs the recorded pre-apply baseline (recorded SHA256 equal, exactly
   **10 lines**, comment sequence equal, owner equal, one-line `icacls`
   equal), 0 BEGIN/END markers of any user, 0 `tfacc-2612181945` residue
   and 0 `fakemarker-top` / `fakemarker-inner` / `fakemarker-tail`
   fragments (no block may be written), `sshd -t` clean, sshd Running.
   Any marker, fragment or change fails this scenario.
5. `terraform destroy -auto-approve -input=false -no-color` → exit 0
   (no-op: the rejected CREATE left no state entry).
6. On 203, cleanup twin (external, exit 0): strict no-write re-assert —
   same unchanged checks as step 4 (10 lines, multiset/owner/`icacls` vs
   recorded baseline, 0 markers, 0 fragments), `sshd -t` clean, Running —
   then remove the baseline txt. A block present here would mean the
   rejection regressed to write-then-fail: escalate with the file
   preserved, do not strip it as "cleanup" (that would mask the regression).

## verify_ps (read-only; run after the cleanup twin)

Semantic singleton baseline, final form: `sshd_config` directives exactly
once at line start in globals (Port 22, PasswordAuthentication yes,
PubkeyAuthentication yes, PermitEmptyPasswords no, StrictModes yes,
global `AuthorizedKeysFile .ssh/authorized_keys`, Subsystem, AllowGroups)
plus `Match Group Administrators` exactly once with its
`AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys`
tail immediately following; effective baseline via `sshd -t` and
`sshd -T -C user=adminlocalecritel,...`; config owner recorded in
`{BUILTIN\Administrators, NT AUTHORITY\SYSTEM}`, ACL only
`SYSTEM:(F)` + `Administrators:(F)` with no `(I)`. Keys: exactly the
baseline-10 comment multiset (vlnguyen@, mmekkas@, asaintpierre@,
fsallet@ ×2, qriverola@, mbouajaj@, gtechi@,
adminlocalecritel@LAB-WINDOCKER-01, openchamber@b92d2485bb39), 0 markers
of any user, 0 `tfacc-2612181945`/`fakemarker` residue, owner recorded in
`{BUILTIN\Administrators, NT AUTHORITY\SYSTEM}`, strict ACL, sshd
Running/Automatic. Hashes printed observed-only; the unchanged assertion
itself lives in steps 1/4/6 against the recorded baseline, because this
scenario's contract is that the file changes **never** — unlike
provider-rewritten files elsewhere, no hash is asserted at verify.

## cleanup_ps (no-write re-assert; removes only the recorded baseline txt)

```powershell
$AdminKeys = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
$stateFile = Join-Path $env:TEMP 'tfacc-2612181945-fake-marker-baseline.txt'
if (-not (Test-Path $stateFile)) { Write-Output 'FAIL recorded pre-apply baseline missing'; exit 1 }
$base = @{}
Get-Content -Path $stateFile | ForEach-Object { if ($_ -match '^([^=]+)=(.*)$') { $base[$Matches[1]] = $Matches[2] } }
$keyRaw = Get-Content -Path $AdminKeys -Raw
if ($keyRaw -match '(?m)^# BEGIN terraform') { Write-Output 'FAIL BEGIN marker present (rejected apply must write nothing) - escalate, do not strip'; exit 1 }
if ($keyRaw -match '(?m)^# END terraform') { Write-Output 'FAIL END marker present - escalate, do not strip'; exit 1 }
if ($keyRaw.Contains('tfacc-2612181945')) { Write-Output 'FAIL tfacc/fakemarker residue present - escalate, do not strip'; exit 1 }
foreach ($frag in @('fakemarker-top', 'fakemarker-inner', 'fakemarker-tail')) {
  if ($keyRaw.Contains($frag)) { Write-Output "FAIL fragment $frag present - escalate, do not strip"; exit 1 }
}
$keyHash = (Get-FileHash -Path $AdminKeys -Algorithm SHA256).Hash
Write-Output "CLEANUP_EXT hash=$keyHash base=$($base['KEYS_SHA256'])"
if ($keyHash -ne $base['KEYS_SHA256']) { Write-Output 'FAIL keys hash differs from recorded pre-apply baseline - escalate, do not strip'; exit 1 }
# ... then the same baseline-10 multiset/owner/one-line-icacls equality
# checks as step 4, sshd -t clean, sshd Running; on success only:
Remove-Item -Path $stateFile -Force -ErrorAction SilentlyContinue
Write-Output 'ASSERT_OK cleanup no-op re-assert: baseline unchanged vs pre-apply, no markers/fragments, sshd -t clean + Running; baseline txt removed'
```

## Notes

- A full `apply` (not plan-only) is kept because the rejection is Create-time
  Go validation with no schema validator on content — exactly like the
  invalid-username negative. Zero remote writes is the design, asserted
  by identity vs the recorded baseline, not assumed.
- This scenario pins only the validation half live. The `Read-ManagedKeys`
  nested-BEGIN guard is defense-in-depth pinned at unit level; after
  validation lands, no provider-written file can contain a nested marker,
  so claiming a live guard exercise would be false precision (cycle-3
  report §4/F18).
- The dummy blobs have no private counterpart and are never used for
  login; they carry no secret. The real lab admin keys are only read.
