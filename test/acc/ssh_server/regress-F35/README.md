# regress-F35 — Managed match_blocks must round-trip (CREATE/UPDATE consistent, destroy zero-residue)

## Scenario metadata (lab-runner readable; repo convention keeps it in README)

```yaml
id: regress-F35
category: lifecycle # match_blocks create/update/read-back + destroy residue
targets: [resource]
risk: guarded # connection-safe pins; Match blocks target nonexistent tfacc users/groups only
timeout_minutes: 30
description: >
  Entry capture asserts a PRISTINE sshd_config (zero managed match
  markers; a pre-contaminated file must be operator-restored first —
  see Notes). Step1 CREATEs one managed match_block (must exit 0
  consistent, follow-up plan empty). Step2 UPDATEs to two blocks
  (must exit 0 consistent, plan empty, exactly 2 BEGIN/END segments).
  Step3 omits match_blocks (F29 leg: plan MUST detailed-exit 0, no
  replacement). Destroy must leave ZERO managed match/extra residue
  with the unmanaged tail (Match Group administrators + any sentinel)
  byte-preserved and sshd Running/-t 0. Run-id substitution:
  var.run_id defaults to 2612200339; on reuse pass -var
  run_id=<RUN> consistently and substitute <RUN> in the PowerShell
  blocks below.
steps:
  - {action: external, on: lab203, ps: capture_entry, expect: {exit: 0}}
  - {action: apply, file_set: step1, expect: {exit: 0}}
  - {action: plan, file_set: step1, expect: {detailed_exit: 0}}
  - {action: apply, file_set: step2, expect: {exit: 0}}
  - {action: plan, file_set: step2, expect: {detailed_exit: 0}}
  - {action: plan, file_set: step3, expect: {detailed_exit: 0}, note: "KEY F29 omit leg: match_blocks set->omit must plan empty (no replacement)"}
  - {action: destroy, file_set: step2, expect: {exit: 0}}
  - {action: external, on: lab203, ps: verify_zero_residue, expect: {exit: 0}}
verify_ps: zero BEGIN/END match and extra_config markers, zero tfacc-match residue, unmanaged tail hash == capture_entry hash, Match Group administrators exactly once, fps == capture, sshd Running/Automatic, sshd -t 0, sshd -T port 22 + pubkey/password yes
cleanup_ps: remove %TEMP% tfacc-<RUN>-F35-* capture files only (no sshd_config edit); assert sshd Running
```

## Context

Finding F35 (campaign RUN `2612200339`, scenarios `01-byte-preserved-tail`
and `04-adversarial-inject-extra-match`, commit `cd8ea02`):

- Step1 CREATE (1 block): file written correctly (external verify PASS,
  sentinel preserved), but apply failed exit 1:
  `Provider produced inconsistent result after apply ... .match_blocks:
  was [User tfacc-match-2612200339 {log_level=VERBOSE, max_auth_tries=9}]
  but now null.`
- Step2 UPDATE (2 blocks): returned only the 2nd (Group) block;
  element 0 criteria/directives vanished — again inconsistent-result.
  The file accumulated segments (expected 2 BEGIN, got 3).
- Destroy left orphan BEGIN markers + orphan Match lines (final lab
  config: 106 lines vs pristine 104, `MANAGED_MATCH_MARKERS=3`).

Root cause: `Get-SSHGlobals` (internal/winclient/ssh_server.go) splits
globals/tail at the first `Match` line, so the first segment's
`# BEGIN terraform windows_ssh_server match` line lands in Globals and
`Parse-MatchBlocks`/`Get-UnmanagedTailLines` (tail-only) never see it:
block 1 parses `Managed=$false`, and its Match lines are kept as
"unmanaged" while stray BEGIN lines persist via `Get-KeptGlobalLines`
on every rewrite/Delete. Fix contract (findings.yaml F35): boundary at
first BEGIN-or-Match line, strip match markers in kept globals. The
cd8ea02 `ModifyPlan` (F29) is exonerated — it never writes
`match_blocks`.

Seed provenance: `work/acc/ssh_server/2612200339/repro/F35` (minimal
config from triage), split into step1/step2/step3 file sets. This is
the versioned form.

## Hard safety

- Connection-safe pins in all steps: port 22, password+pubkey auth on,
  permit_empty_passwords=false, strict_modes=true, service
  Automatic/running, firewall managed.
- Match criteria target nonexistent principal `tfacc-match-<RUN>`
  (User) / `tfacc-matchgrp-<RUN>` (Group) only — never `administrators`
  or the lab user; a mis-rendered block cannot affect the operator
  connection.
- `host_keys` types-only (bits omitted): existing key files preserved,
  never regenerated; fingerprints asserted capture-relative (never
  hard-coded).
- No secrets in `.tf` files (lab key path only, see provider.tf); the
  `tfacc-` prefix is parameterized by `var.run_id`.
- **Pristine precondition:** `capture_entry` fails loudly if managed
  match markers already exist (pre-fix contamination). Restore the
  pristine sshd_config out-of-band first (see Notes) — do not run this
  scenario against a contaminated file and blame the fix.

## Steps

1. `capture_entry` (203, exit 0): assert sshd Running/Automatic +
   `sshd -t` 0; assert 0 `# BEGIN terraform windows_ssh_server match`
   lines (else FAIL with operator-restore instruction); record
   fingerprints (`ssh-keygen -l` x3) and the canonical unmanaged-tail
   hash (raw file from first `Match` line to EOF, CRLF-normalized,
   trailing LF trimmed, SHA256) to `%TEMP%\tfacc-<RUN>-F35-*.txt`.
2. `apply` step1 — exit 0. Exit 1 inconsistent-result on
   `.match_blocks` = F35 regression, fail the run.
3. `plan -detailed-exitcode` step1 — 0.
4. `apply` step2 — exit 0. Inconsistent element-0/1 vanish = regression.
5. `plan -detailed-exitcode` step2 — 0.
6. `plan -detailed-exitcode` step3 (match_blocks omitted) — **must be
   0 with no replacement**. Exit 2 / tainted-replacement cascade = the
   Cycle-3 failure mode (F29 leg never cleanly proven there).
7. `destroy` step2 — exit 0.
8. `verify_zero_residue` (203, exit 0): zero BEGIN/END match markers,
   zero extra_config markers, zero `tfacc-match` residue, unmanaged
   tail hash == capture, `Match Group administrators` exactly once,
   fingerprints == capture, sshd Running/Automatic, `sshd -t` 0,
   `sshd -T` port 22 + pubkey/password yes.

`capture_entry`:

```powershell
$cfg = Join-Path $env:ProgramData 'ssh\sshd_config'
$svc = Get-Service sshd -ErrorAction SilentlyContinue
if (-not $svc -or $svc.Status.ToString() -ne 'Running') { Write-Output 'FAIL sshd not Running at entry'; exit 1 }
$sshd = Join-Path $env:WINDIR 'System32\OpenSSH\sshd.exe'
& $sshd -t; if ($LASTEXITCODE -ne 0) { Write-Output 'FAIL sshd -t nonzero at entry'; exit 1 }
$all = @(Get-Content $cfg)
$beginCount = @($all | Where-Object { $_ -eq '# BEGIN terraform windows_ssh_server match' }).Count
if ($beginCount -ne 0) { Write-Output ("FAIL pre-contaminated sshd_config: BEGIN match count=" + $beginCount + " - operator must restore the pristine config out-of-band before running regress-F35 (see README Notes)"); exit 1 }
$kg = Join-Path $env:WINDIR 'System32\OpenSSH\ssh-keygen.exe'
$fps = foreach ($n in @('ssh_host_rsa_key.pub','ssh_host_ecdsa_key.pub','ssh_host_ed25519_key.pub')) { & $kg -l -f (Join-Path $env:ProgramData ("ssh\" + $n)) }
$fps | Set-Content -Path (Join-Path $env:TEMP 'tfacc-<RUN>-F35-hostkeys.txt') -Encoding ascii -Force
$raw = Get-Content $cfg -Raw; if ($null -eq $raw) { $raw = '' }
$norm = (($raw -replace "`r`n","`n") -replace "`r","`n")
$mi = $norm.IndexOf("`nMatch ")
$tailRegion = if ($mi -ge 0) { $norm.Substring($mi + 1).TrimEnd([char]10) } else { '' }
$sha = [System.BitConverter]::ToString(([System.Security.Cryptography.SHA256]::Create()).ComputeHash([System.Text.Encoding]::ASCII.GetBytes($tailRegion))) -replace '-', ''
$sha | Set-Content -Path (Join-Path $env:TEMP 'tfacc-<RUN>-F35-tail.sha256.txt') -Encoding ascii -Force
Write-Output ("PASS capture_entry tail_sha=" + $sha)
```

`verify_zero_residue`:

```powershell
$fail = $false
$cfg = Join-Path $env:ProgramData 'ssh\sshd_config'
$all = @(Get-Content $cfg)
foreach ($pat in @('# BEGIN terraform windows_ssh_server match','# END terraform windows_ssh_server match','# BEGIN terraform windows_ssh_server extra_config','# END terraform windows_ssh_server extra_config','-F35 extra','tfacc-match-<RUN>','tfacc-matchgrp-<RUN>')) {
  $c = @($all | Where-Object { $_ -match [regex]::Escape($pat) }).Count
  if ($c -ne 0) { Write-Output ("FAIL residue [" + $pat + "] count=" + $c); $fail = $true }
}
if (@($all | Where-Object { $_ -match '^\s*Match\s+Group\s+administrators\s*$' }).Count -ne 1) { Write-Output 'FAIL administrators Match tail not exactly once'; $fail = $true }
$raw = Get-Content $cfg -Raw; if ($null -eq $raw) { $raw = '' }
$norm = (($raw -replace "`r`n","`n") -replace "`r","`n")
$mi = $norm.IndexOf("`nMatch ")
$tailRegion = if ($mi -ge 0) { $norm.Substring($mi + 1).TrimEnd([char]10) } else { '' }
$sha = [System.BitConverter]::ToString(([System.Security.Cryptography.SHA256]::Create()).ComputeHash([System.Text.Encoding]::ASCII.GetBytes($tailRegion))) -replace '-', ''
$exp = (Get-Content (Join-Path $env:TEMP 'tfacc-<RUN>-F35-tail.sha256.txt') -Raw).Trim()
if ($sha -ne $exp) { Write-Output ("FAIL unmanaged tail changed captured=" + $exp + " now=" + $sha); $fail = $true }
$sshd = Join-Path $env:WINDIR 'System32\OpenSSH\sshd.exe'
& $sshd -t; if ($LASTEXITCODE -ne 0) { Write-Output 'FAIL sshd -t nonzero'; $fail = $true }
$svc = Get-Service sshd -ErrorAction SilentlyContinue
if (-not $svc -or $svc.Status.ToString() -ne 'Running' -or $svc.StartType.ToString() -ne 'Automatic') { Write-Output 'FAIL sshd not Running/Automatic'; $fail = $true }
$kg = Join-Path $env:WINDIR 'System32\OpenSSH\ssh-keygen.exe'
$cap = @(Get-Content (Join-Path $env:TEMP 'tfacc-<RUN>-F35-hostkeys.txt'))
$now = foreach ($n in @('ssh_host_rsa_key.pub','ssh_host_ecdsa_key.pub','ssh_host_ed25519_key.pub')) { & $kg -l -f (Join-Path $env:ProgramData ("ssh\" + $n)) }
if ((Compare-Object ($cap | Sort-Object) ($now | Sort-Object)).Count -ne 0) { Write-Output 'FAIL host keys changed'; $fail = $true }
if ($fail) { exit 1 }
Write-Output 'PASS verify_zero_residue: no managed residue, unmanaged tail byte-preserved, fps stable, sshd Running/-t 0'
```

## Expected outcome

- Regressed code (@cd8ea02): step 2 exits 1 inconsistent
  (match_blocks → null); if forced past, step 4 drops block 1 and
  step 8 finds BEGIN residue — scenario FAIL.
- Fixed code: all steps exit 0 / detailed_exit 0, step 8 zero-residue.

## Notes

- **Contaminated-file note (lab leftover from Cycle 3):** files already
  containing pre-fix orphan segments (stray BEGIN lines in globals +
  orphan Match blocks without markers) cannot be auto-cleaned by the
  fixed provider: orphan Match blocks are indistinguishable from the
  genuine unmanaged tail, and unmanaged preservation must win — the
  fixed provider must NOT heuristically delete them. Operator restores
  the pristine sshd_config out-of-band once (legacy-defaults form,
  `sshd -t` re-asserted), then runs this scenario. `capture_entry`
  enforces exactly that precondition.
- This scenario also re-proves the F29 `match_blocks` omit leg live
  (step 6), which Cycle 3 never reached cleanly (tainted cascade).
- The unmanaged-tail hash covers `Match Group administrators` plus any
  operator sentinel seeded out-of-band before capture; seed nothing
  between capture and verify.
