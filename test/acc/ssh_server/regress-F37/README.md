# regress-F37 — Comment-only .pub drift must not churn host_key_fingerprints

## Scenario metadata (lab-runner readable; repo convention keeps it in README)

```yaml
id: regress-F37
category: drift # .pub comment-field drift vs fingerprint projection
targets: [resource, datasource]
risk: guarded # types-only host_keys (no regeneration), .pub comment field only, private keys never touched, no restart lever
timeout_minutes: 30
description: >
  Apply the proven connection-safe base (host_keys declared for all 3
  types, bits omitted, log_level VERBOSE, twin datasource; F21
  convergence apply included), plan empty. Then an external step
  rewrites ONLY the comment field of ssh_host_ed25519_key.pub (blob,
  bits, SHA256 token unchanged; no restart). KEY: the regular plan
  MUST stay detailed-exit 0 — post-fix host_key_fingerprints carries
  bare SHA256 tokens (matching host_keys[].fingerprint), so a comment
  is invisible to it. Resource and datasource tokens must agree.
  Restore the .pub byte-identical: plan MUST stay 0 again. Destroy.
  Regressed @cd8ea02: both post-drift and post-restore plans exit 2
  naming only host_key_fingerprints (whole ssh-keygen -l line changed
  in the comment field). Run-id substitution: substitute <RUN> in the
  PowerShell blocks and <RUN_ID> in the lab201 state path below.
steps:
  - {action: external, on: lab203, ps: capture_entry, expect: {exit: 0}}
  - {action: apply, file_set: ., expect: {exit: 0}, note: "base apply (resource + twin datasource)"}
  - {action: apply, file_set: ., expect: {exit: 0}, note: "F21 convergence apply: persists ds outputs read post-create; resource must be a no-op"}
  - {action: plan, file_set: ., expect: {detailed_exit: 0}}
  - {action: external, on: lab203, ps: drift_pub_comment, expect: {exit: 0}}
  - {action: plan, file_set: ., expect: {detailed_exit: 0}, note: "KEY assertion: comment-only drift must plan empty (regressed code exits 2 on host_key_fingerprints)"}
  - {action: apply, file_set: ., expect: {exit: 0}, note: "converged no-op after drift (persists refreshed outputs for the ds check; must not restart or rotate)"}
  - {action: external, on: lab201, ps: ds_tokens_check, expect: {exit: 0}}
  - {action: external, on: lab203, ps: restore_pub, expect: {exit: 0}}
  - {action: plan, file_set: ., expect: {detailed_exit: 0}, note: "KEY assertion 2: after byte-identical restore the plan must also stay empty (regressed code exits 2 reverting the whole line)"}
  - {action: destroy, file_set: ., expect: {exit: 0}}
  - {action: external, on: lab203, ps: verify_final, expect: {exit: 0}}
verify_ps: fingerprint TOKENS == capture_entry capture (all 3 types), ed25519 .pub sha == capture, sshd Running/Automatic, sshd -t 0, transport -T intact
cleanup_ps: remove %TEMP% tfacc-<RUN>-F37-* capture files (.pub.bak, sha/token/fps txts) after verify_final
```

## Context

Finding F37 (campaign RUN `2612200339`, scenario
`03-drift-hostkey-pub-comment`, commit `cd8ea02`): a comment-only
rewrite of `ssh_host_ed25519_key.pub` (blob/token/bits unchanged)
produced plan detailed-exit 2 naming only `host_key_fingerprints`
(whole line `... system@WIN-G6T8CUJDV62 (ED25519)` ->
`... tfacc-2612200339-03drift (ED25519)`), and the byte-identical
restore produced exit 2 again. `host_keys[].fingerprint`,
`config_hash`, and ds==resource token equality were unaffected.

Root cause: `Get-HostKeyFingerprints`
(internal/winclient/ssh_server.go) returns whole `ssh-keygen -l`
lines, while the resource schema promises "SHA256 fingerprints ...
as reported by ssh-keygen" (datasource schema says whole lines —
twin split-brain) and nested `host_keys[].fingerprint` is a bare
token documented "changes iff the key material changes".
Fix contract (findings.yaml F37): project the SHA256 token
(field 1, same parse as `Get-HostKeyInfo`) on both twins, align
schema descriptions, regen docs, CHANGELOG the output-shape change.
F23 restart verification token-normalizes either shape
(`sshServerFingerprintToken`), so it is unaffected;
`host_keys[].fingerprint` outputs do not change.

**Expected output-shape change (post-fix):** every
`host_key_fingerprints` element is now a bare `SHA256:...` token
matching `host_keys[].fingerprint` — no bits, comment, or `(TYPE)`
suffix. Consumers needing those fields use `host_keys[]`
(type/bits/path/public_key), which already exposes them.

Seed provenance: RUN `2612200339` scenario
`03-drift-hostkey-pub-comment/step2` verbatim (types-only host_keys +
VERBOSE + twin + the two fingerprint outputs), proven live in
Cycle 3. This is the versioned form.

## Hard safety

- Connection-safe pins: port 22, password+pubkey auth on,
  permit_empty_passwords=false, strict_modes=true, service
  Automatic/running, firewall managed.
- Types-only `host_keys` (bits omitted, no rotation token): existing
  key files are preserved, never regenerated. The ONLY drift is the
  ed25519 `.pub` comment field (third field); the blob (second field)
  and the private key are never written. `sshd -t` + token/bits
  equality are asserted in the drift step itself.
- No swap of `.pub` CONTENTS between key types (forbidden shape,
  Cycle-3 scenario 06): per-path fingerprint/type would be undefined
  and any repair race against live trust-anchored keys is exactly the
  window campaigns must never open.
- No secrets in `.tf` files (lab key path only); no fingerprint value
  is hard-coded — all assertions are capture-relative.

## Steps

1. `capture_entry` (203, exit 0): `ssh-keygen -l` x3 to
   `%TEMP%\tfacc-<RUN>-F37-hostkeys.txt` (bits parsed numerically;
   no value assumed); byte-copy ed25519 `.pub` to
   `tfacc-<RUN>-F37-ed25519.pub.bak` + its SHA256 and its token
   (field 1) to txts; assert sshd Running + `sshd -t` 0.
2. `apply` — exit 0 (restart-triggering if log_level/host_keys
   converge; F23-verified by the provider).
3. `apply` again — exit 0 (F21 convergence: twin datasource read
   pre-create on step 2 persists converged outputs here; resource
   must be a no-op, fingerprints identical).
4. `plan -detailed-exitcode` — 0.
5. `drift_pub_comment` (203, exit 0): rewrite the ed25519 `.pub` as
   `<type> <blob> tfacc-<RUN>-F37drift` (blob untouched, in-place so
   ACL is preserved); assert `ssh-keygen -l` bits_int + token ==
   capture, `sshd -t` 0, sshd still Running (no restart performed).
6. `plan -detailed-exitcode` — **must be 0**. Exit 2 naming
   `host_key_fingerprints` = F37 regression, fail the run.
7. `apply` — exit 0 converged no-op (hash-equal; must not restart,
   rotate, or rewrite the `.pub` comment back).
8. `ds_tokens_check` (201, exit 0): parse `_work\terraform.tfstate`;
   resource and datasource `host_key_fingerprints` lists equal,
   every element bare-token shaped (`^SHA256:...$`), and ed25519
   `host_keys[].fingerprint` tokens equal across twins.
9. `restore_pub` (203, exit 0): byte-copy the `.bak` back over the
   `.pub`; assert SHA256 == capture and token/bits == capture.
10. `plan -detailed-exitcode` — **must be 0** (regressed code exits 2
    reverting its whole-line value).
11. `destroy` — exit 0 (baseline defaults restored; key FILES
    preserved — destroy never deletes host keys).
12. `verify_final` (203, exit 0): token set == capture, ed25519
    `.pub` SHA256 == capture, sshd Running/Automatic, `sshd -t` 0.

`capture_entry`:

```powershell
$sshDir = Join-Path $env:ProgramData 'ssh'
$kg = Join-Path $env:WINDIR 'System32\OpenSSH\ssh-keygen.exe'
$names = @('ssh_host_rsa_key.pub','ssh_host_ecdsa_key.pub','ssh_host_ed25519_key.pub')
$lines = foreach ($n in $names) { & $kg -l -f (Join-Path $sshDir $n) }
$lines | Set-Content -Path (Join-Path $env:TEMP 'tfacc-<RUN>-F37-hostkeys.txt') -Encoding ascii -Force
$pub = Join-Path $sshDir 'ssh_host_ed25519_key.pub'
Copy-Item $pub (Join-Path $env:TEMP 'tfacc-<RUN>-F37-ed25519.pub.bak') -Force
$pubSha = (Get-FileHash $pub -Algorithm SHA256).Hash
$pubSha | Set-Content -Path (Join-Path $env:TEMP 'tfacc-<RUN>-F37-ed25519.pub.sha256.txt') -Encoding ascii -Force
$f = @(([string]$lines[2]) -split '\s+')
if ([int]$f[0] -ne 256 -or $f[1] -notmatch '^SHA256:') { Write-Output ("FAIL unparsable ed25519 -l line: " + $lines[2]); exit 1 }
$f[1] | Set-Content -Path (Join-Path $env:TEMP 'tfacc-<RUN>-F37-ed25519.token.txt') -Encoding ascii -Force
$svc = Get-Service sshd -ErrorAction SilentlyContinue
if (-not $svc -or $svc.Status.ToString() -ne 'Running') { Write-Output 'FAIL sshd not Running at capture'; exit 1 }
$sshd = Join-Path $env:WINDIR 'System32\OpenSSH\sshd.exe'
& $sshd -t; if ($LASTEXITCODE -ne 0) { Write-Output 'FAIL sshd -t nonzero at capture'; exit 1 }
Write-Output ("PASS capture_entry ed25519_token=" + $f[1] + " pubsha=" + $pubSha)
```

`drift_pub_comment`:

```powershell
$sshDir = Join-Path $env:ProgramData 'ssh'
$pub = Join-Path $sshDir 'ssh_host_ed25519_key.pub'
$parts = @(((Get-Content $pub -Raw).Trim()) -split '\s+')
if ($parts.Count -lt 2) { Write-Output 'FAIL unparsable .pub'; exit 1 }
$new = $parts[0] + ' ' + $parts[1] + ' tfacc-<RUN>-F37drift'
[System.IO.File]::WriteAllText($pub, $new + "`n", [System.Text.Encoding]::ASCII)
$kg = Join-Path $env:WINDIR 'System32\OpenSSH\ssh-keygen.exe'
$line = (& $kg -l -f $pub)
$f = @(([string]$line) -split '\s+')
$expTok = (Get-Content (Join-Path $env:TEMP 'tfacc-<RUN>-F37-ed25519.token.txt') -Raw).Trim()
if ([int]$f[0] -ne 256 -or $f[1] -ne $expTok) { Write-Output ("FAIL drift moved token/bits: " + $line); exit 1 }
$sshd = Join-Path $env:WINDIR 'System32\OpenSSH\sshd.exe'
& $sshd -t; if ($LASTEXITCODE -ne 0) { Write-Output 'FAIL sshd -t nonzero after drift'; exit 1 }
$svc = Get-Service sshd -ErrorAction SilentlyContinue
if (-not $svc -or $svc.Status.ToString() -ne 'Running') { Write-Output 'FAIL sshd not Running after drift'; exit 1 }
Write-Output ("PASS drift_pub_comment token unchanged " + $f[1] + " (-l: " + $line + ")")
```

`ds_tokens_check` (201; substitute `<RUN_ID>` = campaign run id):

```powershell
$state = 'C:\lab\terraform-windows-test\acc\ssh_server\<RUN_ID>\regress-F37\_work\terraform.tfstate'
if (-not (Test-Path $state)) { Write-Output ("FAIL tfstate not found: " + $state); exit 1 }
$j = Get-Content $state -Raw | ConvertFrom-Json
$res = @($j.resources | Where-Object { $_.type -eq 'windows_ssh_server' -and $_.mode -eq 'managed' } | ForEach-Object { $_.instances } | ForEach-Object { $_.attributes })[0]
$ds  = @($j.resources | Where-Object { $_.type -eq 'windows_ssh_server' -and $_.mode -eq 'data'    } | ForEach-Object { $_.instances } | ForEach-Object { $_.attributes })[0]
if ($null -eq $res -or $null -eq $ds) { Write-Output 'FAIL state missing resource/data instances'; exit 1 }
$rf = @($res.host_key_fingerprints); $df = @($ds.host_key_fingerprints)
if (($rf -join '|') -ne ($df -join '|')) { Write-Output ("FAIL res!=ds fingerprints res=" + ($rf -join ',') + " ds=" + ($df -join ',')); exit 1 }
foreach ($v in $rf) { if ($v -notmatch '^SHA256:[A-Za-z0-9+/]+={0,2}$') { Write-Output ("FAIL fingerprint element not a bare token (whole-line shape?): " + $v); exit 1 } }
$rt = @($res.host_keys | Where-Object { $_.type -eq 'ed25519' })[0].fingerprint
$dt = @($ds.host_keys  | Where-Object { $_.type -eq 'ed25519' })[0].fingerprint
if ($rt -ne $dt) { Write-Output ("FAIL ed25519 host_keys tokens differ res=" + $rt + " ds=" + $dt); exit 1 }
Write-Output ("PASS ds_tokens_check res==ds tokens, ed25519 host_keys token=" + $rt)
```

`restore_pub`:

```powershell
$sshDir = Join-Path $env:ProgramData 'ssh'
$pub = Join-Path $sshDir 'ssh_host_ed25519_key.pub'
Copy-Item (Join-Path $env:TEMP 'tfacc-<RUN>-F37-ed25519.pub.bak') $pub -Force
$nowSha = (Get-FileHash $pub -Algorithm SHA256).Hash
$expSha = (Get-Content (Join-Path $env:TEMP 'tfacc-<RUN>-F37-ed25519.pub.sha256.txt') -Raw).Trim()
if ($nowSha -ne $expSha) { Write-Output ("FAIL restore not byte-identical now=" + $nowSha + " capture=" + $expSha); exit 1 }
$sshd = Join-Path $env:WINDIR 'System32\OpenSSH\sshd.exe'
& $sshd -t; if ($LASTEXITCODE -ne 0) { Write-Output 'FAIL sshd -t nonzero after restore'; exit 1 }
Write-Output 'PASS restore_pub byte-identical'
```

`verify_final`:

```powershell
$sshDir = Join-Path $env:ProgramData 'ssh'
$kg = Join-Path $env:WINDIR 'System32\OpenSSH\ssh-keygen.exe'
$cap = @(Get-Content (Join-Path $env:TEMP 'tfacc-<RUN>-F37-hostkeys.txt'))
$now = foreach ($n in @('ssh_host_rsa_key.pub','ssh_host_ecdsa_key.pub','ssh_host_ed25519_key.pub')) { (& $kg -l -f (Join-Path $sshDir $n)) -replace '^(.*SHA256:\S+).*$','$1' }
$capTok = @($cap | ForEach-Object { $_ -replace '^(.*SHA256:\S+).*$','$1' })
if ((Compare-Object ($capTok | Sort-Object) ($now | Sort-Object)).Count -ne 0) { Write-Output 'FAIL fingerprint tokens changed end-to-end'; exit 1 }
$svc = Get-Service sshd -ErrorAction SilentlyContinue
if (-not $svc -or $svc.Status.ToString() -ne 'Running' -or $svc.StartType.ToString() -ne 'Automatic') { Write-Output 'FAIL sshd not Running/Automatic'; exit 1 }
$sshd = Join-Path $env:WINDIR 'System32\OpenSSH\sshd.exe'
& $sshd -t; if ($LASTEXITCODE -ne 0) { Write-Output 'FAIL sshd -t nonzero'; exit 1 }
Write-Output 'PASS verify_final tokens stable, sshd Running/Automatic, -t 0'
```

## Expected outcome

- Regressed code (@cd8ea02): step 6 exits 2 (only
  `host_key_fingerprints` whole-line diff) and step 10 exits 2 again —
  scenario FAIL. Steps 7-8 pass token equality either way (the token
  surface was always correct; only the list churns).
- Fixed code: steps 6 and 10 detailed-exit 0; step 8 token-shape and
  res==ds asserts pass; destroy leaves keys untouched.

## Notes

- Deviations from a minimal apply→plan→drift→plan sketch, both forced
  by proven campaign semantics: the F21 convergence apply (step 3, the
  twin datasource is read pre-create on step 2) and the post-drift
  convergence apply (step 7, persists refreshed outputs the ds check
  reads — same sequencing as Cycle-3 03 steps 4-6/10-11).
- The drifted `.pub` comment is healed by the byte-identical restore
  (step 9), not by the provider: a post-fix apply must not rewrite
  host key files. If a future provider change normalizes `.pub`
  comments from private keys, step 9's capture comparison still holds
  (restore writes the captured bytes regardless).
- Real key-material changes must still diff after the fix (token
  changes ⇒ computed list changes ⇒ plan exit 2). That leg is
  regress-F23's rotation contract via `host_keys[].fingerprint`;
  this scenario pins the comment-only empty-plan side.
