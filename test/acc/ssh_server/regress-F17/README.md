# regress-F17 — Non-ASCII key content must be rejected cleanly, pre-write

## Scenario metadata (lab-runner readable; repo convention keeps it in README)

```yaml
id: regress-F17
category: inputs # negative: non-ASCII content clean rejection
targets: [resource]
risk: guarded # full apply expecting failure; rejection is pre-transport by design, but a validation regression would write to the shared keys file
timeout_minutes: 30
description: >
  Apply one inert dummy key for adminlocalecritel whose comment token
  contains a non-ASCII accented letter (cafe) and an emoji. Must exit 1 with
  an invalid_config diagnostic containing "must be ASCII (printable
  characters, tab or newline); found non-ASCII/control character", write
  nothing (keys file byte-identical vs the recorded pre-apply baseline),
  and leave no state, so destroy is a no-op. Run-id substitution:
  var.prefix defaults to tfacc-2612181945; on reuse pass
  -var prefix=tfacc-<RUN> and substitute the same token below.
steps:
  - {action: external, on: lab203, ps: record_preapply_baseline, expect: {exit: 0}}
  - {action: apply, file_set: ., expect: {exit: 1, error_contains: "must be ASCII (printable characters, tab or newline); found non-ASCII/control character"}}
  - {action: external, on: lab203, ps: assert_byte_identical_no_block, expect: {exit: 0}}
  - {action: destroy, expect: {exit: 0}}
  - {action: external, on: lab203, ps: cleanup_noop_reassert, expect: {exit: 0}}
verify_ps: semantic singleton baseline (config directives once + Match tail, effective baseline via sshd -t/-T, keys baseline-10 multiset, strict ACLs, Running/Automatic; hashes observed only)
cleanup_ps: noop_reassert (strict no-write re-assert vs recorded pre-apply baseline, then remove the baseline txt; failing here means the rejection regressed to write-then-fail - escalate, do not strip)
```

## Context

F17 (cycle 3, run 2612181945, scenario `14-inputs-negative-unicode-rejected`,
live on the pre-fix binary): `terraform apply` wrote the managed block and
then failed exit 1:

```text
Error: Provider produced inconsistent result after apply
.authorized_keys["adminlocalecritel"]: was
cty.StringVal("ssh-ed25519 AAAAINERTUNI1 tfacc-2612181945-café-key-🔑"), but
now cty.StringVal("ssh-ed25519 AAAAINERTUNI1 tfacc-2612181945-caf?-key-??")
```

Mechanism: the transport carries Unicode faithfully, but every key-file
write used `Set-Content -Encoding ascii`, which replaces non-ASCII
characters with `?`. Read-back therefore differed from the plan and
Terraform rejected the CREATE **after** the mangled block had landed on
disk (13-line file; destroy had to strip it again).

Fix: content validation pre-transport (`validateSSHServerKeyContent`):
every rune must be tab/CR/LF or printable ASCII (0x20-0x7E); anything else
is `invalid_config` before any remote call. UTF-8 writes were rejected for
this fix (PowerShell 5.1 UTF-8 writes a BOM that risks the first key line
under StrictModes, and re-decoding possibly-ANSI unmanaged baseline
content would touch 5 write + 5 read sites). Contract change: accented
comment text is now rejected instead of mangled; valid key blobs are ASCII
by construction and unaffected; empty content (dropped-user injection)
still passes. Live pin (rerun2, scenario 14 PASS): apply exit 1
`Invalid sshd configuration during Create` naming the first offending
rune, keys file byte-identical pre/post, no block/state, `sshd -t` clean.
The neighbouring multiline-ASCII scenario (13) proves legitimate
multi-line ASCII content is not false-rejected.

## Hard safety (non-negotiable)

- Port stays 22: `port` is omitted (null) in the resource in `main.tf`.
  Never set another port.
- Both auth methods stay on: `password_authentication = true`,
  `pubkey_authentication = true`, `permit_empty_passwords = false`.
- sshd is never stopped: `service_state = "running"`, `strict_modes = true`
  converged at the live baseline (restart-free), no `service_startup` pin.
- `firewall_enabled` is never `false`: it stays omitted (null, untouched).
- Dummy keys only: one inert dummy blob (no private counterpart) for
  `adminlocalecritel`; the non-ASCII characters live only in its comment
  token in `main.tf`, never in any PowerShell assert. No Windows users
  are created.
- Singleton baseline restore: this scenario writes nothing by design; the
  destroy is a no-op and the semantic baseline (config directives once +
  Match tail, keys baseline-10 multiset, strict ACLs, sshd Running) is
  asserted at entry and verify. The pre/post byte-identity check compares
  against a hash **recorded at entry on 203** (in a `%TEMP%` txt file,
  never in the repo) — no hash value is hard-coded or versioned here.
- Run-id substitution: `tfacc-2612181945` is the cycle-3 run id from the
  repro source. On reuse, substitute one `tfacc-<RUN>` token consistently
  (`-var prefix=tfacc-<RUN>`, PowerShell blocks, baseline filenames). No
  secret and no state is versioned in this directory.

## Steps

1. On 203, record the pre-apply baseline (external, exit 0): assert entry
   state (10-line unmanaged keys, 0 markers, 0 `tfacc-2612181945` residue,
   baseline-10 comment multiset, strict ACL, `sshd -t` clean), then record
   SHA256 + full comment sequence + owner + one-line `icacls` output to
   `%TEMP%\tfacc-2612181945-unicode-rejected-baseline.txt` on 203 (never
   in the repo). This recorded tuple is the post-apply comparison target.
2. `terraform init` → exit 0.
3. `terraform apply -auto-approve -input=false -no-color` → **exit 1**
   with an `Invalid sshd configuration during Create` diagnostic whose
   (whitespace-normalized) text contains:
   `must be ASCII (printable characters, tab or newline); found non-ASCII/control character`
   Terraform may wrap the diagnostic across lines; matchers must
   whitespace-normalize before substring matching (rerun2 harness lesson).
   Exit 0, or an inconsistent-result error, is a FAIL — both mean the
   rejection regressed (write-then-fail was the pre-fix behaviour).
4. On 203, post-rejection assert (external, exit 0): keys file
   **byte-identical** vs the recorded pre-apply baseline (recorded SHA256
   equal, comment sequence equal, owner equal, one-line `icacls` equal),
   exactly 10 lines, 0 BEGIN/END markers, 0 `tfacc-2612181945` residue (no
   managed block was written), `sshd -t` clean, sshd Running. Any marker,
   residue or hash change fails this scenario.
5. `terraform destroy -auto-approve -input=false -no-color` → exit 0
   (no-op: the rejected CREATE left no state entry).
6. On 203, cleanup twin (external, exit 0): strict no-write re-assert —
   same byte-identity checks as step 4, `sshd -t` clean, Running — then
   remove the baseline txt. A block present here would mean the rejection
   regressed to write-then-fail: escalate with the file preserved, do not
   strip it as "cleanup" (that would mask the regression).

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
adminlocalecritel@LAB-WINDOCKER-01, openchamber@b92d2485bb39), 0 markers,
0 `tfacc-2612181945` residue, owner recorded in
`{BUILTIN\Administrators, NT AUTHORITY\SYSTEM}`, strict ACL, sshd
Running/Automatic. Hashes printed observed-only; the byte-identity
assertion itself lives in steps 1/4/6 against the recorded baseline,
because this scenario's contract is that the file changes **never** —
unlike provider-rewritten files elsewhere, no hash is asserted at verify.

## cleanup_ps (no-write re-assert; removes only the recorded baseline txt)

```powershell
$AdminKeys = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
$stateFile = Join-Path $env:TEMP 'tfacc-2612181945-unicode-rejected-baseline.txt'
if (-not (Test-Path $stateFile)) { Write-Output 'FAIL recorded pre-apply baseline missing'; exit 1 }
$base = @{}
Get-Content -Path $stateFile | ForEach-Object { if ($_ -match '^([^=]+)=(.*)$') { $base[$Matches[1]] = $Matches[2] } }
$keyRaw = Get-Content -Path $AdminKeys -Raw
if ($keyRaw -match '(?m)^# BEGIN terraform') { Write-Output 'FAIL BEGIN marker present (rejected apply must write nothing) - escalate, do not strip'; exit 1 }
if ($keyRaw -match '(?m)^# END terraform') { Write-Output 'FAIL END marker present - escalate, do not strip'; exit 1 }
if ($keyRaw.Contains('tfacc-2612181945')) { Write-Output 'FAIL tfacc residue present - escalate, do not strip'; exit 1 }
$keyHash = (Get-FileHash -Path $AdminKeys -Algorithm SHA256).Hash
Write-Output "CLEANUP_EXT hash=$keyHash base=$($base['KEYS_SHA256'])"
if ($keyHash -ne $base['KEYS_SHA256']) { Write-Output 'FAIL keys hash differs from recorded pre-apply baseline - escalate, do not strip'; exit 1 }
# ... then the same baseline-10 multiset/owner/one-line-icacls equality
# checks as step 4, sshd -t clean, sshd Running; on success only:
Remove-Item -Path $stateFile -Force -ErrorAction SilentlyContinue
Write-Output 'ASSERT_OK cleanup no-op re-assert: keys byte-identical vs pre-apply, no block written, sshd -t clean + Running; baseline txt removed'
```

## Notes

- A full `apply` (not plan-only) is kept because the rejection is Create-time
  Go validation with no schema validator on content — exactly like the
  invalid-username negative. Zero remote writes is the design, asserted
  by byte identity, not assumed.
- The first offending rune in this payload is the accented letter; the
  assert substring intentionally stops before `%U` so log/tool encoding of
  the emoji never becomes part of the contract.
- The dummy blob has no private counterpart and is never used for login;
  it carries no secret. The real lab admin keys are only read.
