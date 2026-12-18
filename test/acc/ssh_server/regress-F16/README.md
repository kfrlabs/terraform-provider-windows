# regress-F16 — Empty-map authoritative removal must round-trip as an empty map

## Scenario metadata (lab-runner readable; repo convention keeps it in README)

```yaml
id: regress-F16
category: inputs # authoritative empty-map removal of managed keys
targets: [resource]
risk: guarded # touches the shared administrators_authorized_keys; dummy key only, singleton baseline restored by the empty apply + destroy
timeout_minutes: 30
description: >
  Manage one inert dummy tfacc key for adminlocalecritel (13-line keys file:
  baseline-10 + BEGIN/content/END own lines), then apply authorized_keys = {}
  (empty map): must exit 0 with MapValEmpty state, block stripped, baseline-10
  intact. Follow-up plans against {} and against the omitted attribute must
  both be empty (detailed-exit 0) — the second catches an Update-only fix
  that loses MapValEmpty on Read refresh. Destroy restores the semantic
  singleton baseline. Run-id substitution: var.prefix defaults to
  tfacc-2612181945; on reuse pass -var prefix=tfacc-<RUN> and substitute the
  same token in every PowerShell block and baseline filename below.
steps:
  - {action: external, on: lab203, ps: entry_spotcheck_baseline10, expect: {exit: 0}}
  - {action: apply, file_set: ., vars: {keys_mode: managed}, expect: {exit: 0}}
  - {action: external, on: lab203, ps: verify_managed_13_lines, expect: {exit: 0}}
  - {action: plan, file_set: ., vars: {keys_mode: managed}, expect: {detailed_exit: 0}}
  - {action: apply, file_set: ., vars: {keys_mode: empty}, expect: {exit: 0}}
  - {action: external, on: lab203, ps: verify_block_gone_10_lines, expect: {exit: 0}}
  - {action: plan, file_set: ., vars: {keys_mode: empty}, expect: {detailed_exit: 0}}
  - {action: apply, file_set: ., vars: {keys_mode: omitted}, expect: {exit: 0}}
  - {action: plan, file_set: ., vars: {keys_mode: omitted}, expect: {detailed_exit: 0}}
  - {action: destroy, file_set: ., vars: {keys_mode: empty}, expect: {exit: 0}}
  - {action: external, on: lab203, ps: verify_baseline10_after_destroy, expect: {exit: 0}}
verify_ps: semantic singleton baseline (config directives once + Match tail, effective baseline via sshd -t/-T, keys baseline-10 multiset, strict ACLs, Running/Automatic; hashes observed only)
cleanup_ps: validate_then_write_range_strip (no-op when destroy already stripped the block; refuses to write on any glued/invalid kept line)
```

## Context

F16 (cycle 3, run 2612181945, scenario `11-inputs-keys-empty-map`, live on
the pre-fix binary): the managed apply succeeded (13 lines, empty plan),
then `apply` with `authorized_keys = tomap({})` stripped the managed block
server-side correctly but exited 1:

```text
Error: Provider produced inconsistent result after apply
.authorized_keys: was cty.MapValEmpty(cty.String), but now null
```

Mechanism: the planned value was correct (`{}` plans `MapValEmpty`, Update
injects the dropped prior user as an explicit empty entry, the winclient
admin branch strips the block). The empty-vs-unmanaged distinction was then
lost in the state projection: `sshServerModelFromState` mapped an empty
observed key set to a null map unconditionally. The host genuinely cannot
distinguish "explicitly emptied by `{}`" from "never managed" (both are "no
managed blocks"), so intent must come from the layer that sees the plan.

Fix (provider layer only, no winclient change): a keys hint is threaded
into the projection — plan value on Create/Update, prior state on Read,
null on Import. Empty observed + non-null known-empty hint projects to
`MapValEmpty`; non-empty observed always wins verbatim; otherwise null.
Live pin (rerun2, scenario 11 PASS): empty-map apply exit 0, block gone,
plan against `{}` detailed-exit 0 **and** plan against the omitted
attribute detailed-exit 0 (the second empty plan is what catches a fix
that patches Update but not Read), destroy back to baseline-10.

Contract under test: a non-null empty map is authoritative removal and
projects to an empty map in state, held across Read refresh. Null
(attribute omitted) still means "leave key files untouched" — that
counterpart is scenario 12, not this one.

## Hard safety (non-negotiable)

- Port stays 22: `port` is omitted (null) in the resource in `main.tf`.
  Never set another port.
- Both auth methods stay on: `password_authentication = true`,
  `pubkey_authentication = true`, `permit_empty_passwords = false`.
- sshd is never stopped: `service_state = "running"`, `strict_modes = true`
  is converged to the live baseline (restart-free), no `service_startup` pin.
- `firewall_enabled` is never `false`: it stays omitted (null, untouched).
- Dummy keys only: the single managed key is an inert `tfacc-2612181945`
  dummy (invalid-length blob, no private counterpart) for
  `adminlocalecritel` in the shared `administrators_authorized_keys` file.
  No Windows users are created; no other username is ever managed.
- Singleton baseline restore: the empty-map apply and the final destroy
  restore the semantic baseline (sshd_config directives once + Match tail,
  keys = baseline-10 comment multiset, strict ACLs, sshd Running). File
  hashes are recorded observed-only on provider-rewritten files; the
  asserts are line counts, comment multisets, owners and ACLs.
- Run-id substitution: `tfacc-2612181945` is the cycle-3 run id from the
  repro source. On reuse, substitute one `tfacc-<RUN>` token consistently
  (`-var prefix=tfacc-<RUN>`, PowerShell blocks, baseline filenames). No
  secret and no state is versioned in this directory.

## Steps

1. On 203, entry spot-check (external, exit 0): keys file is the 10-line
   unmanaged baseline (own lines, zero `BEGIN terraform` markers),
   `sshd -t` clean. Fail here (`scenario_error`) if the lab is not at the
   semantic baseline; repair the lab outside this scenario first.
2. `terraform init` → exit 0.
3. `terraform apply -auto-approve -input=false -no-color
   -var="keys_mode=managed"` → exit 0.
4. On 203, verify managed block (external, exit 0): exactly **13 lines**
   (10 baseline + BEGIN + dummy + END), 0 blank lines, BEGIN/END own-lines
   exactly once each for `user:adminlocalecritel`, dummy line exactly once,
   unmanaged baseline-10 comment multiset intact (comments of lines that
   are neither markers nor the dummy), zero literal `\r\n` glue, owner
   `NT AUTHORITY\SYSTEM`, strict ACL (only `SYSTEM:(F)` +
   `Administrators:(F)`, no `(I)`), `sshd -t` clean, sshd Running.
5. `terraform plan -detailed-exitcode -input=false -no-color
   -var="keys_mode=managed"` → detailed-exit 0 (empty).
6. `terraform apply -auto-approve -input=false -no-color
   -var="keys_mode=empty"` → exit 0. This is the F16 assertion: the state
   must be the empty map (`MapValEmpty`); pre-fix this apply exited 1
   inconsistent even though the strip landed.
7. On 203, verify authoritative removal (external, exit 0): exactly
   **10 lines**, 0 BEGIN/END markers, 0 `tfacc-2612181945` residue, full
   baseline-10 comment multiset (vlnguyen@, mmekkas@, asaintpierre@,
   fsallet@ ×2, qriverola@, mbouajaj@, gtechi@,
   adminlocalecritel@LAB-WINDOCKER-01, openchamber@b92d2485bb39), 0 blank
   lines, owner `NT AUTHORITY\SYSTEM`, strict ACL, `sshd -t` clean.
8. `terraform plan -detailed-exitcode -input=false -no-color
   -var="keys_mode=empty"` → detailed-exit 0. A diff here means the
   Read-preservation half of the fix regressed (perpetual null-projection
   diff), even if step 6 passed.
9. `terraform apply -auto-approve -input=false -no-color
   -var="keys_mode=omitted"` → exit 0 (null config plans the prior
   `MapValEmpty`; no-op convergence from the empty state), then
   `terraform plan -detailed-exitcode -var="keys_mode=omitted"` →
   detailed-exit 0.
10. `terraform destroy -auto-approve -input=false -no-color
    -var="keys_mode=empty"` → exit 0.
11. On 203, post-destroy verify (external, exit 0): keys back to the
    10-line baseline, no markers, no `tfacc-2612181945` residue,
    baseline-10 multiset, `sshd -t` clean, sshd Running. Key login still
    works — proven implicitly: every provider/verify command authenticates
    with the lab key.

## verify_ps (read-only; run after destroy/cleanup)

Semantic singleton baseline. Hashes are printed observed-only and asserted
nowhere (the provider legitimately rewrites and reorders both files):

```powershell
$CfgPath = Join-Path $env:ProgramData 'ssh\sshd_config'
$cfgRaw = Get-Content -Path $CfgPath -Raw
if ($cfgRaw.Contains('\r\n')) { Write-Output 'FAIL verify cfg literal glue'; exit 1 }
Write-Output ("CFG_SHA256_OBSERVED=" + (Get-FileHash $CfgPath -Algorithm SHA256).Hash + " (recorded only)")
$cfgSplit = @($cfgRaw -split "`r?`n")
$matchIdx = -1
for ($i = 0; $i -lt $cfgSplit.Count; $i++) { if ($cfgSplit[$i] -match '^\s*Match\b') { $matchIdx = $i; break } }
if ($matchIdx -le 0) { Write-Output 'FAIL verify Match missing'; exit 1 }
$globalLines = @($cfgSplit[0..($matchIdx - 1)])
foreach ($spec in @(
  @{ Label = 'Port 22'; Pattern = '^\s*Port\s+22\s*$' }
  @{ Label = 'PasswordAuthentication yes'; Pattern = '^\s*PasswordAuthentication\s+yes\s*$' }
  @{ Label = 'PubkeyAuthentication yes'; Pattern = '^\s*PubkeyAuthentication\s+yes\s*$' }
  @{ Label = 'PermitEmptyPasswords no'; Pattern = '^\s*PermitEmptyPasswords\s+no\s*$' }
  @{ Label = 'StrictModes yes'; Pattern = '^\s*StrictModes\s+yes\s*$' }
  @{ Label = 'AuthorizedKeysFile global'; Pattern = '^\s*AuthorizedKeysFile\s+\.ssh/authorized_keys\s*$' }
  @{ Label = 'Subsystem'; Pattern = '^\s*Subsystem\s+\S+' }
  @{ Label = 'AllowGroups'; Pattern = '^\s*AllowGroups\s+\S+' }
)) {
  $c = @($globalLines | Where-Object { $_ -match $spec.Pattern }).Count
  Write-Output "CFG_GLOBAL label=$($spec.Label) count=$c"
  if ($c -ne 1) { Write-Output "FAIL verify CFG_GLOBAL '$($spec.Label)' count=$c"; exit 1 }
}
```

Then the keys half of the same semantic baseline: exactly 10 lines, 0
blank lines, zero `BEGIN terraform` markers, zero `tfacc-2612181945`
residue, baseline-10 comment multiset (each line exactly 3 tokens; counts
per prefix as in step 7), owner recorded (in
`{BUILTIN\Administrators, NT AUTHORITY\SYSTEM}`), `icacls` only
`SYSTEM:(F)` + `Administrators:(F)` with no `(I)`, `sshd -t` clean,
`sshd -T -C user=adminlocalecritel,...` effective baseline
(`port 22`, password/pubkey yes, `permitemptypasswords no`,
`strictmodes yes`), sshd Running/Automatic.

## cleanup_ps (validate-then-write range strip; no-op on the converged baseline)

Runs only as a safety net if a managed block somehow remains (failure
path). It classifies lines first (first BEGIN own-line → last END own-line
is the removable range), asserts in memory that the kept set is exactly
the baseline-10 clean own-lines (3 tokens each, baseline-10 multiset, no
`tfacc-` text, no literal glue) and FAILs exit 1 **without writing**
anything if validation fails (a glued line may carry baseline key
material — never substring-delete, the cycle-2 F13 lesson). Only after
that validation does it write the kept set and restore owner SYSTEM +
strict grants (`/setowner SYSTEM`, `/inheritance:r`,
`SYSTEM:(F)` + `Administrators:(F)`), then re-assert `sshd -t` clean and
Running. On the normal path (step 10 destroy already stripped the block)
it is a no-op and `verify_ps` asserts the baseline.

## Notes

- The dummy blob has no private counterpart and is never used for login;
  it carries no secret. The real lab admin keys are never modified, only
  read for the baseline multiset comparison.
- Line counts (13 managed / 10 removed) are structural asserts on
  provider-rewritten files, paired with semantic multiset/owner/ACL
  asserts — no file hash is asserted on any file the provider rewrites.
- `authorized_keys` is authoritative for managed users only: `Read`
  imports solely marker-block content, so the 10 unmanaged baseline lines
  never enter state and neither the empty apply nor destroy can delete
  them — that preservation is asserted at every phase above.
