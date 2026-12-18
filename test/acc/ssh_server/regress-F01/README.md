# regress-F01 — Delete/apply must never lock out pre-existing admin key auth

## Scenario metadata (lab-runner readable; repo convention keeps it in README)

```yaml
id: regress-F01
category: lifecycle # delete-preservation of the shared admin key file
targets: [resource]
risk: guarded # touches the shared administrators_authorized_keys; never deletes real keys
timeout_minutes: 30
description: >
  Gate + record the semantic baseline, CRLF-guarded-provision one UNMANAGED
  simulated admin key line (no markers), manage one tfacc dummy key for the
  lab admin account, apply, verify EXACTLY 14 lines / 0 blanks with the sim
  line intact, destroy, verify EXACTLY 11 lines with the sim line intact and
  no markers, then validate-then-write cleanup back to the baseline-10. Key
  auth must keep working throughout (proven by every further
  provider/verify command authenticating). Markers retain the historic
  tfacc-2612152200 run id to match main.tf unchanged; on reuse substitute
  one run-id token consistently in main.tf and this README.
steps:
  - {action: external, on: lab203, ps: gate+baseline+crlf_guarded_provision, expect: {exit: 0}}
  - {action: apply, file_set: ., vars: {strict_modes: <live value>}, expect: {exit: 0}}
  - {action: plan, expect: {detailed_exit: 0}}
  - {action: external, on: lab203, ps: verify_exact14_owner_acl, expect: {exit: 0}}
  - {action: destroy, expect: {exit: 0}}
  - {action: external, on: lab203, ps: verify_exact11_no_markers, expect: {exit: 0}}
  - {action: external, on: lab203, ps: cleanup_validate_then_write, expect: {exit: 0}}
verify_ps: semantic singleton baseline after cleanup (config directives once + Match tail, effective baseline via sshd -t/-T, keys baseline-10 multiset, strict ACLs, Running/Automatic; hashes observed only)
cleanup_ps: cleanup_validate_then_write (classify first, glued line fails without writing; only then sim removal + /setowner SYSTEM + strict grants + baseline-10 assert)
```

## Context

F01 (run 2612152200, scenario `01-lifecycle`, cycle 1 `blocked`): the first
`apply` exited 1, the follow-up `destroy` exited 1, and 203 rejected all lab
keys while sshd still answered — the tainted state showed the baseline
effective values, so the break was in the key-file/ownership layer, not in
directive values. The cycle-1 Delete hypothesis (rewrite without ACL repair
flipping the owner away from SYSTEM under StrictModes) was superseded in
mechanism during cycle 2 (the lockout reproduced via the apply path: literal
separator glue, F05/F06), but the contract under test is unchanged: unmanaged
lines in the shared `administrators_authorized_keys` must survive apply and
destroy byte-identical as lines, with strict ownership/ACLs, and key auth
must keep working.

Live-validated semantics (cycle 2, run 2612181735, rerun5 green end-to-end
as asserted scenario steps; reconfirmed by the cycle-3 admin
apply/read/destroy scenarios): marker-gated merge/strip with real CRLF
joins, parenthesized BEGIN/END emission (F14), trailing-blank trims (F15),
and owner/ACL repair on provider writes. This versioned scenario isolates
exactly that path: unlike the cycle-1 config (keys omitted), it manages one
tfacc key in the SAME shared file as a live unmanaged sim line, so both the
Apply marker-merge and the Delete strip run against the sim line. Counts
below are the exact post-fix forms — there is no transitional line-count
tolerance, so a trim regression (an extra blank line) fails loudly.

## Hard safety (non-negotiable)

- Port stays 22: `port` is null (untouched) in `main.tf`. Never set another port.
- Both auth methods stay on: `password_authentication = true`,
  `pubkey_authentication = true`, `permit_empty_passwords = false`.
- sshd is never stopped: `service_state = "running"`; no `service_startup` pin.
- `firewall_enabled` is never `false`: it stays null (untouched).
- Object prefix: `tfacc-2612152200` (key comments only — no Windows object is
  created). This historic run id is retained deliberately so this README
  matches the unchanged `main.tf`/`provider.tf` in this directory; on reuse
  under a new run id, substitute one `tfacc-<RUN>` token consistently in
  `main.tf` and every block/baseline filename below.
- Do NOT run until key login from 201 works again. Gate step 1 fails the
  scenario (`scenario_error`, not a provider bug) if `adminlocalecritel` is
  not in local `Administrators` (then its keys would land in a per-user file
  and this regression would prove nothing about the shared file), or if the
  pre-provision semantic baseline gate fails (repair the lab baseline
  outside this scenario first; this scenario contains no second baseline
  restore site).

## Steps

1. On 203, gate + baseline + provision (external, exit 0):
   - Fail fast if `adminlocalecritel` is not an admin (scenario N/A).
   - Record the SEMANTIC baseline **before** adding the sim: keys
     comment-multiset exactly baseline-10 (vlnguyen@, mmekkas@,
     asaintpierre@, fsallet@ ×2, qriverola@, mbouajaj@, gtechi@,
     adminlocalecritel@LAB-WINDOCKER-01, openchamber@b92d2485bb39), config
     gate (≥8 lines recorded actual; baseline directives exactly once in
     globals + Match tail; `sshd -t`/`sshd -T -C` effective baseline),
     owners/ACLs recorded verbatim, file hashes recorded observed-only
     (asserted nowhere — the provider legitimately rewrites these files).
     Save the record to
     `%TEMP%\tfacc-2612152200-regress-F01-baseline.txt` on 203 (never in repo).
   - CRLF-guarded provision of ONE unmanaged sim line: read the raw file;
     the baseline may have **no trailing newline** (10 lines / 9 CRLF), so
     prepend CRLF only if the raw tail does not end with `` `n ``, then
     append the sim line + CRLF via `[System.IO.File]::AppendAllText`
     (ASCII). A bare append without the guard glues the sim onto the last
     baseline line (cycle-2 F13) — that shape must FAIL, not be repaired
     silently.
   - Assert **before** any ACL restore: exactly 11 lines, sim present as an
     exact own-line, baseline-10+sim comment multiset, 0 literal `\r\n`
     glue, every key line exactly 3 tokens. On any failure exit 1 without
     touching the file further (no ACL repair attempted; file left as-is
     for inspection — cleanup below classifies before it writes).
   - Only after those asserts: restore strict ownership/ACLs so the file
     matches real lab state (`icacls /setowner SYSTEM`, then
     `/inheritance:r` + `SYSTEM:(F)` + `Administrators:(F)`), and re-check
     11 lines / sim own-line / 0 glue.
2. `terraform init` → exit 0.
3. `terraform apply -auto-approve -input=false -no-color
   -var="strict_modes=<live StrictModes>"` → exit 0 with a clean state.
   Default `true` matches the live baseline; passing the live value keeps
   the apply restart-free so this scenario stays independent of the
   regress-F02 restart path.
4. `terraform plan -detailed-exitcode -input=false -no-color` → exit 0
   (empty: managed block converged, unmanaged line invisible to state).
5. On 203, verify post-apply (external, exit 0): **EXACTLY 14 lines**
   (11 unmanaged incl. sim + BEGIN/dummy/END), **0 blank lines** — the
   exact post-trim form; any extra blank line fails (no tolerance path).
   Sim line present byte-identical as an exact own-line, BEGIN anchored at
   line start (`^# BEGIN terraform windows_ssh_server
   user:adminlocalecritel`), dummy present exactly once, baseline-10+sim
   comment multiset preserved, 0 literal glue, hash observed-only, owner
   recorded verbatim in `{NT AUTHORITY\SYSTEM, BUILTIN\Administrators}`
   (print `OWNER-DEVIATION` if it is Administrators rather than SYSTEM —
   either member of the set passes the gate, the value is on record),
   ACL only `SYSTEM:(F)` + `Administrators:(F)` with no `(I)`,
   `sshd -t` clean, sshd Running.
6. `terraform destroy -auto-approve -input=false -no-color` → exit 0
   (converged StrictModes: no restart expected).
7. On 203, verify post-destroy (external, exit 0): **EXACTLY 11 lines**
   (baseline-10 + sim), sim line still present byte-identical as an exact
   own-line, NO BEGIN/END markers remain, dummy gone, baseline-10+sim
   multiset, 0 blanks/glue, hash observed-only, owner recorded in the same
   set as step 5, strict ACL, `sshd -t` clean, sshd Running. Key login
   still works — proven implicitly: every provider/verify command above
   authenticates with the lab key; no extra live SSH session is needed.
8. On 203, cleanup (external, exit 0) — validate-then-write, and the ONLY
   step where this scenario repairs owner/ACLs, running only after the
   asserts above have passed:
   - Classify EVERY pre-filter line first (in memory, no write yet):
     exact sim-only own-lines, exact `tfacc-2612152200-managed` own-lines
     and marker own-lines are removable. Any OTHER line containing sim or
     tfacc text is a **glued** line that may carry baseline key material →
     FAIL exit 1 **without writing** (keys file untouched for inspection).
   - Assert the kept set in memory is exactly the baseline-10 clean
     own-lines (3 tokens each, baseline-10 multiset, no markers/glue)
     **before** any write; fail without writing otherwise.
   - Only then write the filtered set (CRLF join), then restore
     `/setowner SYSTEM` + strict grants (`/inheritance:r`,
     `SYSTEM:(F)` + `Administrators:(F)`), re-assert the semantic baseline
     (10 lines, baseline-10 multiset, owner SYSTEM as set by cleanup,
     strict ACL, `sshd -t` clean, Running; hash observed-only — the
     cleanup join may add a trailing CRLF vs the recorded baseline, so
     byte equality to it is not asserted), and remove the baseline txt.

## verify_ps (read-only except where noted)

Post-apply (`verify_exact14_owner_acl`): the asserts of step 5 — exact-14
lines, 0 blanks, sim exact own-line, BEGIN own-line, dummy once,
baseline-10+sim multiset, owner recorded in
`{SYSTEM, BUILTIN\Administrators}`, strict ACL, `sshd -t`, Running. Hash
printed observed-only.

Post-destroy (`verify_exact11_no_markers`): the asserts of step 7 —
exact-11 lines, sim exact own-line, no markers, dummy gone, same
owner/ACL/`sshd -t` gates.

Final (`verify_ps`, after cleanup): semantic singleton baseline — config
directives exactly once in globals + Match tail, effective baseline via
`sshd -t`/`sshd -T -C`, keys exactly baseline-10 multiset with 0 markers /
0 `tfacc-2612152200` / 0 sim residue, strict ACLs, sshd Running/Automatic;
hashes observed-only.

Provision (step 1, the only mutating external step before apply):

```powershell
$AdminKeys = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
$m = @(Get-LocalGroupMember -Group 'Administrators' | ForEach-Object { ($_.Name -split '\\')[-1] })
if ($m -notcontains 'adminlocalecritel') { Write-Error 'NOT-ADMIN: scenario N/A'; exit 1 }
# ... semantic baseline record (step 1) elided; hashes observed-only ...
$sim = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJVudW1hbmFnZWQtYWRtaW4tc2ltdWxhdGlvbi1vbmx5 unmanaged-admin-sim-2612152200'
$rawTail = Get-Content -Path $AdminKeys -Raw
if ($rawTail.Length -gt 0 -and -not $rawTail.EndsWith("`n")) { [System.IO.File]::AppendAllText($AdminKeys, "`r`n", [System.Text.Encoding]::ASCII) }
[System.IO.File]::AppendAllText($AdminKeys, $sim + "`r`n", [System.Text.Encoding]::ASCII)
$provLines = @(Get-Content -Path $AdminKeys)
if ($provLines.Count -ne 11) { Write-Output 'FAIL provisioned file is not 11 lines (10 baseline + sim) - no further touch'; exit 1 }
if ($provLines -notcontains $sim) { Write-Output 'FAIL sim line not present as an exact own-line - no further touch'; exit 1 }
if ((Get-Content -Path $AdminKeys -Raw).Contains('\r\n')) { Write-Output 'FAIL literal glue after provision - no further touch'; exit 1 }
# baseline10+sim multiset + 3-token asserts here; only then:
icacls.exe $AdminKeys /setowner 'SYSTEM'
icacls.exe $AdminKeys /inheritance:r /grant:r 'SYSTEM:(F)' /grant:r 'Administrators:(F)'
```

## cleanup_ps (validate-then-write; removes only what this scenario added)

```powershell
$AdminKeys = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
$simLine = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJVudW1hbmFnZWQtYWRtaW4tc2ltdWxhdGlvbi1vbmx5 unmanaged-admin-sim-2612152200'
$preLines = @(Get-Content -Path $AdminKeys)
Write-Output ("CLEANUP_PREFIX_LINES=" + $preLines.Count + " (validate-then-write: no keys-file write until glue checks pass)")
$kept = @(); $removedSim = 0; $removedManaged = 0; $removedMarkers = 0
foreach ($ln in $preLines) {
  $t = $ln.Trim()
  if ($t -eq '') { continue }
  if ($t -match '^#\s*(BEGIN|END)\s+terraform\s+windows_ssh_server') { $removedMarkers++; continue }
  $parts = @($t -split '\s+' | Where-Object { $_ -ne '' })
  $isSimOnly = ($t -ceq $simLine) -or ($parts.Count -eq 3 -and $t -match '^ssh-ed25519\s+\S+\s+unmanaged-admin-sim-2612152200$')
  $isManagedOnly = ($parts.Count -eq 3 -and $t -match '^ssh-ed25519\s+\S+\s+tfacc-2612152200-managed$')
  if ($isSimOnly) { $removedSim++; continue }
  if ($isManagedOnly) { $removedManaged++; continue }
  if ($t -match 'unmanaged-admin-sim-2612152200|tfacc-2612152200') { Write-Output "FAIL CLEANUP GLUED LINE (keys file NOT written): $t"; exit 1 }
  $kept += $ln
}
Write-Output "CLEANUP_CLASSIFIED kept=$($kept.Count) removedSimOnly=$removedSim removedManagedOnly=$removedManaged removedMarkers=$removedMarkers"
# In-memory kept-set assert BEFORE writing: exactly 10 clean own-lines,
# baseline-10 comment multiset (fsallet@ x2), no markers/glue. Fail => no write.
if ($kept.Count -ne 10) { Write-Output 'FAIL cleanup kept set is not exactly 10 lines BEFORE writing (keys file NOT written)'; exit 1 }
Write-Output 'CLEANUP_VALIDATED kept set is exactly the baseline-10 clean own-lines; writing filtered set now'
Set-Content -Path $AdminKeys -Value ($kept -join "`r`n") -Encoding ascii -Force
icacls.exe $AdminKeys /setowner 'SYSTEM'
icacls.exe $AdminKeys /inheritance:r /grant:r 'SYSTEM:(F)' /grant:r 'Administrators:(F)'
# Re-assert after write: 10 lines, baseline-10 multiset, owner SYSTEM,
# strict ACL, sshd -t clean, Running (hash observed-only).
```

(The `tfacc-2612152200-managed` alternative is belt-and-braces: a correct
destroy already stripped the managed block. ACL/owner repair inside cleanup
is deliberate and safe here because every classify/kept-set assert above
has already passed — a broken owner/ACL found at steps 5/7 is the finding
and is recorded there before cleanup ever runs.)

## Notes

- Both key strings are dummies with no private counterpart; they are never
  used for login and carry no secret. The real lab admin keys are never
  modified, only read for baseline comparison.
- `authorized_keys` is authoritative for managed users only: `Read` imports
  solely marker-block content, so the unmanaged line never enters state and
  a correct destroy cannot delete it — that is the contract under test.
- No file hash is asserted on the provider-rewritten keys file at any
  phase; the sim line's byte-identity is an exact own-line string assert,
  and stability is carried by line counts (11 → 14 → 11 → 10), the
  baseline-10+sim comment multiset, owner and ACL gates.
- Run regress-F02 green first (or keep `strict_modes` converged): any
  directive flip restarts sshd and would mask this scenario's key-file
  asserts with restart noise.
