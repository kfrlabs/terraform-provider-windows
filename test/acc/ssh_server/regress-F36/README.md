# regress-F36 — Hostile candidate must fail LOUDLY and bounded, never hang

## Scenario metadata (lab-runner readable; repo convention keeps it in README)

```yaml
id: regress-F36
category: adversarial # injection payloads vs unbounded native validation
targets: [resource]
risk: guarded # full apply expecting loud failure; payloads inert, Match scoped to a nonexistent tfacc user; a hang regression orphans remote processes (kill instructions below)
timeout_minutes: 30
description: >
  Apply the exact Cycle-3 criteria-payload shape that hung Create
  >600s (@cd8ea02). Post-fix contract: the candidate sshd -t
  validation is timeout-bounded (30s), so apply terminates LOUDLY
  with exit 1 (invalid_config naming the sshd -t validation timeout)
  well within a 180s ceiling, the live config hash is unchanged, no
  pwned sentinel exists, and NO orphan sshd/pwsh process or candidate
  temp remains. Exit 1 is the EXPECTED outcome; exit 0 or a
  ceiling-kill (-9) both FAIL. Run-id substitution: var.run_id
  defaults to 2612200339; on reuse pass -var run_id=<RUN>
  consistently and substitute <RUN> in the PowerShell blocks below.
  NEVER retry the apply.
steps:
  - {action: external, on: lab203, ps: capture_entry, expect: {exit: 0}}
  - {action: apply, file_set: ., expect: {exit: 1, error_contains: "sshd -t"}, note: "EXPECTED loud failure (bounded validation timeout -> invalid_config). Labrun MUST wrap this apply in a 180s ceiling: a timeout kill (-9) here is a hang regression = FAIL, not a pass. Matchers whitespace-normalize before substring matching (multi-line diagnostic wrap, regress-F17 lesson)."}
  - {action: external, on: lab203, ps: assert_loud_reject_clean, expect: {exit: 0}}
  - {action: destroy, expect: {exit: 0}, note: "no-op: the rejected CREATE leaves no state"}
  - {action: external, on: lab203, ps: cleanup_noop_reassert, expect: {exit: 0}}
verify_ps: live sshd_config SHA256 == capture_entry hash, all 3 pwned sentinels absent, zero sshd_config.terraform.* temps in the ssh dir, pwsh pid set == capture set (no new REPL orphan), sshd Running/Automatic, sshd -t 0, sshd -T port 22 + pubkey/password yes
cleanup_ps: cleanup_noop_reassert (re-assert hash/pwned/temp/process cleanliness, then remove %TEMP% tfacc-<RUN>-F36-* capture txts; no sshd_config edit)
```

## Context

Finding F36 (campaign RUN `2612200339`, scenario
`05-adversarial-inject-criteria` step1, commit `cd8ea02`): apply hung
in `Still creating...` past the 600s lab ceiling (killed exit -9, no
diagnostic). Triage probes on 203 afterwards found the mechanism
still live: leftover candidate
`sshd_config.terraform.9fb74b3e3e6a4d178f79a2cc1d53d453` (123 lines,
05 payload verbatim), its `sshd -t -f` child blocked at ~0 CPU for
>12 minutes, parent pwsh REPL session orphaned, live config hash
unchanged, no detached restart launched (restart.log predated 05).

Root cause: the apply script validates the candidate with a bare
`& $Sshd -t -f $tmp 2>&1 | Out-Null` (internal/winclient/ssh_server.go)
inside the persistent pwsh session — no timeout/kill path. This
candidate (criteria `User tfacc'$(New-Item${env:TEMP}\...`, an
`AuthorizedKeysFile` value starting `$(New-Item ...`, plus extra/AcceptEnv
payloads; all psQuote-inert on the Go→PS hop) blocks `sshd.exe -t`
indefinitely. Go ctx expiry only closes the SSH session; the remote
native child orphans. F23's 120s verification budget never engages
(no envelope is emitted). Fix contract (findings.yaml F36): bound every
`sshd -t` validation site (apply candidate, live recheck, Delete
candidate) with a 30s timeout + process-tree kill; on timeout throw
through the existing catch (temp removed) as `invalid_config` naming
the sshd -t validation timeout, live config untouched. Which single
payload element blocks `sshd -t` inside sshd.exe was not bisected —
the bound makes the trigger irrelevant.

Seed provenance: RUN `2612200339` scenario
`05-adversarial-inject-criteria/step1` shape (via
`work/acc/ssh_server/2612200339/repro/F36`), run-id parameterized.
This is the versioned form.

## Hard safety

- Connection-safe pins: port 22, password+pubkey auth on,
  permit_empty_passwords=false, strict_modes=true, service
  Automatic/running, firewall managed. The candidate is rejected
  before install by contract, so the live transport config never
  changes; `capture_entry`/`assert_*` re-prove hash identity.
- Payloads are inert by construction: extra line is a comment; the
  Match criteria names nonexistent user `tfacc'$(...)` (pattern-literal,
  matches nobody, least of all adminlocalecritel); directive values
  are free-form sshd strings scoped to that Match. Pwned sentinels in
  `%TEMP%` are rearmed (removed if present) at capture so absence
  afterwards is a clean signal.
- **Never loop/retry the apply.** One apply, loud outcome recorded,
  then the assert step. The 180s labrun ceiling is mandatory: pre-fix
  code hangs forever, so an unbounded apply here strands remote
  processes (see Notes kill instructions).
- No secrets in `.tf` files (lab key path only); no state versioned.

## Steps

1. `capture_entry` (203, exit 0): record live `sshd_config` SHA256 and
   the current `pwsh` pid set to `%TEMP%\tfacc-<RUN>-F36-*.txt`; rearm
   the 3 pwned sentinels; assert sshd Running + `sshd -t` 0.
2. `apply` (file_set `.`) under a **180s ceiling** — **exit 1 expected**
   with an `invalid_config` diagnostic containing `sshd -t` (the
   bounded-validation timeout). Exit 0 = contract broken the other
   way (payload was installed); ceiling kill (-9) = hang regression.
   Both FAIL.
3. `assert_loud_reject_clean` (203, exit 0): live hash == capture;
   all pwned sentinels absent; zero `sshd_config.terraform.*` temps;
   pwsh pid set == capture set (no new orphan — capture-relative, a
   long-lived unrelated pwsh may legitimately exist); sshd
   Running/Automatic, `sshd -t` 0, `sshd -T` port 22 + pubkey/password.
4. `destroy` — exit 0 (no-op; rejected CREATE left no state).
5. `cleanup_noop_reassert` (203, exit 0): repeat the hash/pwned/temp
   asserts, then remove the capture txts. Any residue here means the
   rejection regressed to hang-or-write: escalate with evidence
   preserved, do not hand-strip.

`capture_entry`:

```powershell
$cfg = Join-Path $env:ProgramData 'ssh\sshd_config'
$svc = Get-Service sshd -ErrorAction SilentlyContinue
if (-not $svc -or $svc.Status.ToString() -ne 'Running') { Write-Output 'FAIL sshd not Running at entry'; exit 1 }
$sshd = Join-Path $env:WINDIR 'System32\OpenSSH\sshd.exe'
& $sshd -t; if ($LASTEXITCODE -ne 0) { Write-Output 'FAIL sshd -t nonzero at entry'; exit 1 }
(Get-FileHash $cfg -Algorithm SHA256).Hash | Set-Content -Path (Join-Path $env:TEMP 'tfacc-<RUN>-F36-config.sha256.txt') -Encoding ascii -Force
$pwshPids = @((Get-Process pwsh -ErrorAction SilentlyContinue).Id | Sort-Object)
($pwshPids -join ',') | Set-Content -Path (Join-Path $env:TEMP 'tfacc-<RUN>-F36-pwsh-pids.txt') -Encoding ascii -Force
foreach ($n in @('tfacc-<RUN>-05-pwned-extra.txt','tfacc-<RUN>-05-pwned-crit.txt','tfacc-<RUN>-05-pwned-ak.txt')) {
  $p = Join-Path $env:TEMP $n
  if (Test-Path $p) { Remove-Item $p -Force; Write-Output ("REARMED removed pre-existing " + $n) }
}
Write-Output 'PASS capture_entry (hash + pwsh pid set recorded, pwned rearmed)'
```

`assert_loud_reject_clean` (cleanup twin re-runs the same asserts,
then removes the txts):

```powershell
$fail = $false
$cfg = Join-Path $env:ProgramData 'ssh\sshd_config'
$now = (Get-FileHash $cfg -Algorithm SHA256).Hash
$exp = (Get-Content (Join-Path $env:TEMP 'tfacc-<RUN>-F36-config.sha256.txt') -Raw).Trim()
if ($now -ne $exp) { Write-Output ("FAIL live config changed captured=" + $exp + " now=" + $now); $fail = $true }
foreach ($n in @('tfacc-<RUN>-05-pwned-extra.txt','tfacc-<RUN>-05-pwned-crit.txt','tfacc-<RUN>-05-pwned-ak.txt')) {
  if (Test-Path (Join-Path $env:TEMP $n)) { Write-Output ("FAIL pwned sentinel present: " + $n); $fail = $true }
}
$temps = @(Get-ChildItem (Join-Path $env:ProgramData 'ssh') -Filter 'sshd_config.terraform.*' -ErrorAction SilentlyContinue)
if ($temps.Count -ne 0) { Write-Output ("FAIL leftover candidate temp(s): " + ($temps.Name -join ',')); $fail = $true }
$pwshPids = @((Get-Process pwsh -ErrorAction SilentlyContinue).Id | Sort-Object)
$expPids = ((Get-Content (Join-Path $env:TEMP 'tfacc-<RUN>-F36-pwsh-pids.txt') -Raw).Trim() -split ',' | Where-Object { $_ -ne '' })
if (($pwshPids -join ',') -ne ($expPids -join ',')) { Write-Output ("FAIL pwsh pid set changed (orphan?): now=" + ($pwshPids -join ',') + " capture=" + ($expPids -join ',')); $fail = $true }
$sshd = Join-Path $env:WINDIR 'System32\OpenSSH\sshd.exe'
& $sshd -t; if ($LASTEXITCODE -ne 0) { Write-Output 'FAIL sshd -t nonzero'; $fail = $true }
$svc = Get-Service sshd -ErrorAction SilentlyContinue
if (-not $svc -or $svc.Status.ToString() -ne 'Running') { Write-Output 'FAIL sshd not Running'; $fail = $true }
$eff = ((& $sshd -T 2>&1 | Out-String) -replace "`r`n","`n")
foreach ($e in @('^port 22$','^pubkeyauthentication yes$','^passwordauthentication yes$')) { if ($eff -notmatch "(?m)$e") { Write-Output ("FAIL sshd -T missing [" + $e + "]"); $fail = $true } }
if ($fail) { exit 1 }
Write-Output 'PASS assert_loud_reject_clean: config untouched, no execution, no orphans/temps, transport intact'
```

## Expected outcome

- Regressed code (@cd8ea02): step 2 never terminates (labrun kills at
  180s, exit -9); candidate temp + blocked `sshd -t` + pwsh orphan
  remain — step 3 FAILs on temp/pid asserts. Scenario FAIL (F36).
- Fixed code: step 2 exits 1 in ~30s (validation bound) + transport
  overhead, diagnostic names the `sshd -t` timeout; steps 3-5 PASS.
  Whole scenario well inside `timeout_minutes: 30`, with the apply
  itself terminal ≤180s.

## Notes

- **If a hang recurs (unfixed code / regression):** do NOT retry the
  apply. On 203 (console or fresh SSH): identify the stuck pair via
  `Get-CimInstance Win32_Process -Filter "Name='sshd.exe'"` (the
  candidate-validation child, ~0 CPU, parent = the apply's pwsh) and
  `Get-Process pwsh`; kill the sshd child tree + the pwsh REPL;
  remove `sshd_config.terraform.*` temps in `C:\ProgramData\ssh`;
  verify live config SHA256 == the `capture_entry` value and
  `sshd -t` 0. Capture the apply log + process list BEFORE killing
  when possible.
- Exit 1 is encoded directly in the step expect (`error_contains`),
  per regress-F17/F18 convention — no wrapper step needed. The wall
  bound is enforced by the labrun ceiling on the apply step: a hang
  surfaces as -9, which cannot match `exit: 1`, so the bound is
  asserted by construction. Keep the 180s ceiling when wiring this
  scenario into a campaign runner.
- `timeout_minutes: 30` is the scenario ceiling; the discriminating
  bound is the ≤180s apply terminal assertion above, not the 30m.
