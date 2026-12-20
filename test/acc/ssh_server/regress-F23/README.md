# regress-F23 — Mono-RSA rotation must never false-succeed over a dead sshd

## Scenario metadata (lab-runner readable; repo convention keeps it in README)

```yaml
id: regress-F23
category: lifecycle # host-key rotation + detached restart verification (F23a/F23b)
targets: [resource]
risk: guarded # mono-RSA rotation window has NO fallback key type; console operator standby mandatory
timeout_minutes: 30
description: >
  Pre-capture gate (destination icacls+owner of all private keys and the
  ssh dir, sshd -t, sshd -T hostkey lines, per-type wire keyscan, restart-log
  marker), then ONE mono-RSA rotation apply with a fresh tfacc-<run_id>
  token. Post-fix contract: apply succeeds ONLY with sshd verifiably back
  (fresh authenticated provider read or banner+fingerprint tier) — success
  branch requires TCP/22 return, wire RSA == new fingerprint, destination
  RSA ACL strict, then trust-refresh + plan-empty + destroy. Loud-failure
  branch (acceptable): exit != 0 with a restart/ACL-verification diagnostic
  naming C:\Windows\Temp\terraform-windows_ssh_server-sshd-restart.log, no
  persisted service_state=running over a dead sshd, capture gate preserved,
  then console recovery + destroy. Silent exit-0-with-dead-sshd is the
  regressed F23a defect; a swapped-in loose-ACL RSA is the regressed F23b.
steps:
  - {action: external, on: lab203, ps: pre_capture_gate, expect: {exit: 0}}
  - {action: apply, file_set: ., vars: {rotate_token: tfacc-<RUN>-f23}, expect: {exit: 0}}
  - {action: external, on: lab203, ps: post_capture_gate, expect: {exit: 0}}
  - {action: external, on: lab201, ps: tcp_first_trust_refresh, expect: {exit: 0}}
  - {action: plan, expect: {detailed_exit: 0}}
  - {action: destroy, expect: {exit: 0}}
  - {action: external, on: lab203, ps: verify_sshd_healthy, expect: {exit: 0}}
verify_ps: post_capture_gate (destination RSA icacls+owner strict SYSTEM+Administrators only, ssh-keygen -l fingerprints, sshd -t/-T context, NEW restart.log lines since marker + .err, per-type wire keyscan, Get-Service sshd + listener)
cleanup_ps: none in-scenario; loud-failure branch exits via console recovery (operator restores a strict key / working config, then destroy) — never loop apply/destroy against a dead sshd
```

## Context

F23 (campaign RUN `2612192203`, scenario `01-hostkey-token-rsa`, commit
`e0055c5`): the mono-RSA seed apply exited 0 in ~6 s with
`service_state=running` persisted, while the detached restart had in
fact failed (`FAILED: Failed to start service 'OpenSSH SSH Server
(sshd)'` in `%SystemRoot%\Temp\terraform-windows_ssh_server-sshd-restart.log`
at the rotation minute) and TCP/22 never returned. Triage RUN
`2612200028` split the incident:

- **F23a (confirmed false success):** the envelope's `restarted` flag
  was parsed and dropped; Create/Update returned the same-script
  pre-restart read-back without ever verifying the detached restart.
- **F23b (probable sub-cause):** the rotated RSA private key carried
  an extra explicit ACE (`WIN-...\adminlocalecritel:(M)`) that sshd
  refuses on the wire (RSA not served although `sshd -t` exits 0 and
  the service runs under default config), while the strict ACL repair
  checked only the icacls exit code and never verified the final
  ACL/owner.

Fix contract exercised here: explicit `detached_action` envelope +
winclient-side tiered verification (T1 fresh authenticated
post-restart read / T2 capture-only banner+fingerprint, fuse-guarded,
sessions drained, 120 s ctx-capped budget, loud `SSHServerError` on
timeout, no persisted state) and purge-then-verify SID ACL checking in
`Repair-OneHostKeyAcl` (owner `S-1-5-18`; ACEs only SYSTEM
`S-1-5-18` + Administrators `S-1-5-32-544` FullControl; extra ACEs
purged, residue throws pre-restart with backup-restore intact).

Seed provenance: `work/acc/ssh_server/2612192203/repro/F23` (minimal
mono-RSA config), adjusted per `findings.yaml` RUN `2612200028`
regression_seed_assessment. This scenario is the versioned form; the
work/ copy remains campaign evidence, not a runnable scenario.

## Hard safety (non-negotiable)

- **Console standby BEFORE apply:** an out-of-band 203 console operator
  (or equivalent recovery path) must be standing by. Under the mono-RSA
  config a loud-failure outcome can still leave sshd down; capture
  before repair, always.
- **Mono-RSA window:** `host_keys = [{type="rsa"}]` is the only served
  key type during rotation — there is no ECDSA/ED25519 fallback if the
  new RSA key is refused. Do not improvise extra key types mid-run.
- Connection-safe pins: port 22, both auth methods on,
  `permit_empty_passwords=false`, `strict_modes=true`,
  `service_state=running`, firewall on. The rotation token is the only
  lever. Fresh token per run (`tfacc-<run_id>-f23`), fresh LAB_DIR/state
  per run under `acc\ssh_server\<run_id>\`, no secrets in `.tf` files
  (lab key path only, as in `provider.tf`).
- **Never `ssh-keygen -R` before TCP/22 proof** (F24 lesson): prove
  TCP first, scan to a TEMP file, fingerprint-verify, only then replace
  known_hosts entries. Keep the one-time `.bak`.
- Do not assume pristine fingerprints: the 203 disk RSA may already be
  a previously rotated key whose wire behaviour is part of the
  observation (record the actual baseline, including any loose ACL).
- If sshd does not return: **stop**. Do not loop apply/destroy (they
  fail at Read anyway). Console recovery first, destroy second.

## Steps

1. **Pre-apply capture gate** (203, read-only, exit 0) — record verbatim:
   `icacls` + `(Get-Acl ...).Owner` of all three private keys
   (`ssh_host_rsa_key`, `ssh_host_ecdsa_key`, `ssh_host_ed25519_key`)
   and of `C:\ProgramData\ssh` itself; `ssh-keygen -l` on all three
   `.pub` files; `sshd -t` exit/stderr; `sshd -T -C user=...,host=...,addr=...`
   hostkey lines; `Get-Service sshd` (Status/StartType) + listener;
   full tail of `C:\Windows\Temp\terraform-windows_ssh_server-sshd-restart.log`
   (+ `.err`) with a timestamp marker line appended for the post gate;
   per-type wire keyscan from 201 (`ssh-keyscan -t rsa|ecdsa|ed25519`
   separately — `-t` exit/stderr are context, NOT proof a key is
   served: F23b wire/`-t` divergence). Record the CURRENT disk RSA
   fingerprint + ACL explicitly, whatever they are.
2. **Console standby confirmed**, then `terraform init`, then ONE
   `apply -auto-approve -input=false -var="rotate_token=tfacc-<RUN>-f23"`.
   - **Success branch:** exit 0. The provider must have verified sshd
     returned post-restart before succeeding (T1 fresh read, or T2
     when 201 known_hosts is stale for the rotated RSA).
   - **Loud-failure branch (acceptable):** exit != 0 with a
     restart/ACL-verification diagnostic naming
     `terraform-windows_ssh_server-sshd-restart.log`, **no** persisted
     `service_state=running` over a dead sshd. Go straight to step 3
     capture, then console recovery + destroy. Never retry in a loop.
   - **Silent exit 0 with dead sshd = F23a REGRESSION — fail the run.**
3. **Post-apply capture gate** (203 console if SSH is down; otherwise
   SSH is fine), immediately after apply returns and BEFORE any repair:
   `icacls` + owner of the destination `ssh_host_rsa_key` (temp
   `.tfgen-` files are moved/cleared by design — the destination ACL is
   the discriminating artifact), `ssh-keygen -l` fingerprints,
   `sshd -t` exit/stderr, NEW restart.log lines since the pre-apply
   marker (+ `.err` tail), per-type wire keyscan, `Get-Service sshd` +
   listener state. Decision evidence:
   destination ACL strict (SYSTEM+Administrators FullControl only,
   owner SYSTEM) + wire serves the new RSA + restart succeeded ⇒ F23a
   + F23b fixed. ACL strict but RSA still unserved/restart FAILED ⇒
   loose ACL exonerated as sole cause — preserve captures and reopen
   the sub-cause with the event lines. ACL-verify throw pre-restart ⇒
   diagnostic must name the offending ACE/SID; sshd should still be up
   on the old keys (recoverable in-band).
4. **TCP-first trust refresh** (201, success branch only):
   (1) prove TCP/22 first (`Test-NetConnection`/TcpClient) — never
   `ssh-keygen -R` before TCP proof; (2) `ssh-keyscan` to a TEMP file,
   fingerprint-verify against the `rsa_fingerprint` output/state, only
   then replace the 203 entries (keep `.bak`); (3) expect the OpenSSH
   client on 201 to auto-strip a non-offered RSA line after successful
   connections — re-add/verify the RSA known_hosts line LAST, after
   the final ssh connection. In mono-RSA there is no fallback key
   type, so trust handling must be exact. (The Go provider's
   knownhosts callback is read-only and does not strip.)
5. `plan -detailed-exitcode` → 0 (reconnect proof; the post-restart
   read-back converged), then `destroy` → 0, then final health on 203:
   sshd Running/Automatic, `sshd -t` clean, restart-log tail shown.
   Destroy working (Read succeeds) is part of the success contract —
   at e0055c5 destroy failed at Read over the dead sshd.

## verify_ps (read-only)

Post-capture + final health, condensed:

```powershell
$sshDir = Join-Path $env:ProgramData 'ssh'
foreach ($n in @('ssh_host_rsa_key','ssh_host_ecdsa_key','ssh_host_ed25519_key')) {
  $p = Join-Path $sshDir $n
  if (Test-Path $p) { Write-Output "== $n owner=$((Get-Acl $p).Owner)"; & icacls.exe $p }
}
& icacls.exe $sshDir
& ((Get-Command ssh-keygen.exe).Source) -l -f (Join-Path $sshDir 'ssh_host_rsa_key.pub')
& ((Get-Command sshd.exe).Source) -t; "sshd_t_exit=$LASTEXITCODE"
Get-Service sshd | Format-List Name, Status, StartType
Get-Content (Join-Path $env:SystemRoot 'Temp\terraform-windows_ssh_server-sshd-restart.log') -Tail 20
Get-Content (Join-Path $env:SystemRoot 'Temp\terraform-windows_ssh_server-sshd-restart.err') -Tail 20 -ErrorAction SilentlyContinue
```

## cleanup_ps

None in-scenario on the success branch (`destroy` restores defaults
and leaves sshd running). Loud-failure branch: console recovery first
(restore a strict key/config — capture before repairing), then
`terraform destroy`. If destroy itself fails, do NOT hand-repair from
memory — capture config, state, icacls, restart.log and the destroy
log, then escalate.

## Notes

- `sshd -t` passing proves neither wire service (F23b: RSA unserved
  with `-t` exit 0) nor restart success (F23a). Only the post-apply
  capture gate + plan-empty reconnect prove the fix live.
- A T2 success leaves 201 `known_hosts` stale for the rotated RSA by
  design: the next provider Read fails closed until step 4 refreshes
  trust. That is the F24 procedure, not a provider defect.
- Green apply alone never counts as proof here (F07/F23a): TCP return
  + wire RSA fingerprint + strict destination ACL are mandatory.
