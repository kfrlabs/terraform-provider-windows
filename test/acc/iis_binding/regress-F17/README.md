# Regression F17 — detach-null hangs silently on a plain host (bounded detach-clear)

## Context

Finding F17 (runs `2611281737` scenario `08`, `2611282210` scenario `32`,
`2612120235` scenario `01-adv-f17-detach-plain-double`): step1 attaches a
real certificate on an https binding with a PLAIN host header (native
in-place Update path); step2 detaches it via
`certificate_thumbprint = null`. Before the fix, step2 hung silently
(`Still modifying...` to the update deadline, ~189-191 s on a 3 m deadline,
10 m 00 s on a 10 m deadline, ZERO provider output) with NO server effect,
while the identical retry converged in 2-7 s. 4th occurrence on run
`2612120235` (DETACH#1 190 s, retry ~7 s, RE-DETACH ~12 s). The hostile
backtick path (delete+create replacement via the XML fallback) stayed green
on both binaries — non-discriminant, detach-clear never runs there.

## Cause (no code changed here — pointer for `provider-coder`)

The only detach-specific code is the `detach-clear` block
(`internal/winclient/iis_binding.go` ~1249-1273: `Get-WebBinding
$certTarget` + `$certTarget.RemoveSslCertificate()` in a best-effort
`catch{}` that swallows errors — a HANG never surfaces, unlike an error).
The fix bounds it (PowerShell job with a 60 s timeout + loud error with a
`detach-clear-*` phase signature, never a silent pend; retry only if
proven idempotent).

## Reproduction steps (LAB 201 -> LAB 203)

Terraform runs on 201 with `TF_CLI_CONFIG_FILE` pointing at the run's
`terraform.rc` (dev_override to the run's provider binary), per
`acc/lab-runner`. The prefix is configurable via
`-var site_prefix=...` (default `tfacc`). Port 18348 is dedicated to this
scenario (cycle 4 used 18341-18344, 18347; clear of all banned ranges).

0. Mint the certificate out-of-band on 203 (KeySpec KeyExchange, no
   exportable password): `CN=<prefix>-regress-f17-https.example.com`,
   FriendlyName `<prefix>-regress-f17`. `Get-Job` must be EMPTY before
   starting (the bounded detach-clear must leave no phantom job).
1. `terraform -chdir=step1 init -input=false -no-color` — expected: exit 0.
2. `terraform -chdir=step1 apply -auto-approve -input=false -no-color` —
   expected: exit 0 (https + SNI, cert attached; verify `SslBinding`
   present on 203).
3. `terraform -chdir=step1 plan -detailed-exitcode -input=false -no-color`
   — expected: detailed-exit 0, "No changes".
4. Copy the state `step1/terraform.tfstate` to `step2/terraform.tfstate`,
   then `terraform -chdir=step2 apply -auto-approve -input=false -no-color`
   — expected after fix: exit 0 fast (cert detached in place, binding kept
   cert-less, `SslBinding` gone) OR exit 1 LOUD with a `detach-clear-*`
   signed error well before the 3 m deadline. Before fix: exit 1 after
   ~190 s of silence (`operation update timed out / context deadline
   exceeded`, no server effect).
5. `terraform -chdir=step2 plan -detailed-exitcode -input=false -no-color`
   — expected: detailed-exit 0, "No changes".
6. `terraform -chdir=step2 destroy -auto-approve -input=false -no-color` —
   expected: exit 0.
7. Verify on 203: `Get-WebBinding -Name '<prefix>-regress-f17'` empty;
   `Get-Job` EMPTY (no phantom bounded-detach job); remove the `regress-f17`
   certificate. Any `powershell.exe` orphan born from a hung op is an F18
   signal — conserve it, do not kill it.

## Expected

- Attach then detach-null converges fast in place (or fails LOUD with a
  `detach-clear-*` signature) — never ~190 s of silence.
- Validation caveat (run `2612120235` attempt-2): WEAK validation — the
  bound (`detach-clear` job 60 s) was armed but never solicited (no detach
  hang under the fix; only the fast path was proven, n=1 each side on a
  historically intermittent hang). Re-run on any detach hang.

## Cleanup

- `terraform -chdir=step2 destroy -auto-approve -input=false -no-color`;
  `Remove-Website -Name '<prefix>-regress-f17'` if anything remains;
  remove the `regress-f17` certificate from `Cert:\LocalMachine\My`.
  No secret transits any file (no sensitive attribute, cert minted
  out-of-band with no exportable password).
