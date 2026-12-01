# Regression F12 — Update on a backtick host has no F06 fallback (N3, non-destructive)

## Context

Finding F12 (run `2611281737`, scenario `30-adv-backtick-update`,
designer note N3): step1 creates an https binding on a backtick host with
SNI off and a real cert; step2 flips `require_sni` false->true in place and
fails deterministically with:

```text
Error: Error updating Windows IIS binding [unknown]

Cannot find binding '*:18320:tfacc-2611281737-back`tick.example.com'.
```

Non-destructive by luck of ordering: the failure happens at the Remove
step before any re-add, so the old binding survives intact (read-only
external: `sslFlags` 0, cert kept; the revert-apply is a 0/0/0 no-op; final
destroy rechecks the F06 fallback first-try OK). Scenario 30 therefore
passes as expected-failure-observed, but the Update-half gap is real: ANY
in-place change (SNI flip, cert attach/detach) on a backtick binding is
impossible while Delete works. Minimal reproduction in
`work/acc/iis_binding/2611281737/repro/F12`.

## Cause (no code changed here — pointer for `provider-coder`)

The Update script resolves the binding correctly (parsed-tuple `$mine`
guard, `internal/winclient/iis_binding.go` lines ~713-717) but removes it
with the same bare `Remove-WebBinding -HostHeader` statement as the pre-F06
Delete (line ~731) — the F06 `applicationHost.config` XML fallback exists
only on the Delete path (lines ~830-866). The cmdlet's internal
host-header match cannot handle the backtick (U+0060).

Suggested fix: port the F06 fallback to the Update remove step — when
`Remove-WebBinding` reports not-found yet `$mine` was resolved, remove the
`<binding>` element via `applicationHost.config` XML (parsed-tuple
identity) and continue the re-add from there; keep the existing
best-effort restore of the old binding on re-add failure. Alternative
(narrower): fail closed at plan time for in-place changes on backtick
headers — but Delete-via-fallback already preserves these bindings, so
Update should match Delete, not reject.

## Reproduction steps (LAB 201 -> LAB 203)

Terraform runs on 201 with `TF_CLI_CONFIG_FILE` pointing at the run's
`terraform.rc` (dev_override to the run's provider binary), per
`acc/lab-runner`. The prefix is configurable via
`-var site_prefix=...` (default `tfacc`). Port 18347 is dedicated to this
scenario (cycle 4 used 18301-18338).

0. Mint the certificate out-of-band on 203 (KeySpec KeyExchange, exportable
   private key): `CN=<prefix>-regress-f12-https.example.com`, FriendlyName
   `<prefix>-regress-f12`.
1. `terraform -chdir=step1 init -input=false -no-color` — expected: exit 0.
2. `terraform -chdir=step1 apply -auto-approve -input=false -no-color` —
   expected: exit 0 (backtick binding, SNI off, cert attached).
3. `terraform -chdir=step2 apply -auto-approve -input=false -no-color` —
   expected after fix: exit 0 in place (`require_sni` false->true). Before
   fix: exit 1, "Cannot find binding" (old binding intact — verify with
   `Get-WebBinding`, `sslFlags` 0, cert kept).
4. `terraform -chdir=step2 plan -detailed-exitcode -input=false -no-color`
   — expected: detailed-exit 0, "No changes".
5. `terraform -chdir=step2 destroy -auto-approve -input=false -no-color` —
   expected: exit 0 first-try (F06 fallback, no orphan).
6. Verify on 203: `Get-WebBinding -Name '<prefix>-regress-f12'` empty;
   remove the `regress-f12` certificate.

## Expected

- In-place updates on backtick bindings converge exactly like deletes do:
  no "Cannot find binding" on Update, no orphans, no out-of-band cleanup.
