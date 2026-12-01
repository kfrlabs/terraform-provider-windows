# Regression F20 — create https+SNI+cert on a backtick host (orphan outside state)

## Context

Finding F20 (run `2611290531`, scenario `11-adv-f12-cert-detach`, step1):
creating an https binding with `require_sni = true` and a real certificate
on a backtick host (port 18512) fails deterministically with:

```text
Error: Error creating Windows IIS binding [unknown]

Value does not fall within the expected range.
```

with `step=create` — **after** `New-WebBinding` succeeded. The binding
`*:18512:qu`ote` exists on 203 while the state holds only the site and the
data source: an orphan outside state (removed afterwards by the site
destroy; had the site been managed elsewhere, it would have persisted).
The native probe proves IIS accepts `New-WebBinding -SslFlags 1` on the
same host (`NATIVE-SNI-CREATE EXIT=0`), so the throw is in the
post-`New-WebBinding` phase of `Create`. Minimal reproduction in
`work/acc/iis_binding/2611290531/repro/F20`.

This is NOT a facet of F12: F12 is the Update remove+re-add path (no Remove
runs here at all), with a semi-mutation as its consequence. Here the
discriminant is the SNI-at-create flag — the same backtick+cert shape with
`require_sni = false` creates, binds and reads back fine (cycle-8 scenario
10 step1). The user-arbitrated ForceNew fix for in-place SNI flips cannot
cover direct creates: post-ForceNew this create stays broken.

## Cause (no code changed here — pointer for `provider-coder`)

The throw site is one of the three unguarded statements after
`New-WebBinding` in the Create script
(`internal/winclient/iis_binding.go`, lines ~846-867, inner catch reporting
`step=create` for all of them): the `$fresh` re-lookup (`Get-WebBinding
-Name -ErrorAction Stop` — the same enumeration that throws Value-range on
hostile bindings per F13), `$fresh.AddSslCertificate($Thumb, $Store)`, or
the final `Get-BindingData` read-back (loud on https+hostile getters since
the F12 fix, lines ~182-184). The exact line needs progress-marker
isolation (no live run was allowed in triage). Note the failed rollback:
the `AddSslCertificate` catch tries `Remove-WebBinding`, which cannot match
backtick headers (F06 class) — hence the orphan.

Suggested fix: isolate first (markers around the three statements on a
backtick+SNI+cert create), then extend hostile-header handling to the
Create post-write phase (Create has no fallback today, unlike
Delete/Update): tolerate the enumeration throw, verify the cert attach via
the stable `IIS:\SslBindings` lookup, and roll back the just-created
binding on post-write failure instead of orphaning it. Do NOT re-propose
the exhausted F12 approaches (fallback-Remove widening, Save retries,
B1/B2, M1, failloud): different code path, different fix.

## Reproduction steps (LAB 201 -> LAB 203)

Terraform runs on 201 with `TF_CLI_CONFIG_FILE` pointing at the run's
`terraform.rc` (dev_override to the run's provider binary), per
`acc/lab-runner`. The prefix is configurable via
`-var site_prefix=...` (default `tfacc`). Port 18554 is dedicated to this
scenario (cycle 8 used 18501-18550).

0. Mint the certificate out-of-band on 203 (KeySpec KeyExchange, exportable
   private key): `CN=<prefix>-regress-f20-https.example.com`,
   FriendlyName `<prefix>-regress-f20`.
1. `terraform init -input=false -no-color` — expected: exit 0.
2. `terraform apply -auto-approve -input=false -no-color` — expected after
   fix: exit 0 (binding created with SNI + cert on the backtick host).
   Before fix: exit 1, `Value does not fall within the expected range`
   (`step=create`), binding orphaned outside state — verify with
   `Get-WebBinding -Name '<prefix>-regress-f20'`.
3. `terraform plan -detailed-exitcode -input=false -no-color` — expected:
   detailed-exit 0, `No changes`.
4. `terraform destroy -auto-approve -input=false -no-color` — expected:
   exit 0, no orphan.
5. Verify on 203: no `<prefix>-regress-f20` site or binding remains;
   remove the `regress-f20` certificate.

## Expected

- Direct creates on hostile (backtick) headers with SNI+cert converge
  exactly like the SNI-off shape does: no Value-range failure, no orphan,
  no out-of-band cleanup — independent of the F12 ForceNew outcome.
