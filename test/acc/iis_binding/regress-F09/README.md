# Regression F09 — detaching a certificate via explicit null ("inconsistent result")

## Context

Finding F09 (run `2611281737`, scenario `14-inputs-cert-attach-detach`):
step1 creates an https binding with SNI but no certificate, step2 attaches
a real certificate in place (id unchanged), step3 detaches it via
`certificate_thumbprint = null`. Step3 fails deterministically with:

```text
Error: Provider produced inconsistent result after apply

When applying changes to windows_iis_binding.main, provider
"provider[\"registry.terraform.io/kfrlabs/windows\"]" produced an unexpected
new value: .certificate_thumbprint: was null, but now
cty.StringVal("1B9F9AA8...").
```

The host still carries the old certificate after the failed apply
(`sslFlags` 1, `certificateHash` still bound — see
`logs/14-inputs-cert-attach-detach/verify-s3.log` in the run dir). Minimal
reproduction in `work/acc/iis_binding/2611281737/repro/F09`.

## Cause (no code changed here — pointer for `provider-coder`)

The Go-side routing is correct: an explicit null with a non-empty prior
thumbprint becomes a pointer-to-empty-string (`$Thumb = ''`, meaning
"remove the certificate" —
`internal/provider/resource_windows_iis_binding.go` lines ~574-580 and
~723-727). But the Update PowerShell script never removes any certificate:
it calls `Remove-WebBinding` (line ~731) without a prior
`$target.RemoveSslCertificate()`, re-adds the binding and only binds when
`$Thumb` is non-empty. `Remove-WebBinding` alone does not clear the
HTTP.sys `SslBindings` entry — `Delete` proves it by calling
`RemoveSslCertificate()` first (`internal/winclient/iis_binding.go` lines
~814-816). The re-added binding silently re-inherits the old certificate,
and the state projection surfaces the observed thumbprint over the null
plan, which the framework rejects.

Suggested fix: in the Update script, when detaching (`$Thumb` empty while
`$OldThumb` non-empty), call `$target.RemoveSslCertificate()` before
`Remove-WebBinding` (mirroring Delete), or clear the SSL binding after the
re-add. Do NOT fix by projecting null over a bound certificate — that would
hide a real host-side binding.

## Reproduction steps (LAB 201 -> LAB 203)

Terraform runs on 201 with `TF_CLI_CONFIG_FILE` pointing at the run's
`terraform.rc` (dev_override to the run's provider binary), per
`acc/lab-runner`. The prefix is configurable via
`-var site_prefix=...` (default `tfacc`). Port 18341 is dedicated to this
scenario (cycle 4 used 18301-18338).

0. Mint the certificate out-of-band on 203 (KeySpec KeyExchange, exportable
   private key), then resolve it via the data source in every step:
   `CN=<prefix>-regress-f09-https.example.com`, FriendlyName
   `<prefix>-regress-f09`.
1. `terraform -chdir=step1 init -input=false -no-color` — expected: exit 0.
2. `terraform -chdir=step1 apply -auto-approve -input=false -no-color` —
   expected: exit 0 (https + SNI, no cert).
3. `terraform -chdir=step2 apply -auto-approve -input=false -no-color` —
   expected: exit 0 in place, id unchanged (cert attached; host
   `certificateHash` set).
4. `terraform -chdir=step3 apply -auto-approve -input=false -no-color` —
   expected after fix: exit 0 in place, state projects null. Before fix:
   exit 1, "inconsistent result after apply".
5. `terraform -chdir=step3 plan -detailed-exitcode -input=false -no-color`
   — expected: detailed-exit 0, "No changes".
6. `terraform -chdir=step3 destroy -auto-approve -input=false -no-color` —
   expected: exit 0.
7. Verify on 203: `Get-WebBinding -Name '<prefix>-regress-f09'` empty;
   remove the `regress-f09` certificate.

## Expected

- Attach then detach converges in place with no replacement, no
  "inconsistent result", and an empty plan after detach.
