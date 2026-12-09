# Regression F24 — detaching a certificate via explicit empty string

## Context

Finding F24 (run `2612090550`, scenario `07-inputs-cert-grouped-attach`):
step1 creates a cert-less https SNI binding, step2 attaches a real
certificate via an UPPERCASE 4-char-grouped space-separated spelling (no
spurious diff, empty plan — F09 spelling path intact), step3 detaches it via
`certificate_thumbprint = ""`. Step3 fails deterministically with:

```text
Error: Provider produced inconsistent result after apply

When applying changes to windows_iis_binding.main, provider
"provider[\"registry.terraform.io/kfrlabs/windows\"]" produced an unexpected
new value: .certificate_thumbprint: was cty.StringVal(""), but now null.
```

The host still converges: after the failed apply the binding carries
`sslFlags` 1 with an EMPTY `certificateHash` (`IIS:\SslBindings` holds no
entry, `netsh http show sslcert hostnameport=...` answers "cannot find the
file"). Only the state write is wrong. Detach-via-null (F09) keeps working
because null round-trips to null. Minimal live reproduction in
`work/acc/iis_binding/2612090550/repro/F24` (LAB 201 → 203, site
`tfacc-2612090550-r24`, port `18999`).

## Cause (no code changed here — pointer for `provider-coder`)

The plan-time validator accepts `""` as "no certificate"
(`iisBindingThumbprintValidator.ValidateString` returns early on
`TrimSpace == ""` —
`internal/provider/resource_windows_iis_binding.go:346-356`), and the Update
input routes plan `""` to a pointer-to-empty-string detach
(`modelToIISBindingUpdateInput`, default branch lines 670-677), so the host
detach works. But the state projector lumps `""` with null:
`iisBindingProjectThumbprint` (lines 756-778) returns `types.StringNull()`
whenever the plan is null OR empty and nothing is bound — turning a known
planned `""` into null, which the framework rejects as an inconsistent
result.

Suggested fix: in `iisBindingProjectThumbprint`, preserve the configured
empty-string spelling when the plan is `""` and the observed side is empty
(mirror the F03 planned-spelling preservation for `certificate_store_name`
when unbound, lines 812-822 — that block exists precisely to avoid this
same `inconsistent result` failure mode), keeping null → null unchanged.
Both spellings already compare equal in `iisBindingInPlaceChanged` (both
map to effective `""`), so no spurious diff follows. Do NOT fix by
rejecting `""` at plan time (the validator documents it as "no
certificate") and do NOT project null over a bound certificate (that would
hide a real host-side binding). Add a provider unit case for the
`""`-plan/empty-observed projection plus an Update round-trip test (attach
then detach via `""`).

## Reproduction steps (LAB 201 -> LAB 203)

Terraform runs on 201 with `TF_CLI_CONFIG_FILE` pointing at the run's
`terraform.rc` (dev_override to the run's provider binary), per
`acc/lab-runner`. The prefix is configurable via
`-var site_prefix=...` (default `tfacc`). Port 18998 is dedicated to this
scenario (campaign 2612090550 used 18901–18920; repro F24 used 18999).

0. Mint the certificate out-of-band on 203, then resolve it via the data
   source in every step:
   `CN=<prefix>-regress-f24-https.example.com`, FriendlyName
   `<prefix>-regress-f24`.
   `New-SelfSignedCertificate -DnsName '<prefix>-regress-f24.example.com' -CertStoreLocation 'Cert:\LocalMachine\My' -KeySpec KeyExchange -FriendlyName '<prefix>-regress-f24'`
1. `terraform -chdir=step1 init -input=false -no-color` — expected: exit 0.
2. `terraform -chdir=step1 apply -auto-approve -input=false -no-color` —
   expected: exit 0 (https + SNI, no cert).
3. `terraform -chdir=step2 apply -auto-approve -input=false -no-color` —
   expected: exit 0 in place (grouped UPPERCASE spelling attaches, id
   unchanged, host `certificateHash` set).
4. `terraform -chdir=step2 plan -detailed-exitcode -input=false -no-color`
   — expected: detailed-exit 0, "No changes".
5. `terraform -chdir=step3 apply -auto-approve -input=false -no-color` —
   expected after fix: exit 0 in place, state keeps `""`. Before fix:
   exit 1, "inconsistent result after apply".
6. `terraform -chdir=step3 plan -detailed-exitcode -input=false -no-color`
   — expected: detailed-exit 0, "No changes".
7. `terraform -chdir=step3 destroy -auto-approve -input=false -no-color` —
   expected: exit 0.
8. Verify on 203: `Get-WebBinding -Name '<prefix>-regress-f24'` empty;
   remove the `regress-f24` certificate; sweep: no `<prefix>` sites/certs.

## Expected

- Attach (grouped spelling) then detach via explicit `""` converges in
  place with no replacement, no "inconsistent result", and an empty plan
  after detach — parity with detach-via-null (F09).
