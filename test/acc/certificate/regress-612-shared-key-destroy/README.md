# regress-612-shared-key-destroy

Destroying a `windows_certificate` with `delete_private_key = true`
must not delete a private key still used by another certificate backed
by the same persisted key container (#612). The store entry is removed,
the shared key is kept, and destroy warns naming the survivor(s).

## Fixture (host-side, target machine)

Run in PowerShell 5.1 on the target (adjust nothing else):

```powershell
$certS = New-SelfSignedCertificate -Type Custom -Subject 'CN=tfacc612-shared' `
  -KeySpec KeyExchange -KeyExportPolicy Exportable -KeyUsage DigitalSignature `
  -CertStoreLocation 'Cert:\LocalMachine\My' -HashAlgorithm SHA256 -KeyLength 2048 `
  -NotAfter (Get-Date).AddYears(2)
$st = New-Object Security.Cryptography.X509Certificates.X509Store('WebHosting','LocalMachine')
$st.Open('ReadWrite'); try { $st.Add($certS) } finally { $st.Close() }
# Adding the same cert object puts the SAME cert (same thumbprint, same
# CNG container) into WebHosting — the shared-container fixture.
$certU = New-SelfSignedCertificate -Type Custom -Subject 'CN=tfacc612-unshared' `
  -KeySpec KeyExchange -KeyExportPolicy Exportable -KeyUsage DigitalSignature `
  -CertStoreLocation 'Cert:\LocalMachine\My' -HashAlgorithm SHA256 -KeyLength 2048 `
  -NotAfter (Get-Date).AddYears(2)
$certV = New-SelfSignedCertificate -Type Custom -Subject 'CN=tfacc612-keepkey' `
  -KeySpec KeyExchange -KeyExportPolicy Exportable -KeyUsage DigitalSignature `
  -CertStoreLocation 'Cert:\LocalMachine\My' -HashAlgorithm SHA256 -KeyLength 2048 `
  -NotAfter (Get-Date).AddYears(2)
```

Record the three thumbprints and export each public certificate as
PEM into the lab copy of this scenario (`cert-s.pem`, `cert-u.pem`,
`cert-v.pem` — public material only, generated lab-side, never
committed), e.g. via `$cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)`
+ base64 with 64-char lines. Also record S's CNG `UniqueName`
(`GetRSAPrivateKey().Key.UniqueName`) for the container-gone check.

## Run (controller, own run_id folder only)

1. `terraform init`, then import:
   `windows_certificate.s_my` = `LocalMachine/My/<S>`,
   `windows_certificate.s_web` = `LocalMachine/WebHosting/<S>`,
   `windows_certificate.unshared` = `LocalMachine/My/<U>`,
   `windows_certificate.keepkey` = `LocalMachine/My/<V>`.
2. `terraform destroy -target=windows_certificate.s_my -auto-approve` →
   exit 0 **with** warning `Private key kept on destroy: still in use`
   naming `<S>|LocalMachine|WebHosting`. Host check: S absent from My,
   present in WebHosting with `HasPrivateKey = True`, and a
   sign/verify round-trip succeeds.
3. `terraform destroy -target=windows_certificate.s_web -auto-approve` →
   exit 0 **without** the shared-key warning. Host check: S absent from
   both stores and `[CngKey]::Open(<S UniqueName>, Microsoft Software
   Key Storage Provider)` now throws (container gone).
4. `terraform destroy -target=windows_certificate.unshared -auto-approve`
   → exit 0, certificate absent (key deleted, no orphan regression).
5. `terraform destroy -target=windows_certificate.keepkey -auto-approve`
   → exit 0, certificate absent; key kept (`delete_private_key = false`).

Cleanup: remove any remaining `tfacc612` fixtures host-side; remove the
`WebHosting` store entries (the empty store itself is harmless).

## Not covered by this scenario

Two *distinct* certificates (different thumbprints, e.g. a renewal)
sharing one key container: no fixture generator was available on the
evidence host (no `CertificateRequest` assembly in PowerShell 5.1, no
openssl), so that shape is unit-proven only (script/identity logic) —
see `test/acc/certificate/evidence-612.yaml`.
