# Regression F01 — distinct-thumbprint shared container: destroy must keep the shared key

Classification: `provider_bug` / severity `high` / status `open` (lab run
`2612311507`, scenario `02-c2b-distinct-thumbprints`, commit `ed65d26`).
This is the distinct-thumbprint leg of #612 criterion C2 that
`test/acc/certificate/regress-612-shared-key-destroy/` explicitly does not
cover (that scenario uses the same certificate/thumbprint copied across
`My` + `WebHosting`).

## Observed pre-fix behaviour

Two distinct-thumbprint certificates A (`08A692F2…`) and B (`9E2C5C6E…`)
in `LocalMachine\My`, identical public key and identical container
`UniqueName` (`91deb689…_e3c047b7-…`), both keyed and able to sign/verify:

1. `terraform destroy -target=windows_certificate.a` (imported,
   `delete_private_key=true`) → exit `0` with **no**
   `Private key kept on destroy: still in use` warning; the shared
   container was deleted.
2. B remained in `My` with `HasPrivateKey=true` (stale linkage) but its
   key was gone: typed RSA accessor throws, `MachineKeys` file absent.
3. `terraform destroy` of B → exit `1`
   `[key_delete_failed] … "Keyset does not exist" … step=delete_key`,
   B's store entry and state stranded.

Independently replayed with a fresh fixture pair at the same commit
(minimal repro under the run's `repro/F01/`): destroy A exit `0`, no
kept-warning; B `HasPrivateKey=true`, `GetRSAPrivateKey` throws
`Invalid provider type specified`, container file gone; destroy B exit
`1` with the same `[key_delete_failed]` signature.

The cross-store same-thumbprint variant (scenario
`01-c2a-cross-store-shared`) passed at the same commit with the warning,
because both entries present the identical container identity string.

## Root cause (source, base `ed65d26`, `internal/winclient/certificate.go`)

Provider view of the two certificates' container identity differs even
though the physical container (one `MachineKeys` file) is the same —
probed on LAB 203 with the provider's own helper functions:

- A (legacy CSP, `New-SelfSignedCertificate`): own key is
  `RSACryptoServiceProvider`, `CspKeyContainerInfo.ContainerName` is
  empty on this host, so `Get-CspKeyContainerIdentity` (l.470–483)
  returns `''`. The typed-accessor fallback in
  `Get-CertificateKeyContainerIdentity` (l.501–512) then sees an
  `RSACng` whose `Key.Provider` is
  `Microsoft Strong Cryptographic Provider` (a CSP name, PROV_RSA_FULL,
  cf. the provider list at l.1599–1602) with the machine-store
  `UniqueName`, and `Get-CngKeyContainerIdentity` (l.451–469) emits
  `cng|Microsoft%20Strong%20Cryptographic%20Provider|machine|<unique>`.
- B (minted via `CertificateRequest.CreateSelfSigned` on an opened
  `CngKey`, stored via `X509Store.Add`): typed accessor reports
  `Microsoft Software Key Storage Provider` with the **same**
  `UniqueName`, i.e.
  `cng|Microsoft%20Software%20Key%20Storage%20Provider|machine|<unique>`.

`Get-CertificateSharedKeySurvivors` (l.616–659) skips a same-public-key
candidate at l.652 when both identities are known, distinct, and both
start with `cng|` — the "distinct CNG container" exemption, whose
comment (l.605–612) assumes CNG deletion removes only the target's own
key object. That assumption is false on this path:
`Remove-CertificatePrivateKey`'s fresh-CSP route (l.990–1147) is
entered by RSA-modulus eligibility (l.974–990), enumerates every
`MachineKeys` file, and `Clear()`s / `certutil -delkey`s **every**
container whose modulus matches (l.1019–1109) — modulus-global and
provider-label-blind. It deletes the one shared file, the proof gate
returns `deleted`, the remove script emits `OK` without `shared_key`,
and no warning surfaces.

## Fixture (host-side, target machine; `tfacc-` prefix parameterizable)

Set `$Prefix` to `tfacc-<run_id>` for the lab run. No secrets, no state
is versioned; `cert-a.pem`/`cert-b.pem` are public DER exports written
into the lab copy of this scenario only.

```powershell
$ErrorActionPreference='Stop'
$Prefix='tfacc-<RUN_ID>'   # e.g. tfacc-2612311507
$ext=[Security.Cryptography.X509Certificates.RSACertificateExtensions]
$hash=[Security.Cryptography.HashAlgorithmName]::SHA256
$pad=[Security.Cryptography.RSASignaturePadding]::Pkcs1
foreach($sn in @('My','WebHosting','CA')){
  Get-ChildItem "Cert:\LocalMachine\$sn" -ErrorAction SilentlyContinue |
    Where-Object { $_.Subject -like "*$Prefix-c2b-*" } | ForEach-Object { Remove-Item $_.PSPath -Force }
}
$a=New-SelfSignedCertificate -Type Custom -Subject "CN=$Prefix-c2b-a" `
  -KeySpec KeyExchange -KeyExportPolicy Exportable -KeyUsage DigitalSignature `
  -CertStoreLocation 'Cert:\LocalMachine\My' -HashAlgorithm SHA256 -KeyLength 2048 `
  -NotAfter (Get-Date).AddYears(1)
$unique=[string]($ext::GetRSAPrivateKey($a)).Key.UniqueName
$prov=[Security.Cryptography.CngProvider]::new('Microsoft Software Key Storage Provider')
try{ $k=[Security.Cryptography.CngKey]::Open($unique,$prov,[Security.Cryptography.CngKeyOpenOptions]::MachineKey) }
catch{ $k=[Security.Cryptography.CngKey]::Open($unique,$prov) }
$rsa=[Security.Cryptography.RSACng]::new($k)
$req=[Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=$Prefix-c2b-b",$rsa,$hash,$pad)
$now=[DateTimeOffset]::UtcNow.AddMinutes(-5)
$b=$req.CreateSelfSigned($now,$now.AddYears(2))
$st=[Security.Cryptography.X509Certificates.X509Store]::new('My','LocalMachine')
$st.Open('ReadWrite'); try{ $st.Add($b) }finally{ $st.Close() }
# Assertions: distinct thumbprints, identical GetPublicKeyString(),
# identical typed UniqueName, both keyed in My, both sign/verify.
# Record $a.Thumbprint, $b.Thumbprint and $unique; export cert-a.pem /
# cert-b.pem (public certificates only) into the lab scenario copy.
```

## Run (controller, own run folder only)

```powershell
$env:TF_CLI_CONFIG_FILE = '<LAB_DIR>\terraform.rc'   # dev_overrides -> LAB_DIR\bin
terraform -chdir='<LAB_DIR>\regress-F01' init -input=false -no-color
terraform -chdir='<LAB_DIR>\regress-F01' import -input=false -no-color windows_certificate.a "LocalMachine/My/<A>"
terraform -chdir='<LAB_DIR>\regress-F01' import -input=false -no-color windows_certificate.b "LocalMachine/My/<B>"
terraform -chdir='<LAB_DIR>\regress-F01' destroy -auto-approve -input=false -no-color -target=windows_certificate.a
# EXPECTED POST-FIX: exit 0 WITH warning
#   "Private key kept on destroy: still in use" naming <B>|LocalMachine|My.
# Host check on the target: A absent from My; B present, HasPrivateKey=True,
# typed UniqueName == captured <unique>, RSA sign/verify round-trip succeeds.
terraform -chdir='<LAB_DIR>\regress-F01' destroy -auto-approve -input=false -no-color
# EXPECTED POST-FIX: exit 0 WITHOUT the kept-warning; B absent from My and
# the shared container gone ([CngKey]::Open(<unique>, SoftwareKSP,
# MachineKey) throws AND %ProgramData%\Microsoft\Crypto\RSA\MachineKeys\<unique>
# absent) — this last leg also guards the unshared-delete path (no orphan).
```

Pre-fix observation for both destroy steps is recorded under
"Observed pre-fix behaviour" above (destroy A: exit 0, no warning, key
deleted; destroy B: exit 1 `[key_delete_failed]`, entry stranded —
remove the stranded B entry host-side for cleanup, scoped to this
scenario's subjects only).

Cleanup: remove the fixture certificates from `My`/`WebHosting`/`CA`
by exact `$Prefix` subject and delete the captured container by exact
`UniqueName` only (`certutil -silent -delkey -csp 'Microsoft Strong
Cryptographic Provider' <unique>`), then delete the lab run folder's
state. Nothing outside the `tfacc-<run_id>` scope is touched.

## Fix direction (for `provider-coder`, not applied here)

1. `Get-CngKeyContainerIdentity` must not mint a `cng|` identity for a
   `CngKey` whose provider is a CAPI CSP name (the four providers at
   l.1599–1602, at minimum `Microsoft Strong Cryptographic Provider`):
   return `''` (unknown → both guards fail closed on the public key),
   or canonicalize to the equivalent `csp|` identity. Returning `''`
   is the minimal safe change; it also stops
   `Test-CertificateKeyContainerAbsent` from trying NCrypt with a CSP
   provider name (l.1877–1906, targeted indeterminate for this shape).
2. Defence in depth in `Get-CertificateSharedKeySurvivors` (l.652):
   apply the distinct-container exemption only to true-KSP vs true-KSP
   identities (neither provider component a CSP name); additionally
   treat equal scope+`UniqueName` under different provider labels as
   the same physical container.
3. Mirror the CSP-protects rule in the create-side cleanup guard
   (`buildCertificateCreatePFX`, l.2251–2256): a CSP-class candidate
   (or CSP-labelled view) whose public key backs any stored keyed
   certificate must be protected, because the same modulus-global
   fresh-CSP deletion route runs there. This is the reviewer-F2
   create-side CSP inconsistency if it refers to that guard — same
   root-cause family, same fix surface.
4. Pin with unit/script tests and re-run this scenario plus
   `01-c2a-cross-store-shared`, `03-c3-unshared-delete` and
   `04-c3-keepkey-false` on the lab at the fix commit.
