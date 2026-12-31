# Regression F03 — survivor destroy must converge when a same-modulus orphan container remains

Classification: `provider_bug` / severity `high` / status `open`
(lab run `2612311617`, scenario `09-c2d-distinct-name-cng-vs-legacy`,
commit `d9896c4`). This is an extra-criteria residual beyond #612
criterion C2 as written (C2's one-container shapes are covered by
scenarios 01/02 and by `regress-F01`); it does not reopen C2. The
failure was pre-registered as a prediction in the run's
`scenarios.yaml` risk notes and reproduced twice in-run (targeted
destroy + fallback full destroy, identical signature).

## Observed pre-fix behaviour

Fixture on the target: target A over genuine CNG container X
(`Crypto\Keys` only), survivor B over distinct legacy file Y
(`MachineKeys` only), same keypair/modulus, distinct thumbprints,
both keyed in `LocalMachine\My` (run thumbs A=`6BD33509…`,
B=`F067894C…`, X=`e4cc601e…_e3c047b7-…`, Y=`9e4c930a…_e3c047b7-…`).

1. `terraform destroy -target=windows_certificate.target`
   (imported, `delete_private_key=true`) → exit `0` WITH
   `Private key kept on destroy: still in use` naming B; nothing
   deleted — host check: A absent, B keyed with Y `UniqueName`,
   sign/verify OK, both container files present. **Leg 1 passes.**
2. `terraform destroy -target=windows_certificate.survivor` →
   exit `1`: `[key_delete_failed] … "Keyset does not exist" …
   key_absent_reason=step=cng-match;…;state=present, step=delete_key`.
   The fresh-CSP route physically deleted B's own container Y, but
   global `Confirm-CertificateKeyAbsent` positive-matched orphaned
   same-modulus container X (`cng-match`) and vetoed deletion
   acceptance; the fallthrough typed route then threw on the gone
   keyset. B's store entry was never removed (stranded keyless in
   `My`, TF state retained) and a full retry failed identically —
   manual host cleanup (`X509Store.Remove` by exact subject, then
   captured-name container deletion) was required.

## Root cause (source at `d9896c4`, `internal/winclient/certificate.go`)

- Fresh route (l.1242-1361) is modulus-global over the legacy
  keyset: it matched and deleted Y. Correct for B's own container.
- Fresh acceptance (l.1382, managed alternative l.1389) additionally
  requires `-not Test-KeyAbsentPositiveMatch($freshConfirm)`.
  `Confirm-CertificateKeyAbsent` (l.1795) is modulus-only — no
  container identity — so orphan X (kept by leg 1, same modulus,
  still in CNG enumeration) yields `step=cng-match;state=present`
  (l.2033-2070) and vetoes acceptance. `Test-KeyAbsentPositiveMatch`
  is at l.1022-1030.
- Fallthrough then calls `GetRSAPrivateKey($C)` uncaught (l.1411)
  for the typed-only B shape (own `PrivateKey` is `$null`); Y is
  gone, so it throws out of `Remove-CertificatePrivateKey` before
  the proof gate's targeted check (l.1519-1532) can run. The
  remove-script catch (l.2809-2824) re-runs global Confirm, still
  matches X, and emits `key_delete_failed` without removing the
  store entry.
- Pre-existing on base `fc2b030` (#686): the identical veto conjunct
  sits in the base fresh gate (l.1129 there); the attempt-3
  confinement delta only added `Test-CertificateTargetedAbsentTrusted`
  to the targeted gates. See the run's `findings.yaml` F03
  `pre_existing_verdict` for the full trace.

## Fixture (host-side, target machine; `tfacc-` prefix parameterizable)

Adapted from the deployed, passing run script (run `2612311617`
scenario 09 step 1); set `$prefix='tfacc-<RUN_ID>'`. The PFX
password is a runtime GUID, in memory only — never logged, no file.
Fetch A/B for assertions via `X509Store` enumeration, not the
`Cert:` provider (F02: same-session `Cert:` view reports an empty
typed `UniqueName` for B after that session's PFX export).

```powershell
$ErrorActionPreference='Stop'
$prefix='tfacc-<RUN_ID>'
$yContainer="$prefix-dname-y"
$subjT="CN=$prefix-dname-target"; $subjS="CN=$prefix-dname-survivor"
$ext=[Security.Cryptography.X509Certificates.RSACertificateExtensions]
$hash=[Security.Cryptography.HashAlgorithmName]::SHA256
$pad=[Security.Cryptography.RSASignaturePadding]::Pkcs1
$cd=[Environment]::GetFolderPath('CommonApplicationData')
$mkDir=($cd+'\Microsoft\Crypto\RSA\MachineKeys'); $ckDir=($cd+'\Microsoft\Crypto\Keys')
# Pre-clean exact fixture subjects (X509Store.Remove) + the exact legacy container name.
# (1) 2048-bit keypair generated INSIDE a legacy CSP machine container
#     (Strong, UseMachineKeyStore|Exportable); diff MachineKeys -> exactly
#     one new file Y; fresh CSP reopen must show the same modulus.
$csp=New-Object Security.Cryptography.CspParameters 1,'Microsoft Strong Cryptographic Provider',$yContainer
$csp.Flags=[Security.Cryptography.CspProviderFlags]::UseMachineKeyStore -bor [Security.Cryptography.CspProviderFlags]::Exportable
$lcsp=[Security.Cryptography.RSACryptoServiceProvider]::new(2048,$csp)
$prm=$lcsp.ExportParameters($true); $lcsp.Dispose()
# ... capture $yFile as the single new MachineKeys basename ...
# (2) Survivor B over the Software-KSP view of Y:
$prov=[Security.Cryptography.CngProvider]::new('Microsoft Software Key Storage Provider')
$ky=[Security.Cryptography.CngKey]::Open($yFile,$prov,[Security.Cryptography.CngKeyOpenOptions]::MachineKey)
$reqS=[Security.Cryptography.X509Certificates.CertificateRequest]::new($subjS,[Security.Cryptography.RSACng]::new($ky),$hash,$pad)
$surv=$reqS.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-5),[DateTimeOffset]::UtcNow.AddYears(2))
# X509Store('My','LocalMachine').Add($surv)
# (3) In-memory PFX export of B, imported WITHOUT storing
#     (PersistKeySet|MachineKeySet|Exportable) -> creates genuine CNG
#     container X over the same keypair; assert exactly one new
#     Crypto\Keys file == typed UniqueName X, no new MachineKeys file, X != Y.
# (4) Target A (distinct thumbprint) minted over opened X the same way,
#     added to My. Assert: distinct thumbprints, identical
#     GetPublicKeyString(), both keyed, typed UniqueNames == X/Y via
#     X509Store enumeration, cross sign/verify both ways.
# Record thumbs + X/Y; export cert-target.pem / cert-survivor.pem
# (public certificates only) into the lab copy of this scenario.
```

## Run (controller, own run folder only)

```powershell
$env:TF_CLI_CONFIG_FILE = '<LAB_DIR>\terraform.rc'   # dev_overrides -> LAB_DIR\bin
terraform -chdir='<LAB_DIR>\regress-F03' init -input=false -no-color
terraform -chdir='<LAB_DIR>\regress-F03' import -input=false -no-color windows_certificate.target "LocalMachine/My/<A>"
terraform -chdir='<LAB_DIR>\regress-F03' import -input=false -no-color windows_certificate.survivor "LocalMachine/My/<B>"
terraform -chdir='<LAB_DIR>\regress-F03' destroy -auto-approve -input=false -no-color -target=windows_certificate.target
# EXPECTED (already passes pre-fix): exit 0 WITH warning naming
# <B>|LocalMachine|My; host check: A absent, B keyed over Y,
# sign/verify OK, BOTH container files still present.
terraform -chdir='<LAB_DIR>\regress-F03' destroy -auto-approve -input=false -no-color -target=windows_certificate.survivor
# EXPECTED POST-FIX: exit 0 WITHOUT the kept-warning; B absent from
# My; Y file gone and Software-KSP open of Y throws; orphan X file
# still present (kept key, removed only by cleanup).
# PRE-FIX (observed): exit 1 [key_delete_failed] step=cng-match,
# B stranded — remove the stranded entry host-side for cleanup,
# scoped to this scenario's subjects only.
```

Cleanup: remove the fixture certificates from `My`/`WebHosting`/`CA`
by exact `$prefix` subject via `X509Store.Remove`, delete containers
Y (Strong `certutil -delkey`) and X (`CngKey.Delete` / Software-KSP
`certutil -delkey`) by exact captured names only, then delete the
lab run folder's state. Nothing outside the `tfacc-<run_id>` scope
is touched.

## Fix direction (for `provider-coder`, not applied here)

Identity-scoped absent acceptance in the fresh block: accept
`deleted` when the pre-delete captured identity's physical name is
among the containers the fresh route actually matched/deleted,
the targeted open now reports absent, and that physical file is
absent from its keyset directory — regardless of other
same-modulus containers (orphan X). Perform it before the typed
fallthrough (l.1411) and/or make that throw arbitrate by the
targeted proof. Keep the global positive-match veto for
managed-only substitution and unknown identities, and keep the
pre-delete survivor scan untouched (a live cert sharing the same
physical container still skips deletion before Remove runs).
Unit-pin both directions (different-name match → deleted; target's
own container present → still throws) and rerun this scenario plus
guards 01/02/03/04. Full rationale: F03 in the run's `findings.yaml`.
