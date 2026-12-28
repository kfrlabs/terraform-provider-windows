# Regression #686 — legacy-CSP RSA key deletion (create cleanup + destroy)

Finding F01/F05 (runs `2612272307` and retry `2612280734`, issue #686,
`windows_certificate`). OpenSSL-generated RSA PFX keys import as
**legacy CSP** keys: the cert's own `PrivateKey` is an
`RSACryptoServiceProvider` backed by an LM-RSA container file under
`C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys`, while
`GetRSAPrivateKey` returns an ephemeral `RSACng` whose `Key.Delete()`
never touches that file.

Fix at `8510267`: deletion of legacy-CSP RSA keys runs through a
**fresh** `RSACryptoServiceProvider` opened by container name
(existing keyset file basenames, matched by public modulus), gated by a
direct `RSACryptoServiceProvider` type test on the cert's own key
object; absence is then proven by
`Confirm-CertificateKeyAbsent` (NCrypt enumeration, BitConverter-fixed)
or by the pure-managed enumeration only when Confirm did not
positively match — a positive Confirm match is never overridden, and a
managed proof with any skipped container proves nothing. This README
is in English; no state or real secret is versioned (the PFX password
below is a throwaway fixture value, passed only via `TF_VAR`).

## Fixture — generated lab-side at run time, NEVER committed

`cert.pfx` is **lab-generated on LAB 203** at run time and transferred
to the lab-side copy of this scenario on LAB 201. It must never be
committed to this repository (a previously committed copy was
quarantined out of tree on purpose — do not resurrect it). Generate it
on 203 in PowerShell (OpenSSL is the Puppet Bolt `openssl` 3.x on the
PATH there):

```powershell
$openssl = (Get-Command openssl -ErrorAction Stop).Source
& $openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out leaf.key
& $openssl req -x509 -key leaf.key -out leaf.pem -days 3650 -nodes -subj "/CN=tfacc-regress-686-leaf" -sha256
$env:TFACC_PFX_PW = 'tfacc686regress'   # throwaway fixture password, documented here on purpose
& $openssl pkcs12 -export -legacy -inkey leaf.key -in leaf.pem -out cert.pfx -passout env:TFACC_PFX_PW
Remove-Item Env:TFACC_PFX_PW
```

Then, from LAB 201 (key `C:\Users\adminlocalecritel\.ssh\id_lab203_rsa`
is present there), copy it into the lab-side scenario copy next to
`main.tf` (the copy `main.tf` reads via
`filebase64("${path.module}/cert.pfx")`):

```powershell
scp -i 'C:\Users\adminlocalecritel\.ssh\id_lab203_rsa' -o BatchMode=yes `
  'C:/Users/adminlocalecritel/AppData/Local/Temp/<gen-dir>/cert.pfx' <lab-scenario-copy>\cert.pfx
```

The password reaches Terraform **only** as
`$env:TF_VAR_pfx_password_wo = 'tfacc686regress'` in the 201 PowerShell
session (throwaway value above) — never in a `.tf` file, never as a
`-var` argument, never committed. Delete the lab-side `cert.pfx` (and
the 203 generation dir) after the run. `cert_prefix` only drives
`friendly_name`.

## Leg 1 — destroy deletes the legacy-CSP key (this scenario)

On LAB 201 against LAB 203 (provider block in `provider.tf`), with a
pre-apply LM-RSA snapshot taken on 203
(`C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys` file list):

```powershell
$env:TF_VAR_pfx_password_wo = 'tfacc686regress'   # throwaway fixture only
terraform init -input=false
terraform apply -auto-approve -input=false        # expect exit 0, leaf keyed in LocalMachine/My, +1 LM-RSA file
terraform plan -detailed-exitcode -input=false    # expect 0 (no changes)
terraform destroy -auto-approve -input=false      # expect exit 0
```

Expected post-fix: cert absent from `LocalMachine\My`, LM-RSA snapshot
back to baseline (zero new files). Pre-fix (a5392b3/eabbae4): destroy
exit 1 `[key_delete_failed] ... step=confirm-failed;hresult=0xFFFFFFFF;...`,
cert and container file still present; manual escape is
`certutil -delkey <container>` on 203 followed by a retry (the cert then
reads keyless and destroy removes the store entry).

## Leg 2 — create cleanup deletes the extra keyed cert's container

Needs a multi-cert bundle (RSA leaf + RSA extra, leaf first, both keyed).
`openssl pkcs12 -export` writes one key pair plus keyless `-certfile`
extras, so the bundle must be built on 203 with
`X509Certificate2Collection.Export(Pfx)` over two
`PersistKeySet|MachineKeySet|Exportable` single-PFX imports. Generate
both singles on 203 exactly as in Leg 1 (second pair:
`-subj "/CN=tfacc-regress-686-extra"`), then assemble leaf-first:

```powershell
$pw = 'tfacc686regress'
$flags = [Security.Cryptography.X509Certificates.X509KeyStorageFlags]'PersistKeySet,MachineKeySet,Exportable'
$leaf  = [Security.Cryptography.X509Certificates.X509Certificate2]::new([IO.File]::ReadAllBytes('leaf.pfx'),  $pw, $flags)
$extra = [Security.Cryptography.X509Certificates.X509Certificate2]::new([IO.File]::ReadAllBytes('extra.pfx'), $pw, $flags)
$coll = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
$coll.Add($leaf); $coll.Add($extra)
[IO.File]::WriteAllBytes('cert-multi.pfx', $coll.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $pw))
```

Transfer `cert-multi.pfx` lab-side next to the lab copy of `main.tf`
(same scp pattern as Leg 1) and, **in the lab copy only**, point
`pfx_base64_wo` at it (`filebase64("${path.module}/cert-multi.pfx")`;
the versioned `main.tf` in this directory keeps the Leg-1
`cert.pfx` path). Expected post-fix: apply exit 0 with only the leaf
stored, the extra's LM-RSA container **absent** (modulus-mapped
snapshot diff = leaf only); absent-or-reported (named in
`cleanup_failed_thumbprints`) is the minimum bar (met since a5392b3),
actual deletion is the F05 fix verified at `8510267`.
