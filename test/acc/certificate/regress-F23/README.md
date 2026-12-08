# Regression F23 — `store_name` avec saut de ligne accepte

## Contexte

Finding F23 (run `2612081223`, sonde du scenario
`12-negative-store-import-ids`, `provider_bug` / `medium` / `open`) : avec
`store_name = "tfacc-2612081223-NL\nX"` (saut de ligne interieur),
`terraform apply` sort en **exit 0** et le provider CREE un store dont le
nom contient litteralement un `LF` :

```text
windows_certificate.test: Creation complete after 1s
[id=LocalMachine/tfacc-2612081223-NL
X/37A0DD13183C0D521F797A801D0B6E19E494B0B6]
```

Preuve : `work/acc/certificate/2612081223/logs/12-negative-store-import-ids/probe-newline.log`
+ `SCENARIO-NOTE.txt` (sonde in-run faisant office de rejeu minimal :
`destroy` exit 0 derriere, cle registre du store `LF` supprimee,
`left=0`). La premisse du scenario 12 (« casse le chemin `Cert:` au
step=open ») est fausse : .NET accepte le store avec `LF`.

## Cause (sans modification de code — piste pour `provider-coder`)

- `internal/provider/resource_windows_certificate.go`,
  `certificateStoreNameValidator` (l.338-349) : ne rejette que `/` et `\`.
- `internal/winclient/certificate.go`, `CanonicalCertificateStoreName`
  (l.172-189) et `canonicalCertificateStoreName` (l.198-210) :
  `strings.TrimSpace` ne retire que le whitespace peripherique ; un
  controle interieur (`\n`, `\r`, autres `unicode.IsControl`) passe le
  plan ET le create.
- Precedent dans le meme fichier : `secretNoLineBreakValidator` pour
  `pfx_password_wo` (l.224) — meme classe de garde, a etendre au store.

## Etapes (prefixe parametrable, aucun secret, aucun state versionne)

Fixture : `cert.pem` (cert-A, RSA 2048, SHA-1
`37A0DD13183C0D521F797A801D0B6E19E494B0B6`) ; changer le prefixe via
`-var cert_prefix=tfacc-<run_id>`. Note HCL : `\n` dans la chaine est
interprete comme saut de ligne — c'est volontaire (le cas teste).

```powershell
$env:TF_CLI_CONFIG_FILE = '<LAB_DIR>\terraform.rc'
terraform -chdir='<LAB_DIR>\regress-F23' init -input=false -no-color
terraform -chdir='<LAB_DIR>\regress-F23' plan -input=false -no-color
# ATTENDU POST-FIX : exit 1 plan-time "Invalid store name" (caracteres de
#   controle interdits), zero ecriture.
# OBSERVE PRE-FIX (bug) : plan OK puis apply exit 0, store avec LF cree.
terraform -chdir='<LAB_DIR>\regress-F23' apply -auto-approve -input=false -no-color
terraform -chdir='<LAB_DIR>\regress-F23' destroy -auto-approve -input=false -no-color
# Nettoyage d'un residu pre-fix eventuel :
#   Remove-Item 'Cert:\LocalMachine\<prefix>-regress-f23*' -Force
#   balayer 'HKLM:\SOFTWARE\Microsoft\SystemCertificates\<prefix>-regress-f23*'
```

- **Attendu (post-fix)** : `plan`/`apply` exit 1 plan-time, zero ecriture,
  `never-count=0` sur 203.
- **Pre-fix observe (bug)** : `apply` exit 0, store multi-ligne cree
  (ID `<location>/<store>/<thumbprint>` fragilise).

## Statut finding

F23 `fixed` (triage cycle 2 ATTEMPT=2, rerun post-fix sur binaire
34516480 octets, SHA local=201) : `plan`/`apply` exit 1 plan-time
`Invalid store name / must not contain control characters`, zero ecriture
(`0/0/0` sur 203), `destroy` no-op exit 0. Couche winclient
(`Canonical`/`canonicalCertificateStoreName`, rejet `unicode.IsControl`,
defense in depth) non exercable via Terraform post-fix puisque le plan
bloque avant tout appel — couverte par les unit tests du fix. Ne jamais
reproposer : rejet controles au plan + defense winclient.
