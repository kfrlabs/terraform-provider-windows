# Regression F22 — `store_name` avec espace final

## Contexte

Finding F22 (run `2612081223`, scenario `03-input-store-variants`,
`provider_bug` / `high` / `open`) : avec
`store_name = "tfacc-2612081223-S03 "` (espace final), `terraform apply`
sort en **exit 1** :

```text
Error: Provider produced inconsistent result after apply
.new value: .store_name: was cty.StringVal("tfacc-2612081223-S03 "), but now
cty.StringVal("tfacc-2612081223-S03").
```

Le create serveur a pourtant REUSSI (store rogne, cert `1F588E...`
present) : l'objet existe sur 203 mais Terraform n'a pas de state
exploitable. Rejoue minimal `work/acc/certificate/2612081223/repro/F22`
(nom `S22`) : meme erreur, `residue=True`, puis `destroy` exit 0
(`1 destroyed`), `gone-1F588E=True`, cle registre supprimee.

## Cause (sans modification de code — piste pour `provider-coder`)

- `internal/winclient/certificate.go`, `canonicalCertificateStoreName`
  (l.198-210) : `strings.TrimSpace(raw)` — l'espace final est rogne cote
  serveur, le store reel ne porte pas l'espace.
- `internal/provider/resource_windows_certificate.go`, `Create`
  (l.908-911) : `plan.StoreName.ValueString()` est passe verbatim au
  winclient, sans normalisation ni garde plan-time.
- `certificateStateToModel` (l.775-778) :
  `StoreName: types.StringValue(info.StoreName)` — l'etat reprend le nom
  rogne, qui diverge du plan → le core leve `inconsistent result`.
- Le validateur `certificateStoreNameValidator` (l.338-349) ne rejette que
  `/` et `\` : l'espace peripherique passe le plan.

## Etapes (prefixe parametrable, aucun secret, aucun state versionne)

Fixture : `cert.pem` (cert-C, RSA 2048, SHA-1
`1F588E8EB7B1BF7E80931A862BE3EE5BAF333531`) ; changer le prefixe via
`-var cert_prefix=tfacc-<run_id>`.

```powershell
$env:TF_CLI_CONFIG_FILE = '<LAB_DIR>\terraform.rc'
terraform -chdir='<LAB_DIR>\regress-F22' init -input=false -no-color
terraform -chdir='<LAB_DIR>\regress-F22' apply -auto-approve -input=false -no-color
# ATTENDU POST-FIX (au choix du fix) :
#   (a) plan/apply exit 1 plan-time "Invalid store name" (espaces peripheriques
#       rejetes, message clair), zero ecriture ; OU
#   (b) apply exit 0 avec le nom rogne REFLETE au plan (plus de divergence),
#       plan vide ensuite, destroy exit 0.
# OBSERVE PRE-FIX (bug) : exit 1 'inconsistent result after apply'
#   .store_name ...-S22 avec espace vs ...-S22 rogne.
terraform -chdir='<LAB_DIR>\regress-F22' plan -detailed-exitcode -input=false -no-color
terraform -chdir='<LAB_DIR>\regress-F22' destroy -auto-approve -input=false -no-color
# Nettoyage d'un residu pre-fix eventuel (objet de test isole) :
#   Remove-Item 'Cert:\LocalMachine\<prefix>-regress-f22\1F588E...' -Force
#   Remove-Item 'HKLM:\SOFTWARE\Microsoft\SystemCertificates\<prefix>-regress-f22' -Recurse -Force
```

- **Attendu (post-fix)** : option (a) ou (b) ci-dessus, sans divergence
  plan/etat.
- **Pre-fix observe (bug)** : `apply` exit 1 `inconsistent result after
  apply` ; objet cree sans state (recuperable par `destroy` derriere, qui
  retrouve l'objet et sort exit 0).

## Statut finding

F22 `fixed` (triage cycle 2 ATTEMPT=2, rerun post-fix sur binaire
34516480 octets, SHA local=201) : `plan`/`apply` exit 1 plan-time
`Invalid store name / leading or trailing whitespace`, zero ecriture
(`False/False/False` sur 203), `destroy` no-op exit 0. Steps 2-3 du
scenario 03 (MY, custom 64) verts sans regression. Ne jamais reproposer :
rejet espaces peripheriques au plan (option (a) retenue).
