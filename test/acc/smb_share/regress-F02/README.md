# regress-F02 — `path` avec trailing backslash : `inconsistent result after apply`

## Contexte

F02 (run `2612072048`, cycle 2, scénario `10-inputs-path-trailing-slash`) :
`path = "C:\\...-trail\\"` (trailing backslash documenté comme normalisé)
fait échouer chaque `apply` :

```text
Error: Provider produced inconsistent result after apply
.new value: .path: was cty.StringVal("C:\\...-trail\\"),
            but now cty.StringVal("C:\\...-trail").
```

Reproduit au minimal dans `work/acc/smb_share/2612072048/repro/F02/`
(`F02-APPLY-EXIT=1`, log `logs/repro-F02-apply.log` ; destroy exit 0,
aucun résidu sur 203).

## Cause racine

`Create` (`internal/provider/resource_windows_smb_share.go:741`) appelle
`winclient.NormalizeSmbSharePath` qui coupe le trailing backslash, mais
**aucune normalisation n'a lieu au plan** : le plan garde `...-trail\`,
l'état appliqué contient `...-trail` → Terraform lève
`inconsistent result after apply`. Il manque un plan modifier (ou un
validateur custom qui normalise) sur `path`, symétrique à ce que fait
déjà le winclient à l'apply.

## Correction attendue (provider-coder)

Normaliser le trailing backslash **dès le plan** (plan modifier sur
`path`, p. ex. `stringplanmodifier` custom ou `UseStateForUnknown` +
normalisation), de sorte que plan et état concordent. Le comportement
documenté (`trailing backslash is normalised away`) est conservé, sans
erreur. Vérifier l'absence de diff perpétuel (`plan` vide après `apply`).

## Étapes

Dans ce dossier (état isolé, préfixe paramétrable via `name_prefix`,
aucun secret, aucun state versionné) :

1. `Copy-Item step1\main.tf .`, puis
   `terraform init -input=false -no-color`
   `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 0** (pré-fix : exit 1, `inconsistent result after apply` sur
   `.path`).
2. `terraform plan -detailed-exitcode -input=false -no-color` →
   **attendu : exit 0** (pas de diff perpétuel sur `path`).
3. `terraform destroy -auto-approve -input=false -no-color` →
   **attendu : exit 0**, aucun résidu.
