# regress-F01 — `timezone_id` non canonical en casse doit converger

## Contexte

`windows_timezone` compare les IDs de maniere insensible a la casse
(`Set` cote winclient utilise `EqualFold`, le script PowerShell `-eq`), mais
le provider ecrivait l'orthographe canonique live (`UTC`) dans le state alors
que le plan demandait `utc`. Terraform detecte l'ecart et echoue :

```text
Error: Provider produced inconsistent result after apply
... .timezone_id: was cty.StringVal("utc"), but now cty.StringVal("UTC").
```

La ressource reste `tainted` et le plan suivant propose un replace.

## Etapes

1. Verifier la zone live sur 203 : `(Get-TimeZone).Id` → `UTC`.
2. `terraform init -input=false`
3. `terraform apply -auto-approve -input=false -no-color` → **attendu : exit 0**
   (comportement buggue : exit 1, `inconsistent result after apply`).
4. `terraform plan -detailed-exitcode -input=false -no-color` → **attendu :
   exit 0** (`No changes` ; le state conserve l'orthographe planifiee `utc`).
5. `terraform destroy -auto-approve -input=false -no-color` → **attendu :
   exit 0**, zone live toujours `UTC` (verifier via `(Get-TimeZone).Id`).
6. Supprimer le dossier du run sur 201 (`LAB_DIR\repro-F01\`) et l'etat local.

## Attendu

- Etape 3 : `Apply complete`, sans `inconsistent result after apply`.
- Etape 4 : `No changes` (pas de diff `timezone_id`, pas de perpetual diff).
- Aucun residu sur 203 (singleton, zone inchangee `UTC`).

## Remediation visee

Dans `Create`/`Update` (`internal/provider/resource_windows_timezone.go`),
quand `timezoneIDsEqual(live, planifie)` est vrai, persister l'orthographe
planifiee (`plan.TimezoneID`) plutot que l'orthographe live, ou ajouter un
plan modifier insensible a la casse — au lieu d'ecrire systématiquement
`state.TimezoneID` (fonction `modelFromTimezoneState`).
