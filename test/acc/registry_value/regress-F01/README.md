# regress-F01 — `hive` minuscule : rejet au plan avec diagnostic explicite (contrat B+)

## Contexte

F01 (run 2612061920, scénario `04-update-forcenew` step1, commit `40cd34f`) :
une config avec `hive = "hkcu"` (orthographe documentée comme acceptée —
« case-insensitive, normalised to uppercase ») fait échouer `apply` et `plan`
avec :

> `Error: Provider produced invalid plan ... planned value cty.StringVal("HKCU")`
> `does not match config value cty.StringVal("hkcu"). This is a bug in the provider...`

Cause : `hiveNormalizePlanModifier.PlanModifyString`
(`internal/provider/resource_windows_registry_value.go:252`) réécrit la valeur
planifiée en majuscules, mais l'attribut `hive` est `Required` sans `Computed`
(schéma `:124-145`). Le cœur Terraform (v1.16.5 sur LAB 201) exige que la
valeur planifiée d'une config connue et non calculée soit égale à la valeur de
config, et rejette donc le plan. Le commentaire du schéma (`:126-138`)
affirmant qu'un plan modifier « peut réécrire » la valeur planifiée sans
`Computed` est faux. Le test unitaire
`TestHiveNormalizePlanModifier_LowercaseToUpper` reste vert car le harnais au
niveau modifier n'applique pas l'invariant cœur plan/config.

Repro minimale : `work/acc/registry_value/2612061920/repro/F01/` (une seule
ressource, `hive = "hkcu"` → `plan` exit 1, même erreur, rejouée sur 201
contre 203 ; répertoires de repro supprimés de 201 après rejeu, rien créé sur
203). La variante `HKCU` majuscule fonctionne (step2 du run : apply/plan/
destroy exit 0).

La normalisation via plan modifier n'est pas une correction disponible sur
cette version du cœur : directory F01 attempt 3 a prouvé que le cœur v1.16.5
rejette la réécriture au plan d'une valeur de config connue, même sur un
attribut `Optional+Computed`.

## Fix recommandé (B+, cf. directory F01)

Retirer `hiveNormalizePlanModifier` de l'attribut `hive`, rendre
`hiveEnumValidator` sensible à la casse (majuscules `HKLM/HKCU/HKCR/HKU/HKCC`
uniquement) avec un diagnostic explicite (`hive must be uppercase, e.g. "HKCU"`),
et corriger la description de l'attribut (le contrat « case-insensitive » est
rompu). Mettre à jour/supprimer les tests `TestHiveNormalizePlanModifier_*`,
conserver la normalisation minuscule dans le handler `ImportState` (l'import
écrit l'état directement, hors invariant plan/config), régénérer `docs/`.
Appliquer le même fix à `windows_registry_key` (F02 — même modifier, même
schéma `:121-129`).

## Étapes

1. `terraform init -input=false`
2. `terraform plan -input=false` → **attendu (après fix B+) : exit 1**,
   diagnostic contenant `uppercase`/`must be uppercase`. **Rien n'est créé
   sur 203.**
3. `terraform apply -auto-approve -input=false` → **attendu : exit 1** (même
   diagnostic, dès la phase de plan). **Rien n'est créé sur 203.**
4. Remplacer `hive = "hkcu"` par `hive = "HKCU"`, puis
   `terraform apply -auto-approve -input=false` → **attendu : exit 0**
   (`Apply complete!`).
5. `terraform plan -detailed-exitcode -input=false` → **attendu : exit 0**
   (`No changes`, aucun diff fantôme lié à la casse).
6. `terraform destroy -auto-approve -input=false` → **attendu : exit 0**,
   puis vérifier sur 203 que `HKCU:\SOFTWARE\<prefix>-lowerhive` n'existe
   plus.

Remplacer `<prefix>` par la valeur de `var.name_prefix`.

## Attendu

- Étapes 2-3 : `exit 1` + diagnostic explicite `uppercase`, aucun
  `Provider produced invalid plan`, rien sur 203.
- Étape 4 : `Apply complete!`.
- Étape 5 : plan vide.
- Étape 6 : clé supprimée sur 203, aucun résidu `tfacc-*`.

## Bug observé (avant fix)

`Error: Provider produced invalid plan ... windows_registry_value.v.hive:
planned value cty.StringVal("HKCU") does not match config value
cty.StringVal("hkcu")` (`apply` et `plan` step1 exit 1 ; step2 cascade —
`plan` exit 2 sans `must be replaced` car état vide).

## Notes

- Aucun secret ; préfixe des objets Windows paramétrable via
  `var.name_prefix` (défaut `tfacc-f01`).
- Aucun state versionné dans ce dossier.
