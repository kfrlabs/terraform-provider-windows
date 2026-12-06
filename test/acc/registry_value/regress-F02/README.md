# regress-F02 — `windows_registry_key` : même bug `hive` minuscule (contrat B+)

> Note de campagne : ce scénario a été conçu sous
> `test/acc/registry_key/regress-F02` puis relocalisé ici
> (`test/acc/registry_value/regress-F02`) car la campagne
> `test/acc-cycles-registry_value-2612052105` ne versionne que
> `test/acc/registry_value/**`. Contenu identique ; la future campagne
> `registry_key` pourra l'adopter telle quelle.

## Contexte

F02 (run 2612061920, commit `40cd34f`) : bug latent sur la ressource jumelle
`windows_registry_key`, découvert pendant le triage du scénario
`04-update-forcenew` de `windows_registry_value` (F01). Le schéma porte le
même motif fautif : `hive` est `Required` sans `Computed` et porte
`hiveNormalizePlanModifier`
(`internal/provider/resource_windows_registry_key.go:121-129`).

Repro minimale : `work/acc/registry_value/2612061920/repro/F02/` (une seule
ressource `windows_registry_key` avec `hive = "hkcu"`, `plan` rejoué sur 201
contre 203) →

> `Error: Provider produced invalid plan ... windows_registry_key.k.hive:`
> `planned value cty.StringVal("HKCU") does not match config value`
> `cty.StringVal("hkcu")` (`plan` exit 1, rien créé sur 203 ; répertoires de
> repro supprimés de 201 après rejeu).

Aucun scénario d'acceptance du run n'exerçait `hive` minuscule sur
`windows_registry_key` : le bug était invisible sans ce rejeu ciblé.

## Fix recommandé (B+, avec F01 — modifier et validateur partagés)

Retirer `hiveNormalizePlanModifier` de l'attribut `hive`, rendre
`hiveEnumValidator` sensible à la casse avec diagnostic explicite
(`hive must be uppercase, e.g. "HKCU"`), corriger la description de
l'attribut, régénérer `docs/`. Le fix se fait avec F01 (même type modifier,
même validateur).

## Étapes

1. `terraform init -input=false`
2. `terraform plan -input=false` → **attendu (après fix B+) : exit 1**,
   diagnostic contenant `uppercase`. **Rien n'est créé sur 203.**
3. `terraform apply -auto-approve -input=false` → **attendu : exit 1** (même
   diagnostic, dès la phase de plan). **Rien n'est créé sur 203.**
4. Remplacer `hive = "hkcu"` par `hive = "HKCU"`, puis
   `terraform apply -auto-approve -input=false` → **attendu : exit 0**
   (`Apply complete!`).
5. `terraform plan -detailed-exitcode -input=false` → **attendu : exit 0**
   (`No changes`).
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

`Error: Provider produced invalid plan ... planned value cty.StringVal("HKCU")`
`does not match config value cty.StringVal("hkcu")` (`plan` exit 1).

## Notes

- Aucun secret ; préfixe des objets Windows paramétrable via
  `var.name_prefix` (défaut `tfacc-f02`).
- Aucun state versionné dans ce dossier.
