# regress-F03 — `REG_EXPAND_SZ` + `expand=true` : `apply` ne doit pas échouer avec « inconsistent result after apply »

## Contexte

F03 (run 2612061951, scénario `15-expand-name-transition` step2, commit
`fa42c8c`) : faire passer `expand_environment_variables` de `false` à `true`
sur une valeur `REG_EXPAND_SZ` fait échouer `apply` (exit 1) avec :

> `Error: Provider produced inconsistent result after apply`
> `... .value_string: inconsistent values for sensitive attribute.`

Cause : le `Set` winclient rejoue le flag `expand` sur sa relecture
post-écriture (`internal/winclient/registry_value.go:219`,
`RegistryValueOptions::None`), donc l'état retourné porte la valeur
**étendue** (`C:\WINDOWS\...`) alors que le plan porte la chaîne brute
(`%SystemRoot%\...`) ; `applyRVState`
(`internal/provider/resource_windows_registry_value.go:772`) la stocke dans
`value_string` → état ≠ plan → le cœur avorte. L'écriture elle-même est
correcte (vérifié sur 203 : octets bruts stockés, kind `ExpandString` ;
la valeur du registre est intacte après l'échec).

Le bug n'est pas spécifique à la transition `false->true` : une création
fraîche avec `expand=true` échoue de la même façon (repro minimale
`work/acc/registry_value/2612061951/repro/F03` : une seule ressource,
`apply` exit 1, même erreur, rejouée sur 201 contre 203 ; `destroy` exit 0,
203 vérifié propre, répertoire de repro supprimé de 201).

## Fix recommandé

Dans le `Set` winclient, toujours relire en brut
(`RegistryValueOptions::DoNotExpandEnvironmentNames`), indépendamment du flag
`expand` ; réserver l'expansion dépendante du flag au `Read` (comportement
documenté — `docs/resources/registry_value.md` prévient déjà que cela peut
causer des diffs de plan perpétuels). Ajouter une couverture unitaire : `Set`
avec `ExpandEnvironmentVariables=true` retourne la `value_string` brute
(`TestRegistryValueSet_ExpandTrue_ScriptContainsTrueFlag` n'assert que la
présence du flag dans le script, pas la sémantique de relecture).

## Étapes

1. `terraform init -input=false`
2. `terraform apply -auto-approve -input=false` → **attendu (après fix) :
   exit 0** (`Apply complete!`). **Avant fix : exit 1** (`inconsistent
   values for sensitive attribute`), rien d'enregistré d'incohérent (la
   valeur brute est bien écrite sur 203).
3. `terraform destroy -auto-approve -input=false` → **attendu : exit 0**,
   puis vérifier sur 203 que `HKCU:\SOFTWARE\<prefix>-expand` n'existe plus.

Remplacer `<prefix>` par la valeur de `var.name_prefix`.

## Attendu

- Étape 2 : `exit 0`, aucun `inconsistent result after apply`. La valeur
  stockée sur 203 est la chaîne brute (`%SystemRoot%\<prefix>`, kind
  `ExpandString`) — vérifier avec
  `GetValue('exp_val', $null, [RegistryValueOptions]::DoNotExpandEnvironmentNames)`.
- Étape 3 : clé supprimée sur 203, aucun résidu `tfacc-*`.
- Note : un `plan` post-`apply` peut encore montrer un diff limité à
  `value_string` tant que le `Read` avec `expand=true` retourne la valeur
  étendue (comportement documenté, caveat déjà présent dans
  `docs/resources/registry_value.md`) ; ce diff résiduel n'est pas
  l'objet de cette régression (l'objet est le crash `inconsistent result`).

## Bug observé (avant fix)

`Error: Provider produced inconsistent result after apply ...
windows_registry_value.exp ... .value_string: inconsistent values for
sensitive attribute` (`apply` exit 1 ; `plan` step2 suivant exit 2, flip
toujours en attente ; `destroy` exit 0, 203 propre).

## Notes

- Aucun secret ; préfixe des objets Windows paramétrable via
  `var.name_prefix` (défaut `tfacc-f03`).
- Aucun state versionné dans ce dossier.
