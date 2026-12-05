# regress-F03 — `restore_on_destroy` ne restaure pas les valeurs présentes du plan géré quand il diffère du plan d'origine

## Contexte

F03 (run 2612030820, commit `28b60a4`, scénarios `33`/`40`/`42`) : `plan =
"balanced"` + `DISKIDLE { ac_value = ... }` avec `restore_on_destroy = true`,
alors que le plan actif d'origine est `high_performance`. Après `destroy`
(exit 0, sans warning) : le plan actif est bien restauré à HP, mais
`Balanced/DISKIDLE AC` garde la valeur du scénario (`33` : 120, `40` : 45,
`42` : 30/90) au lieu de la baseline pré-run (`0`).

Repro minimale rejouée à l'identique sur 201 contre 203 :
`work/acc/power_plan/2612030820/repro/F03/variant-A/` (single `apply` +
`destroy`, sans update ni drift externe) : `BAL_DISK AC=45` orphelin après
`destroy`, `DC=600` intact, plan actif HP. Le plan géré `high_performance`
+ `VIDEOIDLE` (`variant-B`, même plan que l'origine) restaure correctement
(`900`), avec comme sans `Update` : le bug est spécifique au cas
plan-géré ≠ plan-d'origine.

## Cause

`Create` (`internal/provider/resource_windows_power_plan.go:364`) capture le
snapshot via `Read(keys)`, qui lit **toujours le plan actif** (`ppReadBody` :
`$planGuid` = plan actif). Les pré-valeurs des mêmes clés sur le **plan
cible** (celui que l'`apply` va écrire puis activer) ne sont jamais
capturées. `Restore` (`internal/winclient/power_plan.go:632`, per-plan
depuis le fix F02) ne rejoue que les entrées snapshottées : il réécrit les
valeurs HP sur HP et ré-active HP, sans jamais toucher Balanced. Aucune
entrée `nil` → aucun `restore_warnings` → silence total. Contributeurs :
`extendPowerPlanSnapshot` (`resource_windows_power_plan.go:1032`) relit le
plan actif au lieu du plan cible, et sa table `known` (`l.1024-1027`) est
clée sur `SettingGUID` seul (collision si une même clé existe sur deux
plans) ; `winclient.Read` (`power_plan.go:538`) n'offre aucune lecture
ciblée sur un plan donné.

Ne pas confondre avec F01 (baseline **absente** → `Remove-ItemProperty` +
warning, chemin vérifié OK par `34`) ni F02 (clé **ajoutée par update**,
chemin vérifié OK par `35`), ni avec le scénario `41` (baseline absente +
refus ACL → warning F01 émis comme prévu, limitation hôte documentée en
F04).

## Étapes

Pré-requis : le plan actif d'origine doit **différer** du plan géré
(`balanced` ici ; vérifier par `powercfg /getactivescheme`). Relever la
baseline pré-run sur 203 :
`powercfg /query 381b4222-f694-41f0-9685-ff5bb260df2e 0012ee47-9041-4b5d-9b77-535fba8b1442 6738e2c4-e8a5-4a42-b16a-e040e769756e`
(`Current AC/DC Power Setting Index`). Sur le lab : `AC=0 DC=600`.

1. `terraform init` → exit 0.
2. `terraform apply -auto-approve -input=false -no-color` → exit 0 ;
   vérifier sur 203 : `Balanced/DISKIDLE Current AC=0x2d` (`45`).
3. `terraform destroy -auto-approve -input=false -no-color` → exit 0.
4. Vérifier sur 203 (comportement pré-fix, buggy) : `Balanced/DISKIDLE AC`
   toujours à `45` (orphelin), plan actif HP. **Post-fix attendu** :
   `Balanced/DISKIDLE AC=0 DC=600` (baseline restaurée) et plan actif HP.
5. Nettoyage : si le bug se manifeste, réécrire la baseline via
   `powercfg /setacvalueindex 381b4222-... 0012ee47-... 6738e2c4-... 0`
   (l'écriture `powercfg` fonctionne même quand la suppression registre est
   bloquée par ACL), puis vérifier. Ne jamais laisser `45`.

## Notes

- Valeur paramétrable via `var.ac_value` (défaut `45`, nouvelle et
  inoffensive : 45 s avant extinction disque). Aucun secret, aucun state
  versionné. Singleton : seul le plan actif et `DISKIDLE` (timeout
  inoffensif) sont touchés, toujours avec `restore_on_destroy = true`.
- Le scénario 32 (`${env:...}` non échappé) et le cas 41 (baseline absente
  + ACL, F04) sont hors périmètre de ce regress.
