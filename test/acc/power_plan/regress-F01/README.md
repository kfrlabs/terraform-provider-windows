# regress-F01 — `restore_on_destroy` ne restaure pas les valeurs dont la baseline est absente

## Contexte

F01 (run 2612030737, scénario `13-bounds-zero-and-large`, commit `9c9698c`) :
`plan = "high_performance"` + `DISKIDLE { ac_value = 0, dc_value = 86400 }`
avec `restore_on_destroy = true`. Après `destroy` (exit 0) : AC restauré
(`0 -> 60`) mais **DC resté à `86400`** (baseline `DC=0` du cycle 1 non
restaurée). La baseline DC était absente (jamais configurée sur l'hôte).

Repro minimale rejouée à l'identique sur 201 contre 203 :
`work/acc/power_plan/2612030737/repro/F01/` (logs rapatriés :
`work/acc/power_plan/2612030737/logs/repro-F01-*.log`). Baseline prouvée
absente avant apply (clé registre `HKLM:...\PowerSchemes\<HP>\<SUB_SLEEP>\
<HIBERNATEIDLE>` manquante, `Test-Path` → faux), `apply` exit 0
(`AC=82800 DC=86400` écrits), `destroy` exit 0 **sans aucun warning**, puis
`HP/HIBERNATEIDLE` toujours à `AC=82800 DC=86400` (orphelin).

## Cause

`Restore` (`internal/winclient/power_plan.go:585`) saute les entrées du
snapshot dont AC **et** DC sont `nil`, et n'écrit sinon que l'axe non-`nil`
(boucle `if ($null -ne ...)` de `ppApplyBody`). Or une valeur absente de la
baseline est capturée `nil` (`Read-PowerSettingValue` retourne `$null` quand
la valeur registre manque, propagé en pointeur Go `nil`). `powercfg` n'offre
aucun `unset` et aucun `Remove-ItemProperty` n'est tenté : la valeur écrite
par `apply` persiste après `destroy`, silencieusement.

## Étapes

Pré-requis : baseline absente — vérifier que la clé registre
`HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes\
8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c\238c9fa8-0aad-41ed-83f4-97be242c8f20\
9d7815a6-7ee4-497e-8888-515a05f02364` est manquante (`Test-Path` → faux).
Valeurs élevées (`82800`/`86400` ≈ 23-24 h) choisies pour exclure tout risque
de mise en veille prolongée pendant le run.

1. `terraform init` → exit 0.
2. `terraform apply -auto-approve -input=false -no-color` → exit 0 ;
   vérifier sur 203 : `HP/HIBERNATEIDLE AC=<ac_value> DC=<dc_value>`.
3. `terraform destroy -auto-approve -input=false -no-color` → exit 0.
4. Vérifier sur 203 (comportement pré-fix, buggy) : la clé existe toujours
   avec `AC=<ac_value> DC=<dc_value>` (orphelin) et aucun warning dans le
   log destroy. **Post-fix attendu** : clé redevenue manquante (absence
   restaurée) **ou** warning explicite listant les valeurs non restaurables ;
   dans tous les cas plus de silence.
5. Nettoyage : réécrire des valeurs sûres via `powercfg /setacvalueindex` /
   `/setdcvalueindex` (ex. `0`, soit jamais — la suppression registre est
   bloquée par ACL), puis vérifier. Ne jamais laisser `82800`/`86400`.

## Notes

- Valeurs paramétrables via `var.ac_value` / `var.dc_value`. Aucun secret,
  aucun state versionné. Singleton : seul le plan actif et des timeouts
  inoffensifs sont touchés, toujours avec `restore_on_destroy = true`.
- Ne pas confondre avec `regress-F02` (clé ajoutée par `update`, même
  famille mais chemin `extendPowerPlanSnapshot` + risque cross-plan).
