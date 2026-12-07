# regress-F01 — exact-floor size (1 MiB) fails apply, host-rounded snapshot poisons destroy

## Contexte

F01 (run 2612071252, scénario `01-inputs-size-floor-granularity` step1) :
`maximum_size_bytes = 1048576` (exact plancher 1 MiB, multiple de 64 KiB)
passe le plan, mais l'apply échoue avec :

```text
Error: Error creating Windows event log [unknown]

event log change did not take effect: requested maximum_size_bytes 1048576,
host reports 1052672

Context: log=Application, policy_override=false
```

203 montre `Retain/1052672` : l'hôte a appliqué **et arrondi de +4 KiB**
(1048576 → 1052672), et la vérification exacte du provider rejette
l'écart. Enchaînement : step2 (1179648/overwrite) réussit en capturant le
snapshot arrondi (1052672), puis `destroy` échoue à son tour :

```text
Error: Error restoring Windows event log [invalid_size]

maximum_size_bytes 1052672 is not a multiple of 65536 (64 KiB)

Context: maximum_size_bytes=1052672
```

l'hôte restant à 1179648/Circular (remédiation manuelle : apply baseline
1073741824/archive + `state rm`, comme dans le run).

Repro minimale rejouée à l'identique sur 201 contre 203 :
`work/acc/eventlog/2612071252/repro/F01/` (même config à 3 attributs).
Apply exit 1 avec le diagnostic ci-dessus, 203 à 1052672/Retain ;
step2 (1179648/overwrite) exit 0 puis destroy exit 1 `invalid_size` ;
remédiation exit 0, `state rm` exit 0, 203 restauré à
1073741824/AutoBackup, aucun résidu (`wevtutil el` sans `2612071252`).
Logs rapatriés : `work/acc/eventlog/2612071252/logs/repro-F01-*.log`.

## Cause

Double conséquence d'une même hypothèse « l'hôte applique la taille à
l'octet près » :

1. `verifyEventLogState` (`internal/winclient/eventlog.go:514-522`)
   compare `MaximumSizeBytes` en égalité stricte : toute granularité hôte
   (ici +4 KiB sur le plancher 1 MiB) devient une erreur `unknown`
   « did not take effect », alors que l'écriture a réussi.
2. `Restore` (`internal/winclient/eventlog.go:630-633`) revalide le
   snapshot via `ValidateEventLogSize`
   (`internal/winclient/eventlog_types.go:112-130`, plancher 1 MiB +
   multiple de 64 KiB, miroir du validateur plan
   `internal/provider/resource_windows_eventlog.go:306-328`) : le snapshot
   capturé depuis l'hôte (1052672, non multiple de 64 KiB) est rejeté avant
   tout appel distant, rendant `destroy` inutilisable et laissant l'hôte
   modifié (snapshot empoisonné).

## Étapes (comportement fixé — cible du correctif complet)

1. `terraform init -input=false`
2. `terraform apply -input=false -no-color -auto-approve` → attendu exit 0
   (arrondi hôte toléré : état = valeur planifiée 1048576 + warning
   `Host rounded maximum_size_bytes; state normalized to plan`).
3. `terraform plan -detailed-exitcode -input=false` → attendu exit 0
   (pas de diff : le refresh ne rebascule plus vers la valeur arrondie).
4. `terraform destroy -input=false -no-color -auto-approve` → attendu
   exit 0, 203 restauré aux valeurs d'origine.
5. Vérifier sur 203 : `Get-WinEvent -ListLog Application` (taille/mode
   d'origine) et aucun log `*2612071252*` (`wevtutil el`).
6. Avant fix : apply exit 1 `did not take effect ... host reports 1052672`
   (puis destroy exit 1 `invalid_size` après un second apply réussi).

## Résiduel R01 (cycle 3, run 2612071327 — encore ouvert)

Avec le fix rebuildé (binaire MD5 `b8910261`, `c4a6aab+fixF01-dirty`),
l'apply-once (étape 2) et le destroy (étape 4) sont FIXÉS
(`logs/regress-F01/regress-F01-apply.log` exit 0,
`regress-F01-destroy2.log` exit 0, 203 `AutoBackup/1073741824`), mais
l'étape 3 échoue encore : `Read` stocke la valeur brute relue (1052672),
le modifier reconduit cette valeur arrondie dans le plan
(`before.max=after.max=1052672`, `actions=[update]` —
`regress-F01-plan.log` / `regress-F01-diag-plan.log` /
`regress-F01-plan2.log`, exit 2 x3), et tout re-apply échoue
`[invalid_size]` (`regress-F01-apply2.log` exit 1). Direction : normaliser
la valeur arrondie dès le `Read` (état = multiple valide le plus proche)
pour que le refresh ne bascule plus. Tailles exactes non affectées
(09-replay 31457280 : plan exit 0).

## Notes

- Singleton : le log pré-existant `Application` est ajusté en place, jamais
  renommé ni supprimé ; `restore_on_destroy = true` obligatoire, état
  d'origine vérifié après destroy. Préfixe paramétrable via
  `var.name_prefix` (défaut `tfacc`, inutilisé : convention des scénarios
  de singletons). Aucun secret, aucun état versionné.
- Correctif requis : tolérer l'arrondi hôte à la vérification (fenêtre de
  granularité autour de la taille demandée, état = valeur relue, pas de
  perpetual diff) ET accepter en `Restore` toute taille relue depuis
  l'hôte (le snapshot est une observation, pas une entrée opérateur : la
  validation plan-time ne doit pas s'y appliquer). Ne pas abaisser le
  plancher plan-time sans confirmation hôte.
