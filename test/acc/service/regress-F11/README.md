# regress-F11 — multi-dependency `sc.exe qc` continuation lines keep the `": "` prefix

## Contexte

F11 (run 2612030528, scénario `06-inputs-optional-computed` step2) :
passer `dependencies = ["RpcSs", "EventLog"]` sur un service existant
fait échouer l'apply avec :

```text
Error: Provider produced inconsistent result after apply
.dependencies[1]: was cty.StringVal("EventLog"), but now cty.StringVal(": EventLog").
```

Repro minimale rejouée à l'identique sur 201 contre 203 :
`work/acc/service/2612030528/repro/F11/` (création directe avec 2 deps —
le chemin Create échoue comme le chemin Update du scénario 06, la cause
étant dans le Read commun). Apply exit 1 avec le diagnostic ci-dessus,
`terraform destroy` exit 0, 203 propre (`sc.exe query` → 1060).
Logs rapatriés : `work/acc/service/2612030528/logs/repro-F11-*.log`.

Les jeux à dépendance unique ne sont pas affectés (scénario 05 step2
`deps = ["RpcSs"]` vert) : la première dépendance est lue sur la ligne
`DEPENDENCIES :` elle-même, seules les lignes de continuation sont
corrompues.

## Cause

`internal/winclient/service.go`, `psReadStateBody`, branche `$inDeps`
(ligne 218 : `$v = $line.Trim()`).

`sc.exe qc` rend un jeu multi-deps ainsi :

```text
        DEPENDENCIES       : RpcSs
                             : EventLog
```

La ligne de continuation `                             : EventLog` ne
matche pas la garde « nouvelle clé » (`^\s*[A-Z_]+\s*:` ligne 217 —
aucune lettre avant `:`), donc elle reste dans `$inDeps`, puis
`$line.Trim()` donne `": EventLog"` : le préfixe `": "` est conservé
comme faisant partie du nom du service dépendant. Le premier élément
(`RpcSs`, lu via `$Matches[1]` ligne 211) est correct.

## Étapes (post-fix)

1. `terraform init -input=false`
2. `terraform apply -auto-approve -input=false` → attendu exit 0.
3. `terraform plan -detailed-exitcode -input=false` → attendu exit 0
   (plan vide : les deps relues valent `["RpcSs", "EventLog"]`).
4. `terraform destroy -auto-approve -input=false` → attendu exit 0 ;
   203 propre (`sc.exe query <name>` → 1060).

Avant fix : l'étape 2 sort en exit 1 (`inconsistent result after
apply`, `.dependencies[1]` = `": EventLog"`) ; le destroy de
récupération reste exit 0.

## Notes

- Service jetable `Manual` sur `C:\Windows\System32\cmd.exe`, jamais
  démarré ; dépendances sur des services stock (`RpcSs`, `EventLog`),
  aucun secret, aucun état versionné. Préfixe paramétrable via
  `var.name_prefix` (défaut `tfacc-f11`) ; en campagne, utiliser le
  préfixe `tfacc-<run_id>` ciblé par le nettoyage.
- Ne pas « corriger » en triant/filtrant côté provider : la lecture
  doit reproduire l'ordre et les noms exacts de `sc.exe`.
- Correctif suggéré (non appliqué, triage uniquement) : dans la branche
  `$inDeps`, retirer le marqueur de continuation, p. ex.
  `$v = $line.Trim() -replace '^:\s*',''`, + test unitaire winclient
  avec un échantillon `sc.exe qc` à deux deps.
