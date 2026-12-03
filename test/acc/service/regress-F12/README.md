# regress-F12 — whitespace-padded dependency breaks apply + perpetual diff

## Contexte

F12 (run 2612030557, scénario `03-adv-deps-colon` step2) : passer
`dependencies = ["RpcSs", "  EventLog  ", "Winmgmt"]` sur un service existant
fait échouer l'apply avec :

```text
Error: Provider produced inconsistent result after apply
.dependencies[1]: was cty.StringVal("  EventLog  "), but now cty.StringVal("EventLog").
```

puis chaque plan suivant rediffe le même élément (`"EventLog" ->
"  EventLog  "`, perpetual diff).

Repro minimale rejouée à l'identique sur 201 contre 203 :
`work/acc/service/2612030557/repro/F12/` (création directe avec UNE seule
dep paddée — le chemin Create échoue comme le chemin Update du scénario, la
cause étant l'asymétrie plan-vs-Read). Apply exit 1 avec le diagnostic
ci-dessus (`.dependencies[0]`), follow-up plan exit 2 (perpetual diff ;
`1 to add, 1 to destroy` car l'apply manqué tainte la ressource — sémantique
core standard, pas un second bug), `terraform destroy` exit 0, 203 propre
(`sc.exe query` → 1060). Logs rapatriés :
`work/acc/service/2612030557/logs/repro-F12-*.log`.

## Cause

Asymétrie de normalisation (`internal/winclient/service.go`, Update `:491`
`strings.Join(input.Dependencies, "/")`, Create `:375` `$deps -join '/'`) :
les deps configurées sont transmises à SCM verbatim (aucun `TrimSpace` côté
aller, aucun plan modifier/validateur sur l'attribut `dependencies` —
`internal/provider/resource_windows_service.go:271-279`, seul
`UseStateForUnknown`), SCM stocke les noms trimmés, et Read-ServiceState les
relit trimmés (`$v = $line.Trim() -replace '^:\s*',''` ligne 218). Le plan
paddé ne correspond donc jamais à l'état relu. À distinguer de F11 (marqueur
de continuation `": "` sc.exe, fix cycle 2, recheck 03-step1 vert) : ici
l'entrée est fournie paddée par l'opérateur.

## Étapes (post-fix, plan-only — rien n'est jamais créé)

1. `terraform init -input=false`
2. `terraform plan -detailed-exitcode -input=false` → attendu exit 1
   avec le diagnostic fail-closed `must not contain leading/trailing
   whitespace` sur `dependencies` (avant fix attempt-1 : apply exit 1
   `inconsistent result after apply` + perpetual diff ; fix attempt-2
   trim-modifier rejeté : `Provider produced invalid plan`).
3. Vérifier l'absence de résidu : `sc.exe query <name>` → 1060.
4. Ne jamais `apply` ce scénario (il doit échouer au plan).

## Bilan run 2612030557 attempt 2 — FIX REJETÉ, F12 OPEN (triage)

Le fix attempt-2 (`serviceDependenciesTrimModifier` + trim winclient) est
rejeté : create paddé → `Provider produced invalid plan` (plan réécrit
≠ config, interdit par core) ; update paddé → apply 0 mais chaque plan
suivant rediffe `current_status` seul à perpétuité (3 cycles apply/plan
identiques, état JSON correct). Direction : validateur fail-closed
précédent EC-14 (F06), pas de réécriture au plan.

## Notes

- Service jetable `Manual` sur `C:\Windows\System32\cmd.exe`, jamais
  démarré ; dépendance sur un service stock (`EventLog`), aucun secret,
  aucun état versionné. Préfixe paramétrable via `var.name_prefix` (défaut
  `tfacc-f12`) ; en campagne, utiliser le préfixe `tfacc-<run_id>` ciblé
  par le nettoyage.
- Correctif requis (triage attempt 2) : REJETER fail-closed au plan via un
  validateur d'attribut sur `dependencies` (précédent EC-14
  `binaryPathNoOuterQuotesValidator`, F06) — toute entrée avec espaces de
  bord → diagnostic actionnable ; ne PAS réécrire le plan (trim-modifier
  mort : core rejette plan ≠ config). Préserver la
  sémantique `nil` = preserve / `[]` = clear (`depend= /`). Ne pas
  « corriger » en triant/filtrant : la lecture doit reproduire l'ordre et
  les noms exacts de `sc.exe`.
