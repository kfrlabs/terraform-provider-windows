# regress-F02 — `restore_on_destroy` ne restaure pas les clés ajoutées par `update`

## Contexte

F02 (run 2612030737, scénario `12-settings-omitted-then-added`, commit
`9c9698c`) : step1 `plan = "balanced"` sans `settings`, step2 ajout de
`STANDBYIDLE { ac_value = 1800 }`, `restore_on_destroy = true`. Après
`destroy` (exit 0) : plan actif restauré (`High performance`) mais
**`Balanced/STANDBYIDLE AC=1800` persistait** (clé ajoutée par l'update non
couverte par le restore).

Repro minimale rejouée à l'identique sur 201 contre 203 :
`work/acc/power_plan/2612030737/repro/F02/{step1,step2}/` (logs rapatriés :
`work/acc/power_plan/2612030737/logs/repro-F02-*.log`). Baseline prouvée
absente avant apply (clé registre `HKLM:...\PowerSchemes\<Balanced>\
<SUB_SLEEP>\<HIBERNATEIDLE>` manquante). `apply` step1 exit 0 (bascule sur
Balanced), `apply` step2 exit 0 (`AC=84600` écrit, `Update` in-place),
`destroy` exit 0 **sans aucun warning**, puis `Balanced/HIBERNATEIDLE`
toujours à `AC=84600` (orphelin), plan actif revenu à `High performance`.

## Cause

`extendPowerPlanSnapshot`
(`internal/provider/resource_windows_power_plan.go:1029`) fusionne bien les
pré-valeurs `Update` des clés absentes du snapshot — mais quand la baseline
est absente il fusionne `{nil, nil}`, que `Restore` saute ensuite
(`internal/winclient/power_plan.go:585`, même mécanisme que F01). Défaut
contribuant : la fusion n'enregistre ni le plan d'origine (indexé sur le
seul `SettingGUID`) et `Restore` écrit tout le snapshot sur le seul plan
snapshotté (`applyPowerPlan` mono-plan) — des pré-valeurs non-`nil`
capturées sur le plan actif à l'`update` seraient restaurées sur le plan
actif au `create` (contamination cross-plan latente ; non déclenchée ici car
les pré-valeurs étaient `nil`, confirmé par `HP/STANDBYIDLE` toujours absent).

## Étapes

Pré-requis : baseline absente — vérifier que la clé registre
`HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes\
381b4222-f694-41f0-9685-ff5bb260df2e\238c9fa8-0aad-41ed-83f4-97be242c8f20\
9d7815a6-7ee4-497e-8888-515a05f02364` est manquante. `step1/` et `step2/`
sont deux jeux de fichiers pour le **même** dossier de travail (même état) :
appliquer `step2/main.tf` par-dessus `step1` pour exercer le chemin `Update`.
Valeur élevée (`84600` ≈ 23,5 h) pour exclure tout risque de veille prolongée.

1. Copier `step1/*.tf` dans le dossier de travail, `terraform init` → exit 0.
2. `terraform apply -auto-approve -input=false -no-color` (step1) → exit 0 ;
   vérifier sur 203 : plan actif = `381b4222` (Balanced).
3. Écraser `main.tf` avec `step2/main.tf`,
   `terraform apply -auto-approve -input=false -no-color` (step2) → exit 0 ;
   vérifier sur 203 : `Balanced/HIBERNATEIDLE AC=<ac_value>`.
4. `terraform destroy -auto-approve -input=false -no-color` → exit 0 ;
   vérifier sur 203 : plan actif = `8c5e7fda` (High performance).
5. Vérifier sur 203 (comportement pré-fix, buggy) :
   `Balanced/HIBERNATEIDLE AC=<ac_value>` persiste (orphelin), aucun warning
   dans le log destroy. **Post-fix attendu** : clé redevenue manquante sur le
   plan Balanced (restaurée sur le bon plan) **ou** warning explicite ; dans
   tous les cas plus de silence.
6. Nettoyage : réécrire `0` via `powercfg /setacvalueindex` (la suppression
   registre est bloquée par ACL), puis vérifier. Ne jamais laisser `84600`.

## Notes

- Valeur paramétrable via `var.ac_value` (définie dans `step2/`). Aucun
  secret, aucun state versionné. Singleton : seul le plan actif et des
  timeouts inoffensifs sont touchés, toujours avec `restore_on_destroy = true`.
- Ne pas confondre avec `regress-F01` (axe DC, baseline absente dès le
  `create`, même famille mais sans chemin `update`).
