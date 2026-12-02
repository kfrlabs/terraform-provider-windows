# regress-F05 — `wo_version` plan guard false-positives + `Conflicting` suppressed

## Contexte

F05 (run 2612012236 attempt 2, scénario
`11-negative-credentials-crossfield` steps 2 et 4, binaire avec le fix F04) :
la garde plan-time `wo_version`-sans-mot-de-passe
(`internal/provider/resource_windows_service.go:792-803`,
`credentialAttrSet` `:830-838`) conclut « no password supplied » alors que
des mots de passe SONT configurés, et le diagnostic `Conflicting` ne sort
plus.

Constaté à configs+env strictement identiques (même process PowerShell,
`TF_VAR_svc_pw` posé — le step 1 EC-11 + warning le prouve dans les deux
attempts) :
- step 2 (`service_password` + `service_password_wo` + `wo_version = 1`,
  compte custom) : attempt 1 → uniquement `Invalid Attribute Combination /
  cannot be configured together` (+ warning deprecation) ; attempt 2 →
  uniquement `service_password_wo_version is set but no password supplied`
  (faux positif, `Conflicting` absent, warning absent).
- step 4 (`service_password_wo` + `wo_version = 0`) : attempt 1 → uniquement
  `AtLeast` ; attempt 2 → F04 + `AtLeast`.
- contrôles : les validateurs attribute-level voient les mêmes valeurs dans
  les deux attempts (step 3 `AlsoRequires`, step 5 `secretNoLineBreak`,
  step 1 EC-11) → ce sont les lectures resource-level (`Config.Get`
  struct-decode et `Conflicting` via `GetAttribute`) qui n'observent aucun
  mot de passe.

Gravité high : toute config légitime utilisant le chemin WriteOnly
(`service_password_wo` + `wo_version`, sans legacy) est rejetée au plan avec
un message mensonger — le chemin de rotation WO est bloqué au plan. Pas de
corruption d'état (erreur plan-time uniquement).

Repro minimale : `work/acc/service/2612012236/repro/F05/` (`main.tf` =
shape step 2, `shape-b.tf.example` = shape step 4 ; replay attempt-2 déjà
effectué par le runner sur binaire fixé, logs `11-negative-credentials-
crossfield-*-plan-step{2,4}.log` rapatriés, destroy + 203 propres).

## Étapes (post-fix, plan-only — rien n'est jamais créé)

1. `terraform init -input=false`
2. Shape A (défaut) : `TF_VAR_svc_pw_wo=Dummy-Test-Pw-9 terraform plan
   -input=false` → attendu : PAS d'erreur `no password supplied`
   (la rotation WO est légitime ; le plan peut échouer plus loin sur
   l'auth du compte dummy au apply — ce scénario reste plan-only).
3. Shape B : décommenter `service_password = var.svc_pw_wo`, re-`plan` →
   attendu exit 1 avec UNIQUEMENT le diagnostic `Conflicting`
   (`cannot be configured together`, wording TPF), sans `no password
   supplied`.
4. Avant fix : shape A → `no password supplied` (bloquant) ;
   shape B → uniquement `no password supplied` (`Conflicting` absent).

## Notes

- Service jetable `Manual`, jamais démarré ; secret uniquement via
  `TF_VAR_svc_pw_wo`, aucun secret/état versionné. Préfixe paramétrable via
  `var.name_prefix` (défaut `tfacc-f05`).
- Ne pas « corriger » en supprimant la garde F04 : le vrai positif step 6 /
  regress-F04 doit rester vert.
- Suivi scénario (designer) : la regex du step 2 du scénario 11 doit matcher
  `cannot be configured together` (wording TPF), pas `[Cc]onflicting`.
