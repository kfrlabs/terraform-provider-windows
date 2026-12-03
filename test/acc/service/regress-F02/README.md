# regress-F02 — retirer `description` casse `Update` (Set-Service -Description '')

## Contexte

F02 (run 2612012236, scénario `06-inputs-optional-computed-transitions`
step 3, commit `3040dc8`) : créer avec `description = "set in step2"` puis
appliquer une config où `description` est retirée (et `display_name`/`start_type`
modifiés) faisait échouer `apply` (exit 1) avec :

> `Update windows_service failed ... Cannot validate argument on parameter`
> `'Description'. The argument is null or empty.`

Le step 4 (`dependencies = []`) échouait ensuite pour la même raison
(description toujours en état). `destroy` passait (exit 0, 203 propre).

Cause (même racine que F03) : `Update` transmet toujours une `Description`
à `Set-Service`, même vide. Le provider mappe un `description` null vers
`""` (`internal/provider/resource_windows_service.go:540`,
`plan.Description.ValueString()`), `psQuote("")` produit `''`
(`internal/winclient/psquote.go:45`), et le garde du script Update
(`internal/winclient/service.go:515`, `if ($desc -ne $null)`) est vrai pour
`''` (chaîne vide != `$null` en PowerShell). `Set-Service -Description ''`
lève donc l'erreur de validation. `Create` n'a pas ce défaut : il utilise
`if ($desc)` (`service.go:350`), qui exclut `''`.

Repro minimale : `work/acc/service/2612012236/repro/F02/` (`step1.tf` avec
description → `APPLY1_EXIT=0`, `step2.tf` sans description → `APPLY2_EXIT=1`
+ extrait `Cannot validate argument`, `DESTROY_EXIT=0`, 1060 sur 203).

## Fix recommandé

Aligner `Update` sur `Create` : `if ($desc)` au lieu de
`if ($desc -ne $null)` (`service.go:515`), de sorte qu'une description
null/vide soit omise de `$setArgs` (pas de changement de description côté
SCM — le SCM conserve l'ancienne valeur, et le refresh suivant la
réconcilie dans l'état). Complément envisageable côté provider : ne plus
envoyer `""` pour un `description` null. Ne pas tenter de « vider » la
description via `Set-Service -Description ''` : le SCM le refuse.

Note : après ce fix, retirer `description` de la config ne vide pas la
description SCM (elle reste à l'ancienne valeur, visible au refresh) — c'est
le comportement « preserve » cohérent avec `display_name` Optional+Computed.
Un `description = ""` explicite reste rejeté par Windows, limitation
documentée ici.

## Bilan attempt 2 (run 2612012236) — crash fixé, résiduel schéma restant

Le garde `if ($desc)` supprime le crash (`Cannot validate argument` a
disparu), mais le retrait de `description` échoue désormais avec
`inconsistent result after apply: .description was null, but now <ancienne
valeur>` (logs `06-*-14-apply-step3.log`, `regress-F02-*-22-apply-nodesc.log`).
Cause résiduelle : `description` est plain Optional sans `UseStateForUnknown`
(`resource_windows_service.go:160`) et le SCM ne sait pas effacer — le plan
null ne convergera jamais. Voir F02 (`previous_attempts: attempt 2`) :
passer `description` en Optional+Computed + `UseStateForUnknown` (comme
`display_name`), puis mettre à jour ce README et le scénario 06 pour
assert la valeur PRESERVÉE (pas effacée).

Attention : le premier passage RF02 de l'attempt 2 était un FAUX VERT (le
pattern `-replace` ne matchait pas — regex avec point final — les deux
applies tournaient sans description, `0 changed`). Le re-pass corrigé
(`.Replace` littéral, logs `21-24`) reproduit le résiduel. `main.tf` sur 201
restauré au contenu commité.

## Étapes (post-fix)

1. `terraform init`
2. Décommenter `description = "initial description"`, `apply` → exit 0.
3. Re-commenter `description`, `apply` → attendu exit 0 (avant fix : exit 1
   `Cannot validate argument on parameter 'Description'`).
4. `terraform plan -detailed-exitcode` → attendu exit 0 ou 2 avec uniquement
   le diff de description résiduel documenté ci-dessus (pas d'erreur).
5. `terraform destroy -auto-approve` → attendu exit 0, 203 propre
   (`sc.exe query '<prefix>-desc'` → 1060).

## Bilan run 2612030432 attempt 2 — FIXED

Binaire avec garde `if ($desc)` + `description` Optional+Computed +
`UseStateForUnknown` : step2 (description retirée) `apply` exit 0, 203
préserve `initial description`, plan de suivi exit 0 (`No changes`),
`destroy` exit 0, 203 propre (1060). Le résiduel schéma est résorbé :
retirer `description` converge vers la valeur SCM préservée.

## Notes

- Service jetable `Manual`, jamais démarré ; aucun secret, aucun state
  versionné. Préfixe paramétrable via `var.name_prefix` (défaut `tfacc-f02`).
