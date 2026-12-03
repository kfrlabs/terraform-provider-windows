# regress-F01 — `binary_path` entre guillemets symétriques : rejet fail-closed EC-14

## Contexte

F01 (run 2612012236, scénario `05-inputs-ec14-quoted-path`, commit `3040dc8`) :
`binary_path = "\"C:\\Windows\\System32\\cmd.exe\""` faisait échouer `apply`
(exit 1) avec :

> `Provider produced inconsistent result after apply ... .binary_path: was`
> `cty.StringVal("\"C:\\Windows\\System32\\cmd.exe\""), but now`
> `cty.StringVal("C:\\Windows\\System32\\cmd.exe")`.

La ressource restait tainted ; le `plan` suivant proposait un remplacement
(ForceNew) `stripped -> quoted` ; `destroy` passait (exit 0, 203 propre).

Cause : `normaliseState` (`internal/winclient/service.go`, strip via
`quoteOuterRe`) retire les guillemets externes symétriques sur la
valeur lue (Create/Read/Update), mais le plan conserve la valeur configurée
entre guillemets. Planifié (quoté) != état post-apply (déquoté) : Terraform
lève `inconsistent result after apply`, à raison.

Repro minimale originelle : `work/acc/service/2612012236/repro/F01/`
(`APPLY_EXIT=1` + extrait `inconsistent result`, `DESTROY_EXIT=0`, service
absent de 203 vérifié par `sc.exe query` → 1060).

## Fix retenu (fail-closed EC-14, run 2612030432 attempt 2)

La normalisation au plan est impossible : le core Terraform refuse
`planned != config` pour une valeur connue
(`Provider produced invalid plan`, voir bilan attempt 2 run 2612012236
ci-dessous), et la piste Optional+Computed bute sur la même impasse.
Le design retenu est donc le **rejet explicite au plan** :
`binaryPathNoOuterQuotesValidator`
(`internal/provider/resource_windows_service.go`, EC-14) refuse toute valeur
enrobée d'une paire symétrique de guillemets externes (simples ou doubles).
Les valeurs qui citent un argument intérieur
(ex. `"C:\Program Files\app.exe" --flag`) restent acceptées : seul
l'enrobage total est rejeté.

## Bilan attempt 2 (run 2612012236, binaire avec plan modifier strip-quotes)

NON corrigé — échec déplacé, pas résolu : `apply`/`plan` sortent exit 1 avec
`Provider produced invalid plan ... planned cty.StringVal(unquoted) does not
match config cty.StringVal(quoted)` (logs `05-*-12-apply.log`,
`regress-F01-*-11-apply.log`). Le core Terraform refuse qu'un plan modifier
modifie un attribut Required-only (planned doit égaler config). Voir F01
(`previous_attempts: attempt 2`) : il faut une refonte schéma
(Optionnel+Computed avec garde, ou rejet plan-time explicite).
`destroy` exit 0, 203 propre (1060).

## Bilan attempt 2 (run 2612030432, binaire avec validateur EC-14)

FIXED par rejet fail-closed : `apply` sort exit 1 avec
`binary_path must not be wrapped in quotes (EC-14)` — le mode
`inconsistent result after apply` + orphelin quoté a disparu, 203 reste à
1060 (aucun orphelin). Le scénario qui assert l'ancien design strip-quotes
(`apply` exit 0) est donc périmé — le présent README décrit le contrat
fail-closed qui le remplace.

## Étapes (design fail-closed, comportement actuel)

1. `terraform init` → exit 0.
2. `terraform validate` → attendu exit 1, diagnostic
   `binary_path must not be wrapped in quotes (EC-14)`.
3. `terraform plan -input=false -no-color` → attendu exit 1, même
   diagnostic EC-14 (avant fix : `inconsistent result after apply` à
   l'apply + orphelin quoté sur 203).
4. `terraform apply -auto-approve -input=false -no-color` → attendu exit 1,
   même diagnostic EC-14 ; rien n'est créé.
5. Vérifier l'absence de résidu : `sc.exe query '<prefix>-ec14'` → 1060,
   aucun orphelin (le validateur bloque avant tout appel SCM).
6. Ne jamais `destroy` cette config invalide telle quelle : les validateurs
   s'appliquent aussi aux plans de destroy (limitation framework
   documentée en F10) — `destroy` sort exit 1 avec le même EC-14 sur un
   state vide. Pour nettoyer : corriger la config (retirer les guillemets)
   puis `destroy` (exit 0), ou `terraform state rm` si aucun objet distant
   n'existe (cas nominal ici : rien créé, 203 à 1060).

## Notes

- Service jetable `Manual`, jamais démarré ; aucun secret, aucun state
  versionné. Préfixe paramétrable via `var.name_prefix` (défaut `tfacc-f01`).
- Ne pas confondre avec `04-inputs-binarypath-variants` (chemins non
  quotés, déjà verts) : seul le cas guillemets symétriques externes est
  concerné (EC-14).
- Opérateur : pour un chemin avec espaces, citer l'argument à l'intérieur
  de la valeur au lieu d'enrober toute la valeur, ex.
  `"C:\Program Files\app\svc.exe" --run` (accepté) vs
  `"\"C:\Windows\System32\cmd.exe\""` (rejeté EC-14).
