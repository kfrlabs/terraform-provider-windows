# regress-F01 — `binary_path` entre guillemets symétriques : normalisation au plan

## Contexte

F01 (run 2612012236, scénario `05-inputs-ec14-quoted-path`, commit `3040dc8`) :
`binary_path = "\"C:\\Windows\\System32\\cmd.exe\""` faisait échouer `apply`
(exit 1) avec :

> `Provider produced inconsistent result after apply ... .binary_path: was`
> `cty.StringVal("\"C:\\Windows\\System32\\cmd.exe\""), but now`
> `cty.StringVal("C:\\Windows\\System32\\cmd.exe")`.

La ressource restait tainted ; le `plan` suivant proposait un remplacement
(ForceNew) `stripped -> quoted` ; `destroy` passait (exit 0, 203 propre).

Cause : `normaliseState` (`internal/winclient/service.go:270`, strip via
`quoteOuterRe` `:266`) retire les guillemets externes symétriques sur la
valeur lue (Create/Read/Update), mais le plan conserve la valeur configurée
entre guillemets. Planifié (quoté) != état post-apply (déquoté) : Terraform
lève `inconsistent result after apply`, à raison.

Repro minimale : `work/acc/service/2612012236/repro/F01/`
(`APPLY_EXIT=1` + extrait `inconsistent result`, `DESTROY_EXIT=0`, service
absent de 203 vérifié par `sc.exe query` → 1060).

## Fix recommandé

Normaliser côté plan (et non côté lecture, car le SCM stocke la forme
déquotée — l'état doit refléter la réalité) : un plan modifier sur
`binary_path` qui retire les guillemets externes symétriques, de sorte que
planifié == stocké == état. Alternative invalide : cesser de déquoter au
Read (l'état divergerait du `sc.exe qc` réel et chaque refresh
re-créerait un diff).

## Étapes (post-fix)

1. `terraform init`
2. `terraform apply -auto-approve` → attendu exit 0, 1 added.
3. `terraform plan -detailed-exitcode` → attendu exit 0 (plan vide, aucune
   normalisation résiduelle, pas de remplacement ForceNew).
4. `terraform destroy -auto-approve` → attendu exit 0, 203 propre
   (`sc.exe query '<prefix>-ec14'` → 1060).

## Notes

- Service jetable `Manual`, jamais démarré ; aucun secret, aucun state
  versionné. Préfixe paramétrable via `var.name_prefix` (défaut `tfacc-f01`).
- Ne pas confondre avec `04-inputs-binarypath-variants` (chemins non
  quotés, déjà verts) : seul le cas guillemets symétriques externes est
  concerné (EC-14).

## Bilan attempt 2 (run 2612012236, binaire avec plan modifier strip-quotes)

NON corrigé — échec déplacé, pas résolu : `apply`/`plan` sortent exit 1 avec
`Provider produced invalid plan ... planned cty.StringVal(unquoted) does not
match config cty.StringVal(quoted)` (logs `05-*-12-apply.log`,
`regress-F01-*-11-apply.log`). Le core Terraform refuse qu'un plan modifier
modifie un attribut Required-only (planned doit égaler config). Voir F01
(`previous_attempts: attempt 2`) : il faut une refonte schéma
(Optionnel+Computed avec garde, ou rejet plan-time explicite).
`destroy` exit 0, 203 propre (1060).
