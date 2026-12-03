# regress-F04 — `service_password_wo_version` sans mot de passe : pas de garde au plan

## Contexte

F04 (run 2612012236, scénario `11-negative-credentials-crossfield` step 6,
commit `3040dc8`) : `service_password_wo_version = 1` avec un compte custom
(`TESTLAB\svc-dummy`) et **aucun** mot de passe (`service_password` et
`service_password_wo` tous deux absents) faisait réussir `plan`
(`Plan: 1 to add`, exit 0 — ou 2 avec `-detailed-exitcode`) au lieu de
l'erreur fail-closed attendue `no password supplied`.

Cause : la garde fail-closed n'existe qu'au moment de l'`apply` — dans
`Create` (`internal/provider/resource_windows_service.go:367-379`, ajoutée
pour #194 : `wo_version` sans mot de passe → erreur sur compte non
built-in) et dans `Update` sur bump de version (`:520-532`). Aucun
`ConfigValidator` ne couvre le cas au `plan` pour une ressource nouvelle
(`ConfigValidators` `:302-310` : EC-4/EC-11 + `Conflicting` uniquement ;
`credentialAttrSet` `:767-775` retourne `false` quand aucun credential
n'est posé, donc le validateur EC-4/EC-11 sort tôt). Le plan « 1 to add »
laisse croire à l'opérateur que la config est valide ; l'erreur ne
surviendrait qu'à l'apply.

Repro minimale (plan-only, rien créé) :
`work/acc/service/2612012236/repro/F04/` (`PLAN_EXIT=2` avec
`-detailed-exitcode`, `Plan: 1 to add`, aucun `no password supplied`,
`sc.exe query` → 1060, 203 propre).

Sévérité medium (validation manquante, aucun état corrompu, aucun secret —
ce scénario ne manipule aucun mot de passe).

Note wording (non bloquant, scénario uniquement) : le step 2 du scénario
d'origine attendait le mot `Conflicting` mais le framework TPF émet
`Invalid Attribute Combination ... These attributes cannot be configured
together` (comportement correct, exit 1). La regex du scénario doit matcher
`cannot be configured together` (wording TPF), pas `Conflicting`.

## Fix recommandé

Ajouter un `ConfigValidator` plan-time (fail-closed au plan, pas seulement
à l'apply) : si `service_password_wo_version` est posé (non null, non
unknown) sans `service_password` ni `service_password_wo` non vides, et que
`service_account` est un compte custom non built-in (même prédicat
`builtinAccountRe` que la garde `Create`), émettre la même erreur
`service_password_wo_version is set but no password supplied`. Garder les
gardes `Create`/`Update` existantes en filet de sécurité apply-time
(défense en profondeur : le plan peut être contourné).

## Étapes (post-fix)

1. `terraform init`
2. `terraform plan -input=false -no-color` → attendu exit 1 avec
   `service_password_wo_version is set but no password supplied`
   (avant fix : exit 0, `Plan: 1 to add`).
3. Vérifier l'absence de résidu : `sc.exe query '<prefix>-fc'` → 1060.
4. Ne jamais `apply` ce scénario (il doit échouer au plan).

## Bilan run 2612030432 attempt 2 — FIXED (confirmé)

Binaire avec branche plan-time fail-closed du `serviceAccountPasswordValidator` :
`plan` sort exit 1 avec `service_password_wo_version is set but no password
supplied`, 203 intact (1060), rien créé. La garde fires dès `validate`.
F05 (faux positif WO) non reproduit ce cycle : run 2612030432 attempt 1,
scénario 10 shapes A/B vertes, aucun `no password supplied` abusif.

## Notes

- Plan-only par construction ; aucun secret (aucun `TF_VAR_*` requis),
  aucun state versionné. Préfixe paramétrable via `var.name_prefix`
  (défaut `tfacc-f04`).

## Bilan attempt 2 (run 2612012236) — FIXED (vrai positif), régression suivie en F05

Le vrai positif est vert : step 6 du scénario 11 et regress-F04 échouent au
plan avec `service_password_wo_version is set but no password supplied`,
rien créé (1060). En revanche la même garde fait des faux positifs sur les
shapes WO-configurées (steps 2, 4 : `Conflicting` supprimé, `AtLeast`
accompagné d'un F04 mensonger) — suivi comme F05 (`regress-F05`). Ne pas
supprimer la garde pour corriger F05.
