# regress-F13 — la garde F04 fail-closed ne doit pas se déclencher quand le mot de passe WO vient d'une variable (unknown au plan)

## Contexte

F13 (run 2612030557, scénario `02-adv-secrets-wo` step1, adjacent à F09) :
la forme de rotation WriteOnly légitime (`service_password_wo` + `wo_version`
sur compte custom, mot de passe fourni UNIQUEMENT via `TF_VAR_svc_pw_wo` —
le seul pattern sain, jamais dans un `.tf`) échoue au plan avec :

```text
Error: service_password_wo_version is set but no password supplied
```

au lieu de planifier `1 to add`. Le step2 du même scénario (wo_version SANS
mot de passe) échoue avec le même diagnostic — c'est le vrai positif F09,
qui doit rester rouge.

Probes sur 201 (binaire du run, commit 85dfcd2) : (A) mot de passe WO en
littéral dans la config → plan exit 2 `1 to add` (validateur OK) ; (B) forme
identique via variable non-sensitive + `TF_VAR` → plan exit 1 avec
l'erreur fail-closed ; propagation d'env prouvée via `terraform console`
(la var se résout, valeur masquée sensitive). Mécanisme : au moment de
`ValidateConfig`, la valeur issue de variable est unknown, donc
`credentialAttrSet` la traite comme non-posée et la branche F04 se
déclenche à tort.

Repro minimale rejouée à l'identique sur 201 contre 203 :
`work/acc/service/2612030557/repro/F13/` (`shape-a.tf` = forme variable,
`shape-b.tf.example` = vrai positif). Shape A : plan exit 1 (attendu
`detailed_exit` 2) — bug reproduit ; shape B : plan exit 1 avec le
diagnostic exact — vrai positif préservé. Sweep anti-fuite sur tous les
logs + états : PASS ; 203 en 1060 (plan-only, rien créé, aucun tfstate).
Logs rapatriés : `work/acc/service/2612030557/logs/repro-F13-*.log`.

Le test unitaire `TestValidator_WOVersionWithWOPassword_OK`
(`internal/provider/resource_windows_service_test.go:1786`) passe le
littéral `"s3cret"` (known) et ne peut donc pas attraper ce cas.

## Cause

`internal/provider/resource_windows_service.go` :
`credentialAttrSet` (`:806-814`) exige `!IsNull() && !IsUnknown()`, donc un
mot de passe WO issu de variable (unknown à la validation) compte comme
absent ; la branche fail-closed F04 (`:753-780`) garde version
unknown/nulle (`:765`) et compte unknown/nul/vide/built-in (`:769`) mais ne
teste jamais password-unknown — elle tire sur une config légitime.

## Étapes (post-fix, plan-only — rien n'est jamais créé)

1. `terraform init -input=false`
2. Shape A (défaut) : `TF_VAR_svc_pw_wo=<secret-jetable> terraform plan
   -input=false` → attendu : PAS d'erreur `no password supplied`
   (la rotation WO est légitime ; le plan peut échouer plus loin sur
   l'auth du compte dummy au apply — ce scénario reste plan-only).
3. Shape B : écarter `main.tf`, renommer `shape-b.tf.example` en
   `shape-b.tf`, re-`plan` → attendu exit 1 avec UNIQUEMENT
   `service_password_wo_version is set but no password supplied`.
4. Avant fix : shape A → `no password supplied` (bloquant, F13) ;
   shape B → `no password supplied` (vrai positif F09, inchangé).

## Notes

- Service jetable `Manual`, jamais démarré ; secret uniquement via
  `TF_VAR_svc_pw_wo`, aucun secret/état versionné. Préfixe paramétrable via
  `var.name_prefix` (défaut `tfacc-f13`). Sweeper les logs + états après
  chaque exécution de la shape A (pattern `chunk-02.ps1` du run).
- Ne pas « corriger » en supprimant/affaiblissant la garde F04 : le vrai
  positif shape B / regress-F04 doit rester vert (précédent regress-F05).
- Correctif suggéré (non appliqué, triage uniquement) : sauter la branche
  fail-closed quand `service_password_wo` OU `service_password` est unknown
  (indécidable au plan) ; `null`/vide continue d'échouer closed. Ajouter un
  test unitaire miroir de `TestValidator_WOVersionWithWOPassword_OK` avec la
  valeur WO à `tftypes.UnknownValue` (forme variable-sourcée) + variante
  legacy-unknown, assertant l'absence du diagnostic.
