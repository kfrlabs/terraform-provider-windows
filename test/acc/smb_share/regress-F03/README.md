# regress-F03 — `concurrent_user_limit = 4294967295` non persisté par l'hôte

## Contexte

F03 (run `2612072048`, cycle 2, scénario `11-inputs-limits-encrypt`) :
`concurrent_user_limit = 4294967295` (borne haute documentée du schema,
`AtMost(4294967295)`) fait échouer l'`apply` :

```text
Error: Provider produced inconsistent result after apply
.new value: .concurrent_user_limit: was cty.NumberIntVal(4.294967295e+09),
            but now cty.NumberIntVal(0).
```

suivi d'un perpetual diff sur `concurrent_user_limit` (`plan` exit 2).
Reproduit au minimal dans `work/acc/smb_share/2612072048/repro/F03/`
(`F03-APPLY-EXIT=1`, log `logs/repro-F03-apply.log` ; destroy exit 0).
Vérifié côté 203 pendant la campagne : `ConcurrentUserLimit` lu = `0`.

## Cause racine

Le schema autorise `0..4294967295`
(`internal/provider/resource_windows_smb_share.go:197-200`,
`SmbShareMaxConcurrentUserLimit = 4294967295` en
`internal/winclient/smb_share_types.go:84`), mais la pile SMB de l'hôte
ramène `4294967295` à `0` (illimité, équivalent au défaut) : la valeur
n'est pas round-trippable. Ni `Create` ni `Read` ne compensent, d'où
l'`inconsistent result` puis le diff perpétuel.

## Correction attendue (provider-coder, recommandation)

L'hôte traite `4294967295` comme `0` (illimité) : normaliser
`4294967295 → 0` **dès le plan** (plan modifier sur
`concurrent_user_limit`, même famille que le fix F02), avec un diagnostic
`Warning` informatif si pertinent. Sémantique préservée (illimité dans
les deux cas), `apply` exit 0, `plan` vide, état `0`.
Alternative (si le normalisateur est refusé) : abaisser la borne à la
valeur max réellement persistée — mais cela casse des configs aujourd'hui
acceptées au plan, et le mapping hôte `max → illimité` plaide pour la
normalisation. Si l'alternative est retenue, adapter ce scénario
(`apply` attendu exit 1 + diagnostic `AtMost`).

Aussi : vérifier le chemin `int64 → [int64]$s.ConcurrentUserLimit` dans
`internal/winclient/smb_share.go` (pas de troncation int32 déguisée —
l'observation hôte `0` ressemble à un clamp volontaire, pas à un
débordement, mais à confirmer pendant le fix).

## Étapes

Dans ce dossier (état isolé, préfixe paramétrable via `name_prefix`,
aucun secret, aucun state versionné) :

1. `Copy-Item step1\main.tf .`, puis
   `terraform init -input=false -no-color`
   `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 0** (pré-fix : exit 1, `inconsistent result after apply` sur
   `.concurrent_user_limit`).
2. `terraform plan -detailed-exitcode -input=false -no-color` →
   **attendu : exit 0** (pas de diff perpétuel ; état `0` = illimité).
3. `terraform destroy -auto-approve -input=false -no-color` →
   **attendu : exit 0**, aucun résidu.

## ATTEMPT 2 (run `2612072048`, binaire avec fix F01–F04) — fix incomplet

Rejoué live sur 201 contre 203 (logs `work/acc/smb_share/2612072048/logs/rf03-*`,
`11-0*`) :

- `step1` (create avec `max`, sans prior) : `apply` **exit 1**
  `Provider produced invalid plan — planned value 0 does not match config
  value 4.294967295e+09` (log `rf03-03-apply.log`). Règle core : le plan
  doit égaler la config **ou** le prior — sans prior, la réécriture
  `max → 0` est rejetée.
- Expérience `limite 10 → max` : `apply` **exit 1** (`planned 0 ... nor
  prior value 10`, log `rf03-07-exp-applymax.log`) ; le même rejet bloque
  même le `destroy` avec config `max` + prior 10 (`rf03-09`, exit 1 ;
  clôturé via workaround config `limite 10`, `rf03-10` exit 0).
- Seul le cas `prior == 0` passe (`11-step2`, apply 0), mais le plan
  suivant sort **exit 2** avec pour seul delta
  `special = false -> (known after apply)` (`11-04`, confirmé par
  `11-06-bis`) : `special` est Computed-only sans `UseStateForUnknown`,
  la réécriture plan≠config maintient le plan non vide et `special`
  boucle unknown → diff perpétuel.

Pistes affinées pour provider-coder (cf. `findings.yaml` F03) :

1. Ne normaliser `max → 0` que si le prior est connu et vaut `0`
   (plan==prior, plan valide — couvre `11-step2`) ; sinon laisser le plan
   à la config (create et update valides, destroy non bloqué).
2. `boolplanmodifier.UseStateForUnknown()` sur `special` (précédent :
   `domain_membership.go:261,271`) pour tuer le diff résiduel.
3. Pour create-avec-max et update-depuis-non-zéro : plan==config, envoi
   `0` à l'hôte (déjà en place), stockage du `max` configuré dans l'état,
   et `Read` préservant le `max` du prior quand l'hôte rend `0` et que le
   prior est `max` (égalité sémantique illimité==illimité, même famille
   que le fix F02). Fallback : rejeter `4294967295` au plan avec un
   diagnostic pointant vers `0` (casserait des configs acceptées —
   adapter alors ce scénario en `exit 1` + diagnostic).

Cas de vérification manuelle conseillés (même dossier, état isolé) :
create-avec-max (step1 ci-dessus), update `10 → max`, update `max → 10`,
destroy avec config `max` + prior `max` — tous **exit 0**, plans vides.

## ATTEMPT 3 (run `2612072048`, binaire avec fix F03 tentative 2) — FIXE

Rejoué live sur 201 contre 203, binaire `71e7701d6fc4c3716bc14f7b9f10d88e`
(34510848 o, identique local `dist/acc`) :

- `11-inputs-limits-encrypt` : step1 apply 0, step2 (`max`) apply 0,
  plan **exit 0** `No changes` (warning normalisation seul, diff `special`
  résorbé par `UseStateForUnknown`), destroy 0 ; hôte `LIMIT=0`,
  `ENCRYPT=True`, `CACHE=Documents`, ACL OK
  (logs `11-inputs-limits-encrypt/a3-11-*`).
- `regress-F03` : create-avec-max apply 0 (état echo `4294967295`,
  hôte `0`), plan 0, update `max → 10` apply 0, update `10 → max`
  apply 0, plan 0, destroy-avec-max apply 0
  (logs `regress-F03/a3-rf03-*`).
- Plus aucun `invalid plan`, plus aucun diff perpétuel (`special` stable).

Fix en place : `smbShareConcurrentUserLimitModifier`
(`internal/provider/resource_windows_smb_share.go:361-382`, réécriture
gardée prior==0 uniquement) + `boolplanmodifier.UseStateForUnknown()`
sur `special` (lignes 254-260) + envoi `0` à l'hôte (lignes 594-602) +
`Read` préservant le `max` configuré quand l'hôte rend `0` et que le
prior est `max` (lignes 815-817). Aucune action provider restante ;
ce scénario reste la porte d'acceptation (tous les cas ci-dessus
**exit 0**, plans vides).
