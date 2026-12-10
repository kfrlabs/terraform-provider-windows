# regress-F01 — plan insensible a la casse (EC-2)

## Contexte

F01 (run 2612100741, scenario `03-idempotence-reapply`, step 7) : apres un
apply avec `name = "tfacc-0741a"`, un plan sur la variante `TFACC-0741A`
retourne exit 2 avec `~ name = "tfacc-0741a" -> "TFACC-0741A"`, alors que le
schema promet une comparaison insensible a la casse (EC-2,
`internal/provider/resource_windows_hostname.go:150,157`).

Cause : aucun traitement plan-time ne l'implemente (ni type String avec
`StringSemanticEquals`, ni `ModifyPlan` avec suppression `EqualFold` ; la
resource n'implemente pas `resource.ResourceWithModifyPlan`). Le coeur
Terraform compare les chaines de facon sensible a la casse. Le chemin
apply est correct (`renameAndRead` short-circuit en `strings.EqualFold`,
`internal/winclient/hostname.go:233-236`), donc l'apply est un no-op mais
le plan re-propose le rename a chaque fois : perpetual diff.

Repro minimale : `work/acc/hostname/2612100741/repro/F01/` (logs
`logs/03-4-plan-upper.log` : exit 2, seul hunk `~ name`).

## Etapes

1. `terraform init -input=false`
2. `terraform apply -auto-approve -input=false -no-color` (config basse casse)
   → **attendu : exit 0** (`Creation complete`, warning `Reboot pending` EC-9).
3. `terraform plan -detailed-exitcode -input=false -no-color`
   → **attendu : exit 0** (`No changes`).
4. `terraform plan -detailed-exitcode -var use_upper=true -input=false -no-color`
   → **attendu (apres fix) : exit 0** (`No changes`, diff case-only supprime).
   **Bug observe (avant fix) : exit 2**,
   `~ name = "tfacc-f01a" -> "TFACC-F01A"`.
5. `terraform destroy -auto-approve -input=false -no-color`
   → **attendu : exit 0** (destroy no-op EC-7, le pending reste positionne).
6. Restaurer le pending d'origine sur 203 (rename-Computer refuse quand
   active == origine ; utiliser le reset registre verifie en campagne) puis
   verifier `pending == active == WIN-G6T8CUJDV62`. Aucun residu.

## Attendu

- Etapes 3-4 : exit 0 apres fix (etape 4 : exit 2 avant fix).
- Aucun secret ; aucun state versionne dans ce dossier.
- `var.name_prefix` (defaut `tfacc-f01`) parametre le prefixe de campagne
  (`tfacc-` requis) ; la forme `upper()`/`lower()` derive la variante de
  casse sans toucher au prefixe.

## Fix attempt 3 (rebuild2, CLOS — run 2612100741)

Full fold dans `ModifyPlan` (`internal/provider/resource_windows_hostname.go`,
non commite au moment du run) : quand `EqualFold(plan.name, state.name)`,
le plan restaure `name` **et** les computed depuis l'etat (`current_name`,
`pending_name`, `reboot_pending`, `machine_id`/`id`) — sans la restauration
des computed, le plan sort exit 2 perpetuel sur des unknowns (residu
attempt-2). Deux gardes : le fold saute tant que `force` differe (pour
laisser `Update` canonicaliser l'orthographe config dans l'etat — cas F02),
et ne folde que si le pending live designe encore le nom desire modulo
casse (rename externe vers un AUTRE nom garde un plan non vide pour que
l'`Update` correctif s'execute). `Update`/`Create` persistent l'orthographe
config (`modelFromHostnameState`).

Preuve r3 : `work/acc/hostname/2612100741/logs/F01-r3-3-plan-upper.log`
(exit 0 `No changes`), `logs/03-r3-4-plan-upper.log` (idem scenario 03),
`logs/03-r3-show.json` (`name=tfacc-0741a` orthographe config).
Regression unitaire : `TestHostnameModifyPlan_CaseOnlyFoldsToPrior`,
`TestHostnameModifyPlan_CaseOnlyWithForceChangeUntouched`,
`TestHostnameImportThenPlan_CaseOnlyEmpty`,
`TestModelFromHostnameState_KeepsConfigSpellingOnEqualFold`
(`internal/provider/resource_windows_hostname_test.go`).
