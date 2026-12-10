# regress-F02 — import round-trip converge (cas importee majuscule)

## Contexte

F02 (run 2612100741, scenario `04-import-roundtrip`, step 7) : apres
apply (pending live `TFACC-0741A`, Windows stocke en majuscules) + destroy
(no-op EC-7) + `terraform import windows_hostname.this <MachineGuid>`, le
plan retourne exit 2 avec `~ name = "TFACC-0741A" -> "tfacc-0741a"` en
permanence : `ImportState` amorce `name` depuis le PendingName live
(`internal/provider/resource_windows_hostname.go:263`) et, sans egalite
insensible a la casse au plan (meme racine que F01), le diff ne converge
jamais.

Second hunk `~ force = false -> true` : l'import fige `force=false`
(ligne 267) alors que la consigne harness impose `force=true` en config.
Ce hunk converge apres un update (short-circuit no-op cote winclient) et
n'est PAS perpetuel, contrairement au hunk `name`.

Repro minimale : `work/acc/hostname/2612100741/repro/F02/` (logs
`logs/04-3-import.log`, `logs/04-4-plan.log`).

## Etapes

1. `terraform init -input=false`
2. `terraform apply -auto-approve -input=false -no-color`
   → **attendu : exit 0** (pending live positionne, warning `Reboot pending`).
3. `terraform destroy -auto-approve -input=false -no-color`
   → **attendu : exit 0** (no-op EC-7 ; le pending live reste positionne).
4. `terraform import windows_hostname.this <MachineGuid>`
   (GUID live de 203, ex. `e3c047b7-67d1-438c-ab3e-1b68af6c90cf`)
   → **attendu : exit 0** (`Import successful!`).
5. `terraform plan -detailed-exitcode -input=false -no-color`
   → **attendu (apres fix F01 rebuild2) : exit 2 avec les hunks
   `~ name = "TFACC-F02A" -> "tfacc-f02a"` + `~ force = false -> true"`
   (+ computed unknowns) BY DESIGN** : le fold ModifyPlan saute tant que
   `force` differe, pour laisser le `Update` de convergence persister
   l'orthographe canonique de la config dans l'etat (au lieu de folder
   tot et de figer l'orthographe UPPER importee).
   **Bug observe (avant fix) : exit 2 perpetuel qui ne converge jamais,
   meme apres l'apply de convergence.**
6. `terraform apply -auto-approve -input=false -no-color`
   → **attendu : exit 0** (rename short-circuit no-op, etat converge
   `force=true` + `name` re-canonicalise a l'orthographe config).
7. `terraform plan -detailed-exitcode -input=false -no-color`
   → **attendu : exit 0** (`No changes`, full fold name + computed).
   Preuve r3 : `work/acc/hostname/2612100741/logs/F02-r3-4-plan.log`
   (exit 2 by-design) → `F02-r3-5-apply-converge.log` (exit 0) →
   `F02-r3-6-plan-converged.log` (exit 0) → `F02-r3-show.json`
   (`name=tfacc-f02a` orthographe config).
8. `terraform destroy -auto-approve -input=false -no-color`
   → **attendu : exit 0**, puis restaurer le pending d'origine sur 203 et
   verifier `pending == active == WIN-G6T8CUJDV62`. Aucun residu.

## Attendu

- Etape 5 : seul le hunk `force` (apres fix) ; etape 7 : exit 0.
- Aucun secret (GUID machine uniquement, non sensible) ; aucun state
  versionne dans ce dossier.
- `var.name_prefix` (defaut `tfacc-f02`) parametre le prefixe de campagne
  (`tfacc-` requis).
