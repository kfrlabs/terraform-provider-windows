# regress-F13 — `drive_letter` null = unmanaged (retrait non supporté v1)

## Contexte

F13 (run `2612100037`, cycle 6, scénario `07-input-live-offset-combo`,
step3) : avant correctif, retirer `drive_letter` de la config (plan null)
était documenté comme « Null removes the letter », mais le plan ne
contenait jamais de diff (`Optional+Computed+UseStateForUnknown` : le
framework reproposait la valeur d'état `G`) — no-op silencieux, lettre `G`
conservée hôte + état.

Fix appliqué (ATTEMPT=2, gelé — ne pas toucher `internal/**`), voie (a) :
null = unmanaged, aligné sur `is_hidden`/`is_active`. La doc dit désormais :

```text
Null (default when omitted) leaves the observed letter unmanaged: the plan
keeps the prior state and no removal is applied (removing a letter is not
supported in v1; destroying the resource removes the partition and its
letter).
```

Le chemin de retrait inatteignable dans `Update` est retiré/verrouillé ;
aucune migration de schéma.

## Précondition (gardée, procédurale)

Le disque 1 doit offrir ≥ 32 Mio allouables (shrink gardé de E: par 2 Gio,
abort si E: post-shrink < 10 Go). Ne jamais référencer le disque 0 ni E:.
Aucune lettre requise : la partition de test est créée **sans** lettre.
Restaurer E: à SizeMax après le scénario (doit finir Healthy).

## Étapes

Dans ce dossier (états isolés par step, aucun secret, aucun state
versionné ; `provider.tf` garde `var.drive_letter` inutilisée par
compatibilité, les steps n'en ont pas besoin) :

1. `terraform -chdir=step1 init -input=false -no-color` →
   `terraform -chdir=step1 apply -auto-approve -input=false -no-color` →
   **attendu : exit 0** (1 added, partition sans lettre ;
   `show -json` → `drive_letter: null`, cf. règles NUL F07).
2. Reporter `step1/terraform.tfstate` vers `step2/`, puis
   `terraform -chdir=step2 plan -detailed-exitcode -input=false -no-color`
   → **attendu : exit 0, `No changes`** (config sans lettre sur partition
   sans lettre : plan vide persistant, unmanaged, aucun retrait tenté) ;
   `apply -auto-approve` → exit 0, 0/0/0. Prouver côté 203 :
   `DriveLetter` vide, `IsHidden False`.
3. `terraform -chdir=step2 destroy -auto-approve` → **attendu : exit 0**
   (seul `destroy` retire la partition et sa lettre — le retrait
   en place n'est pas supporté en v1) ; vérifier côté 203 :
   `NO-LEFTOVER`, E: restaurée et Healthy.
