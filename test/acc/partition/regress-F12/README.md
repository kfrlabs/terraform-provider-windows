# regress-F12 — `is_hidden=true` + `drive_letter` refusés au plan

## Contexte

F12 (run `2612100037`, cycle 6, scénario `07-input-live-offset-combo`) :
avant correctif, `32 Mio + lettre G + is_hidden=true` en UN apply sortait
exit 0 mais la lettre n'était jamais assignée côté hôte (masquer fait
perdre la lettre : `DriveLetter` vide, `IsHidden True`), puis chaque plan
proposait `+ drive_letter = "G"` : diff perpétuel. Aucun ordre ne
convergeait : assigner une lettre sur une partition déjà masquée est
fantôme (leçon F06) et empoisonnait le démasquage (hôte remontant sur une
lettre inattendue `F`, puis `drive_letter_in_use`).

Fix appliqué (ATTEMPT=2, gelé — ne pas toucher `internal/**`) :
`ConfigValidator` (`partitionHiddenLetterValidator`) refusant la
combinaison au plan :

```text
is_hidden = true cannot be combined with drive_letter = "G": hiding a
partition drops its drive letter on the host, so the combination never
converges. Omit drive_letter (or keep is_hidden = false) and apply in two
steps if both must change.
```

Les descriptions de `drive_letter` et `is_hidden` documentent
l'incompatibilité (`never converges`).

## Précondition (gardée, procédurale)

Le disque 1 doit offrir ≥ 32 Mio allouables (shrink gardé de E: par 2 Gio,
abort si E: post-shrink < 10 Go). La lettre `var.drive_letter` (défaut `G`)
doit être libre. Ne jamais référencer le disque 0 ni E:. Restaurer E: à
SizeMax après le scénario (doit finir Healthy).

## Étapes

Dans ce dossier (états isolés par step, lettre paramétrable via
`drive_letter`, aucun secret, aucun state versionné) :

1. `terraform -chdir=step1 init -input=false -no-color` → exit 0.
   `terraform -chdir=step1 plan -input=false -no-color` → **attendu :
   exit 1**, message `is_hidden = true cannot be combined with
   drive_letter` + `never converges`. Ne JAMAIS lancer `apply` sur step1 :
   le refus est au plan, aucune écriture hôte, state vide.
2. Cas sain (`step2`, `is_hidden = false` + même lettre) :
   `terraform -chdir=step2 init && apply -auto-approve` → **attendu :
   exit 0** (1 added, lettre assignée, GUID suivi en état) ;
   `plan -detailed-exitcode` → exit 0 (plan vide, pas de `+G` perpétuel).
3. `terraform -chdir=step2 destroy -auto-approve` → exit 0 ; vérifier
   côté 203 : `NO-LEFTOVER`, E: restaurée et Healthy.
