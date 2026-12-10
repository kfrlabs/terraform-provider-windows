# regress-F11 — `size_bytes` doit être multiple de 1 Mio (refus au plan)

## Contexte

F11 (run `2612100037`, cycle 6, scénario `06-input-live-submib`) : avant
correctif, `size_bytes = 1048575` (1 Mio - 1 octet) passait le plan
(`AtLeast(1)` seul), puis `New-Partition` arrondissait à la frontière Mio
et le provider échouait en `inconsistent result after apply`
(1048575 → 1048576).

Fix appliqué (ATTEMPT=2, gelé — ne pas toucher `internal/**`) : validateur
au plan refusant tout `size_bytes` non multiple de 1048576, sur `create`
et sur le chemin de grow :

```text
size_bytes must be a multiple of 1048576 (1 MiB); got 1048575.
```

La description du schéma documente la granularité hôte (les étendues sont
alignées sur 1 Mio ; une valeur sub-Mio serait arrondie par l'hôte et
ferait échouer l'apply).

## Précondition (gardée, procédurale)

Le disque 1 doit offrir ≥ 1 Mio allouable (shrink gardé de E: par 2 Gio,
abort si E: post-shrink < 10 Go). La lettre `var.drive_letter` (défaut `V`)
doit être libre (D/C/E existent sur 203). Ne jamais référencer le disque 0
ni E:. Restaurer E: à SizeMax après le scénario (doit finir Healthy).

## Étapes

Dans ce dossier (état isolé, lettre paramétrable via `drive_letter`, aucun
secret, aucun state versionné) :

1. `terraform init -input=false -no-color` → exit 0.
2. Cas invalide (fichier tel quel, `size_bytes = 1048575`) :
   `terraform plan -input=false -no-color` → **attendu : exit 1**,
   message `size_bytes must be a multiple of 1048576 (1 MiB)`.
   Ne JAMAIS lancer `apply` sur cette config : le refus est au plan,
   aucune écriture hôte, state vide, `destroy` exit 0 (rien à détruire).
3. Cas valide (variante) : passer `size_bytes` à un multiple de 1 Mio
   (p. ex. `33554432` = 32 Mio, ou `1048576` = 1 Mio exact) puis
   `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 0** (1 added, taille exacte relue, pas d'`inconsistent result`) ;
   `terraform plan -detailed-exitcode` → exit 0 (plan vide) ;
   `terraform destroy -auto-approve -input=false -no-color` → exit 0
   (1 destroyed).
4. Vérifier côté 203 : aucune partition ≥ 3 (`NO-LEFTOVER`), E: restaurée
   à SizeMax et Healthy.
