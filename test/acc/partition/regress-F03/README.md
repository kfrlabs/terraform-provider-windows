# regress-F03 — Offset au-delà du disque classé `unknown` au lieu d'un Kind précis

## Contexte

F03 (run `2612092208`, cycle 3, scénario `03-adv-offset-gpt-limits`,
commit `a63dc28`) : après un shrink gardé de `E:` de 2 Gio, un `apply`
avec `offset_bytes = 32212254720` (30 Gio) sur le disque 1 (20 Gio)
échoue comme suit :

```text
Error: Create windows_partition failed
The specified offset is not valid.
phase = create
Kind: unknown
```

Le refus lui-même est légitime (aucune écriture, `destroy` exit 0,
`NO-LEFTOVER`, `E:` `Healthy`) : c'est le `Kind: unknown` qui est le
bug. Le même `unknown` apparaît aussi en `04-adv-interrupted-forcenew`
step2 (ForceNew vers offset 40 Gio). Aucune catégorie existante ne
couvre « offset invalide » : `Classify-Partition`
(`internal/winclient/partition.go:173-183`) ne connaît ni `offset` ni
`is not valid`, et `Classify-Storage` (`storage_common.go`) non plus.

Triage (ATTEMPT=1, `work/acc/partition/2612092208/repro/F03/`,
`findings.yaml`) : configuration minimale rejouée sur 201 contre 203 →
`APPLY-EXIT=1`, message et `Kind: unknown` identiques au run (même
Activity ID host), `DESTROY-EXIT=0`, `NO-LEFTOVER`, `E-RESTORED`
(`21458042368`, `Healthy`). Échec reproduit : `reproduced: true`.

Sévérité **medium** : diagnostic trompeur / validation manquante (le
CRUD fonctionne — refus honnête, state propre, pas d'orphelin).

## Préconditions (gardées, procédurales)

1. Disque 1 avec `E:` à taille maximale, ~2 Gio libérables par shrink
   (la sonde d'espace libre doit passer pour exposer le refus
   d'offset) :

   ```powershell
   Get-Disk -Number 1 | Select-Object Number,AllocatedSize,Size
   ```

2. Lettre `M` libre (constat cycle 3). Paramétrable via
   `-var drive_letter=X`.
3. Ne jamais référencer le disque 0 ni importer `E:`.

## Étapes

Dans ce dossier (état isolé, aucun secret — auth par clé —, aucun state
versionné) :

1. Shrink gardé de `E:` de 2 Gio sur 203 (même garde que les cycles :
   abort si `< 10 Go` après shrink) :

   ```powershell
   $e = Get-Partition -DriveLetter E
   Resize-Partition -DriveLetter E -Size ($e.Size - 2147483648)
   ```

   Si le shrink échoue : **abort**, ne jamais forcer.
2. `terraform init -input=false -no-color`
   `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 1**, refus d'offset avec un **Kind précis** (p. ex.
   `insufficient_space` porteur de la taille du disque, ou toute
   catégorie dédiée documentée). **Tant que F03 est open, on observe
   `Kind: unknown` : le scénario échoue, c'est la régression
   détectée.**
3. `terraform destroy -auto-approve -input=false -no-color` → **attendu :
   exit 0** (state vide, rien à détruire).
4. Restore obligatoire + contrôles 203 : `NO-LEFTOVER`
   (`PartitionNumber -ge 3` → rien), `E-RESTORED`, `TFDATA` `Healthy`,
   disque 0 jamais visé (cf. regress-F02 pour le détail).

## Correctif attendu (pour provider-coder, non appliqué ici)

- `internal/winclient/partition.go` : valider l'offset côté host avant
  `New-Partition` (p. ex. dans `psPartitionCreateBody`, quand
  `$hasOffset` : refuser proprement si
  `offset + size > $total` avec un `Kind` précis), et/ou ajouter au
  bras idoine de `Classify-Partition` un motif précis pour
  `The specified offset is not valid` (insensible à la casse comme les
  autres `-match`, sans sur-classement — `is not valid` seul est trop
  large).
- Cas unitaire : prouver le nouveau motif / la nouvelle garde dans le
  script construit (`buildPartitionCreateScript`), à côté de
  `TestMapPartitionKind` et `TestPartitionCreateScript_DiskFreeProbeF02`.
- Re-vérification live : rejouer ce scénario (attendu vert : exit 1 +
  Kind précis) + le cycle courant, puis `E-RESTORED`.
