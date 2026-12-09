# regress-F02 — Faux refus `insufficient_space` à la création alors que de l'espace existe

## Contexte

F02 (run `2612092129`, cycle 2, scénario `09-shrink-lifecycle`, commit
`0a45169`) : après un shrink gardé de `E:` de 2 Gio sur le disque 1 de
203 (`21458042368 → 19309514240`, `E:` `Healthy`, `FREE-CALC =
2147483648` via `Get-Disk`), la création d'une partition `H` de 256 Mio
dans l'espace libéré échoue avec :

```text
Not enough free space on disk XENSRC 468dfb83-... : requested 268435456
bytes but the largest free extent is 0 bytes.
Kind: insufficient_space
```

Le `Kind` est faux ici : ~2 Gio sont réellement libres. Cause
(`internal/winclient/partition.go`, `psPartitionCreateBody`) : la sonde
d'espace libre exécute `Get-PartitionSupportedSize -DiskNumber N` **sans
`-PartitionNumber`**. Sur un disque à ≥ 2 partitions, le cmdlet renvoie
un **tableau** (ici 2 objets : plages de *grow* des partitions
existantes — `E:` `SizeMax=21458042368` et MSR `SizeMax=16759808` — et
non l'espace libre), et le cast `[uint64]$sup.SizeMax` lève → `catch` →
`largest = 0`. Prouvé live sur 203 : `TYPE=System.Object[]`, `COUNT=2`,
`CAST-FAIL`. À noter : sans `-PartitionNumber`, le cmdlet ne peut de
toute façon pas mesurer l'espace libre — l'espace libre n'est pas une
partition. La sonde doit être remplacée (pistes pour provider-coder :
énumérer les étendues libres via offsets/tailles des partitions, ou
`Size - AllocatedSize` de `Get-Disk`), pas juste tolérer le tableau.

Triage (ATTEMPT=1, `work/acc/partition/2612092129/repro/F02/`,
`findings.yaml`) : configuration minimale rejouée sur 201 contre 203 →
shrink `PRE=21458042368 POST=19309514240`, `APPLY-EXIT=1`, message et
`Kind: insufficient_space` identiques au run, `DESTROY-EXIT=0`,
`NO-LEFTOVER`, `E:` restaurée au `SizeMax` (`21458042368`, `Healthy`).
Échec reproduit : `reproduced: true`.

Sévérité **high** : refus illégitime de créations valides (CRUD cassé),
sans corruption ni destruction hors périmètre. Le `Kind`
`insufficient_space` est en outre mensonger quand de l'espace existe
(il reste correct sur disque vraiment plein — cf. regress-F01).

## Préconditions (gardées, procédurales)

1. Disque 1 avec `E:` (~20 Go, NTFS quasi-vide) à taille maximale.
   Vérifier avant (`SizeMin` de `E:` ≈ 3.3 Go, le shrink de 2 Gio est
   donc largement sûr) :

   ```powershell
   Get-PartitionSupportedSize -DriveLetter E
   Get-Disk -Number 1 | Select-Object Number,AllocatedSize,Size
   ```

2. Lettre `H` libre (constat cycle 2 : `D` = DVD, `C`/`E` prises).
   Paramétrable via `-var drive_letter=X` si besoin.
3. Ne jamais référencer le disque 0 ni importer `E:` (un import suivi
   d'un `destroy` détruirait `TFDATA`).

## Étapes

Dans ce dossier (état isolé, aucun secret — auth par clé —, aucun state
versionné) :

1. Shrink gardé de `E:` de 2 Gio (écriture autorisée : disque
   secondaire uniquement), sur 203 :

   ```powershell
   $pre = (Get-Partition -DriveLetter E).Size
   Resize-Partition -DriveLetter E -Size 19309514240
   $post = (Get-Partition -DriveLetter E).Size
   if ($post -ge $pre) { Write-Output 'SHRINK-FAILED-ABORT'; exit 1 }
   ```

   Si le shrink échoue : **abort**, passer directement à l'étape 4,
   ne jamais forcer.
2. `terraform init -input=false -no-color`
   `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 0**, partition `H` de 256 Mio créée. **Tant que F02 est open, on
   observe exit 1 `largest free extent is 0 bytes` : le scénario échoue,
   c'est la régression détectée.**
3. `terraform destroy -auto-approve -input=false -no-color` → **attendu :
   exit 0** (partition de test retirée).
4. Restore obligatoire (même si l'étape 2 a échoué) :

   ```powershell
   $sup = Get-PartitionSupportedSize -DriveLetter E
   Resize-Partition -DriveLetter E -Size $sup.SizeMax
   ```

5. Contrôles 203 :
   - `Get-Partition -DiskNumber 1 | Where-Object { $_.PartitionNumber -ge 3 }`
     → **attendu : rien** (`NO-LEFTOVER`, seules MSR + `E:` existent) ;
   - `(Get-Partition -DriveLetter E).Size -ge 21457010688` →
     **attendu : `E-RESTORED`** ;
   - `Get-Volume -DriveLetter E` → **attendu : `TFDATA`, `Healthy`** ;
   - le disque 0 n'est jamais visé.

## Correctif attendu (pour provider-coder, non appliqué ici)

- `internal/winclient/partition.go` (`psPartitionCreateBody`, ~lignes
  270-288) : remplacer la sonde `Get-PartitionSupportedSize -DiskNumber`
  (sans `-PartitionNumber`) par une mesure réelle de l'espace libre
  (ex. énumération des étendues via offsets/tailles, ou `Get-Disk` :
  `Size - AllocatedSize`). Le `Kind: insufficient_space` ne doit être
  émis que quand l'espace manque vraiment.
- Cas unitaire : prouver la nouvelle mesure dans le script construit
  (`buildPartitionCreateScript`), à côté de `TestMapPartitionKind`.
- Re-vérification live : rejouer ce scénario (attendu vert : create
  `H` 256 Mio réussi) + le cycle courant complet, puis `E-RESTORED`.
