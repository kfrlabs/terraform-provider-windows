# regress-F04 — Échec d'assignation de lettre : partition orpheline sans rollback

## Contexte

F04 (run `2612092208`, cycle 3, scénario `05-adv-create-letter-orphan`,
commit `a63dc28`) : après un shrink gardé de `E:` de 2 Gio, un `apply`
demandant la lettre `E` (prise par le volume `TFDATA` vivant) échoue
honnêtement :

```text
Error: Create windows_partition failed
The requested access path is already in use.
phase = assign_letter
Kind: drive_letter_in_use
```

Mais `New-Partition` a **déjà créé** la partition (sans lettre) avant
l'échec de `Set-Partition -NewDriveLetter E`, et le provider ne la
supprime pas : elle reste sur le disque (`pn 3`, sans lettre,
`335544320` octets, GUID `{7bc4db7d-...}` au run / `{ed5e0e6f-...}` au
replay), hors state, `destroy` exit 0 sans la retirer. Orpheline réelle
prouvée en lecture seule sur 203, retirée manuellement en cleanup.

Triage (ATTEMPT=1, `work/acc/partition/2612092208/repro/F04/`,
`findings.yaml`) : configuration minimale rejouée → `APPLY-EXIT=1`
(`drive_letter_in_use`, `phase = assign_letter`), orpheline `pn 3`
sans lettre confirmée sur 203 (`ORPHAN-CONFIRMED`, 320 Mio),
`DESTROY-EXIT=0` (orpheline toujours là), cleanup manuel +
`NO-LEFTOVER` + `E-RESTORED` (`21458042368`, `Healthy`). Échec
reproduit : `reproduced: true`.

Sévérité **high** : objet orphelin (donnée + espace consommés hors
state, fixtures suivantes faussées si non nettoyé).

## Préconditions (gardées, procédurales)

1. Disque 1 avec `E:` à taille maximale (shrink de 2 Gio requis pour
   la création).
2. La lettre configurée **doit être prise** sur 203 (défaut `E:` =
   `TFDATA` vivant — jamais importée, jamais gérée, juste ciblée par
   l'assignation refusée). `D` = DVD, `C` = système : ne jamais les
   utiliser.
3. Ne jamais référencer le disque 0.

## Étapes

Dans ce dossier (état isolé, aucun secret — auth par clé —, aucun state
versionné) :

1. Shrink gardé de `E:` de 2 Gio sur 203 (abort si échec, ne jamais
   forcer).
2. `terraform init -input=false -no-color`
   `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 1**, `Kind: drive_letter_in_use`, `phase = assign_letter`, **et
   AUCUNE partition `pn >= 3` résiduelle sur 203** (le provider doit
   avoir supprimé la partition à moitié créée). **Tant que F04 est
   open, l'orpheline sans lettre reste sur le disque : le scénario
   échoue, c'est la régression détectée.**
3. `terraform destroy -auto-approve -input=false -no-color` → **attendu :
   exit 0**.
4. Cleanup garde-fou (orpheline éventuelle si F04 open) + restore
   obligatoire, sur 203 uniquement (jamais `E:`, jamais disque 0) :

   ```powershell
   Get-Partition -DiskNumber 1 -ErrorAction SilentlyContinue |
     Where-Object { $_.PartitionNumber -ge 3 } |
     Remove-Partition -Confirm:$false -ErrorAction SilentlyContinue
   $sup = Get-PartitionSupportedSize -DriveLetter E
   Resize-Partition -DriveLetter E -Size $sup.SizeMax
   ```

5. Contrôles 203 : `NO-LEFTOVER`, `E-RESTORED`, `TFDATA` `Healthy`.

## Correctif attendu (pour provider-coder, non appliqué ici)

- `internal/winclient/partition.go` (`psPartitionCreateBody`,
  ~lignes 319-328) : en cas d'échec de l'assignation de lettre,
  supprimer la partition qui vient d'être créée (identifiée par
  `$key` issu de `$created`, donc jamais un objet préexistant —
  best effort : un échec du rollback ne doit pas masquer l'erreur
  d'origine) avant `Emit-Err drive_letter_in_use`. Le refus honnête
  (`Kind`, `phase`, message) est conservé.
- Cas unitaire : prouver le `Remove-Partition` de rollback dans le
  script construit (`buildPartitionCreateScript`) ; le fakes existants
  (`partition_client_impl_test.go`) couvrent déjà la séquence
  create-then-assign.
- Re-vérification live : rejouer ce scénario (attendu vert : exit 1 +
  `NO-LEFTOVER` **sans** cleanup manuel) + le cycle courant, puis
  `E-RESTORED`.
