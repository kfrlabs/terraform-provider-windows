# regress-F08 — Garde de style `mbr_type` sur disque GPT : refus honnête, `Kind: unknown`

## Contexte

F08 (run `2612092325`, cycle 4, scénarios `03-input-style-mismatch`
steps 1–3 et `07-adv-drift-forcenew-replacement` step2, commit
`eeab9ec`) : un `apply` avec `mbr_type = "0x07"` (idem `"7"` décimal et
alias `NTFS`) sur le disque 1 (GPT) échoue comme suit :

```text
Error: Create windows_partition failed
mbr_type 0x07 requires an MBR disk, but disk XENSRC
468dfb83-7d18-460f-9e76-7a1894f6a713  carries partition style GPT.
Kind: unknown
```

Le refus lui-même est légitime et sûr (garde `psPartitionCreateBody`
avant sonde et avant `New-Partition` : aucune écriture, `destroy`
exit 0, `NO-LEFTOVER`, `E:` jamais touchée) : c'est le `Kind: unknown`
qui est le bug. Famille F03 (refus légitime, Kind imprécis) mais
mécanisme distinct : F03 était un message Windows non mappé dans
`Classify-Partition` ; ici c'est la garde provider elle-même qui émet
`'unknown'` en dur (`internal/winclient/partition.go:267` pour
`mbr_type`, `:263` pour le miroir `gpt_type` sur disque MBR — ce
dernier non testable en lab, aucun disque MBR).

Triage (ATTEMPT=1, `work/acc/partition/2612092325/repro/F08/`,
`findings.yaml`) : configuration minimale rejouée sur 201 contre 203
(`LAB_DIR\repro-F08\`, binaire du run) → `APPLY-EXIT=1`, message et
`Kind: unknown` identiques au run, `DESTROY-EXIT=0`, `NO-LEFTOVER`
sur 203 (partitions 1 + 2/E seules). Échec reproduit :
`reproduced: true`.

Sévérité **medium** : diagnostic imprécis (le CRUD fonctionne — refus
honnête, state propre, pas d'orphelin), même précédent que F01/F03.

## Préconditions (aucune garde d'espace requise)

Aucun shrink : la garde de style précède la sonde d'espace, le refus
est identique sur disque plein. Disque 1 GPT uniquement ; ne jamais
référencer le disque 0 ni `E:`.

Dans ce dossier (état isolé, aucun secret — auth par clé —, aucun state
versionné) :

1. `terraform init -input=false -no-color`
   `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 1**, `mbr_type ... requires an MBR disk` avec un **Kind
   précis** (p. ex. catégorie dédiée `invalid_argument` /
   `style_mismatch` à trancher par provider-coder, ou routage via
   `Classify-Partition`). **Tant que F08 est open, on observe
   `Kind: unknown` : le scénario échoue, c'est la régression
   détectée.**
2. `terraform destroy -auto-approve -input=false -no-color` → **attendu :
   exit 0** (state vide, rien à détruire).
3. Contrôles 203 : `NO-LEFTOVER` (`PartitionNumber -ge 3` → rien),
   `E:` à taille maximale et `Healthy`, disque 0 jamais visé.

## Correctif attendu (pour provider-coder, non appliqué ici)

- `internal/winclient/partition.go` : remplacer le `'unknown'` en dur
  des deux gardes de style (`:263` gpt-sur-MBR, `:267` mbr-sur-GPT)
  par un Kind précis. Si la taxinomie (`partition_types.go`) n'a pas
  de catégorie adéquate (`not_found`, `disk_not_found`,
  `disk_not_ready`, `insufficient_space`, `drive_letter_in_use`,
  `shrink_not_supported`, `protected_storage`, `access_denied`),
  introduire une catégorie dédiée (p. ex. `invalid_argument`) avec
  `PartitionError...` / `ErrPartition...` assortis et le branchement
  `errors.Is/As` côté provider ; ne pas recycler `insufficient_space`
  (l'espace n'est pas en cause) ni `protected_storage` (réservé au
  stockage protégé).
- Cas unitaire : prouver la garde et le Kind dans le script construit
  (`buildPartitionCreateScript`), à côté de `TestMapPartitionKind`.
- Re-vérification live : rejouer ce scénario (attendu vert : exit 1 +
  Kind précis, `NO-LEFTOVER`) + `03-input-style-mismatch` et
  `07-adv-drift-forcenew-replacement` (le chemin remplacement
  ForceNew `gpt→mbr` doit afficher le même Kind précis), puis cycle
  courant.
