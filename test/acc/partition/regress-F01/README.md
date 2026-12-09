# regress-F01 — `Not enough available capacity` classé `insufficient_space`

## Contexte

F01 (run `2612092055`, cycle 1, scénarios `01/02/03`, commit `5a6c99a`) :
le disque 1 de 203 est plein à 100 % (`Get-Disk 1 : AllocatedSize ==
Size`, 0 octet allouable — le « 1 Mo libre » du preflight est la table
GPT de secours, non allouable). Toute création échoue donc légitimement,
mais le message réel de `New-Partition` :

```text
Not enough available capacity
Activity ID: {30ffaa98-87a0-0003-a511-1231a087dd01}
```

remonte avec `Kind: unknown` au lieu de `insufficient_space`, alors que
la catégorie existe, est documentée (`partition_types.go :
PartitionErrorInsufficientSpace`) et est attendue par les scénarios
(`01 step3 : error_regex 'insufficient_space'`). Cause :
`Classify-Partition` (`internal/winclient/partition.go:178`) ne connaît
que `not enough (free |usable )?space`, `insufficient space`,
`no usable free extent` et `There is not enough space` — `available
capacity` n'est couvert par aucun motif.

Triage (ATTEMPT=1, `work/acc/partition/2612092055/repro/F01/`,
`findings.yaml`) : configuration minimale rejouée sur 201 contre 203 →
`APPLY-EXIT=1`, message et `Kind: unknown` identiques au run
(même Activity ID host), `DESTROY-EXIT=0`, `NO-LEFTOVER`, `E: TFDATA
Healthy`. Échec reproduit : `reproduced: true`.

## Précondition (gardée, procédurale)

Le disque 1 ne doit offrir **aucune étendue allouable** (état constaté
cycle 1 : MSR 16 Mo + `E:` ~20463 Mo, `FreeMiB = 0`). Vérifier avant :

```powershell
Get-Disk -Number 1 | Select-Object Number,AllocatedSize,Size
```

Si de l'espace est disponible, ce scénario n'est pas applicable tel quel
(la création réussirait et le `destroy` la retirerait — aucun risque
pour `E:`, jamais référencée, mais l'attendu `exit 1` ne tiendrait pas).
Dans ce cas : ne pas l'exécuter, consigner l'état du disque.

## Étapes

Dans ce dossier (état isolé, lettre paramétrable via `drive_letter`,
aucun secret, aucun state versionné ; `F` libre constatée cycle 1) :

1. `terraform init -input=false -no-color`
   `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 1**, sortie contenant **`insufficient_space`** (`Kind:
   insufficient_space`, message `Not enough available capacity`
   conservé). **Tant que F01 est open, on observe `Kind: unknown` : le
   scénario échoue, c'est la régression détectée.**
2. `terraform destroy -auto-approve -input=false -no-color` → **attendu :
   exit 0** (state sans ressource).
3. Contrôles 203 :
   - `Get-Partition -DiskNumber 1 | Where-Object { $_.PartitionNumber -ge 3 }`
     → **attendu : rien** (`NO-LEFTOVER`, seules MSR + `E:` existent) ;
   - `Get-Volume -DriveLetter E` → **attendu : `TFDATA`, `Healthy`** ;
   - le disque 0 n'est jamais visé.

## Correctif attendu (pour provider-coder, non appliqué ici)

- `internal/winclient/partition.go:178` : ajouter le motif manquant au
  bras `insufficient_space` de `Classify-Partition`, au plus précis
  (`not enough available capacity`, insensible à la casse comme les
  autres `-match`) pour éviter tout sur-classement.
- Cas unitaire : `partition_client_impl_test.go` — prouver que le
  nouveau motif est présent dans le script construit (ex.
  `buildPartitionCreateScript` contient `available capacity`), à côté de
  `TestMapPartitionKind`.
- Re-vérification live : rejouer ce scénario (attendu vert) + le cycle
  courant.
