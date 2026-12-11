# regress-F01 — `file_system = "  nTfS  "` : perpetual refresh drift (plan exit 2)

## Contexte

F01 (run `2612102302`, cycle 2, scénario `01-fs-spelling-canonical`) :
`file_system = "  nTfS  "` (mixed case + surrounding spaces) est accepté
à l'`apply` (format NTFS réussi, `ds_id_match=true`, `aus_host_default`
converge), mais chaque `plan -detailed-exitcode` suivant sort en exit 2 :

```text
Note: Objects have changed outside of Terraform
  # windows_volume.data has changed
  ~ resource "windows_volume" "data" {
      ~ file_system = "  nTfS  " -> "NTFS"
    }
Changes to Outputs:
  ~ fs_canonical = "  nTfS  " -> "NTFS"
```

Reproduit au minimal dans `work/acc/volume/2612102302/repro/F01/`
(plan + repeat probe identiques : logs
`logs/01-fs-spelling-canonical/01-fs-spelling-canonical-04-plan.log` et
`...-04b-plan2.log` ; `destroy` exit 0, aucun résidu sur 203,
`E: TFDATA` intacte). Le scénario attendait un plan vide (exit 0).

## Cause racine

`Create` (`internal/provider/resource_windows_volume.go:591-596`)
persiste l'orthographe planifiée brute dans l'état (`m.FileSystem =
plan.FileSystem`) — obligatoire car `file_system` est Required (non
Computed) et core exige état == plan après apply. Mais `Read`, via
`volumeModelFromInfo` (`resource_windows_volume.go:400-435`, ligne 403),
stocke toujours la valeur observée canonique (`NTFS`, produite par
`winclient.CanonicalizeVolumeFileSystem`,
`internal/winclient/volume_types.go:45-52`). Chaque refresh réécrit donc
l'état, et chaque plan sort en 2 jusqu'à un apply no-op qui persiste la
forme canonique. Le plan modifier (`:474-489`) se déclenche bien (aucune
action planifiée) mais ne peut pas empêcher le refresh lui-même ; une
réécriture au plan sur create est rejetée par core v1.16.5 (même raison
que les fixes smb_share F02/F03 et net_ip_address/net_route : echo d'état
/ rejet plutôt que réécriture).

## Correction (appliquée, attempt 2)

Echo d'état préservant l'orthographe, pattern smb_share F02/F03 :
`volumePreserveFileSystemSpelling` dans `volumeModelFromInfo`
(`internal/provider/resource_windows_volume.go`) — quand l'orthographe
conservée (plan au Create, état antérieur au Read) canonicalise vers la
valeur observée, l'orthographe conservée est préservée dans l'état ; une
valeur observée réellement différente surface la valeur observée pour
réconciliation (remplacement ForceNew). Complément : le plan modifier
compare désormais canonique-vs-canonique et fait écho de l'état antérieur
quand ils correspondent, pour qu'une édition ultérieure vers l'orthographe
canonique (`NTFS`) ne reformate pas un volume sémantiquement identique
(perte de données). Phrase de schéma/docs « stored in canonical form »
reformulée en « configured spelling preserved in state while equivalent »
(`resource_windows_volume.go:140`, `docs/resources/volume.md` à régénérer).
Preuve live (rerun attempt 2, 8/8 pass) : voir `fix_evidence` de F01 dans
`work/acc/volume/2612102302/findings.yaml`.

## Étapes

Dans ce dossier (état isolé, préfixe paramétrable via `name_prefix`,
aucun secret, aucun state versionné ; prérequis : ≥ 512 Mio libres sur
le disque 1, lettre O libre) :

1. `terraform init -input=false -no-color`
   `terraform apply -auto-approve -input=false -no-color` — attendu :
   exit 0 (format NTFS, `fs_canonical` converge, l'état garde
   l'orthographe configurée `"  nTfS  "`).
2. `terraform plan -detailed-exitcode -input=false -no-color` — attendu :
   exit 0 (pré-fix : exit 2, drift de refresh `file_system`
   `"  nTfS  " -> "NTFS"` à chaque plan). Répéter le plan une 2e fois :
   attendu : toujours exit 0 (pas de diff perpétuel).
3. Édition canonique no-op : remplacer `file_system = "  nTfS  "` par
   `file_system = "NTFS"`, puis
   `terraform plan -detailed-exitcode -input=false -no-color` —
   attendu : exit 0, `No changes`, aucune mention `must be replaced`
   (l'écho d'état couvre l'équivalence canonique ; aucun reformatage
   destructeur d'un volume sémantiquement identique). Restaurer
   `"  nTfS  "` ensuite pour garder la fixture intacte.
4. `terraform destroy -auto-approve -input=false -no-color` — attendu :
   exit 0 (volume state-only puis partition détruite), aucun résidu
   (`Get-Partition -DiskNumber 1` sans partition ≥ 3, `E: TFDATA`
   Healthy).

## Pièges de fixture (leçon du cycle)

- Ne pas réutiliser le préfixe complet `tfacc-<run_id>` avec exFAT/FAT32 :
  la borne est de 11 caractères (scenario-error S1 du cycle : label de
  19 caractères rejeté à raison par le provider). Ce scénario reste en
  NTFS (borne 32) avec `${var.name_prefix}-01`.
