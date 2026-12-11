# regress-F03 — `file_system_label` external relabel `05a -> 05b` : invisible drift (plan exit 2, in-place)

## Contexte

F03 (run `2612110018`, cycle 3, scénario `05-drift-relabel`) :
après un `Set-Volume -NewFileSystemLabel` hors bande (`05a -> 05b`), le
`plan -detailed-exitcode` suivant sort en exit 0 (`No changes`) et un
`refresh` explicite laisse l'état à `05a` ; l'`apply` de suivi rapporte
`0 added, 0 changed` alors que l'hôte reste à `05b` — la dérive est
invisible ET jamais réconciliée (divergence silencieuse permanente).

Reproduit au minimal dans
`work/acc/volume/2612110018/scenarios/05-drift-relabel/`
(`step1/main.tf` : volume NTFS `tfacc-2612110018-05a` sur le disque 1,
lettre `Z`).

## Cause racine

`volumeModelFromInfo`
(`internal/provider/resource_windows_volume.go:443-454`) répercutait
inconditionnellement `keep.FileSystemLabel` (et `keep.AllocationUnitSize`)
dans l'état dès que `keep` est non-null. `Read` (`:663`) passe l'état
antérieur comme `keep`, donc après le relabel externe le refresh stocke
à nouveau `05a` au lieu de la valeur observée `05b`. Le plan compare
ensuite la config `05a` à l'état `05a` : aucun diff, et `Update`
(`:706-717`, qui compare pourtant le plan à une lecture hôte FRAÎCHE et
aurait lancé `Set-Volume`) n'est jamais atteint.

`file_system` n'a pas ce défaut : il passe par
`volumePreserveFileSystemSpelling` (`:406-414`, fix F01), qui ne répercute
`keep` que si `CanonicalizeVolumeFileSystem(keep) == observé` et surface
sinon la valeur observée — c'est pourquoi le scénario 06 (NTFS -> exFAT
externe) surface correctement exFAT (remplacement ForceNew) pendant que
05 reste aveugle. Même forme preserve-if-equivalent / surface-if-different
chez smb_share (`applySmbShareInfo`, `resource_windows_smb_share.go:782-806`)
et iis_binding (spelling helpers). Labels et tailles de cluster n'ont
qu'une représentation canonique (chaîne exacte / int64) : TOUTE différence
observée est une dérive réelle, donc l'écho inconditionnel est toujours
faux pour eux, alors que pour `file_system` le test d'équivalence empêche
à la fois la dérive perpétuelle d'orthographe (F01/08) et le masquage d'une
vraie dérive (06).

## Correction (appliquée, attempt 2)

Écho-si-égal / surface-si-différent dans `volumeModelFromInfo`, même forme
que smb_share : `keep` n'est répercuté que sur égalité exacte avec l'observé
(no-op sémantique qui garde la concordance plan == état sur Create/Update,
où plan == observé en règle générale), sinon la valeur observée surface
(`volumeStringOrNull` / `volumeInt64OrNull` pour les cas vide/zéro).
`Read` surface donc la dérive externe → le plan suivant diffe (label :
`Update` in-place via `Set-Volume` ; taille : `RequiresReplace`) et converge.
`keep` null/unknown (non-géré, import) reflète toujours l'observé, inchangé.
Pas de normalisation hôte du label : `winclient` relaie
`j.FileSystemLabel` verbatim (`internal/winclient/volume.go:553`, sans
`TrimSpace`, contrairement à `DriveLetter` upper-cased) — l'égalité exacte
est donc correcte et aucun validateur supplémentaire n'est requis (le cas
`keep ""` vs observé `""` est un no-op par égalité).

Couverture unitaire miroir de `TestVolumeModelFromInfo_FileSystemSpellingEcho` :
`TestVolumeModelFromInfo_LabelAndAUSDriftSurfaces` (relabel externe,
changement de taille, clear externe → null, `""` vs `""` no-op,
null/unknown → observé) + `TestVolumeRead_Handler_ExternalDriftSurfaces`
(handler `Read` : état antérieur `05a`/4096 contre observé `05b`/8192 →
l'état stocke l'observé).

## Étapes

Dans ce dossier (état isolé, préfixe paramétrable via `name_prefix`,
aucun secret, aucun state versionné ; prérequis : ≥ 512 Mio libres sur
le disque 1, lettre Z libre) :

1. `terraform init -input=false -no-color`
   `terraform apply -auto-approve -input=false -no-color` — attendu :
   exit 0 (format NTFS, label `${var.name_prefix}-05a`, `aus_host_default`
   converge vers le défaut hôte).
2. Relabel hors bande (ne PAS toucher la config) :
   `Set-Volume -DriveLetter Z -NewFileSystemLabel "<prefix>-05b"`
   (via SSH sur 203, en remplaçant `<prefix>` par `name_prefix`).
3. `terraform plan -detailed-exitcode -input=false -no-color` — attendu :
   exit 2, avec un diff in-place du label (pré-fix : exit 0, `No changes`,
   dérive invisible) :
   ```text
   ~ resource "windows_volume" "data" {
       ~ file_system_label = "<prefix>-05a" -> "<prefix>-05b"
     }
   ```
   (après refresh interne, le plan propose le retour vers `05a` ; le sens
   exact du diff dépend du cycle refresh/plan mais un diff in-place du
   label DOIT apparaître — l'absence de diff est le symptôme du bug).
4. `terraform apply -auto-approve -input=false -no-color` — attendu :
   exit 0, `1 changed`, l'hôte reconverge vers `05a`
   (`Get-Volume -DriveLetter Z | Select FileSystemLabel` → `05a`).
5. `terraform plan -detailed-exitcode -input=false -no-color` — attendu :
   exit 0, `No changes` (répéter une 2e fois : toujours exit 0, pas de
   diff perpétuel).
6. `terraform destroy -auto-approve -input=false -no-color` — attendu :
   exit 0 (volume state-only puis partition détruite), aucun résidu
   (`Get-Partition -DiskNumber 1` sans partition scratch, `E: TFDATA`
   Healthy).

## Note allocation_unit_size (argument de code, pas d'étape live)

Un reformat externe avec la même FS mais une taille de cluster différente
(NTFS 4096 → 8192) suit le même chemin : `Read` surface désormais l'observé
8192, le plan propose un `RequiresReplace` (reformat destructeur) au lieu
de rester aveugle. Ce chemin n'est PAS rejoué en live ici (reformat =
destruction de données, même sur un volume scratch) ; il est couvert par
`TestVolumeModelFromInfo_LabelAndAUSDriftSurfaces`
(`external cluster size change surfaces observed`) et
`TestVolumeRead_Handler_ExternalDriftSurfaces` (état 8192 sur observé 8192).

## Pièges de fixture (leçon du cycle)

- Ne pas réutiliser le préfixe complet `tfacc-<run_id>` avec exFAT/FAT32 :
  la borne est de 11 caractères (scenario-error S1/F02 du cycle : label de
  19 caractères rejeté à raison par le provider). Ce scénario reste en
  NTFS (borne 32) avec `${var.name_prefix}-05a` (`-05b` hors bande).
- Ne jamais référencer le disque 0, `C:`, `D:` (DVD) ou `E:` (TFDATA) :
  disque 1 + lettre scratch `Z` uniquement (conventions de 05).
