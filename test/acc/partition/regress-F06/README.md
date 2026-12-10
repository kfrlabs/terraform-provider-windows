# regress-F06 — Correction lettre+hidden après drift : lettre silencieusement non réappliquée

## Contexte

F06 (run `2612092208`, cycle 3, scénario `08-drift-modify-letter-flags`,
commit `a63dc28`) : create 320 Mio lettre `I` + `is_hidden = false`
(exit 0), puis hors Terraform `Set-Partition I->J` +
`Set-Partition -IsHidden $true` (lettre masquée : `DriveLetter` vide).
Le `plan` propose la correction (`"\x00" -> "I"`, `true -> false`,
exit 2), mais l'`apply` sort exit 1 (triple `inconsistent result`) :

```text
.drive_letter: was cty.StringVal("I"), but now cty.StringVal("J").
.access_paths[0]: was cty.StringVal(""), but now cty.StringVal("J:\\").
.access_paths: new element 1 has appeared.
```

État serveur après apply : `is_hidden = false` **appliqué**, mais
lettre **restée `J`** — la correction de lettre n'a pas pris effet
**sans aucune erreur de l'étape lettre** (même GUID `D087...` au run /
`773B9183-...` au replay : pas de remplacement, update partiel
silencieux). Le re-plan montre un diff perpétuel `J -> I` (exit 2) :
l'update ne converge jamais.

Lecture : `Update` (`resource_windows_partition.go:768-802`) applique
la lettre **avant** les flags. Sur une partition masquée,
`Set-Partition -NewDriveLetter I` ne prend pas effet (comportement
Windows : assignation inopérante partition masquée) tout en
retournant un succès apparent — l'erreur n'est visible que dans l'état
final projeté (`J` au lieu de `I`), d'où l'`inconsistent result` en
lieu et place d'un diagnostic d'update. Piste : lever le masquage
d'abord (flags avant lettre), et/ou vérifier la convergence
post-écriture et diagnostiquer au lieu de persister un état non
conforme au plan.

Triage (ATTEMPT=1, `work/acc/partition/2612092208/repro/F06/`,
`findings.yaml`) : rejoué à l'identique (nouveau GUID `773B9183-...`)
→ create exit 0, drift, plan exit 2, apply exit 1 (même triple
`inconsistent result`), serveur `J` + `hidden false`, re-plan exit 2
(`J -> I` perpétuel), destroy exit 0, `NO-LEFTOVER`, `E-RESTORED`.
Échec reproduit : `reproduced: true`.

Sévérité **high** : update cassé et non convergent (correction
partielle silencieuse + diff perpétuel ; tout `apply` suivant échoue).

## Préconditions (gardées, procédurales)

1. Disque 1 avec `E:` à taille maximale (shrink de 2 Gio requis).
2. Lettres `I` (config) et `J` (drift) libres (constat cycle 3).
   Paramétrables via `-var drive_letter=X -var drift_letter=Y`
   (`D` = DVD, `C`/`E` prises : ne jamais les utiliser).
3. Ne jamais référencer le disque 0 ni importer `E:`.

## Étapes

Dans ce dossier (état isolé, aucun secret — auth par clé —, aucun state
versionné) :

1. Shrink gardé de `E:` de 2 Gio sur 203 (abort si échec).
2. `terraform init -input=false -no-color`
   `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 0**.
3. Drift externe ciblé (partition de test uniquement), sur 203 :

   ```powershell
   Get-Partition -DriveLetter I | Set-Partition -NewDriveLetter J -Confirm:$false -ErrorAction Stop
   Get-Partition -DriveLetter J | Set-Partition -IsHidden $true -Confirm:$false -ErrorAction Stop
   ```

   Adapter les lettres si les variables ont été surchargées.
4. `terraform plan -detailed-exitcode -input=false -no-color` →
   **attendu : exit 2** (correction in-place proposée).
5. `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 0**, lettre `I` restaurée **et** `hidden false` (même GUID).
   **Tant que F06 est open, on observe exit 1 + lettre restée sur la
   lettre de drift : le scénario échoue, c'est la régression
   détectée.**
6. `terraform plan -detailed-exitcode -input=false -no-color` →
   **attendu : exit 0** (pas de diff perpétuel).
7. `terraform destroy -auto-approve -input=false -no-color` → **attendu :
   exit 0**, puis restore `E:` + contrôles (`NO-LEFTOVER`,
   `E-RESTORED`, `TFDATA` `Healthy`).

## Correctif attendu (pour provider-coder, non appliqué ici)

- `internal/provider/resource_windows_partition.go` (`Update`,
  ~lignes 768-802) : ordonner flags-avant-lettre (lever `IsHidden`
  d'abord, assigner la lettre ensuite), et/ou vérifier après écriture
  que la lettre observée égale la lettre voulue — diagnostiquer
  (`Update windows_partition failed`) au lieu de persister un état non
  conforme au plan. Filtrer aussi les entrées `access_paths` vides
  (cf. F07 : la partition masquée expose `access_paths[0] == ""`).
- Cas unitaire : `TestPartitionUpdate_Handler_LetterChange` étendu au
  cas hidden (fake `SetDriveLetter` + `SetFlags` : prouver l'ordre et
  la convergence), à côté des handlers existants.
- Re-vérification live : rejouer ce scénario (attendu vert : apply
  exit 0, re-plan exit 0) + regress-F05 (même zone) + le cycle
  courant, puis `E-RESTORED`.
