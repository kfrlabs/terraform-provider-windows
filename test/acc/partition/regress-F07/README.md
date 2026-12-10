# regress-F07 — Partition sans lettre : `drive_letter` `"\x00"` au lieu de `null`

## Contexte

F07 (run `2612092208`, cycle 3, scénarios `07`/`08`, commit `a63dc28`) :
le refresh d'une partition **sans lettre** expose
`drive_letter = "\x00"` (un caractère NUL) au lieu de `null` :

- `07-drift-delete-letter` / replay F05 : après `Remove-PartitionAccessPath`,
  le plan affiche `drive_letter = "\x00" -> "L"` (au lieu de `null -> "L"`) ;
- `08-drift-modify-letter-flags` / replay F06 : idem `"\x00" -> "I"` ;
- replay F07 (`terraform show -json` sur une partition créée **sans**
  lettre, GUID `BDE2F69A-...`) : `"drive_letter": "\u0000"` dans le
  state — prouvé sans ambiguïté.

Mécanisme (`internal/winclient/partition.go`) :
`ConvertTo-PartitionJson` (ligne 161) émet
`drive_letter = ([string]$P.DriveLetter).ToUpperInvariant()`. Pour une
partition sans lettre, `DriveLetter` est un `[char]` nul : `[string]`
produit un NUL (U+0000), que ni `.Trim()` côté PS ni
`strings.TrimSpace` côté Go (`parsePartitionInfo`, ligne 637 —
`unicode.IsSpace(U+0000)` est faux) ne retirent. `partitionModelFromInfo`
(`resource_windows_partition.go:367-371`) ne voit donc pas une chaîne
vide et persiste `"\x00"` au lieu de `null`. Effet de bord sur les plans
(affichage `"\x00"`, bruit dans les diffs) et cas limite latent : la
branche de suppression de lettre (`psPartitionLetterBody`, ligne 431 :
`$cur -ne ''`) considère une partition sans lettre comme lettrée
(`"`0" -ne ''` est vrai) et tenterait `Remove-PartitionAccessPath "`0:"`.

Connexe (même zone, prouvé par F06) : une partition **masquée**
(`IsHidden`) expose `access_paths[0] == ""` (entrée vide — l'erreur
`inconsistent result` du replay F06 cite `was cty.StringVal("")`),
qui devrait être filtrée comme un chemin inexistant.

Triage (ATTEMPT=1, `work/acc/partition/2612092208/repro/F07/`,
`findings.yaml`) : create sans lettre exit 0, plan exit 0,
`show -json` → `"drive_letter": "\u0000"` (attendu : `null`),
destroy exit 0, `NO-LEFTOVER`, `E-RESTORED`. Reproduit : `reproduced:
true` (joué dans la fenêtre d'espace de F06, sans shrink dédié —
aucune écriture supplémentaire autre que la partition de test
elle-même, détruite aussitôt).

Sévérité **low** : cosmétique (affichage `"\x00"`, bruit de diff) +
cas limite latent sur la suppression de lettre. Aucun CRUD cassé par
lui-même.

## Préconditions (gardées, procédurales)

1. Disque 1 avec ~320 Mio libres (shrink gardé de `E:` si le disque
   est plein — cf. regress-F02 ; le replay F07 a été joué dans la
   fenêtre de F06).
2. Aucune lettre requise (la partition est créée **sans** lettre).
3. Ne jamais référencer le disque 0 ni importer `E:`.

## Étapes

Dans ce dossier (état isolé, aucun secret — auth par clé —, aucun state
versionné) :

1. Libérer ~320 Mio si besoin (shrink gardé, abort si échec).
2. `terraform init -input=false -no-color`
   `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 0** (partition sans lettre créée).
3. `terraform show -json | python3 -c ...` → **attendu :
   `"drive_letter": null`** (et `access_paths` sans entrée vide).
   **Tant que F07 est open, on observe `"\u0000"` : le scénario
   échoue, c'est la régression détectée.**
4. `terraform destroy -auto-approve -input=false -no-color` → **attendu :
   exit 0**, puis restore `E:` + contrôles (`NO-LEFTOVER`,
   `E-RESTORED`, `TFDATA` `Healthy`).

## Correctif attendu (pour provider-coder, non appliqué ici)

- `internal/winclient/partition.go` : normaliser le NUL en vide —
  `ConvertTo-PartitionJson` (ligne 161, p. ex. `$dl` + test
  `` "`0" `` → `''`) **et/ou** `parsePartitionInfo` (ligne 637 :
  `strings.Trim(..., "\u0000")` après `TrimSpace`), et filtrer les
  entrées `access_paths` vides (PS : `Where-Object { $_ -ne '' }`
  et/ou Go : filtrer `""` après unmarshal).
- `internal/provider/resource_windows_partition.go`
  (`partitionModelFromInfo`, ~lignes 367-371) : traiter `"\x00"`
  comme vide en défense en profondeur (le modèle persiste déjà `null`
  pour `""`).
- `psPartitionLetterBody` (~ligne 431) : après normalisation, la
  branche de suppression sur une partition déjà sans lettre devient
  un no-op propre (plus de tentative `` "`0:" ``).
- Cas unitaire : `parsePartitionInfo` avec `drive_letter: "\u0000"`
  → `DriveLetter == ""` ; `access_paths: ["", "X:\\"]` → `["X:\\"]`
  (`partition_client_impl_test.go`).
- Re-vérification live : rejouer ce scénario (attendu vert :
  `show -json` → `null`) + regress-F05/F06 (même zone : les plans
  post-drift doivent afficher `null -> "L"` / `null -> "I"`) + le
  cycle courant, puis `E-RESTORED`.
