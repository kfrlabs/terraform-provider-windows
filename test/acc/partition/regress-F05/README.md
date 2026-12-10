# regress-F05 — Reassign de lettre après drift : `inconsistent result` sur `access_paths`

## Contexte

F05 (run `2612092208`, cycle 3, scénario `07-drift-delete-letter`,
commit `a63dc28`) : create 320 Mio lettre `L` (exit 0), puis
`Remove-PartitionAccessPath L:` hors Terraform (partition conservée).
Le `plan` propose la réassignation in-place (`"\x00" -> "L"`, exit 2),
mais l'`apply` sort exit 1 :

```text
Error: Provider produced inconsistent result after apply
.access_paths[0]: was cty.StringVal("\\\\?\\Volume{f401...}\\"),
  but now cty.StringVal("L:\\").
Error: Provider produced inconsistent result after apply
.access_paths: new element 1 has appeared.
```

Côté serveur, la réassignation a **réussi** (lettre `L` restaurée, même
GUID `F401...` au run / `B151BB25-...` au replay) et le state est
sauvegardé (lettre `L`, `paths [L:, Volume]`) : le re-plan converge
(exit 0). Le bug est plan/state : `access_paths` est `Computed` avec
`UseStateForUnknown`, donc le plan fige la valeur pré-update
(`[Volume]`, lettre absente) tandis que l'update retourne l'observé
post-réassignation (`[L:, Volume]`) — le plan ne décrit jamais le
changement qu'il déclenche sur cet attribut.

Triage (ATTEMPT=1, `work/acc/partition/2612092208/repro/F05/`,
`findings.yaml`) : rejoué à l'identique (nouveau GUID `B151BB25-...`)
→ create exit 0, drift, plan exit 2, apply exit 1 (même double
`inconsistent result`), serveur `L` restaurée même GUID, re-plan
exit 0, destroy exit 0, `NO-LEFTOVER`, `E-RESTORED`. Échec reproduit :
`reproduced: true`.

Sévérité **high** : update cassé (apply rouge alors que l'infra a
convergé ; tout pipeline `apply` échoue sur une réassignation de
lettre légitime).

## Préconditions (gardées, procédurales)

1. Disque 1 avec `E:` à taille maximale (shrink de 2 Gio requis).
2. Lettre `L` libre (constat cycle 3 : `D` = DVD, `C`/`E` prises).
   Paramétrable via `-var drive_letter=X`.
3. Ne jamais référencer le disque 0 ni importer `E:`.

## Étapes

Dans ce dossier (état isolé, aucun secret — auth par clé —, aucun state
versionné) :

1. Shrink gardé de `E:` de 2 Gio sur 203 (abort si échec).
2. `terraform init -input=false -no-color`
   `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 0** (partition créée, lettre assignée).
3. Drift externe ciblé (partition de test uniquement, jamais `E:`),
   sur 203 :

   ```powershell
   Get-Partition -DriveLetter L | Remove-PartitionAccessPath -AccessPath 'L:' -Confirm:$false -ErrorAction Stop
   ```

   Adapter la lettre si `-var drive_letter` a été utilisée.
4. `terraform plan -detailed-exitcode -input=false -no-color` →
   **attendu : exit 2** (réassignation in-place proposée).
5. `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 0** (lettre restaurée, même GUID). **Tant que F05 est open, on
   observe exit 1 `inconsistent result` sur `.access_paths` : le
   scénario échoue, c'est la régression détectée.**
6. `terraform plan -detailed-exitcode -input=false -no-color` →
   **attendu : exit 0** (converge).
7. `terraform destroy -auto-approve -input=false -no-color` → **attendu :
   exit 0**, puis restore `E:` + contrôles (`NO-LEFTOVER`,
   `E-RESTORED`, `TFDATA` `Healthy`).

## Correctif attendu (pour provider-coder, non appliqué ici)

- `internal/provider/resource_windows_partition.go` : quand le plan
  change `drive_letter`, `access_paths` doit être inconnu au plan
  (plan modifier dédié, ou `ModifyPlan` marquant `access_paths`
  unknown si `drive_letter` plan ≠ state) au lieu de figer la valeur
  pré-update via `UseStateForUnknown`. Alternative : normaliser
  l'ordre + trier/filtrer les chemins côté `partitionModelFromInfo`
  (~lignes 377-382) — ne suffit pas seule : le cardinal change
  (1 → 2 éléments), seul un plan unknown est contractuellement
  correct.
- Cas unitaire : `TestPartitionUpdate_Handler_LetterChange`
  (`resource_windows_partition_test.go:838`) étendu — prouver que
  l'état final projeté égale le plan quand la lettre change (pas de
  `inconsistent result`), et que la réassignation reste in-place
  (même GUID, pas de remplacement).
- Re-vérification live : rejouer ce scénario (attendu vert : apply
  exit 0, re-plan exit 0) + le cycle courant, puis `E-RESTORED`.
