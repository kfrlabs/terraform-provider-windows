# regress-F03 — adoption `content_base64` d'octets identiques : plan non vide + bit `archive` efface au premier apply

## Contexte

F03 (run `2612081745`, cycle 1, scénario `05-import-b64-clean-plan`,
commit `ab42601`) : fichier OOB de 17 octets ASCII (`import-b64-cycle1`,
sans BOM, bit `archive` posé par Windows), `import exit 0`, puis
`plan -detailed-exitcode` → **`exit 2`** au lieu de `exit 0` :

```text
~ attributes     = [ "archive", ] -> (known after apply)
- content        = "import-b64-cycle1" -> null
+ content_base64 = "aW1wb3J0LWI2NC1jeWNsZTE="
~ last_write_time = "..." -> (known after apply)
~ size_bytes      = 17 -> (known after apply)
```

Pourtant `content_sha256` est inchangé (masqué, "unchanged") : les octets
voulus et les octets hôte sont strictement identiques.

Triage (ATTEMPT=1, `work/acc/file/2612081745/repro/F03/`,
`LAB_DIR\repro-F03\`, `findings.yaml`) — échec **reproduit à l'identique**
sur le lab (import `exit 0`, plan `exit 2`, même diff), puis disséqué en
3 variantes :

| Variante | Config | Plan | Verdict |
|---|---|---|---|
| V1 (repro exact) | `content_base64`, sans `attributes` | `exit 2`, diff ci-dessus | bug reproduit |
| V2 | `content_base64` + `attributes = ["archive"]` | `exit 2`, seul le switch `content -> null / + content_base64` + `size`/`lwt` unknown ; `attributes` stable | le `unknown` sur `attributes` vient de la config nulle, pas du provider seul |
| V3 | `content` inline (même représentation que l'import), sans `attributes` | **`exit 0`, tout stable** y compris `attributes = [archive]` | la représentation est le seul déclencheur |
| V4 (sonde) | `content` inline + changement déclaré d'`attributes` | `exit 2`, et `size`/`lwt` retombent `unknown` alors que le sha est égal | les `unknown` accompagnent tout plan non vide (comportement générique, pas un second bug) |
| Convergence | apply V1 (`exit 0`) puis re-plan | **`exit 0`, octets intacts**, mais `Attributes` hôte passé de `Archive` à `Normal` | **le premier write efface silencieusement le bit `archive`** |

## Cause racine

1. `ImportState` (`internal/provider/resource_windows_file.go:553-557`)
   matérialise tout contenu UTF-8 valide dans `content`, sans accès à la
   configuration ; avec `ExactlyOneOf` (CV-1) et l'obligation framework
   (plan == config sur les attributs non-computed, non contournable en
   `ModifyPlan`), une config `content_base64` aux octets identiques ne
   peut jamais donner un premier plan vide. Ce point est une limite de
   modélisation (les cycles précédents `2611190549`/`2612061438` ne
   testaient l'import-clean-plan qu'en même-représentation, et passaient).
2. **Vrai bug provider** : à config `attributes` nulle, le premier `apply`
   (plan `attributes` unknown) fait appeler `Set-FileAttrs` avec une liste
   vide (`internal/winclient/file.go:227`, inconditionnel), qui réimpose
   `Normal` — le bit `archive` du fichier adopté est **effacé sans qu'aucune
   ligne du plan ne l'annonce** (`(known after apply)` laisse croire à une
   relecture, pas à un reset). Le schéma ne déclare aucun
   `UseStateForUnknown` sur `attributes`
   (`resource_windows_file_schema.go:194-207`).
3. Le même apply réécrit des octets identiques (bump `last_write_time`)
   alors que `plan.ContentSHA256 == state.ContentSHA256` est connu.

## Fix (ATTEMPT=2, complété ATTEMPT=3)

- `UseStateForUnknown` sur `attributes` (schéma) : une config nulle
  planifie les attributs hôtes rafraîchis au lieu d'unknown — plus de
  `Set-FileAttrs` avec liste vide, plus de reset vers `Normal`.
- `fileUpdateIsNoop` (`resource_windows_file.go`) : octets identiques ET
  attributs identiques ⇒ `Update` rafraîchit via `Read` (ctx borné par
  `timeouts.update`) au lieu de réécrire — `last_write_time` préservé.
- `ModifyPlan` : `size_bytes` / `last_write_time` passent unknown aussi sur
  changement d'attributs seuls (le `Set` réécrit toujours le fichier),
  sinon `inconsistent result after apply`.
- Reste une limite framework, pas un bug : le premier plan en
  représentation croisée (`content` importé vs `content_base64` configuré)
  est `exit 2` par construction (voir critères étape 2).

## Étapes

Dans ce dossier (état isolé, préfixe paramétrable via `name_prefix`,
aucun secret — contenu synthétique ASCII —, aucun state versionné).
`C:\${prefix}-adopt.txt`, payload `regress-f03-adopt` (17 o),
`content_base64 = "cmVncmVzcy1mMDMtYWRvcHQ="`.

0. Sur 203 (OOB) :
   `New-Item -ItemType Directory -Force 'C:\tfacc-f03' | Out-Null`
   `[System.IO.File]::WriteAllText('C:\tfacc-f03-adopt.txt', 'regress-f03-adopt')`
   puis contrôles : `Length` → **attendu : 17**, `Attributes` → **attendu :
   `Archive`** (bit posé par Windows, c'est le cas testé). Relever aussi
   `$before = [System.IO.File]::GetLastWriteTimeUtc('C:\tfacc-f03-adopt.txt')`
   (référence pour l'étape 3 : aucun rewrite ⇒ mtime inchangé).
1. `Copy-Item step1\main.tf .` puis
   `terraform init -input=false -no-color`
   `terraform import -input=false -no-color windows_file.adopted 'C:\tfacc-f03-adopt.txt'`
   → **attendu : exit 0**.
2. `terraform plan -detailed-exitcode -input=false -no-color` →
   **attendu après fix : exit 2 MAIS borné** (limite framework : plan ==
   config sur le choix de représentation, un premier plan vide est
   impossible quand l'import a matérialisé `content` et la config déclare
   `content_base64`) :
   - `content_sha256` **inchangé** (aucune ligne de diff) ;
   - `attributes` **STABLE** (`[ "archive", ]`, plus de `(known after apply)`
     grâce à `UseStateForUnknown`) ;
   - seuls la bascule `content -> null / + content_base64` et les
     `size_bytes` / `last_write_time` `(known after apply)` subsistent
     (ils accompagnent tout plan non vide).
   (Bug avant fix : `attributes = [ "archive", ] -> (known after apply)` et
   le premier apply effaçait le bit `archive` sans l'annoncer.)
3. `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 0** (chemin no-op : refresh `Read`, aucune réécriture). Contrôles
   203 (les trois) :
   - `[System.IO.File]::ReadAllText('C:\tfacc-f03-adopt.txt')` → **attendu :
     `regress-f03-adopt`** (octets intacts) ;
   - `[System.IO.File]::GetAttributes('C:\tfacc-f03-adopt.txt')` →
     **attendu : contient `Archive`** (bug avant fix : `Normal`, bit effacé
     silencieusement) ;
   - `[System.IO.File]::GetLastWriteTimeUtc('C:\tfacc-f03-adopt.txt')` →
     **attendu : égal à `$before`** (aucun bump : le fichier n'a pas été
     réécrit).
4. `terraform plan -detailed-exitcode -input=false -no-color` →
   **attendu : exit 0** (plan vide : état et config partagent désormais la
   représentation `content_base64`).
5. `terraform destroy -auto-approve -input=false -no-color` → **attendu :
   exit 0**, puis `Test-Path 'C:\tfacc-f03-adopt.txt'` → **attendu :
   absent**. Nettoyer `C:\tfacc-f03` si vide.

## Leçon (à répercuter dans les futurs scénarios)

- Un `import ... clean-plan` n'est assertable `exit 0` qu'en
  **même-représentation** (`content` si UTF-8, `content_base64` sinon) :
  le framework impose plan == config sur le choix de représentation.
  En représentation croisée, le premier plan est `exit 2` par construction ;
  le critère assertable est alors : `content_sha256` inchangé, `attributes`
  STABLE (plus de `(known after apply)`), puis apply `exit 0` sans
  réécriture (bit `Archive` conservé, `last_write_time` non bumpé), puis
  re-plan `exit 0`.
- Toute adoption d'un fichier avec attributs hôte (le bit `archive` est
  le cas par défaut sous Windows) doit contrôler les attributs après le
  premier apply quand la config omet `attributes`, jusqu'au fix F03.
- `Get-Item` sans `-Force` est aveugle aux fichiers `Hidden` sous
  PowerShell 5.1 (cf. regress-F01) : utiliser `Get-Item -Force` ou les
  vues `[System.IO.File]::`.
