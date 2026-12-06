# regress-F01 — transition d'attributs `windows_file` (bare → hidden+readonly → archive)

## Contexte

F01 (run `2612061457`, cycle 2, scénario `05-inputs-attributes-transition`,
commit `1bc17b2`) : `apply step2` (ajout `attributes = ["hidden",
"readonly"]`) sortait en `exit 0` (`1 changed`), mais le contrôle host-side
`EXT05a` échouait avec `Hidden not enforced after step2` (attempt 1 + 2).

Triage (ATTEMPT=1, `work/acc/file/2612061457/repro/F01/`, `findings.yaml`) :

1. **Défaut du check prouvé (scenario_error).** `EXT05a` lisait les
   attributs via `(Get-Item '<path>').Attributes` **sans `-Force`**. Sous
   PowerShell 5.1, `Get-Item` ne voit pas un fichier `Hidden` (`Test-Path`
   vrai + `Get-Item` `ItemNotFound`) — démontré en rejouant le snippet
   verbatim sur un fichier correctement configuré (`ReadOnly, Hidden` en
   vérité terrain) : le check échoue **même en cas de succès**. Le scénario
   05 tel qu'écrit ne pouvait donc jamais passer (succès → `ItemNotFound` ;
   vrai miss → `Hidden not enforced`).
2. **Miss campagne non reproduit (4/4 OK).** Le texte d'erreur campagne
   (`Hidden not enforced`, `Get-Item` ayant réussi) indique un vrai miss
   transitoire à ces 2 instants, mais 4 replays contrôlés (même binaire de
   campagne, nom exact `05-attrs.txt`) posent `Hidden+ReadOnly`
   correctement. Aucun mécanisme de skip silencieux dans le code
   (`internal/winclient/file.go` : `Replace → Set-FileAttrs → Build-FileData
   → Emit-OK`, tout échec → `Emit-Err` → `apply` en erreur). Donc
   transitoire côté 203, **sans fix provider**.

Ce scénario rejoue la transition complète avec des **contrôles corrigés
(`-Force`)** : toute vraie régression provider (attributs non posés malgré
`apply exit 0`) sera détectée, et un succès ne sera plus masqué.

## Étapes

Dans ce dossier (état isolé, préfixe paramétrable via `name_prefix`,
aucun secret, aucun state versionné) :

1. `Copy-Item step1\main.tf .` puis
   `terraform init -input=false -no-color`
   `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 0** (`1 added`).
   Contrôle 203 : `(Get-Item -Force 'C:\tfacc-f01-attrs.txt').Attributes`
   → **attendu : `Normal`** (fichier nu, bit `Archive` nettoyé).
2. `Copy-Item step2\main.tf .` puis `terraform apply ...` → **attendu :
   exit 0** (`0 added, 1 changed`).
   Contrôles 203 (les deux, ceinture et bretelles) :
   - `(Get-Item -Force 'C:\tfacc-f01-attrs.txt').Attributes` → **attendu :
     contient `Hidden` et `ReadOnly`** ;
   - `[System.IO.File]::GetAttributes('C:\tfacc-f01-attrs.txt')` → **même
     attendu** (vue .NET, insensible au provider PowerShell).
3. `Copy-Item step3\main.tf .` puis `terraform apply ...` → **attendu :
   exit 0** (`1 changed`).
   Contrôle 203 : attributs → **attendu : `Archive` seul** (`Hidden` et
   `ReadOnly` effacés).
4. `terraform plan -input=false -no-color -detailed-exitcode` → **attendu :
   exit 0** (plan vide).
5. `terraform destroy -auto-approve -input=false -no-color` → **attendu :
   exit 0**, puis `Test-Path` → **attendu : absent**.

## Leçon (à répercuter dans les futurs scénarios)

Ne jamais vérifier un attribut `Hidden` avec `Get-Item` sans `-Force` :
utiliser `Get-Item -Force`, `Get-ChildItem -Force` ou
`[System.IO.File]::GetAttributes()`. (Le `cleanup_ps` de la campagne
utilisait déjà `-Force` correctement.)
