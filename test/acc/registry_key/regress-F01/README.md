# regress-F01 — chemin blanc (`path = "   "`) : rejet au plan exigé (EC-6c/d)

## Contexte

Finding F01 (run `2612071905`, scénario `17-negative-hive-blank-plan-matrix`
step 5/bad5) : `path = "   "` (blancs uniquement) passe la validation au plan
— `terraform plan` sort en exit 0 avec `Plan: 1 to add` — au lieu d'être
rejeté avec `Invalid registry path`. Les 5 autres combinaisons de la matrice
donnent exit 1 comme attendu ; seul le cas blanc passe au travers.

Preuve in-run (jamais appliqué, 203 propre) :
`work/acc/registry_key/2612071905/logs/17/17-5-plan-bad5.log` (UTF-16) montre
`path = "   "` et `Plan: 1 to add`. Vérifié sur 203 : aucune clé créée
(`ABSENT-OK`, `NO-JUNK-OK`), aucun état écrit (scénario plan-only).

## Cause (sans modification de code — piste pour `provider-coder`)

`validateRegistryPathString`
(`internal/provider/resource_windows_registry_value.go:249-265`), partagée par
`windows_registry_key` (validateur de schéma `:134`, handler `ImportState`
`:453`) et `windows_registry_value` :

- la regex `registryPathRegex` (`^[^\\\x00]+(\\[^\\\x00]+)*$`, `:102`)
  accepte les blancs comme caractères de segment, donc `"   "` matche ;
- le test vide ne couvre que `""` exact (via la regex, `:256`) ;
- la boucle de segments (`:259-263`) rejette `""`, `"."` et `".."` mais pas
  un segment blanc (`"   "`).

Pendant ce temps, la défense serveur `validateRegistryKeyPath`
(`internal/winclient/registry_key.go:283-295`) fait `strings.TrimSpace` et
rejetterait `"   "` à l'apply (`invalid_input`). L'écart plan/serveur fait
qu'un apply créerait une erreur tardive au lieu d'un rejet précoce — et, sans
la défense serveur, une clé parasite `"   "` à la racine du hive.

Correction suggérée : `strings.TrimSpace` en tête de
`validateRegistryPathString` (ou rejet d'un segment dont le trim est vide),
ce qui couvre d'un coup la config ET l'import des deux resources
(`registry_key`, `registry_value`). Même écart pour un segment blanc
intermédiaire (`SOFTWARE\   \Foo` : plan accepté, serveur rejeté) — à couvrir
par le même fix et, si possible, par une variante de ce scénario.

## Étapes de reproduction (LAB 201 -> LAB 203)

Les commandes Terraform s'exécutent sur 201 avec `TF_CLI_CONFIG_FILE`
pointé sur le `terraform.rc` du run (dev_override vers le binaire provider
du run), en suivant la procédure `acc/lab-runner`.
Le chemin est paramétrable via `-var test_path=...` (défaut `"   "`).

1. `terraform init -input=false -no-color` — attendu : exit 0.
2. `terraform plan -input=false -no-color` — attendu **après correction :
   exit 1**, diagnostic contenant `Invalid registry path`. **Rien n'est
   créé sur 203** (vérifier : aucune clé `tfacc-*` parasite, pas de clé
   blanche sous `HKCU:\`). Avant correction : exit 0 (`1 to add`).
3. `terraform plan -var 'test_path=SOFTWARE\tfacc-regress-f01'
   -input=false -no-color` — attendu : exit 0 (cas passant, le trim ne
   doit pas rejeter un chemin valide). Note : via PowerShell, préférer
   une variante fichier (chemin valide codé en dur dans un second
   dossier) — `-var` produit un double backslash littéral, rejeté à
   raison comme segment vide (constaté au rerun attempt-2, pas un bug).
4. `terraform apply -auto-approve -input=false -no-color` avec le chemin
   valide, puis `plan -detailed-exitcode` (exit 0), puis `destroy`
   (exit 0) — vérification que le fix ne casse pas le cycle de vie normal.
5. Vérification sur 203 : clé absente après destroy, aucun résidu.

## Attendu

- `path = "   "` (et tout segment blanc) rejeté au plan, exit 1.
- Chemins valides (y compris avec espaces légitimes type `Mon App`)
  toujours acceptés.
- Aucun secret dans ce scénario, aucun fichier d'état versionné.
