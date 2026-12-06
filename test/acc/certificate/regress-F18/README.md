# Regression F18 — import avec `store_name` en minuscules force un remplacement

## Contexte

Finding F18 (run `2612060320`, scenario `10-input-import-lowercase`) :
après import avec l'ID `localmachine/my/<thumb>` (minuscules), l'état
porte `id=LocalMachine/my/<THUMB>` — `store_location` est canonisée
(`localmachine` → `LocalMachine`) et le thumbprint est mis en
majuscules, mais `store_name` garde l'orthographe verbatim `my` alors
que la config (stores omis → defaults du schéma `LocalMachine`/`My`)
attend `My`. Le `plan -detailed-exitcode` sort exit 2 avec un
remplacement forcé : `store_name = "my" -> "My" # forces replacement`
(`Plan: 1 to add, 1 to destroy`). L'import lui-même réussit (exit 0) et
la lecture fonctionne (le nom de store Windows est insensible à la
casse) ; le `destroy` du run a nettoyé l'objet (`REMAIN=0`).

Reproduit à l'identique avec la config minimale `repro/F18` (run
`2612060320`, PEM + config aux defaults, rejouée sur 201 contre 203 :
plant du cert sur 203 via `Import-Certificate`, `import`
`localmachine/my/<thumb>` exit 0 avec `id=LocalMachine/my/<THUMB>`,
`plan` exit 2 `store_name "my" -> "My" # forces replacement`, puis
`destroy` exit 0, `REMAIN=0`). Déterministe, pas un flake infra.

## Cause (sans modification de code — piste pour `provider-coder`)

- `windowsCertificateResource.ImportState`
  (`internal/provider/resource_windows_certificate.go`, lignes ~1120-1134)
  ne canonise que `store_location` (via
  `winclient.CanonicalCertificateStoreLocation`) ; `store` est repris
  verbatim dans l'état (ligne ~1162,
  `StoreName: types.StringValue(store)`).
- Côté `winclient`, `canonicalCertificateStoreName`
  (`internal/winclient/certificate.go`, lignes ~147-159) ne fait que
  `TrimSpace` + rejet de `/` et `\` : aucune normalisation de casse.
- `store_name` est `RequiresReplace`, donc la seule différence de casse
  entre l'état importé (`my`) et la config par défaut (`My`) planifie un
  delete+recreate. Ce n'est pas un diff perpétuel (un apply converge),
  mais c'est un remplacement destructif surprenant pour une différence
  que Windows lui-même ignore.

Correction suggérée : à l'import, canoniser les noms de stores
bien connus de façon insensible à la casse (miroir de
`CanonicalCertificateStoreLocation`, p. ex. `EqualFold` contre la liste
des noms `X509Store` usuels : `My`, `Root`, `CA`, … — `my` → `My`),
en laissant les noms inconnus verbatim ; ou, à défaut, documenter que
l'ID d'import exige la casse canonique du store. Ajouter un cas unitaire
d'import `localmachine/my/<thumb>` → état `LocalMachine/My/<THUMB>`.

## Etapes de reproduction (LAB 201 -> LAB 203)

Les commandes Terraform s'exécutent sur 201 avec `TF_CLI_CONFIG_FILE`
pointé sur le `terraform.rc` du run (dev_override vers le binaire
provider du run), en suivant la procédure `acc/lab-runner`. Aucun
secret ; le PEM est un certificat de test auto-signé public. La config
omet volontairement les stores (defaults `LocalMachine`/`My`), comme le
scenario d'origine.

1. Sur 203 : `Import-Certificate -FilePath <chemin>/cert.pem
   -CertStoreLocation Cert:\LocalMachine\My` ; noter le thumbprint
   (p. ex. `FF001FF6...` — déterministe pour ce PEM).
2. Sur 201 : `terraform init -input=false -no-color` → exit 0.
3. Sur 201 : `terraform import -input=false -no-color
   windows_certificate.test localmachine/my/<thumb-minuscules>` →
   exit 0. Attendu après fix : `id=LocalMachine/My/<THUMB>`. Avant
   fix : `id=LocalMachine/my/<THUMB>` (location canonisée, store
   verbatim).
4. Sur 201 : `terraform plan -detailed-exitcode -input=false -no-color`
   → attendu après fix : exit 0 (aucun changement). Avant fix : exit 2,
   `store_name = "my" -> "My" # forces replacement`.
5. Sur 201 : `terraform destroy -auto-approve -input=false -no-color`
   → exit 0 (le remplacement de l'étape 4 ne doit jamais être
   appliqué).
6. Sur 203 : vérifier `REMAIN=0`
   (`Get-ChildItem Cert:\LocalMachine\My\<THUMB>` absent) et supprimer
   le staging du PEM.

Nettoyage : `destroy` (étape 5) + suppression du PEM stagé sur 203 ;
aucun résidu attendu.
