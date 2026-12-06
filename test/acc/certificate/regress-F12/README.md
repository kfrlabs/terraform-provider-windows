# Regression F12 — `exportable=true` + `certificate_pem` sans rejet plan-time

## Contexte

Finding F12 (run `2612052340`, scenario `12-negative-pem-conflicts`
step1, tentative 1) : `certificate_pem` + `exportable = true` (sans
`store_location`/`store_name`, donc sur les defaults) passe `validate`
(exit 0) et `plan -detailed-exitcode` (exit 2, `1 to add`, aucun rejet),
puis echoue seulement a l'apply en exit 1 avec `[corrupt_certificate]`
`exportable applies to PFX bundles only...`. Zero ecriture sur 203
(`verify gone`, `state resources=[]`), mais le rejet plan-time
`Conflicting attributes` attendu par le scenario n'a jamais lieu.

Reproduit a l'identique avec la config minimale `repro/F12` (run
`2612052340`, PEM canonique inline via `file()` + `exportable = true`,
sans `friendly_name`) : validate exit 0, plan exit 2. Le meme validateur
refuse bien `CurrentUser/Root` (probe : validate exit 1, `Unsupported
store`), donc le validateur tourne — seule la branche exportable est
court-circuitee.

## Cause (sans modification de code — piste pour `provider-coder`)

- `certificateConfigValidator.ValidateResource`
  (`internal/provider/resource_windows_certificate.go`, lignes ~574-619) :
  retour anticipe lignes ~586-588 quand `store_location` ou `store_name`
  est null/unknown dans la Config. Or les defaults du schema
  (`LocalMachine` / `My`) ne sont appliques qu'au plan, pas visibles dans
  la Config au moment de la validation : des qu'on omet les deux attributs
  (le cas courant), le validateur sort avant d'atteindre le controle
  exportable+PEM (lignes ~611-618) — et avant le warning trusted-root.
- Le test unitaire `TestCertificateConfigValidator` ne couvre que des
  configs avec location/store explicites, d'ou le passage au vert malgre
  le bug.
- Preuve croisee : le scenario `13-negative-store-names` step3 (les deux
  attributs explicites) est bien rejete plan-time (`Unsupported store`),
  et `ExactlyOneOf` (autre `ConfigValidator`, independant de location)
  rejette bien PEM+PFX.

Correction suggeree : dans le validateur, substituer les defaults du
schema (`LocalMachine` / `My`) quand location/store sont null (ne sortir
anticipativement que sur unknown), ou deplacer le controle
exportable+PEM avant le retour anticipe. Ajouter un cas unitaire avec
location/store omis (nulls) + exportable=true + PEM.

## Etapes de reproduction (LAB 201 -> LAB 203)

Les commandes Terraform s'executent sur 201 avec `TF_CLI_CONFIG_FILE`
pointe sur le `terraform.rc` du run (dev_override vers le binaire provider
du run), en suivant la procedure `acc/lab-runner`. Aucun secret requis ;
aucun objet n'est cree (echec attendu au plan).

1. `terraform init -input=false -no-color` → exit 0.
2. `terraform validate -no-color` → attendu apres fix : exit 1,
   `Conflicting attributes`. Avant fix : exit 0.
3. `terraform plan -detailed-exitcode -input=false -no-color` → attendu
   apres fix : exit 1, `Conflicting attributes`. Avant fix : exit 2
   (`1 to add`). Ne pas lancer `apply` (le plan doit deja rejeter).
4. Verification sur 203 : rien n'a ete ecrit (aucun certificat au
   `FriendlyName` `<prefix>-regress-f12`).

Nettoyage : aucun (zero ecriture par construction) ; pas de `destroy`
(config invalide par construction, aucun objet).

## Recheck cycle 8 (run `2612060250`, scenario `10-import-guards` step5)

Meme symptome re-observe une fois (stores omis : `validate` exit 0,
`plan` exit 2, `apply` echoue au `Creating` avec `[corrupt_certificate]`,
zero ecriture), puis REFUTE : la config minimale rejouee sur 201
(`work/acc/certificate/2612060250/repro/F12/`, `omitted/` vs `explicit/`,
sans `apply`) est rejetee 6x de suite (`validate` exit 1
`Conflicting attributes`, `plan` exit 1) avec le meme binaire (MD5
verifie, build preflight sur HEAD incluant le fix) et la meme config.
Le fix tient ; l'echeance est un transitoire d'environnement
(`classification: flaky`, finding F12 du run `2612060250`, sans fix).
Le cas unitaire location/store omis (`nulls`) reste a ajouter a
`TestCertificateConfigValidator` pour verrouiller la branche
defaults-substitution.
