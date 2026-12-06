# Regression F08 — `certificate_pem` re-wrappe : `inconsistent result after apply`

## Contexte

Finding F08 (run `2612052340`, scenario `08-input-pem-rewrap-defaults`,
tentative 1) : un PEM textuellement different de la forme normalisee
(base64 re-wrappe a 52 colonnes, CRLF, bloc `PRIVATE KEY` parasite et
texte libre avant/apres — pourtant valide : `ParseCertificatePEM` ignore
le superflu et importe le premier bloc `CERTIFICATE`) fait echouer
l'apply en exit 1 avec `Provider produced inconsistent result after
apply` (`.certificate_pem: was cty.StringVal(<brut>), but now
cty.StringVal(<normalise>)`). Le certificat est bien cree sur 203 mais
l'etat est tainte ; `destroy` le supprime ensuite.

Reproduit a l'identique avec la config minimale `repro/F08` (run
`2612052340`) : apply exit 1, meme message, certificat
`LocalMachine/My/2418...` cree sur 203 puis detruit (`Test-Path` =
`False` verifie sur 203). Deterministe (le fresh-apply du runner dans le
dossier du scenario echouait deja a l'identique), pas un flake infra.

## Cause (sans modification de code — piste pour `provider-coder`)

- `certificateStateToModel`
  (`internal/provider/resource_windows_certificate.go`, lignes ~789-795) :
  sur le chemin `Create`, quand `info.NormalizedPEM != ""`, l'etat recoit
  `certificatePEMValueOf(info.NormalizedPEM)` au lieu de l'orthographe
  planifiee. Le plan contenait le PEM brut de la config, l'etat contient
  la forme normalisee → le controle de coherence plan/etat de Terraform
  core echoue.
- Le commentaire historique (lignes ~404-419) revendique que « l'etat
  n'est jamais reecrit » et que l'egalite n'est relachee qu'a la
  comparaison : c'est vrai pour les chemins `RequiresReplace` /
  `ModifyPlan` / `StringSemanticEquals` (diff et refresh), mais le controle
  `planned value vs new value` de core sur `Create` (pas d'etat anterieur)
  compare les chaines et ne consulte pas ces egalites.
- Les PEM de forme canonique (base64 64 col, LF, sans parasite) passent
  par hasard : brut et normalise sont quasi identiques ; tout rewrapping
  (editeur Windows, export IIS, chaine parasite) declenche le bug.

Correction suggeree : sur le chemin `Create`, conserver l'orthographe
planifiee dans l'etat (`m.CertificatePEM = plan.CertificatePEM`, comme
fait quand `NormalizedPEM == ""`), la comparaison DER
(`certificatePEMsEquivalent`) couvrant deja les chemins plan/refresh ; ou
a defaut normaliser la valeur planifiee via un plan modifier sur la
creation. Ne pas toucher au chemin `ImportState` (lignes ~1150-1151) : sans
plan, la forme normalisee y est la seule orthographe disponible.

## Etapes de reproduction (LAB 201 -> LAB 203)

Les commandes Terraform s'executent sur 201 avec `TF_CLI_CONFIG_FILE`
pointe sur le `terraform.rc` du run (dev_override vers le binaire provider
du run), en suivant la procedure `acc/lab-runner`. Aucun secret requis
(PEM public uniquement, aucun mot de passe).

1. `terraform init -input=false -no-color` → exit 0.
2. `terraform apply -auto-approve -input=false -no-color` → attendu
   apres fix : exit 0, `Creation complete`, puis `terraform plan
   -detailed-exitcode` → exit 0 (aucun diff). Avant fix : exit 1,
   `inconsistent result after apply`, etat tainte.
3. `terraform destroy -auto-approve -input=false -no-color` → exit 0.
4. Verification sur 203 : `Test-Path
   'Cert:\LocalMachine\My\<thumbprint>'` → `False` (sans orphelin), ou
   ciblage par `FriendlyName` (`<prefix>-regress-f08`).

Nettoyage : `destroy` suffit (instance taintee comprise) ; en cas d'echec
interrompu, `Remove-Item 'Cert:\LocalMachine\My\<thumbprint>' -Force`.
