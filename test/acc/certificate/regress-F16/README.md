# Regression F16 — `certificate_pem` avec BOM UTF-8 rejeté à tort

## Contexte

Finding F16 (run `2612060320`, scenario `04-input-pem-bom-recheck-F08`) :
un PEM dont les 3 premiers octets sont un BOM UTF-8 (`EF BB BF`) collé à
la ligne `-----BEGIN CERTIFICATE-----` (orthographe produite par défaut
par le Bloc-notes Windows, donc courante via `file("cert.pem")`) est
rejeté au plan : `validate` exit 1 puis `apply` exit 1 avec
`Invalid certificate PEM` (`certificate_pem must contain a PEM-encoded
certificate`). Fail-closed : zéro écriture sur 203. La copie du même PEM
sans BOM valide exit 0, donc le BOM est la seule cause.

Le scope F08 n'a jamais inclus le BOM (ni `FEFF` ni `BOM` n'apparaissent
dans le code ou `regress-F08`) : ce n'est pas une régression F08, c'est
une tolérance manquante inédite.

Reproduit à l'identique avec la config minimale `repro/F16` (run
`2612060320`, PEM à BOM + `friendly_name`, rejouée sur 201 contre 203) :
`validate` exit 1 `Invalid certificate PEM`. Déterministe, pas un flake
infra.

## Cause (sans modification de code — piste pour `provider-coder`)

- `winclient.ParseCertificatePEM`
  (`internal/winclient/certificate.go`, lignes ~61-87) : `TrimSpace` ne
  retire pas `U+FEFF` (ce n'est pas un espace unicode), et `pem.Decode`
  exige une ligne commençant par `-----BEGIN ` — les octets BOM collés
  à la ligne `BEGIN` cassent la correspondance, donc aucun bloc
  `CERTIFICATE` n'est trouvé.
- Le validateur plan-time `certificatePEMValidator`
  (`internal/provider/resource_windows_certificate.go`, lignes ~363-374)
  appelle directement `ParseCertificatePEM` : il hérite du rejet sans
  mapping d'erreur propre.

Correction suggérée : retirer le(s) BOM UTF-8 en tête dans
`ParseCertificatePEM` (p. ex. `strings.TrimPrefix` de `"\ufeff"` après
`TrimSpace`, ou `TrimLeft` couvrant BOM + espaces) — point unique qui
corrige d'un coup le validateur, `NormalizeCertificatePEM` et les
`PEMThumbprint*`. Ajouter un cas unitaire BOM à `certificate_test.go`
(miroir des cas CRLF/re-wrap existants). Le fournisseur tolère déjà
CRLF, re-wrapping 64→52 col et texte parasite (philosophie F08) : le BOM
est la même classe d'orthographe cosmétique.

## Etapes de reproduction (LAB 201 -> LAB 203)

Les commandes Terraform s'exécutent sur 201 avec `TF_CLI_CONFIG_FILE`
pointé sur le `terraform.rc` du run (dev_override vers le binaire
provider du run), en suivant la procédure `acc/lab-runner`. Le
`cert.pem` de ce dossier commence par `EF BB BF` (vérifiable en local :
`head -c 3 cert.pem | od -A n -t x1`). Aucun secret ; le PEM est un
certificat de test auto-signé public.

1. `terraform init -input=false -no-color` → exit 0.
2. `terraform validate -no-color` → attendu après fix : exit 0. Avant
   fix : exit 1, `Invalid certificate PEM`.
3. `terraform apply -auto-approve -input=false -no-color` → attendu
   après fix : exit 0 (`1 added`, voir `FriendlyName`
   `<prefix>-regress-f16` dans `Cert:\LocalMachine\My` sur 203).
4. `terraform plan -detailed-exitcode -input=false -no-color` → attendu
   après fix : exit 0 (aucun changement).
5. `terraform destroy -auto-approve -input=false -no-color` → exit 0 ;
   vérifier sur 203 que l'entrée a disparu et que `REMAIN=0`.

Nettoyage : `destroy` (étape 5) ; aucun résidu attendu.
