# Regression F13 — DER tronque classe `[store_not_found]` au lieu de `[corrupt_certificate]`

## Contexte

Finding F13 (run `2612060027`, scenario `08-neg-pem-truncated-kind`,
tentative 1) : un PEM a bloc `CERTIFICATE` base64-valide mais DER tronque
(ici 120 octets, prefixe du cert I `CN=tfacc-2612060027-i.example.com` ;
le scenario couvre aussi une seconde longueur, moitie du DER) fait
echouer l'apply en exit 1 avec le kind `[store_not_found]`
`Exception calling "Import" with "1" argument(s): "Cannot find the
requested object."` (contexte `step=decode`), au lieu du kind
`corrupt_certificate` attendu (`corrupt_certificate|ASN1|Cannot
decode|input data cannot be`). Zero ecriture sur 203 dans les deux cas
(`leftover_count=0`, `gone-...=True`), donc pas de corruption — mais le
diagnostic est trompeur : il accuse le store alors que le payload est en
cause. Confirme la piste du cycle 3.

Reproduit a l'identique avec la config minimale `repro/F13` (run
`2612060027`, dossier `LAB_DIR\repro-F13\`) : apply exit 1, meme message
`[store_not_found]` / `step=decode`, `leftover_count=0` sur 203.
Deterministe (les deux longueurs de troncature du scenario echouent a
l'identique), pas un flake infra.

## Cause (sans modification de code — piste pour `provider-coder`)

- `Classify-Certificate`
  (`internal/winclient/certificate.go`, `psCertificateHeaderRemainder`,
  lignes ~223-238) : sur DER tronque, `$coll.Import($der)`
  (`buildCertificateCreatePEM`, `step=decode`) leve une
  `MethodInvocationException` (HResult `0x80131501`, generique) dont
  l'`InnerException` est une `CryptographicException`
  `Cannot find the requested object.` de HResult `0x80092009`
  (`CRYPT_E_ASN1_EOD` = fin de donnees ASN.1 inattendue — verifie sur 203).
  Le classifieur n'inspecte que le message et le HResult *externes* :
  aucun motif `corrupt_certificate` (ligne ~233) ne couvre ce message, et
  la branche `store_not_found` (ligne ~235, motif `Cannot find the
  requested object` + code `0x8009200D`) aspire l'erreur. Le HResult
  interne `0x80092009`, pourtant non ambigu (payload ASN.1 tronque), n'est
  jamais consulte — contrairement a l'intention affichee en commentaire
  (lignes ~216-218 : preferer les codes HResult aux sous-chaines
  localisees).
- Au `step=decode`, le store n'est meme pas encore ouvert (ouverture en
  `step=open`, ajout en `step=add`) : un echec de `$coll.Import` est par
  construction cote payload, jamais cote store.

Correction suggeree (au choix, par ordre de robustesse) :
1. Dans `buildCertificateCreatePEM`, emettre `corrupt_certificate`
   directement dans le `catch` autour de `$coll.Import($der)`
   (`step=decode`), sans passer par `Classify-Certificate` — le contexte
   suffit a qualifier l'erreur.
2. Et/ou etendre `Classify-Certificate` a la chaine `InnerException`
   (`0x80092009` `CRYPT_E_ASN1_EOD`, voire `0x8009200D` survenant au
   `step=decode`) vers `corrupt_certificate`, et/ou tester les motifs
   `corrupt` avant les motifs `store_not_found`.
3. Ajouter un cas unitaire sur le classifieur (ou un test du script
   `decode` avec DER tronque) verrouillant le kind `corrupt_certificate`.

## Etapes de reproduction (LAB 201 -> LAB 203)

Les commandes Terraform s'executent sur 201 avec `TF_CLI_CONFIG_FILE`
pointe sur le `terraform.rc` du run (dev_override vers le binaire provider
du run), en suivant la procedure `acc/lab-runner`. Aucun secret requis ;
aucun objet n'est cree (echec attendu a l'apply, zero ecriture).

1. `terraform init -input=false -no-color` → exit 0.
2. `terraform apply -auto-approve -input=false -no-color` → attendu apres
   fix : exit 1, kind `[corrupt_certificate]`. Avant fix : exit 1, kind
   `[store_not_found]` (`Cannot find the requested object`,
   `step=decode`).
3. Verification sur 203 : rien n'a ete ecrit (aucun certificat au
   `FriendlyName` `<prefix>-regress-f13-never-created` ;
   `Test-Path Cert:\LocalMachine\My\<thumbprint>` sans objet puisqu'aucun
   thumbprint valide ne peut etre derive du DER tronque).

Nettoyage : aucun (zero ecriture par construction) ; pas de `destroy`
(config invalide par construction, aucun objet).
