# Regression F14 — destroy `CurrentUser/My` + PFX : échec bruyant `key_delete_failed` (fix vérifié)

## Contexte

Finding F14 (run `2612060106`, scenario `04-input-pfx-unprotected-currentuser`,
tentative 1, `provider_bug` / `high` / désormais `fixed`) : un PFX
**non protégé** (bundle R, `pfx_password_wo` omis) importé dans
`CurrentUser/My` s'appliquait et se rafraîchissait sans erreur
(`has_private_key=true`), mais `terraform destroy` sortait en **exit 0**
(`Destruction complete`) alors que le certificat **et** sa clé privée
persistaient sur 203 (`HasPrivateKey=True`). Le re-destroy était un no-op
(state déjà vidé) ; seul `Remove-Item -Force` manuel supprimait l'objet.

Reproduit à l'identique avec la config minimale `repro/F14` (run
`2612060106`) : apply exit 0, destroy exit 0, `Test-Path
Cert:\CurrentUser\My\9F0F...` = `True` sur 203. Une variante avec le
**même certificat re-chiffré par mot de passe** (`repro/F14B`,
`TF_VAR_pfx_password`, `CurrentUser/My`) échouait de la même façon :
le déclencheur n'est donc pas « PFX non protégé » mais
**CurrentUser + PFX (clé privée associée), protégé ou non**.
En revanche, le même corps de script avec `$deleteKey=$false` supprimait
l'objet réellement (`removed=true`, `Test-Path` = `False`) : `$store.Remove`
fonctionne, le bug était isolé à la branche suppression de clé.

## Cause et fix (tentative 2, vérifié en rerun)

Chaîne complète, vérifiée sur 203 sous `pwsh.exe` (le transport réel du
provider, session persistante ; `powershell.exe` 5.1 donne un message
différent, `Invalid provider type specified`, pour la même cause) :

1. La clé privée du PFX importé dans `CurrentUser` (flags
   `UserKeySet|PersistKeySet`, `certificateKeyFlags`) est **inouvrable**
   via `RSACertificateExtensions.GetRSAPrivateKey` : `CryptographicException`
   `Keyset does not exist` (testé protégé et non protégé, `HasPrivateKey`
   restant `True`).
2. `Remove-CertificatePrivateKey` (`internal/winclient/certificate.go`)
   lève donc avant toute suppression, step `delete_key`.
3. `Classify-Certificate` (l.243 pré-fix) classait `store_not_found` sur le
   seul motif texte `does not exist` — qui aspirait l'erreur de **conteneur
   de clé** (`Keyset does not exist`), sans rapport avec un store manquant.
4. `CertificateClientImpl.Delete` (l.857-858 pré-fix) mappait
   `not_found|store_not_found` vers `nil` (idempotence légitime quand
   l'objet est absent) → succès silencieux, state vidé, objet orphelin
   avec clé privée sur l'hôte.

Fix appliqué par `provider-coder` (vérifié en source, base `8f5b498` + fix
non commise, binaire `34445824` octets MD5 `FD1D8576993838D1F9AA482A36666491`) :

- `Classify-Certificate` (`certificate.go` l.250) retourne
  `key_delete_failed` sur `Keyset does not exist` /
  `Invalid provider type specified` / `key container`, **avant**
  `store_not_found`, pour que le motif `does not exist` ne puisse plus
  aspirer les erreurs de conteneur de clé vers un no-op silencieux.
- `Delete` ne mappe plus que `not_found|store_not_found` vers `nil` ;
  `key_delete_failed` reste une **erreur bruyante** (l'entrée de store
  existe toujours, donc `nil` mentirait).

## Étapes (préfixe paramétrable, aucun secret, aucun state versionné)

```powershell
$env:TF_CLI_CONFIG_FILE = '<LAB_DIR>\terraform.rc'
terraform -chdir='<LAB_DIR>\regress-F14' init -input=false -no-color
terraform -chdir='<LAB_DIR>\regress-F14' apply -auto-approve -input=false -no-color
# vérification 203 : le certificat E09C95EA... est présent, HasPrivateKey=True
terraform -chdir='<LAB_DIR>\regress-F14' plan -detailed-exitcode -input=false -no-color  # attendu : 0
terraform -chdir='<LAB_DIR>\regress-F14' destroy -auto-approve -input=false -no-color
# ATTENDU POST-FIX : exit 1 'Error deleting Windows certificate [key_delete_failed]
#   ... Keyset does not exist ... step=delete_key' ; le state est CONSERVÉ
#   (tfstate resources=1) et le certificat est TOUJOURS présent sur 203
#   (HasPrivateKey=True) — plus aucun orphelin silencieux.
# vérification 203 :
#   Test-Path 'Cert:\CurrentUser\My\E09C95EA15323CB809357087B36D611FE96E21BA'  # True attendu
# Nettoyage du résidu attendu (objet de test isolé par `friendly_name`,
# aucun impact hors périmètre) :
#   Remove-Item 'Cert:\CurrentUser\My\E09C95EA15323CB809357087B36D611FE96E21BA' -Force
# puis re-destroy : exit 0 'No objects need to be destroyed', tfstate resources=0.
```

- **Attendu (post-fix, comportement correct)** : destroy exit **1**
  `[key_delete_failed]` step `delete_key`, state conservé, `Test-Path` =
  `True` (`HasPrivateKey=True`) ; après `Remove-Item` manuel (`gone=True`),
  re-destroy exit 0, state vidé.
- **Pré-fix observé (bug)** : destroy exit 0 mais `Test-Path` = `True`
  (`HasPrivateKey=True`) ; le re-destroy était un no-op avec state déjà
  vidé → orphelin silencieux. Ne plus attendre exit 0 au premier destroy :
  ce serait le bug, pas le fix.

Preuve run `2612060106` tentative 2 : `04` + `regress-F14` rejoués sur
dossier propre, `destroy` exit 1 `[key_delete_failed]` step `delete_key`,
`tfstate resources=1`, `gone=True` après nettoyage manuel, re-destroy exit 0
`tfstate resources=0`, sweep final 203 `tfacc*=0`.

Fixture : `cert.pfx` auto-signé local (`CN=tfacc-regress-f14.example.com`,
RSA 2048, SHA-1 `E09C95EA15323CB809357087B36D611FE96E21BA`), **sans mot de
passe** (aucun secret à gérer) ; changer le préfixe via
`-var cert_prefix=tfacc-<run_id>`.
