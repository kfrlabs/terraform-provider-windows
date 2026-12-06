# Regression F15 — destroy après suppression hors bande de la seule clé privée

## Contexte

Finding F15 (run `2612060142`, scenario `11-drift-privkey-deleted`,
`provider_bug` / `high` / `open`) : un PFX (cert V) importé dans
`LocalMachine/My` s'appliquait et se rafraîchissait sans erreur
(`has_private_key=true`), mais après suppression hors bande de la
**seule** clé privée (entrée conservée), `terraform destroy` sortait en
**exit 1** :

```text
Error: Error deleting Windows certificate [key_delete_failed]
Exception calling "GetRSAPrivateKey" with "1" argument(s): "Keyset does not exist"
Context: ..., operation=delete, step=delete_key, store_location=LocalMachine, ...
```

La clé était prouvablement absente (`GetRSAPrivateKey` retourne `$null`,
`SignData` échoue « null-valued expression », fichier conteneur supprimé),
mais `HasPrivateKey` restait `True` (référence périmée) : le provider
tentait donc `Remove-CertificatePrivateKey`, qui levait au step `delete_key`
avant toute suppression. L'entrée et un state périmé restaient sur place ;
seul un `Remove-Item` manuel + re-destroy permettait de sortir de l'état
bloqué. Le garde-fou F14 (échec bruyant quand la clé existe mais est
inouvrable, `CurrentUser` + PFX) est correct et doit être préservé : ici, au
contraire, l'objectif « zéro matériel de clé » est déjà atteint et la
suppression de l'entrée devrait aboutir.

Note de fidélité : `$rsa.Key.Delete()` est un no-op silencieux sur les clés
CAPI (`RSACng` sur `Microsoft Enhanced Cryptographic Provider v1.0`,
vérifié sous PowerShell 5.1 et pwsh 7). L'injection équivalente réellement
efficace consiste à supprimer le fichier conteneur
`C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys\<UniqueName>` (hôte de test
autorisé, administrateur).

## Cause (source, base `457c078`)

- `internal/winclient/certificate.go`, `buildCertificateRemoveScript`
  (l.560) : la suppression de clé est conditionnée à
  `$cert[0].HasPrivateKey`, périmé à `True` après suppression hors bande.
- `Remove-CertificatePrivateKey` (l.297-312) : `GetRSAPrivateKey` **lève**
  `Keyset does not exist` dans la session persistante du provider (alors
  qu'un appel frais retourne `$null`), donc le `catch` émet `key_delete_failed`.
- `Delete` (l.870-874) : `key_delete_failed` reste toujours une erreur
  (design F14 fail-closed, correct quand la clé existe mais est inouvrable).
  Aucune distinction « clé prouvablement absente » vs « clé inaccessible ».

## Étapes (préfixe paramétrable, aucun secret, aucun state versionné)

Fixture : `cert.pfx` auto-signé local
(`CN=tfacc-regress-f15.example.com`, RSA 2048,
SHA-1 `54194626958B5CE0B5A1B028927CED56A018365A`), **sans mot de passe**
(aucun secret à gérer) ; changer le préfixe via `-var cert_prefix=tfacc-<run_id>`.

```powershell
$env:TF_CLI_CONFIG_FILE = '<LAB_DIR>\terraform.rc'
terraform -chdir='<LAB_DIR>\regress-F15' init -input=false -no-color
terraform -chdir='<LAB_DIR>\regress-F15' apply -auto-approve -input=false -no-color
# vérification 203 : certificat présent, HasPrivateKey=True
# drift hors bande (entrée conservée) :
#   1. retrouver le fichier conteneur via
#      ([Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey(
#        (Get-Item 'Cert:\LocalMachine\My\54194626958B5CE0B5A1B028927CED56A018365A'))).Key.UniqueName
#   2. Remove-Item C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys\<UniqueName> -Force
#   3. constater : entrée présente, HasPrivateKey=True (périmé),
#      GetRSAPrivateKey=$null, SignData en échec
terraform -chdir='<LAB_DIR>\regress-F15' plan -detailed-exitcode -input=false -no-color  # attendu : 0
terraform -chdir='<LAB_DIR>\regress-F15' destroy -auto-approve -input=false -no-color
# ATTENDU POST-FIX : exit 0, entrée supprimée
#   (Test-Path 'Cert:\LocalMachine\My\54194626958B5CE0B5A1B028927CED56A018365A' = False).
# OBSERVÉ PRÉ-FIX (bug) : exit 1 '[key_delete_failed] ... Keyset does not exist ...
#   step=delete_key', entrée TOUJOURS présente, state conservé.
# Nettoyage du résidu pré-fix éventuel (objet de test isolé par `friendly_name`,
# aucun impact hors périmètre) :
#   Remove-Item 'Cert:\LocalMachine\My\54194626958B5CE0B5A1B028927CED56A018365A' -Force
# puis re-destroy : exit 0, state vidé.
```

- **Attendu (post-fix, comportement correct)** : destroy exit **0**,
  entrée supprimée, state vidé.
- **Pré-fix observé (bug)** : destroy exit **1** `[key_delete_failed]`
  step `delete_key` ; l'entrée persiste (`still-there=True`) et le state est
  conservé — déblocage manuel requis (`Remove-Item` puis re-destroy exit 0).

Preuve run `2612060142` : scénario `11` (`exit 1` identique, `still-there=True`,
nettoyé manuellement `cleaned=True`) et repro minimale `repro/F15`
(`apply 0` → suppression du fichier conteneur `fa25cc5c…` → `plan 0` →
`destroy 1 [key_delete_failed] step=delete_key` → `still-there=True` →
`Remove-Item` → re-`destroy 0`, sweep 203 `tfacc*=0`, `LEAKHITS=0`).

## Rerun attempt 2 (même run, sans commit) : fix inefficace, cause prouvée

Le fix attempt-1 (re-vérification sur handle frais exigeant
`GetRSAPrivateKey` **et** `GetECDsaPrivateKey` `$null` **sans lever**,
`certificate.go` l.577-598) ne corrige pas : `11` et `regress-F15`
sortent toujours `exit 1 [key_delete_failed] step=delete_key`
(`regress-F14` tient son `exit 1` attendu). Mesures 203 sur handle
fraîchement ouvert (détail : `work/acc/certificate/2612060142/repro/F15/diag-attempt2.txt`) :
`HasPrivateKey=True` (périmé même à frais), `GetRSAPrivateKey` **lève**
(`0x80090016` `Keyset does not exist`) au lieu de retourner `$null`
(seul le getter ECDSA, hors-sujet pour un cert RSA, retourne `$null`
sans lever) → la condition `$keyAbsent` est inatteignable sur le chemin
`catch` d'un cert RSA. F14 reproduit (`CurrentUser/My`, PFX non
protégé) lève en 5.1 avec `0x80090014` `Invalid provider type
specified`, mais l'historique provider montre F14 sous `pwsh` en
`Keyset does not exist` : le HResult ne peut pas trancher F14/F15, pas
plus que `certutil` (`Missing stored keyset` des deux côtés) ou le nom
`Key Container` CAPI (sans fichier des deux côtés). La procédure du
scénario est inchangée ; la correction devra prouver la présence par
énumération des clés persistées (CNG + CAPI, match par modulus public,
fail-closed) — voir `findings.yaml` F15 (tentatives épuisées, cause structurale).

## Rerun attempt 3 (même run, sans commit) : sentinelle corrigée, cause structurale prouvée

Le fix attempt-3 (`Confirm-CertificateKeyAbsent` : énumération CNG via
`NCryptEnumKeys` + CAPI `PP_ENUMCONTAINERS` matchée par modulus public,
fail-closed ; sentinelle `NTE_NO_MORE_ITEMS` corrigée `0x8009002B` l.675
suite à `review-f15-attempt3.md`) ne corrige pas : `11` et `regress-F15`
sortent toujours `exit 1 [key_delete_failed] step=delete_key`,
désormais avec `inner_hresult=0x80090016` dans le Contexte (preuve que le
nouveau binaire `34462208B` MD5 `FEE55D8E` est actif) ; `regress-F14`
tient son `exit 1` attendu (garde-fou intact). Ce cycle sans piège de
rotation (conteneur live confirmé par `certutil` avant suppression,
échec `GetRSAPrivateKey` en session fraîche vérifié) : diag 203 en
miroir read-only du code = **248 conteneurs CAPI énumérés, 0 match
modulus** (hypothèse résidu MORTE) ; `MS_ENH`/`STRONG`/`RSA_AES` 62/62
`rsa_ok` ; `MS_BASE` liste les **mêmes** 62 noms mais 62/62
`CryptAcquireContext` en échec (conteneurs d'un autre provider) →
`$capiFailed=$true` l.781 → `Confirm` toujours `$false`.

Cause structurale : `PP_ENUMCONTAINERS` expose les conteneurs
cross-provider, l'acquire sous provider non-propriétaire échoue
toujours, le fail-closed global rend F15 impassable sur tout hôte
multi-provider. Piste restante (tentatives épuisées, F15 `open`) :
`skip`/`continue` par conteneur sur échec d'acquire sous provider
non-propriétaire, fail-closed conservé sur doute d'export d'un candidat
du bon algorithme — voir `findings.yaml` F15 (recommandation mise à jour).

## Statut finding

F15 reste `open` (tentatives épuisées, ATTEMPT=3) ; F14/F12/F13/F08
`fixed` (re-vérifiés cycle 7 : `13` + `regress-F14`, `09`, `10` pass ;
`08` inconclusif côté fixture, fix cycle 2 inchangé). Ce scénario
`regress-F15` reste donc l'attente post-fix : destroy exit **0**,
entrée supprimée.
