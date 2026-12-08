# regress-F11 — une erreur hote (fonctionnalite manquante) ne doit pas etre rapportee comme suppression hors bande

## Contexte

F11 (run `2612072326`, cycle 4, scenario `28-idempotence-refresh-repeat`) :
le scenario demande `caching_mode = "BranchCache"` sur 203, ou la
fonctionnalite BranchCache n'est PAS installee (`Get-WindowsFeature
Installed=False`, `PeerDistSvc` absent — repro manuelle hote a l'appui).
L'hote rejette `New-SmbShare` avec `The specified service does not exist
as an installed service.` Le scenario lui-meme est `scenario_error`
(l'hote ne peut honnetement pas satisfaire la valeur), mais le provider
rapporte :

- `28-step1-apply.log` : apply **exit 1**
  `Error: SMB share Create failed: not found ... The specified service
  does not exist as an installed service. — the share was removed
  out-of-band; apply will recreate it` — direction de reprise trompeuse
  (le partage n'a jamais existe, la cause est une fonctionnalite
  manquante).

Reproduit au minimal dans
`work/acc/smb_share/2612072326/repro/F11/` (fixture `windows_directory`
+ un partage `BranchCache`, dossier `repro-F11` sur 201), rejoue live
sur 201 contre 203 :

- `validate` exit 0 ; `apply` **exit 1** `Create failed: not found ...
  removed out-of-band` (log `repro/F11/run.log`) ; `destroy` exit 0
  (fixture supprimee) ; aucun residu sur 203 (`SHARE-CLEAN`,
  `DIR-CLEAN`, `SWEEP-CLEAN`).

## Cause racine (affinee rerun 2)

`internal/winclient/smb_share.go:88` (`Classify-SmbShare`) : le filet
`$msg -match 'cannot find|was not found|no such share|does not exist'`
(ligne 105) capture `The specified service does not exist as an installed
service.` Le kind devient `not_found`, et `addSmbShareDiag`
(`internal/provider/resource_windows_smb_share.go:483-487`) ajoute le
suffixe `— the share was removed out-of-band; apply will recreate it`.

Le garde message ajoute ligne 104 (`does not exist as an installed
service` -> `unknown`) ne suffit PAS, prouve live au rerun 2 : present
dans le binaire mais jamais atteint, car `New-SmbShare -CachingMode
BranchCache` leve un `CimException` de `CategoryInfo.Category =
ObjectNotFound` et le classifieur retourne `not_found` des la ligne 88
(`$cat -match 'ObjectNotFound'`), avant tout garde message (idem FQID
ligne 94). Le fix doit remonter le garde AVANT les retours
categorie/FQID (test sur champs combines en tete de `Classify-SmbShare`).
Log : `work/acc/smb_share/2612072326/logs/regress-F11/r2-F11-apply.log`
(apply exit 1 AVEC `removed out-of-band`, malgre le garde).

## Correction attendue (provider-coder)

1. `winclient` : remonter le garde d'installation de service AVANT les
   retours categorie/FQID de `Classify-SmbShare` (test sur champs
   combines en tete : si le message contient `does not exist as an
   installed service` -> `unknown` avant les checks `$cat`/`$fid`, ou
   exclure les erreurs de service du match `ObjectNotFound`). Un garde
   message seul apres les retours categorie a echoue live (rerun 2).
   Le suffixe out-of-band reste pour les vrais `not_found`.
2. Tests unitaires du classifieur sur le message BranchCache.
3. Aucun changement de scenario : 28 reste `scenario_error`
   (precondition hote), seul le message est corrige.

## Etapes

Dans ce dossier (etat isole, prefixe parametrable via `name_prefix`,
aucun secret, aucun state versionne) :

1. Precondition : hote SANS BranchCache (`Get-WindowsFeature
   BranchCache` → `Installed=False`).
2. `terraform init -input=false -no-color`,
   `terraform validate -no-color` → **attendu : exit 0**.
3. `terraform apply -auto-approve -input=false -no-color` →
   **attendu : exit 1 SANS `removed out-of-band`** (erreur hote honnete,
   ex. `unknown` ou `Server service`). Pre-fix : exit 1 AVEC
   `Create failed: not found ... removed out-of-band`.
   Le partage n'est jamais cree (`Get-SmbShare <prefix>-bc` absent).
4. `terraform destroy -auto-approve -input=false -no-color` →
   **attendu : exit 0**, aucun residu (balayage par prefixe
   `<prefix>-bc`).
