# regress-F10 — la DS `windows_smb_share` doit lire les partages speciaux (`C$`)

## Contexte

F10 (run `2612072326`, cycle 4, scenario `27-ds-special-and-notfound`) :
`step1` lit le partage administratif `C$` en lecture seule via la data
source. La doc de la DS annonce que le flag `special` marque les partages
administratifs (`ADMIN$`, `C$`, `IPC$`), et le contrat winclient
(`internal/winclient/smb_share_types.go:175-177`) precise que le `Read`
d'un partage special reussit (seul l'import est refuse).

Comportement observe (logs
`work/acc/smb_share/2612072326/logs/27-ds-special-and-notfound/`) :

- `27-step1-apply-step1.log` : apply **exit 1**
  `Error: SMB share Read data source failed: invalid name ...
  share name "C$" is a reserved administrative drive share name
  (<letter>$)` — rejet Go-side avant tout appel hote.

Reproduit au minimal dans
`work/acc/smb_share/2612072326/repro/F10/` (`provider.tf` + `main.tf`
ci-dessus, dossier `repro-F10` sur 201), rejoue live sur 201 contre 203 :

- `validate` exit 0 ; `apply` **exit 1** `invalid name ... reserved
  administrative drive share name` (log `repro/F10/run.log`) ;
  `destroy` exit 0 (no-op) ; `C$` intact sur 203 (`Special=True`,
  balayage `SWEEP-CLEAN`).

## Cause racine

`internal/winclient/smb_share.go:480` : `SmbShareClientImpl.Read`
appelle le `ValidateSmbShareName` partage (`smb_share_types.go:192-222`),
dont les regles de noms reserves (`IPC$`/`ADMIN$`, `<lettre>$`) existent
pour proteger create/update/delete/import. Le chemin DS
(`datasource_windows_smb_share.go:193`, dont le schema ne valide que
`LengthAtLeast(1)`) herite donc du rejet sans jamais interroger l'hote.

Le refus cote resource est correct et hors sujet : validateur plan
`smbShareNameValidator` + refus d'import des partages speciaux
(`ImportState`) doivent rester inchanges.

## Correction attendue (provider-coder)

1. `winclient` : `Read` n'applique plus le rejet des noms reserves —
   controle lecture seule (longueur 1-80 + caracteres interdits) ;
   `Create`/`Update`/`Delete` gardent `ValidateSmbShareName` complet.
2. Tests unitaires winclient : `Read` de `C$`/`ADMIN$`/`IPC$` atteint
   `runSmbSharePowerShell` au lieu de renvoyer `invalid_name`.
3. Ne pas toucher au validateur resource ni au refus d'import.

## Etapes

Dans ce dossier (etat isole, lecture seule, aucun secret, aucun state
versionne ; le nom `C$` est fixe par nature — pas de `name_prefix`) :

1. `terraform init -input=false -no-color`,
   `terraform validate -no-color` → **attendu : exit 0**.
2. `terraform apply -auto-approve -input=false -no-color` →
   **attendu : exit 0**, output `special_flag = true` (le partage
   `C$` existe et est special). Pre-fix : exit 1 `invalid name`.
   Verification hote : `Get-SmbShare -Name 'C$'` existe, `Special`
   a `True`, aucun objet `tfacc-*` cree.
3. `terraform destroy -auto-approve -input=false -no-color` →
   **attendu : exit 0** (no-op, data source seule).
