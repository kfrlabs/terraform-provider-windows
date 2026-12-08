# regress-F13 — SID orpheline bien formée classée `unknown` au lieu de `principal_not_found`

## Contexte

F13 (run `2612080106`, cycle 6, scénario `51-negative-apply-phase-principals`
step3) : un update ajoutant une SID orpheline bien formée
(`S-1-5-21-1111111111-2222222222-3333333333-9999`) échoue exit 1 avec :

```
Error: Error during windows_smb_share Update
...
No mapping between account names and security IDs was done.
```

Le résumé générique `Error during ...` (kind `unknown`) est servi au lieu
du `SMB share Update failed: unknown trustee` promis (kind
`principal_not_found`). Le contraste est net avec step4 (UPN fantôme
`ghost@tfacc-2612080106.invalid`) qui remonte correctement
`unknown trustee` via `cannot resolve identity`.

## Reproduction minimale (`work/acc/smb_share/2612080106/repro/F13/`)

`provider.tf` (bloc provider du lab) + 2 file sets, rejoués sur 201
contre 203 via `run_op.ps1` (`REPRO_OP=init|apply|destroy`), logs
`r-apply-step2.log` / `r-destroy.log` :

- `step1` (base : `full=[BUILTIN\Administrators]`, `read=[Everyone]`) :
  apply **exit 0**.
- `step2` (même base + `S-1-5-21-...-9999` en `read`) : plan propre
  (format S-1- valide), apply **exit 1**
  `Error during windows_smb_share Update — No mapping between account
  names and security IDs was done` (log `r-apply-step2.log`), **sans**
  `unknown trustee`. `Get-SmbShareAccess` sur 203 après l'échec :
  `Everyone:Read` + `BUILTIN\Administrators:Full` uniquement — aucun
  état partiel, aucun orphelin.
- Nettoyage : `destroy` **exit 0** (log `r-destroy.log`), partage et
  répertoire absents de 203, dossier `repro-F13` supprimé sur 201.

## Cause racine

`internal/winclient/smb_share.go`, fonction PowerShell `Classify-SmbShare` :

- `Resolve-SmbShareSID` (`:119-133`) accepte la SID orpheline **sans
  throw** (regex `^[Ss]-1-` + constructeur `SecurityIdentifier` : format
  valide, pas de résolution d'annuaire).
- `Resolve-SmbShareDisplayName` (`:142-148`) échoue à traduire la SID en
  nom NTAccount et retombe sur l'orthographe brute (fallback F04
  documenté).
- `Grant-SmbShareAccess -AccountName <SID brute>` lève une erreur CIM
  `No mapping between account names and security IDs was done` — ni
  `IdentityNotMappedException` (test de type `:69` manqué, c'est une
  `CimException`), ni couverte par le motif `:109`
  (`cannot resolve|IdentityNotMapped|not a valid (trustee|SID)`).
- `Classify-SmbShare` tombe à `unknown` (`:111`), propagé tel quel par
  `mapSmbShareKind` (`smb_share.go:403-412`) puis la branche `default`
  côté provider (`resource_windows_smb_share.go:514-518` :
  `Error during windows_smb_share Update`).

Le commentaire F04 (`:138-141` : les SID orphelines « still reach the
cmdlet verbatim and surface principal_not_found at apply time ») n'est
donc pas tenu en live pour ce chemin.

## Correction attendue (provider-coder)

Ajouter `No mapping between` au motif `:109`, par exemple :

```powershell
if ($msg -match 'cannot resolve|IdentityNotMapped|not a valid (trustee|SID)|No mapping between') { return 'principal_not_found' }
```

Vérifier qu'aucun autre message hôte légitime ne contient ce fragment
(recherche de régression sur les autres classifieurs). Ajouter un test
unitaire du classifieur couvrant ce message exact. Ne rien changer côté
`Resolve-SmbShareSID` / fallback (le comportement brut reste voulu) ni
côté provider (la branche `principal_not_found` existe déjà).

## Attendu post-fix

- `regress-F13` : step1 apply 0, step2 apply **exit 1** +
  `unknown trustee` (MATCH, au lieu du générique actuel), destroy 0,
  `Get-SmbShareAccess` inchangé (`Administrators:Full`,
  `Everyone:Read`), zéro résidu `tfacc-*` sur 203.
- Scénario 51 complet vert (steps 2/3/4 MATCH + destroy 0).

## Étapes

```powershell
$env:TF_CLI_CONFIG_FILE = 'C:\lab\terraform-windows-test\acc\smb_share\<run_id>\terraform.rc'
terraform -chdir='<LAB_DIR>\regress-F13-step1' init -input=false -no-color
terraform -chdir='<LAB_DIR>\regress-F13-step1' apply -input=false -no-color -auto-approve   # step1
# recopier step2\main.tf, apply -> attendu exit 1 + "unknown trustee"
terraform -chdir='<LAB_DIR>\regress-F13-step1' destroy -input=false -no-color -auto-approve
```

Préfixe paramétrable : `-var name_prefix=tfacc-<run_id>` (défaut
`tfacc-f13`). Aucun secret (aucun attribut sensible sur la resource).
