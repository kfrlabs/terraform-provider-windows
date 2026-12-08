# regress-F12 — `Sync-SmbShareAccess` ne révoque jamais les entrées Deny : `Revoke-SmbShareAccess` les ignore silencieusement

## Contexte

F12 (run `2612080020`, cycle 5, scénario `34-lifecycle-access-rotation`) :
rotation d'accès en 5 temps se terminant par une fenêtre unmanaged
(step4, les 4 sets omis) puis un re-grant managé step5
(`full=[S-1-5-32-544]`, `read=[S-1-1-0]`, `encrypt_data=true`).
L'apply step5 échoue exit 1 :

```
Error: Provider produced inconsistent result after apply
... .no_access: was null, but now
cty.SetVal([]cty.Value{cty.StringVal("BUILTIN\\Guests")}).
```

Le plan step5 ne montrait aucune entrée `no_access` (plan `null`),
puis l'état post-apply contenait le deny Guests préexistant (step3).
Le plan suivant voulait le révoquer (`no_access=[Guests] -> null`).
Vérification hôte : l'entrée Guests Deny restait en place après le
re-grant managé, alors que la doc promet la révocation du stale dès
qu'un set est configuré.

## Reproduction minimale (`work/acc/smb_share/2612080020/repro/F12/`)

`provider.tf` (bloc provider du lab) + 4 file sets, rejoués sur 201
contre 203 via `run_step.ps1` (`-Id repro-F12 -FileSet stepX`), logs
dans `repro/F12/logs/` :

- `stepA` : `read=[Everyone]` + `no=[BUILTIN\Guests]` → apply exit 0.
- `stepB` : sets omis (unmanaged) → apply exit 0.
- `stepC` : `full=[S-1-5-32-544]` + `read=[S-1-1-0]`
  (`no_access` omis) → apply **exit 1** `inconsistent result after
  apply ... no_access: was null, but now [BUILTIN\Guests]`
  (log `rC-apply.log`), `Get-SmbShareAccess` sur 203 confirmant le
  Deny Guests résiduel aux côtés de `Administrators:Full` et
  `Everyone:Read`.
- `stepD` (variante) : même re-grant avec `no_access = []`
  **explicite** → apply **exit 1** identique (log `rD-apply.log` :
  `no_access: length changed from 0 to 1`). La fenêtre unmanaged est
  donc incidente : **aucune** transition Deny→absent ne converge,
  managée→managée incluse.
- Sondes 203 sur le partage de repro : `Revoke-SmbShareAccess
  -AccountName BUILTIN\Guests` laisse le Deny en place (sans erreur) ;
  `Unblock-SmbShareAccess` le supprime. Cause prouvée côté hôte.
- Nettoyage : `destroy` stepC exit 0 (log `rX-destroy.log`), partage et
  répertoire absents de 203, dossier `repro-F12` supprimable sur 201.

## Cause racine

`internal/winclient/smb_share.go`, fonction PowerShell
`Sync-SmbShareAccess` (lignes ~204-258) : la phase 1 (revoke avant
grant lors d'un changement de niveau) et la phase 2 (revoke-stale)
n'appellent que `Revoke-SmbShareAccess`, qui **ne retire jamais les
ACE Deny** (créées par `Block-SmbShareAccess`) — constaté sans erreur
ni effet sur 203. Les révocations via sets vides explicites ne
fonctionnaient que pour les entrées Allow ; tout Deny devenu stale
survit au sync, `Get-SmbShareData` le remonte dans `no_access`, et
`reconcileSmbShareSet` (mode authoritative) le matérialise dans
l'état, d'où l'`inconsistent result after apply` contre un plan
`null` (ou `[]`).

## Correction attendue (provider-coder)

Dans `Sync-SmbShareAccess`, révoquer selon le niveau **observé** :
`Unblock-SmbShareAccess` pour une entrée observée Deny/No,
`Revoke-SmbShareAccess` pour les Allow (Full/Change/Read) — aux deux
endroits : revoke de changement de niveau (phase 1) et revoke-stale
(phase 2). Garder `Revoke` pour les Allow (comportement Allow
inchangé, cf. steps 2-3 du scénario 34 qui passent). Ajouter des tests
unitaires stubbés du sync couvrant Deny-stale (phase 2) et
Deny→Allow (phase 1). Ne rien changer côté `reconcileSmbShareSet` /
plan : une fois le sync corrigé, l'état observé égale le plan.

## Attendu post-fix

- `regress-F12` : step1 apply 0, step2 apply 0, step3 apply 0, plan
  vide, destroy 0, `Get-SmbShareAccess` sans Guests, zéro résidu
  `tfacc-*` sur 203.
- Scénario 34 complet vert (rotation 5 temps + plan vide + destroy).

## Étapes

```powershell
$env:TF_CLI_CONFIG_FILE = 'C:\lab\terraform-windows-test\acc\smb_share\<run_id>\terraform.rc'
terraform -chdir='<LAB_DIR>\regress-F12-step1' init -input=false -no-color
terraform -chdir='<LAB_DIR>\regress-F12-step1' apply -input=false -no-color -auto-approve   # step1
# recopier step2/main.tf puis step3/main.tf, apply à chaque fois
terraform -chdir='<LAB_DIR>\regress-F12-step3' plan -input=false -no-color -detailed-exitcode  # attendu 0
terraform -chdir='<LAB_DIR>\regress-F12-step3' destroy -input=false -no-color -auto-approve
```

Préfixe paramétrable : `-var name_prefix=tfacc-<run_id>` (défaut
`tfacc-f12`). Aucun secret (aucun attribut sensible sur la resource).
