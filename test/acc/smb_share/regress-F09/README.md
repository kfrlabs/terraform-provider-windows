# regress-F09 — échec de `Create` après `New-SmbShare` : état partiel non persisté, partage orphelin

## Contexte

F09 (run `2612072242`, cycle 3, scénario `25-adv-tainted-recovery`) :
`step1` utilise un trustee volontairement irresoluble
(`TFACC_NO_SUCH_USER_2612072242`). `New-SmbShare` réussit côté hôte,
puis `Sync-SmbShareAccess` lève `IdentityNotMapped` →
`principal_not_found`, et l'apply échoue (exit 1, `Error: SMB share
Create failed: unknown trustee ... cannot resolve identity`).

Comportement observé (logs `work/acc/smb_share/2612072242/logs/25/`) :

- `25-03-apply-step1.log` : apply **exit 1** `unknown trustee` (attendu).
- `25-06-plan-step2.log` : le plan `step2` ne rafraîchit que
  `windows_directory.fixture` — **aucune instance `windows_smb_share`
  en état** (pas de ressource tainted persistée).
- `25-05-apply-step2.log` : le re-apply corrigé (`Everyone`) échoue
  **exit 1** `Error: SMB share Create failed: already exists. ...
  Import it with: terraform import ...` — aucune convergence sans
  import manuel, alors que le scénario attendait exit 0.
- Vérification hôte : le partage existe (`Everyone:Read` présent par
  sync partiel/défaut, pas par convergence `step2`) puis est supprimé
  par `cleanup_ps` (orphelin, hors état).

Reproduit au minimal dans `work/acc/smb_share/2612072242/repro/F09/`
(`step1`/`step2`), rejoué live sur 201 contre 203 :

- `step1` apply exit 1 `unknown trustee` ; `terraform show -json` ne
  liste que `windows_directory.fixture` (aucune instance
  `windows_smb_share`) ; `Get-SmbShare tfacc-2612072242-rf09` confirme
  l'orphelin sur 203.
- `step2` (trustee corrigé) apply **exit 1** `already exists`
  (log `repro/F09/step2-apply.log`).
- Nettoyage : `destroy` exit 0 + `Remove-SmbShare`/`Remove-Item` sur
  203, balayage `SWEEP-CLEAN`/`DIR-CLEAN`, dossier `repro-F09` supprimé
  sur 201.

## Cause racine

`internal/winclient/smb_share.go:455-457` :

```go
resp, runErr := s.runSmbShareEnvelope(ctx, "create", input.Name, script)
if runErr != nil {
    return nil, runErr   // l'état observé est jeté dans tous les cas d'erreur
}
```

Le corps PS `psSmbShareCreateBody` (`smb_share.go:258-286`) n'émet en
`catch` qu'un `Emit-Err kind message @{name}` — jamais un relevé du
partage à moitié créé. Donc quand le grant échoue après un
`New-SmbShare` réussi, `Create` renvoie `(nil, err)`.

Côté provider, la branche ADR-0012
(`internal/provider/resource_windows_smb_share.go:872-881`, `if st != nil`
→ `applySmbShareInfo` + `resp.State.Set`) est alors **morte** : avec
`st == nil`, rien n'est persisté, la ressource n'est pas marquée
tainted, et le re-apply retente un `Create` nu qui se heurte au
pré-vol `already_exists`. Même trou sur `Update`
(`winclient/smb_share.go:498-500` renvoie `nil, runErr` ;
provider `resource_windows_smb_share.go:961-971`).

Ce n'est pas une erreur de scénario : la procédure `step2`
(re-apply corrigé, sans import) est exactement le flux de reprise
documenté par ADR-0012 (`tainted → replace → converge`). L'import
suggéré par le message `already exists` est le contournement manuel,
pas la récupération attendue.

## Correction attendue (provider-coder)

1. `winclient/smb_share.go` `Create` : sur erreur autre que
   `already_exists`/validation (échec post-création : grant/sync),
   tenter un `Read` de suivi et renvoyer `(st, err)` quand le partage
   existe — `nil, err` sinon. Le pré-vol `already_exists` garde son
   flux import (aucun état à persister).
2. Même traitement sur `Update` (`Set`/`Sync` partiels) : `Read` de
   suivi, `(st, err)` si le partage existe.
3. Ne pas toucher au provider : la branche `st != nil` existe déjà
   (`Create` lignes 872-881, `Update` lignes 961-971).
4. Ajouter des tests unitaires winclient (`smb_share_client_impl_test.go`,
   patron `runSmbSharePowerShell` stubbé) : `Create` avec enveloppe
   d'erreur `principal_not_found` + `Read` de suivi trouvant le
   partage → `(st, err)` ; pré-vol `already_exists` → `(nil, err)`.
5. `make docs` seulement si un message change.

## Étapes

Dans ce dossier (état isolé, préfixe paramétrable via `name_prefix`,
aucun secret, aucun state versionné) :

1. `step1` : `Copy-Item step1\main.tf .`,
   `terraform init -input=false -no-color`,
   `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 1 + `unknown trustee`/`principal_not_found`** (le trustee est
   réellement irresoluble — l'erreur elle-même est correcte).
   `terraform show -json` doit lister `windows_smb_share.test`
   (ressource tainted persistée). Pré-fix : absente → le test échoue,
   ce qui est le comportement voulu d'un test de régression.
2. `step2` : `Copy-Item step2\main.tf .`,
   `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 0** (remplacement du tainted : destroy du partage à moitié
   créé + recréation convergée). Pré-fix : exit 1 `already exists`.
   `terraform plan -detailed-exitcode` → **exit 0** (pas de diff).
   Vérification hôte : `Everyone:Read` présent, aucune trace de
   `TFACC_NO_SUCH_USER_F09`.
   `terraform destroy` → **exit 0**, aucun résidu (balayage par
   préfixe `<prefix>-taint`).
