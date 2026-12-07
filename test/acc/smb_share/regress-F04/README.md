# regress-F04 — `Everyone` mappé sur `S-1-1-1` au lieu de `S-1-1-0`

## Contexte

F04 (run `2612072048`, cycle 2, scénarios `13-inputs-principals-sid` et
`15-negative-paths-principals/step4`) : le provider mappe `Everyone` sur
le SID `S-1-1-1`, qui **n'existe pas** sur l'hôte. Prouvé sur 203 :

```text
S-1-1-0 -> Everyone
S-1-1-1 -> IdentityNotMapped (erreur)
```

Conséquences observées en campagne :

- `read_access = ["S-1-1-1"]` → `apply` exit 1 :
  `No mapping between account names and security IDs was done`
  (scénario 13, reclassé `scenario_error` car sa prémisse est invalide —
  mais le mapping faux est un vrai bug provider).
- `full_access = ["Everyone"]` + `read_access = ["S-1-1-1"]` → rejeté au
  plan comme doublon (`principal "S-1-1-1" appears in both full_access
  and read_access`), alors que ce sont deux identités différentes
  (`Everyone` résoluble, `S-1-1-1` inexistante). Reproduit au minimal dans
  `work/acc/smb_share/2612072048/repro/F04/` (`F04-PLAN2-EXIT=1`, log
  `logs/repro-F04-plan2.log`) — sans toucher l'hôte.
- Miroir : `Everyone` + `S-1-1-0` (vrai doublon) n'est **pas** détecté
  au plan pré-fix.

## Cause racine

`internal/winclient/smb_share_types.go:263-264` :

```go
var smbShareWellKnownSIDs = map[string]string{
    "everyone": "S-1-1-1",   // FAUX — le vrai SID est S-1-1-0
    ...
}
```

Le faux mapping contamine `canonicalSmbSharePrincipalKey` (doublons
cross-set), `SmbShareBroadPrincipal` (`case "SID:S-1-1-1"`), et les tests
unitaires qui l'encodent (`smb_share_client_impl_test.go:87,224,258,561,572`,
`resource_windows_smb_share_test.go:192,367,673,817`,
`datasource_windows_smb_share_test.go:112` — tous `S-1-1-1` pour Everyone).

## Correction attendue (provider-coder)

1. `smb_share_types.go:264` : `"everyone": "S-1-1-0"`.
2. `SmbShareBroadPrincipal` : `case "SID:S-1-1-0", "SID:S-1-5-11"`.
3. Mettre à jour **tous** les tests unitaires ci-dessus (`S-1-1-1` →
   `S-1-1-0` pour Everyone ; ajouter un cas `S-1-1-1` = SID inconnu,
   traité comme distinct, échec hôte `principal_not_found` à l'apply).
4. Vérifier qu'aucune autre ressource n'encode `S-1-1-1` pour Everyone.
5. Régénérer `docs/` si un message change (`make docs`).

## Étapes

Dans ce dossier (état isolé, préfixe paramétrable via `name_prefix`,
aucun secret, aucun state versionné) :

1. `step1` : `Copy-Item step1\main.tf .`,
   `terraform init -input=false -no-color`
   `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 0** (`S-1-5-32-544` + `S-1-1-0` résolus par l'hôte).
   `terraform plan -detailed-exitcode` → **exit 0** (pas de diff).
   `terraform destroy` → **exit 0**.
2. `step2` (config invalide, ne crée rien) : `Copy-Item step2\main.tf .`,
   `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 1 + `at most one access set`** (vrai doublon détecté au plan).
   Pré-fix : le plan passe (exit 0 ou `apply` en erreur hôte `duplicate
   trustee`, jamais `at most one access set`) → le test échoue, ce qui
   est le comportement voulu d'un test de régression.
   `terraform destroy` avec config vide (cf. 15/16 : un destroy sur
   file_set invalide ne peut pas valider) → **exit 0**, aucun résidu
   (nettoyage par préfixe `<prefix>-sid*`).

## ATTEMPT 2 (run `2612072048`, binaire avec fix F01–F04) — fix partiel

Rejoué live sur 201 contre 203 (logs `work/acc/smb_share/2612072048/logs/rf04-*`) :

- Mapping `everyone → S-1-1-0` **OK** : `step2`
  (`Everyone` + `S-1-1-0`) rejeté au plan avec
  `principal S-1-1-0 appears in both full_access and read_access`
  (`rf04-06`, MATCH) ; `15/step6`
  (`Administrators` + `S-1-5-32-544`) toujours détecté (MATCH).
- MAIS `step1` (`S-1-5-32-544` + `S-1-1-0`) : plan propre puis `apply`
  **exit 1** `Error during windows_smb_share Create — No mapping between
  account names and security IDs was done` (`rf04-03`). Sonde 203 :
  `Grant-SmbShareAccess -AccountName` rejette les SID bruts (`S-1-1-0`
  **et** `S-1-5-32-544`) alors que la traduction SID→nom réussit
  (`Everyone`, `BUILTIN\Administrators`).
- Cause : `Sync-SmbShareAccess` (`internal/winclient/smb_share.go:180-227`)
  conserve l'orthographe brute dans `$want.name` et la passe telle quelle
  à `Grant` (ligne 225) et `Block` (ligne 223). Les `Revoke` (lignes
  220, 232) utilisent déjà les noms observés côté hôte — non affectés.

Piste pour provider-coder (cf. `findings.yaml` F04) : après
`Resolve-SmbShareSID`, traduire chaque SID désiré en nom NTAccount
(`SecurityIdentifier.Translate([NTAccount])`) et utiliser le nom traduit
pour `Grant`/`Block` ; garder l'orthographe brute en fallback quand la
traduction échoue (SID orphelin) pour que les trustees vraiment inconnus
(`S-1-1-1`, `TFACC_NO_SUCH_USER`) remontent toujours
`principal_not_found` à l'apply (préserve `15/step5` et l'ex-13).

Conséquence scénarios : `13-inputs-principals-sid` (`S-1-1-1` comme
Everyone) a une prémisse invalide → `scenario_error`, à réécrire avec
`S-1-1-0` (apply 0 + plan vide) ; `15/step4` doit utiliser
`Everyone` + `S-1-1-0` pour exercer la règle de doublon.
Critères d'acceptation de ce scénario inchangés : `step1` apply 0 + plan
vide post-fix, `step2` exit 1 + `at most one access set` (déjà OK).

## ATTEMPT 3 (run `2612072048`, binaire avec fix F04 tentative 2) — FIXE

Rejoué live sur 201 contre 203, binaire `71e7701d6fc4c3716bc14f7b9f10d88e`
(34510848 o, identique local `dist/acc`) :

- `step1` (`S-1-5-32-544` + `S-1-1-0`) : apply **exit 0**, plan
  **exit 0** `No changes`, destroy **exit 0** ; hôte `Everyone:Read` +
  `BUILTIN\Administrators:Full` (résolution NTAccount avant `Grant`
  OK : `Resolve-SmbShareDisplayName`, `internal/winclient/smb_share.go:126-139`
  utilisée lignes 200-215 ; `Revoke` inchangés, noms hôtes observés).
- `step2` (`Everyone` + `S-1-1-0`) : apply **exit 1** +
  `at most one access set` MATCH (détection doublon OK).
- Destroy config vide (cf. 15/16) **exit 0**, aucun résidu
  (logs `regress-F04/a3-rf04-*`).
- Contre-preuve 13 : `S-1-1-1` → `TRANSLATE-FAIL` sur 203
  (`S-1-1-0→Everyone`, `S-1-5-32-544→BUILTIN\Administrators` OK) ;
  le fallback brut préservé remonte correctement `principal_not_found`
  à l'apply (même famille que `15/step5`).

Aucune action provider restante ; ce scénario reste la porte
d'acceptation (`step1` apply 0 + plan vide, `step2` exit 1 + doublon).
