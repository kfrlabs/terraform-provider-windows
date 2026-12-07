# Regression F02 — `log_file_name` avec slashes : rejeté au plan, hôte intact

## Contexte

Finding F02 (run `2612070457`, scénario `04-adv-slash-normalization`) :
`log_file_name = "C:/Logs/tfacc-2612070457-slash-norm.log"` passe
`terraform validate` (exit 0) mais l'hôte refuse le chemin au `Set`
(`The parameter is incorrect`, `Context: profile=Private, step=set`).
Preuve host en direct sur 203 pendant le triage (baseline `8192` +
chemin par défaut, restaurée ensuite) :

- `Set-NetFirewallProfile -Name 'Private' -LogFileName
  'C:/Logs/tfacc-2612070457-slash-repro.log'` → `SLASH-FAIL: The
  parameter is incorrect.`
- `Set-NetFirewallProfile -Name 'Private' -LogFileName
  'C:\Logs\tfacc-2612070457-backslash-repro.log'` → `BACKSLASH-OK`
  (chemin stocké tel quel).

L'apply partiel a posé `LogMaxSizeKilobytes=9104` sur l'hôte sans
commiter d'état → `destroy` no-op (état vide, sémantique Terraform
standard, pas un bug provider) → résidu propagé comme snapshot
`restore_on_destroy` en 05–08 puis remis à `8192` au cleanup final
(baseline conforme vérifiée, `tfacc-2612070457-*` = 0).

Le cycle 2 avait EXCLU les slashes (comportement hôte incertain) ; le
cycle 3 tranche : refus hôte déterministe.

## Cause (CORRIGÉ cycle 3, ATTEMPT=2 — vérifié live en rerun)

- `firewallProfileLogPathValidator.ValidateString`
  (`internal/provider/resource_windows_firewall_profile.go`, slash gate
  lignes 401-408 du fichier corrigé) rejette désormais tout `/` au plan
  (drive-letter, UNC et `%systemroot%` alike) avec le diagnostic
  `Invalid log file path` ; la branche drive-letter n'accepte plus que
  `val[2] == '\\'` (ligne 416).
- Ni normalisation ni transmission au host : le chemin slashé n'atteint
  plus `Set-NetFirewallProfile`. Le correctif suit la piste d'origine
  (rejet au plan, pas réécriture du plan — cf. F01 : Terraform core
  rejette `plan != config` pour une valeur connue, donc aucune
  normalisation via `ModifyPlan` resource-level ni planmodifier
  d'attribut).
- Test unitaire `TestFirewallProfileLogPathValidator` mis à jour :
  `D:/Logs/pfirewall.log` déplacé de `valid` vers `invalid`, 6 cas
  `invalid` ajoutés (`C:/...`, `C://...`, `C:\.../...`,
  `%systemroot%/...`, `%SYSTEMROOT%/...`, `\\server/share/...`).
- Historique du bug (avant fix) : le validateur acceptait `val[2] == '/'`
  après `C:` comme chemin absolu Windows valide, et le préfixe
  `%SYSTEMROOT%` était accepté sans regarder la suite
  (`%systemroot%/...` passait aussi). Le provider transmettait le chemin
  tel quel à `Set-NetFirewallProfile`, qui exige des backslashes
  (`The parameter is incorrect`, `Context: profile=Private, step=set`).

## Étapes (après correctif — observé live en rerun, run `2612070457`)

1. `terraform init -input=false -no-color` → exit 0.
2. `terraform validate -no-color` :
   - valeur littérale slashée (`04-adv-slash-normalization`, chemin en
     dur) → exit 1, diagnostic `Invalid log file path` ;
   - valeur interpolée via variable (cette régression,
     `C:/Logs/${var.name_prefix}-slash-reject.log`, unknown au
     validate) → exit 0 (le validateur saute les valeurs unknown).
3. `terraform plan -detailed-exitcode -input=false -no-color` → exit 1,
   `Planning failed` avec le même diagnostic `Invalid log file path`
   sur `windows_firewall_profile.probe` (aucune écriture distante
   possible).
4. Vérification 203 : `LogFileName` (défaut) et `LogMaxSizeKilobytes`
   (`8192`) inchangés, `0` règle `tfacc-*` (aucune écriture distante,
   état vide, aucun `*.tfstate*`).
5. `terraform destroy -auto-approve -input=false -no-color` :
   - forme variable (cette régression) → exit 0, no-op (état vide) ;
   - forme littérale (`04`) → exit 1 avec le même diagnostic (config
     invalide, rien à détruire).
   Dans les deux cas l'hôte reste intact (vérifié sur 203).

## Garde-fous

- Singleton : `restore_on_destroy = true`, profil `Private` uniquement
  (jamais `Domain`, jamais `Public` ici).
- Toujours vérifier l'état d'origine après `destroy`.
- Aucun secret, aucune règle firewall nommée créée.
