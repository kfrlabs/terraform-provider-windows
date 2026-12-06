# regress-F03 — Re-converge après drift externe (`inconsistent result after apply`)

## Contexte

F03 (run 2612061700, scénarios `09-drift-external-modify`,
`10-drift-external-delete-value`, `11-drift-external-delete-key`) :
après un drift hors-bande, le re-apply fait converger le `Set` (203
affiche la valeur gérée) mais sort en exit 1 avec `Provider produced
inconsistent result after apply: .current_state_json was <drifté> but
now <convergé>`. Cause : `current_state_json` est `Computed` sans plan
modifier (`internal/provider/resource_windows_dsc_resource.go:259`), le
`Read` de refresh le met à jour avec le `Get` drifté, et
`dscInDesiredStateModifier` (`:876-879`) force `in_desired_state = true`
au plan, déclenchant l'update ; `dscModelFromResult` (`:681`) persiste
ensuite la valeur convergée post-`Set`, qui contredit le plan drifté. Un
second apply auto-guérit (`No changes`). Ajouter simplement
`UseStateForUnknown` ne corrigerait RIEN (le plan épinglerait toujours
l'état drifté) : le plan doit être `Unknown` quand un update est prévu.

Repro minimale : `work/acc/dsc_resource/2612061700/repro/F03/`
(instance unique `tfacc-2612061700-f03`, `ValueData = ["managed"]`) :
`apply` exit 0, drift `Set-ItemProperty … -Value 'hacked'`, re-apply
exit 1 avec le mismatch `hacked` vs `managed` (`apply2-remote.txt`),
second apply exit 0, `destroy` exit 0, valeur absente vérifiée.

## Étapes

Préfixe paramétrable via `var.key_prefix` (défaut `tfacc-f03`). Aucun
secret, aucun state versionné.

1. `terraform init` → attendu exit 0.
2. `terraform apply -auto-approve -input=false -no-color` → attendu
   exit 0 (`Resources: 1 added`, valeur `managed`).
3. Dériver hors-bande sur 203 (équivalent de l'action `external`) :
   ```powershell
   Set-ItemProperty -Path 'HKLM:\SOFTWARE\<prefix>' -Name 'AccTest' -Value 'hacked'
   ```
4. `terraform apply -auto-approve -input=false -no-color` → attendu
   exit 0 ET valeur re-convergée vers `managed` sur 203 (avant fix :
   exit 1 `inconsistent result after apply`, valeur malgré tout
   convergée — vérifier dans ce cas que 203 affiche bien `managed`
   pour confirmer qu'il s'agit de F03 et non d'un échec de `Set`).
5. `terraform apply -auto-approve -input=false -no-color` → attendu
   exit 0, `No changes` (idempotence post-converge).
6. `terraform destroy -auto-approve -input=false -no-color` → attendu
   exit 0.
7. Vérifier l'absence de la valeur `AccTest` ; supprimer la coquille de
   clé vide éventuelle (`Remove-Item -Recurse -Force`) — sémantique
   `Ensure = Absent` scopée à la valeur (même constat qu'en 11), pas un
   bug.

## Notes

- Variantes couvertes par le même défaut en run : suppression externe
  de la valeur (`Remove-ItemProperty`, scénario 10) et de la clé
  (`Remove-Item -Recurse`, scénario 11) — le re-apply échouait de la
  même façon. Ce scénario joue la variante modification (09, primaire).
- Le `plan -detailed-exitcode` post-drift doit être 2 (drift détecté
  via le basculement `in_desired_state false -> true`) ; le plan ne
  contient jamais la chaîne `properties` (le drift ne s'y affiche que
  comme flip de `in_desired_state`) — matcher `contains: 'properties'`
  des scénarios 09-11 à corriger côté designer, sans rapport avec F03.
