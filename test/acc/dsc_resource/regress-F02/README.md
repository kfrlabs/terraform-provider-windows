# regress-F02 — Collision d'Invoke-DscResource concurrents (`cmdlet is in progress`)

## Contexte

F02 (run 2612061700, scénario `08-concurrent-instances`) : deux instances
sœurs `windows_dsc_resource` dans une même configuration. Terraform les
pilote en concurrence (parallélisme par défaut) ; chaque opération DSC
(preflight/Test/Set/Get) ouvre son propre `powershell.exe` one-shot via
`runDSCPowerShell` (`internal/winclient/dsc_resource.go:57`) → aucun
sérialisation inter-appels, borne seule par le sémaphore `MaxSessions`
(défaut 4). Or le moteur DSC ne traite qu'un `Invoke-DscResource` à la
fois : le perdant échoue avec `Cannot invoke the Invoke-DscResource
cmdlet. The Invoke-DscResource cmdlet is in progress and must return
before Invoke-DscResource can be invoked.` `Classify-DscResource`
(`internal/winclient/dsc_resource_scripts.go:43-99`) ne reconnaît pas ce
message (ni `another configuration.*in progress` ni `is currently
running` ne correspondent), d'où `Kind: unknown` et aucun retry.

Repro minimale : `work/acc/dsc_resource/2612061700/repro/F02/` (clés
fraîches `tfacc-2612061700-f02a/b`). `apply` exit 1 : l'instance `a` a
convergé (`Creation complete`) pendant que `b` échouait sur `Set` avec la
collision (logs `apply-remote.txt`, `destroy-par-remote.txt`). En run,
la même collision a frappé 2× sur `Test` pendant le refresh du destroy
(logs `08-4`/`08-5`) et n'a guéri qu'avec `-parallelism=1` (`08-6`).

## Étapes

Préfixe paramétrable via `var.key_prefix` (défaut `tfacc-f02`). Aucun
secret, aucun state versionné. Exécuter avec le parallélisme par défaut
(ne PAS ajouter `-parallelism=1` — c'est le contournement, pas le test).

1. `terraform init` → attendu exit 0.
2. `terraform apply -auto-approve -input=false -no-color` → attendu
   exit 0, `Apply complete! Resources: 2 added` (avant fix : exit 1,
   une instance converge, l'autre échoue sur la collision).
3. Vérifier la convergence des deux valeurs sur 203 :
   ```powershell
   $a = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\<prefix>a' -Name 'AccTest').AccTest
   $b = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\<prefix>b' -Name 'AccTest').AccTest
   if ($a -cne 'member-a') { throw "member-a mismatch: [$a]" }
   if ($b -cne 'member-b') { throw "member-b mismatch: [$b]" }
   ```
4. `terraform destroy -auto-approve -input=false -no-color` (parallélisme
   par défaut) → attendu exit 0 (avant fix : exit 1 sur le refresh
   concurrent, guéri seulement par `-parallelism=1`).
5. Vérifier l'absence des valeurs ; la coquille de clé vide peut
   subsister (sémantique `Ensure = Absent` scopée à la valeur, pas un
   bug — cf. F03/11) : la supprimer (`Remove-Item -Recurse -Force`).

## Notes

- La collision est une course : avant fix, `apply` peut parfois passer
  si les deux `Set` ne se chevauchent pas. En cas de doute, répéter
  `apply`/`destroy` 2-3 fois avec le parallélisme par défaut.
- Ne pas confondre avec `12-drift-absent-destroy` (vert) : ici les deux
  instances sont `Present` et convergent activement en concurrence.
