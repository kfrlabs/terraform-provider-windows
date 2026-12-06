# regress-F01 — Valeur non-ASCII corrompue (mojibake OEM cp850) via le transport stdin one-shot

## Contexte

F01 (run 2612061603, scénario `13-input-special-chars`, commit `447f0a2`) :
`ValueData = ["crème-été日本語 em—dash 🎯 ..."]` convergeait (`apply` exit 0)
mais la vérification 203 échouait : le registre contenait du mojibake —
les 18 octets UTF-8 décodés un par un en OEM cp850
(ex. U+00E8 `C3 A8` → U+251C U+00BF). Le contrôle Invoke-DscResource direct
avec littéral PowerShell passait, donc la corruption venait du transport
stdin du provider (JSON UTF-8 lu avec décodage OEM), pas du moteur DSC.

Repro minimale originelle : `work/acc/dsc_resource/2612061603/repro/F01/`
(`ValueData = ["crème"]`, `apply` exit 0, registre `0063,0072,251C,00BF,006D,0065`
au lieu de `0063,0072,00E8,006D,0065`, `MISMATCH-REPRODUCED`, `destroy` exit 0,
clé 203 nettoyée et vérifiée absente).

Cause : le bootstrap one-shot `powershell.exe` 5.1
(`oneShotBootstrap`, `internal/winclient/client.go:484`) lit le stdin
(octets UTF-8 bruts écrits par `composeOneShotStdin`) via
`[Console]::In.ReadToEnd()` / `ReadLine()`, qui décodent avec
`[Console]::InputEncoding` = OEM ibm850 sur 203 (vérifié live, OEMCP 850).
La chaîne déjà corrompue est ensuite ré-encodée UTF-8 dans le `MemoryStream`
rebranché sur `[Console]::In`, donc le corps DSC
(`dsc_resource_scripts.go:266-267`) lit du mojibake ; la structure JSON
survit (ASCII pur) donc aucune erreur n'est levée et `Invoke-DscResource`
écrit silencieusement la valeur corrompue. Le bootstrap fige
`OutputEncoding` en UTF-8 sans BOM (fix #102) mais jamais `InputEncoding`.
Le REPL persistant `pwsh` 7 (`session.go`) est immunisé (stdin en base64,
décodé par `FromBase64String`, sans décodage texte OEM).

Portée : tout appelant de `RunPowerShell5WithInput` avec stdin non-ASCII —
propriétés/credentials DSC, IIS via `runIISPowerShell`
(`internal/winclient/iis_common.go:93`), et le repli one-shot de TOUTES les
resources quand `pwsh.exe` est absent (`client.go:245,297`).

## Étapes

Préfixe paramétrable via `var.key_prefix` (défaut `tfacc-f01`). Aucun
secret, aucun state versionné.

1. `terraform init` → exit 0.
2. `terraform apply -auto-approve -input=false -no-color` → attendu exit 0.
3. Vérifier le round-trip exact sur 203 (comparaison stricte `-cne`) :
   ```powershell
   $v = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\<prefix>' -Name 'AccTest').AccTest
   if ($v -cne 'crème-été日本語🎯') { throw "round-trip mismatch: [$v]" }
   ```
   Avant fix : échec (mojibake cp850, ex. `è` → `├┐`). Après fix : OK.
   Variante sans littéral non-ASCII (encodage du shell) :
   ```powershell
   $exp = 'cr' + [char]0xE8 + 'me-' + [char]0xE9 + 't' + [char]0xE9 + [string][char]0x65E5 + [string][char]0x672C + [string][char]0x8A9E + [char]::ConvertFromUtf32(0x1F3AF)
   ```
4. `terraform destroy -auto-approve -input=false -no-color` → attendu exit 0
   (la valeur est retirée via `Ensure = Absent`).
5. Vérifier l'absence de résidu : la valeur `AccTest` doit être absente ;
   supprimer la coquille de clé (`Remove-Item -Recurse -Force`) car le
   resource Registry ne supprime que la valeur, pas la clé (comportement
   DSC normal, pas un bug).

## Notes

- Ne pas confondre avec `14-input-multistring-force` (ASCII, déjà vert) :
  seul le non-ASCII exerce le décodage `InputEncoding`.
- Le scénario couvre les séquences UTF-8 2 octets (è), 3 octets (日本語)
  et 4 octets (🎯, paire de substitution) en une seule valeur.
