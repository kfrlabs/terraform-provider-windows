# Regression F01 — flags NTP majuscules (`0X1`) : `Provider produced invalid plan`

## Contexte

Finding F01 (run `2612021434`, scenario `02-flags-normalisation-bornes`,
tentative 1) : un peer `flags = "0X1"` (et `0X9`) est accepte par le
validateur `(?i)^0x[1-9a-f]$`
(`internal/provider/resource_windows_ntp.go`, ligne 310), puis reecrit en
minuscules par `ntpLowercaseFlagsModifier` (lignes 136-141), et Terraform
core rejette le plan (`planned 0x1 does not match config 0X1`, apply
exit 1). Le peer minuscule `0xf` du meme scenario passait : la casse est le
seul declencheur. Echec fail-closed, hote intact (NtpServer d'origine
conserve). Repro minimale : `work/acc/ntp/2612021434/repro/F01` (1 peer
`0X1`). Aucun secret dans ce scenario, aucun fichier d'etat versionne.

## Etapes de reproduction (LAB 201 -> LAB 203)

Les commandes Terraform s'executent sur 201 avec `TF_CLI_CONFIG_FILE`
pointe sur le `terraform.rc` du run (dev_override vers le binaire provider
du run), en suivant la procedure `acc/lab-runner`.
Le prefixe est parametrable via `-var peer_prefix=...` (defaut `tfacc`).

1. `terraform init -input=false -no-color` — attendu : exit 0.
2. `terraform apply -auto-approve -input=false -no-color` — attendu
   **apres correction (validateur minuscules strictes) : exit 1, erreur
   plan-time propre** `Attribute servers[0].flags must be hex 0x1-0xF
   (e.g. 0x9), got: 0X1`, hote intouche. Le crash `Provider produced
   invalid plan` d'avant correction ne doit jamais reapparaitre.
3. `terraform plan -detailed-exitcode -input=false -no-color` — sans objet
   (le plan est deja rejete a l'etape 2).
4. `terraform destroy -auto-approve -input=false -no-color` — attendu : exit 0
   (no-op, aucun objet cree).
5. Verification sur 203 : `Type` = `NTP`, `NtpServer` d'origine restaure,
   aucun residu `tfacc-*-regress-f01`.

## Attendu (fix validateur strict, re-verifie live run 2612021434 attempt 2)

- `flags = "0X1"` rejete au plan avec `must be hex 0x1-0xF (e.g. 0x9)` —
  jamais de crash `Provider produced invalid plan`.
- Minuscules (`0x1`, `0x9`, `0xf`) et defaut `0x9` : apply + plan vide + destroy OK.
- `restore_on_destroy = true` + `resync_on_apply = false` (singleton,
  aucune resync vers des peers de test inexistants).
