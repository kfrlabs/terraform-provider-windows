# regress-F02 — gates `content_wo`/encoding/sources SANS fuite du secret dans les logs

## Contexte

F02 (run `2612061457`, cycle 2, scénario `14-negative-content-gates`,
commit `1bc17b2`) : les 4 `apply` rejetaient correctement (`exit 1` +
`error_regex` matchés, 2/2 attempts), mais la règle stricte du pilote a
classé le scénario `fail` (`secret_leak`) car le littéral
`writeonly-without-version-probe` apparaissait 2× dans les logs.

Triage (ATTEMPT=1, `work/acc/file/2612061457/repro/F01/leakcheck-probe.ps1`,
`findings.yaml`) : **faux positif, pas une fuite provider
(scenario_error, wontfix).**

- Les 2 occurrences (validate L22 + apply-step1 L22) sont l'**écho
  source-snippet de terraform-core** (`on main.tf line 3 ... 3:
  content_wo = "..."`) — comportement documenté du core, présent dans tout
  diagnostic provider-agnostique. Le diagnostic provider lui-même
  (`Attribute "content_wo_version" must be specified...`) ne contient
  aucune valeur.
- La cause racine est le scénario : la sonde était **écrite en dur dans le
  `.tf`** (`step1/main.tf:3`) au lieu de passer par variable/`TF_VAR_*`
  (règle acc-lab.md : les secrets ne vont jamais dans un fichier `.tf`).
- Aucune exposition d'état : `STATEHITS 0` (aucun `tfstate` sur 201),
  `terraform show -json` jamais exécuté (`leakcheck-show.json` absent) ;
  `json: 2` = lignes d'erreur `Select-String PathNotFound` comptées par le
  compteur naïf du runner (`runner.py:196-199`).
- Valeur dummy non-credential (cf. `risk_notes` du `scenarios.yaml`).

Ce scénario rejoue les 4 gates **sans littéral dans les `.tf`** : la
valeur write-only transite uniquement par `TF_VAR_wo_probe`, donc les
snippets core n'échoient que la référence `var.wo_probe` et le leakcheck
strict reste à zéro.

## Étapes

Dans ce dossier (état isolé, préfixe paramétrable via `name_prefix`,
aucun secret en dur, aucun state versionné) :

1. `export TF_VAR_wo_probe="writeonly-regress-probe"` (dummy ; jamais
   commité, jamais loggé — `sensitive = true`).
2. `terraform init -input=false -no-color` → **attendu : exit 0**.
3. Pour chaque `stepN` (`Copy-Item stepN\main.tf .`, et `payload.txt` avec
   `step4`) : `terraform apply -auto-approve -input=false -no-color` →
   **attendu : exit 1** avec le diagnostic du gate :
   - step1 : `content_wo_version ... must be specified when content_wo` ;
   - step2 : `exactly one` (version seule) ;
   - step3 : `must be one of` (encoding `rot13`) ;
   - step4 : `exactly one` (`content` + `source` ensemble).
4. Après chaque gate : **aucun fichier créé sur 203**, **aucun
   `terraform.tfstate`** dans le dossier, et
   `Select-String -Pattern $env:TF_VAR_wo_probe` sur `*.log` →
   **attendu : 0 hit** (le leakcheck strict passe).
5. Nettoyage : `Remove-Item -Force` des éventuels résidus
   `C:\tfacc-f02-*.txt` sur 203 (aucun attendu).

## Leçon (pilote + futurs scénarios)

- Sondes write-only : valeur via `TF_VAR_*` uniquement, jamais en dur.
- Leakcheck : ne compter comme fuite que `state`/`show-json` ; ignorer les
  échos de snippets core quand `state = 0` et aucun `tfstate` (ou rendre
  le compteur `json` robuste au fichier manquant).
