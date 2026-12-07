# regress-F01 — description de 256 runes rejetée (comptage en octets)

## Contexte

F01 (run `2612072048`, cycle 2, scénario `08-inputs-description-256`) :
une description valide de 256 runes exactement (200 ASCII + 50 `é` + 6 CJK
= 318 octets UTF-8) est rejetée au `validate`/`plan` :

```text
Error: Invalid Attribute Value Length
Attribute description string length must be at most 256, got: 318
```

Reproduit au minimal dans `work/acc/smb_share/2612072048/repro/F01/`
(`F01-VALIDATE2-EXIT=1`, log `logs/repro-F01-validate2.log`).

## Cause racine

- Schema (`internal/provider/resource_windows_smb_share.go:170`) :
  `stringvalidator.LengthAtMost(256)` compte des **octets** (`len(string)`
  en Go), pas des runes.
- winclient (`internal/winclient/smb_share_types.go:341`) :
  `utf8.RuneCountInString(s.Description) > SmbShareMaxDescriptionLength`
  compte des **runes**.
- Les deux couches sont en désaccord : aucune description multi-octets
  de 256 runes ne peut passer la validation, alors que la spec
  (`scenarios.yaml` : `LengthAtMost(256 runes, utf8.RuneCountInString)`)
  et l'hôte (256 caractères stockés, vérifié `Description.Length -eq 256`)
  parlent en runes.

## Correction attendue (provider-coder)

Remplacer le compteur d'octets par un compteur de runes, au choix :

1. validateur custom `LengthAtMostRunes(256)` côté provider (recommandé,
   garde le feedback au plan), ou
2. borne assouplie côté schema + validation runes reportée au winclient
   (diagnostic à l'apply seulement — moins bon UX).

Dans les deux cas, mettre à jour `docs/resources/smb_share.md` si la
formulation change, et régénérer via `make docs`.

## Étapes

Dans ce dossier (état isolé, préfixe paramétrable via `name_prefix`,
aucun secret, aucun state versionné) :

1. `Copy-Item step1\main.tf .` (ou dossier équivalent), puis
   `terraform init -input=false -no-color`
   `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 0** (pré-fix : exit 1, `at most 256, got: 318`).
2. `terraform plan -detailed-exitcode -input=false -no-color` →
   **attendu : exit 0** (pas de diff).
3. Contrôle host-side (optionnel) :
   `(Get-SmbShare -Name '<prefix>-d256').Description.Length -eq 256`.
4. `terraform destroy -auto-approve -input=false -no-color` →
   **attendu : exit 0**, aucun résidu (`Get-SmbShare` / répertoire).
