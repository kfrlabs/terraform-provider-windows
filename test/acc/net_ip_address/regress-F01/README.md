# regress-F01 — `ip_address` non canonique : rejet au plan (contrat B+)

## Contexte

F01 (run 2612070643, scenario `15-inputs-string-edges` step5) :
`ip_address = "  192.0.2.51  "` (espaces autour) faisait echouer `apply`
avec `Provider produced inconsistent result after apply`
(`.ip_address: was cty.StringVal("  192.0.2.51  "), but now
cty.StringVal("192.0.2.51")`), alors que l'objet etait bien cree sur 203
(TEST 192.0.2.51/24 Manual) puis supprime par le destroy.

Cause : le validateur `netIPAddressStringValidator`
(`internal/provider/resource_windows_net_ip_address.go:299`) accepte
l'entree rembourree (`netip.ParseAddr(strings.TrimSpace(raw))`), mais
`Create` (`:538`) canonise puis ecrit l'etat avec la forme canonique
(`m.IPAddress = types.StringValue(canonical)`, `:587`), qui ne correspond
plus au plan. Meme motif dans `Update` (`:721`). Le coeur Terraform exige
l'egalite plan == etat post-apply, d'ou l'erreur.

Repro minimale : `work/acc/net_ip_address/2612070643/repro/F01/`
(`APPLY_EXIT=1`, `inconsistent result after apply`, objet cree sur 203,
destroy ensuite `exit 0`, 203 propre — logs sous
`work/acc/net_ip_address/2612070643/logs/repro-F01/`).

## Fix retenu (B+, a implementer)

Au lieu de normaliser au plan (invalide sur le coeur Terraform v1.16.5 du
lab : reecrire au plan une valeur de config connue et non nulle est
rejetee — `Provider produced invalid plan ... does not match config value`,
precedent `test/acc/directory/regress-F01` attempt 3), le provider
**rejette au plan** toute orthographe non canonique : durcir
`netIPAddressStringValidator` (et `netIPAddressConfigValidator` par
coherence) pour emettre une erreur quand `raw != canonique`
(`netip` + `Unmap().String()`), avec un diagnostic explicite nommant la
forme attendue, ex. :

> `ip_address must be in canonical form; got "  192.0.2.54  ", want "192.0.2.54".`

Les valeurs non parsables restent rejetees comme avant ; les etats
existants contiennent deja la forme canonique : aucune migration requise.
Optionnellement, rejeter aussi `interface_alias` avec espaces
superflus (l'ID trimme l'alias mais l'etat conserve la forme brute,
`netIPAddressID` `:422` vs `netIPAddressStateToModel` `:469`).

## Etapes

1. `terraform init -input=false`
2. `terraform plan -input=false -no-color` → **attendu : exit 1**,
   diagnostic contenant `canonical`. **Rien n'est cree sur 203.**
3. `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 1** (meme diagnostic, des la phase de plan). **Rien n'est cree
   sur 203**, pas de taint.
4. Remplacer `ip_address` par l'orthographe canonique `"192.0.2.54"`,
   puis `terraform apply -auto-approve -input=false -no-color` →
   **attendu : exit 0** (`Apply complete!`, `id = "TEST|192.0.2.54"`).
5. `terraform plan -detailed-exitcode -input=false -no-color` →
   **attendu : exit 0** (`No changes`, aucun diff fantome).
6. `terraform destroy -auto-approve -input=false -no-color` →
   **attendu : exit 0**, puis verifier sur 203 que `192.0.2.54` est
   absent de `TEST`.

## Attendu

- Etapes 2-3 : `exit 1` + diagnostic `canonical`, aucun
  `inconsistent result after apply`, rien sur 203.
- Etape 4 : `Apply complete!`, etat `ip_address = "192.0.2.54"`.
- Etape 5 : plan vide.
- Etape 6 : adresse supprimee sur 203, aucun residu.

## Bug observe (avant fix)

`Error: Provider produced inconsistent result after apply ...
.ip_address: was cty.StringVal("  192.0.2.51  "), but now
cty.StringVal("192.0.2.51"). This is a bug in the provider...`
(apply `exit 1`, objet neanmoins cree sur 203).

## Notes

- Aucun secret ; aucun state versionne dans ce dossier.
- `var.name_prefix` (defaut `tfacc-f01`) documente le prefixe de campagne
  mais les adresses IP TEST-NET-1 ne peuvent pas le porter : le scenario
  utilise l'IP fixe `192.0.2.54`, hors plages des cycles.
- Interface `TEST` uniquement, jamais `MGMT` (regle acc-lab.md).
