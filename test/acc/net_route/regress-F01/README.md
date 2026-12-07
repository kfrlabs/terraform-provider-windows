# regress-F01 — `destination_prefix` non canonique : rejet au plan

## Contexte

F01 (run 2612071735, scenario `02-metric-default-omit` step7) :
`destination_prefix = "  203.0.113.20/32  "` (espaces autour) faisait
echouer `apply` avec `Provider produced inconsistent result after apply`
(`.destination_prefix: was cty.StringVal("  203.0.113.20/32  "), but now
cty.StringVal("203.0.113.20/32")`). L'ancienne route etait detruite
(replacement ForceNew) mais la nouvelle n'etait pas sauvegardee en etat.

Cause : le validateur `netRoutePrefixValidator`
(`internal/provider/resource_windows_net_route.go:299`) parse
`strings.TrimSpace(raw)` et ne rejette que les host bits, donc la valeur
rembourree passe le plan ; `Create` (`:545`) canonise via
`canonicalNetRoutePrefix` puis ecrit l'etat avec la forme canonique
(`m.DestinationPrefix = types.StringValue(prefix)`, `:575`), qui ne
correspond plus au plan. Le coeur Terraform exige l'egalite plan == etat
post-apply, d'ou l'erreur. Meme motif dans `Update` (`:686`).

Repro minimale : `work/acc/net_route/2612071735/repro/F01/` (log
`logs/02/02-07-apply3.log` : `inconsistent result after apply`, destroy
ensuite `exit 0`, 203 propre, aucun residu).

Precedent etabli : `net_ip_address` F01 (commit `8c42708`, cycle
2612052105) — durcissement du validateur, rejet plan-time de la forme non
canonique, sans planmodifier (reecriture au plan invalide sur le coeur
Terraform v1.16.5 du lab : `test/acc/directory/regress-F01` attempt 3).

## Fix retenu (a implementer)

Durcir `netRoutePrefixValidator` (et `netRouteConfigValidator` par
coherence) pour emettre une erreur quand `raw != canonique`
(`p.Masked().String()`), avec un diagnostic explicite nommant la forme
attendue, ex. :

> `destination_prefix must be in canonical form; got "  203.0.113.80/32  ", want "203.0.113.80/32".`

Le cas host bits (`p.Masked() != p`) garde son diagnostic actuel nommant
la forme canonique. Les etats existants contiennent deja la forme
canonique : aucune migration requise.

## Etapes

1. `terraform init -input=false`
2. `terraform plan -input=false -no-color` → **attendu : exit 1**,
   diagnostic contenant `canonical`. **Rien n'est cree sur 203.**
3. `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 1** (meme diagnostic, des la phase de plan). **Rien n'est cree
   sur 203**, pas de taint, aucun `inconsistent result after apply`.
4. Remplacer `destination_prefix` par l'orthographe canonique
   `"203.0.113.80/32"`, puis
   `terraform apply -auto-approve -input=false -no-color` →
   **attendu : exit 0** (`Apply complete!`,
   `id = "TEST|203.0.113.80/32|0.0.0.0"`).
5. `terraform plan -detailed-exitcode -input=false -no-color` →
   **attendu : exit 0** (`No changes`, aucun diff fantome).
6. `terraform destroy -auto-approve -input=false -no-color` →
   **attendu : exit 0**, puis verifier sur 203 que `203.0.113.80/32`
   est absent de `TEST`.

## Attendu

- Etapes 2-3 : `exit 1` + diagnostic `canonical`, aucun
  `inconsistent result after apply`, rien sur 203.
- Etape 4 : `Apply complete!`, etat
  `destination_prefix = "203.0.113.80/32"`.
- Etape 5 : plan vide.
- Etape 6 : route supprimee sur 203, aucun residu.

## Bug observe (avant fix)

`Error: Provider produced inconsistent result after apply ...
.destination_prefix: was cty.StringVal("  203.0.113.20/32  "), but now
cty.StringVal("203.0.113.20/32"). This is a bug in the provider...`
(apply `exit 1`, ancienne route detruite, remplacement non sauvegarde).

## Notes

- Aucun secret ; aucun state versionne dans ce dossier.
- `var.name_prefix` (defaut `tfacc-f01`) documente le prefixe de campagne
  mais les prefixes TEST-NET-1 ne peuvent pas le porter : le scenario
  utilise le prefixe fixe `203.0.113.80/32`, hors plages des cycles.
- Interface `TEST` uniquement, jamais `MGMT` (regle acc-lab.md).
