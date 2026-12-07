# regress-F02 — import d'un prefixe a host bits : `Invalid import ID`

## Contexte

F02 (run 2612071735, scenario `09-import-malformed` step8) :
`terraform import windows_net_route.test 'TEST|203.0.113.7/24|0.0.0.0'`
echouait avec `Persistent route not found` (`No route 203.0.113.0/24 via
0.0.0.0 on interface "TEST" was found`) au lieu de `Invalid import ID`.

Cause : `ImportState`
(`internal/provider/resource_windows_net_route.go:737`) canonise le
prefixe via `canonicalNetRoutePrefix` (`:439`, `p.Masked().String()`)
sans verifier `p.Masked() != p`, donc `203.0.113.7/24` est normalise
silencieusement en `203.0.113.0/24` avant la recherche — alors que le plan
(`netRoutePrefixValidator`, `:313`) rejette les host bits avec
`Destination prefix has host bits set`. Meme motif potentiel pour un
`next_hop` non canonique via `canonicalNetRouteNextHop` (`:450`).

Repro minimale : `work/acc/net_route/2612071735/repro/F02/` (log
`logs/09/09-10-imp8.log` : `Persistent route not found` sur le prefixe
normalise `203.0.113.0/24`).

## Fix retenu (a implementer)

Dans `ImportState`, apres le parse du prefixe, rejeter avec
`Invalid import ID` quand `p.Masked() != p`, en nommant la forme
canonique — symetrique au rejet plan-time des host bits, ex. :

> `Import ID prefix part "203.0.113.7/24" has host bits set; use "203.0.113.0/24".`

Par coherence, rejeter aussi un `next_hop` non canonique
(`raw != addr.Unmap().String()`) avec `Invalid import ID`.
Aucun etat existant n'est affecte (l'import echoue avant toute ecriture).

## Etapes

1. `terraform init -input=false`
2. `terraform import -input=false -no-color windows_net_route.test 'TEST|203.0.113.7/24|0.0.0.0'` →
   **attendu : exit 1**, diagnostic `Invalid import ID` mentionnant les
   host bits / la forme canonique. **Aucun etat ecrit**, rien sur 203.
3. `terraform import -input=false -no-color windows_net_route.test 'TEST|203.0.113.99/32|0.0.0.0'` →
   **attendu : exit 1**, diagnostic `not found` (prefixe canonique mais
   route absente — comportement inchange).
4. Appliquer la config (`203.0.113.82/32`), importer
   `'TEST|203.0.113.82/32|0.0.0.0'` → **attendu : exit 0**.
5. `terraform destroy -auto-approve -input=false -no-color` →
   **attendu : exit 0**, puis verifier sur 203 que `203.0.113.82/32`
   est absent de `TEST`.

## Attendu

- Etape 2 : `exit 1` + `Invalid import ID`, jamais `not found`.
- Etape 3 : `exit 1` + `not found` (regression : le cas canonique-absent
  garde son diagnostic).
- Etapes 4-5 : import nominal puis destroy propre, aucun residu.

## Bug observe (avant fix)

`Error: Persistent route not found — No route 203.0.113.0/24 via 0.0.0.0
on interface "TEST" was found on the target host.`
(import `exit 1`, prefixe d'entree `203.0.113.7/24` normalise
silencieusement, aucun etat ecrit).

## Notes

- Aucun secret ; aucun state versionne dans ce dossier.
- `var.name_prefix` (defaut `tfacc-f02`) documente le prefixe de campagne
  mais les prefixes TEST-NET-1 ne peuvent pas le porter : le scenario
  utilise le prefixe fixe `203.0.113.82/32`, hors plages des cycles.
- Interface `TEST` uniquement, jamais `MGMT` (regle acc-lab.md).
