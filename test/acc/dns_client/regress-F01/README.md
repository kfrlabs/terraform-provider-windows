# regress-F01 — mixed-family write must read back (no NUL-pad parse failure)

## Contexte

F01 (run `2612070923`, cycle 1, scénarios `02-create-static`,
`03-update-inplace`, `05-idempotence-repeat`, commit `0aa05b6`) : après un
`Set` réussi par le provider (live == desired, `verify_ps` OK), la
relecture échouait avec
`host returned an unparsable DNS server address "198.51.100.1x\x00×13"`
→ `create`/`update` en erreur sans state sauvé ; en 03 le `refresh`
échouait aussi et bloquait `terraform destroy` (récupéré après
restauration externe + retry).

Triage (`work/acc/dns_client/2612070923/repro/F01/`, `findings.yaml`) :

1. **Reproduit au minimal sur 203 (interface TEST uniquement).** Un seul
   appel mixte
   `Set-DnsClientServerAddress -ServerAddresses @('192.0.2.10','198.51.100.10','2001:db8::53')`
   fait stocker à Windows chaque `NameServer` REG_SZ complété de NULs
   jusqu'à la longueur de la chaîne mixte complète (37 = len de
   `"192.0.2.10,198.51.100.10,2001:db8::53"` : Tcpip = v4 + 13 NULs,
   Tcpip6 = v6 + 25 NULs). Les effectifs (`Get-DnsClientServerAddress`)
   restent propres.
2. **Double défaut de parsing provider.**
   `Get-StaticDnsServers` (`internal/winclient/dns_client.go:97`) découpe
   sur `'[,\s]+'`, qui ne matche pas NUL → le padding colle au dernier
   élément ; `canonicaliseAll` (`:616`, `strings.TrimSpace`) ne retire pas
   NUL non plus → `netip.ParseAddr` échoue.
3. **Déclencheur déterministe** : écritures provider mixtes v4+v6 en un
   appel (3/3 en échec dans le run) ; écritures mono-famille (03-step1,
   08, 09) et dual-v4 externes (01, 06) OK.

Ce scénario rejoue le déclencheur (2× v4 + 1× v6 en un apply) : toute
régression refait échouer `apply` (ou le `plan` vide qui suit).

## Étapes

Dans ce dossier (état isolé, suffixe paramétrable via `suffix_prefix`,
aucun secret, aucun state versionné ; ne vise que TEST) :

1. `terraform init -input=false -no-color`
   `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 0** (`1 added`, F01 non régressé).
   Contrôle 203 : `Get-DnsClientServerAddress -InterfaceIndex <TEST>` →
   **attendu : v4 `192.0.2.11,198.51.100.11`, v6 `2001:db8::54`**.
2. `terraform plan -input=false -no-color -detailed-exitcode` →
   **attendu : exit 0** (plan vide : le state sauvé matche le live,
   la relecture parse).
3. `terraform destroy -auto-approve -input=false -no-color` → **attendu :
   exit 0** (le refresh de destroy parse aussi, cas qui bloquait 03).
4. Restaurer la baseline hors Terraform (le destroy rend automatique,
   il ne restaure pas la baseline) :
   `Set-DnsClientServerAddress -InterfaceIndex <TEST> -ServerAddresses '192.0.2.53','198.51.100.53'`
   (+ suffixe `''`, `register=$true`, `use_suffix=$false`).

## Leçon (à répercuter dans les futurs scénarios)

Les valeurs de registre `NameServer` peuvent contenir des NULs de
bourrage après un `Set` mixte v4+v6 : tout contrôle comme tout parsing
doit les ignorer (découper sur `[,\s\x00]+`, jamais de comparaison
d'égalité stricte sur la chaîne brute). Côté Go, `strings.TrimSpace` ne
suffit pas — bannir NUL explicitement avant `netip.ParseAddr`.
