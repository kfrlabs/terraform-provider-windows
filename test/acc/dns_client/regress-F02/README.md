# regress-F02 — non-canonical server addresses must fail fast, never "invalid plan"

## Contexte

F02 (run `2612071015`, cycle 2/10, scénario `16-canonical-casse-espaces`,
commit `45fb2c4`, Terraform core `v1.16.5` sur 201) :
`ipv4_server_addresses = [" 192.0.2.77 ", "::ffff:192.0.2.78"]` et
`ipv6_server_addresses = ["2001:DB8::77"]` faisaient échouer `apply` puis
`plan` avec :

```text
Error: Provider produced invalid plan
... planned value [..."192.0.2.77","192.0.2.78"] does not match config value
[... " 192.0.2.77 ","::ffff:192.0.2.78"].
```

Cause (`internal/provider/resource_windows_dns_client.go:355`,
`PlanModifyList` de `dnsClientServerAddressesNormalizeModifier`, branché
au schéma `:181` et `:198`) : le modifier réécrit chaque adresse
planifiée vers sa forme canonique (trim + dé-mappage IPv4-mapped via
`addr.Unmap()` + minuscules/compressé via `netip`, voir
`internal/winclient/dns_client.go:362-402`). Le validateur d'attribut
(`:318-335`, via `ValidateDNSClientServerAddresses` `:407-428`) accepte
ces formes non canoniques, donc le plan modifié diffère d'une valeur de
config connue — et core refuse avec `Provider produced invalid plan`.
Même une variante minimale à un seul élément (`["2001:DB8::77"]`) échoue,
reproduit en live sur 201
(`work/acc/dns_client/2612071015/repro/F02/`, `repro-proof.txt`) : `init`
exit 0, `plan` exit 1 (erreur ci-dessus), `destroy` exit 0 no-op, baseline
TEST de 203 intacte (`192.0.2.53,198.51.100.53`, v6 vide) — échec 100 %
plan-time, déterministe, sans écriture distante, sans orphelin.

C'est le même mécanisme que `firewall_rule` F01/F02/F03 (tentative 2
rejetée par core — voir `resource_windows_firewall_rule.go:273-286`,
`:301-312`, `:653-666`) : **on ne réécrit jamais une valeur de config
connue dans un plan modifier**. Le test unitaire
`TestDNSClientServerAddressesNormalizeModifier`
(`resource_windows_dns_client_test.go:290`) figeait ce comportement
invalide et devra être remplacé.

## Fix recommandé (non appliqué, à `provider-coder`)

Style `net_ip_address` F01 (`resource_windows_net_ip_address.go:285-330`)
— exiger la forme canonique au plan au lieu de la réécrire :

1. Supprimer `dnsClientServerAddressesNormalizeModifier` des deux
   attributs (et le type + son test unitaire).
2. Durcir `dnsClientServerAddressesValidator` (ou
   `validateDNSClientServerAddress` côté winclient) : après calcul de la
   forme canonique, si `raw != canonical`, renvoyer une erreur nommant la
   forme attendue (`got %q, want %q`), comme `net_ip_address`.
3. Garder une canonicalisation défensive côté Create/Update/state (le
   state stocke déjà la forme observée canonique) ; la config étant
   canonique par construction du validateur, ni `invalid plan` ni
   `inconsistent result after apply` ne peuvent survenir, et aucun
   `ModifyPlan`/`SemanticEquals` n'est nécessaire (l'import stocke du
   canonique, donc le plan post-import est vide avec une config
   canonique).
4. Réécrire le scénario 16 (l'attente `apply` exit 0 avec formes non
   canoniques est irréalisable sous core) en attente de rejet plan-time
   explicite.

## Étapes

Dans ce dossier (état isolé, suffixe paramétrable via `suffix_prefix`,
aucun secret, aucun state versionné ; ne vise que TEST) :

1. `terraform init -input=false -no-color`, puis
   `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 0** (config canonique ci-dessus).
   Contrôle 203 : `Get-DnsClientServerAddress -InterfaceIndex <TEST>` →
   **attendu : v4 `192.0.2.91,198.51.100.92`, v6 `2001:db8::91`**.
2. `terraform plan -input=false -no-color -detailed-exitcode` →
   **attendu : exit 0** (plan vide, pas de diff perpétuel).
3. Remplacer ponctuellement (sans committer) chaque liste par une forme
   non canonique — `" 192.0.2.91 "`, `"::ffff:198.51.100.92"`,
   `"2001:DB8::91"` — et lancer `terraform plan -input=false` →
   **attendu : exit != 0 avec un diagnostic `canonical form` nommant la
   forme attendue, et JAMAIS `Provider produced invalid plan` ni
   `inconsistent result after apply`**. Restaurer `main.tf` après chaque
   variante. Contrôle 203 : baseline de l'étape 1 inchangée (le rejet est
   plan-time, aucune écriture distante).
4. `terraform destroy -auto-approve -input=false -no-color` → **attendu :
   exit 0**.
5. Restaurer la baseline hors Terraform (le destroy rend automatique,
   il ne restaure pas la baseline) :
   `Set-DnsClientServerAddress -InterfaceIndex <TEST> -ServerAddresses '192.0.2.53','198.51.100.53'`
   (+ suffixe `''`, `register=$true`, `use_suffix=$false`).

## Leçon (à répercuter dans les futurs scénarios)

Ne jamais attendre une canonicalisation transparente au plan pour un
attribut `Optional`+`Computed` : core `v1.16.5` la rejette comme `Provider
produced invalid plan` dès que la config est connue. Soit le validateur
exige la forme canonique (message `got/want`, style `net_ip_address`),
soit le plan garde la config verbatim et l'égalité sémantique est gérée
hors plan-modifier (style `firewall_rule` : custom type +
`SemanticEquals` + `ModifyPlan`). Tout scénario "casse/espaces/mapped →
apply OK" est un anti-pattern sous ces versions de core.
