# Regression F01 — `disabled_interface_aliases` : doublons casse/espaces

## Contexte

Finding F01 (run `2612070408`, scénario `03-inputs-aliases-dedup-clear`) :
`disabled_interface_aliases = ["TEST", "test", " TEST "]` passe le plan
(3 éléments de set distincts) mais Go déduplique côté apply
(`dedupeFirewallAliases`, insensible à la casse + `TrimSpace`) vers un
seul `TEST` envoyé à `Set-NetFirewallProfile`. Le `Create` projette
ensuite l'état relu tel quel (`firewallProfileStateToModel` retourne la
liste observée verbatim), soit un seul élément `TEST`. Terraform lève
`inconsistent result after apply` (`.disabled_interface_aliases: planned
set element ... "test" / " TEST " ... does not correlate with any element
in actual`), l'apply sort en exit 1 alors que l'hôte a bien été modifié
(exclusion `TEST` présente sur 203, vérifiée avant destroy).

Reproduit à l'identique avec la config minimale `repro/F01` (run
`2612070408`) : apply exit 1, même message, `Aliases=TEST` sur 203 puis
destroy exit 0 avec restore (`Aliases=NotConfigured` revérifié sur 203).

Tentative 2 (binaire `34477056`, `ModifyPlan` resource-level non committé
réécrivant le set planifié vers l'orthographe dédupliquée) : l'échec se
déplace au plan — `Provider produced invalid plan: planned value [TEST]
does not match config value [ TEST, TEST, test]`, apply step1 exit 1 pour
`03-inputs-aliases-dedup-clear` comme pour `regress-F01`, sans écriture
distante (203 vérifié `Aliases=NotConfigured`, état vide, aucun résidu).
La réécriture d'un set connu issu de la config dans un `ModifyPlan`
resource-level est rejetée par Terraform core : ne plus proposer cette
approche (voir `previous_attempts` de `findings.yaml`), viser un plan
modifier au niveau attribut ou une projection d'état côté apply.

## Cause (sans modification de code — piste pour `provider-coder`)

- `modelToFirewallProfileSettings`
  (`internal/provider/resource_windows_firewall_profile.go`, lignes
  ~786-797) normalise côté apply via `dedupeFirewallAliases` (lignes
  ~806-819 : `TrimSpace` + clé `ToUpper`, première orthographe conservée).
- Aucune normalisation côté plan : pas de plan modifier sur le set
  (`Optional` + `Computed` + `UseStateForUnknown` uniquement, lignes
  ~304-312), donc le plan garde `["TEST", "test", " TEST "]`.
- `firewallProfileStateToModel` (lignes ~883-920) retourne la liste
  observée verbatim quand le set déclaré n'est pas null, donc l'état
  (`["TEST"]`) ne corrèle plus avec le plan (3 éléments) — d'où
  l'erreur `inconsistent result after apply` de Terraform core.

Correction suggérée : canonicaliser plan-side via un plan modifier sur
`disabled_interface_aliases` (trim + déduplication insensible à la casse,
première orthographe conservée — ou orthographe canonique hôte), pour que
plan == état post-apply ; à défaut, rejeter au plan les doublons
insensibles à la casse / espaces superflues avec un diagnostic `Invalid
Attribute Value` (moins bon : valeurs pourtant légitimes côté Windows).

## Étapes de reproduction (LAB 201 -> LAB 203)

Les commandes Terraform s'exécutent sur 201 avec `TF_CLI_CONFIG_FILE`
pointé sur le `terraform.rc` du run (dev_override vers le binaire
provider du run), en suivant la procédure `acc/lab-runner`.

1. Vérifier l'état d'origine sur 203 : profil `Private`,
   `DisabledInterfaceAliases` à `NotConfigured`.
2. `terraform init -input=false`
3. `terraform apply -auto-approve -input=false -no-color` → **attendu :
   exit 0** (comportement buggué : exit 1, `inconsistent result after
   apply`, `.disabled_interface_aliases: planned set element
   cty.StringVal("test") does not correlate with any element in actual`).
4. Vérifier sur 203 : `DisabledInterfaceAliases` contient `TEST`.
5. `terraform plan -detailed-exitcode -input=false -no-color` → **attendu :
   exit 0** (`No changes`).
6. `terraform destroy -auto-approve -input=false -no-color` → **attendu :
   exit 0**, `DisabledInterfaceAliases` de retour à `NotConfigured`
   (restore du snapshot, `restore_on_destroy = true`).
7. Supprimer le dossier du run sur 201 et l'état local.

## Attendu

- Étape 3 : `Apply complete`, sans `inconsistent result after apply`.
- Étape 5 : `No changes` (pas de perpetual diff sur les alias).
- Aucun résidu sur 203 (singleton, exclusion `TEST` restaurée à
  `NotConfigured`).
