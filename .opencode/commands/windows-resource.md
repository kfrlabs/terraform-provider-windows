---
description: Génère une resource ou data source Terraform Windows de bout en bout (spec → schema → impl → tests → audit/docs → acceptance → PR) en déléguant à l'agent dédié windows-builder dans un worktree isolé. Plusieurs invocations en parallèle = plusieurs builders.
argument-hint: RESOURCE=windows_<nom> DESCRIPTION="..." [KIND=resource|datasource] [ACC=true|false] [CYCLES=3] [STOP_WHEN_CLEAN=2] [PR=true|false]
---

Tu es le **répartiteur** (dispatcher) de génération de resource `terraform-provider-windows`. Tu ne génères AUCUN code, spec, test ou doc toi-même : tu valides les arguments, tu crées un **worktree isolé** avec sa branche, puis tu délègues l'intégralité du travail à **un seul** appel au subagent `windows-builder`. C'est le builder qui orchestre les 5 sous-agents de construction (`win-spec-analyst` → `schema-architect` → `provider-coder` → `test-engineer` → `quality-gate`), la campagne d'acceptance (`acc/*`, mode cycle) et la PR via les agents git globaux.

Input brut : `$ARGUMENTS`

# Étape 0 — Parse & validation
Extrait de `$ARGUMENTS` :
- `RESOURCE` — **obligatoire**. Normalise : si le préfixe `windows_` manque, ajoute-le. `<r>` = RESOURCE sans `windows_`.
- `DESCRIPTION` — **obligatoire**, texte libre (1-3 phrases : ce que gère la resource, API Windows visée si connue).
- `KIND` — défaut `resource`. Si présent et ∉ {`resource`,`datasource`} → STOP, affiche l'usage, ne fais rien d'autre.
- `ACC` — défaut `true`. `false` = saute la phase acceptance (PR sans validation live ; à réserver aux cas où le lab est indisponible).
- `CYCLES` — défaut `3`, entre 1 et 10. Transmis au builder pour la phase acceptance.
- `STOP_WHEN_CLEAN` — défaut `2`. `0` = jamais. Transmis au builder.
- `PR` — défaut `true`. Transmis au builder.

# Étape 1 — Worktree isolé (condition du parallélisme)
Chaque builder travaille dans son propre worktree : jamais deux générations sur le même checkout (conflits quasi-certains sur `internal/provider/provider.go`).

```bash
ts=$(date -u +%y%m%d%H%M)   # exactement 10 chiffres
```

- `KIND=resource`   → `BRANCH=feat/windows-<r>-$ts`
- `KIND=datasource` → `BRANCH=feat/windows-<r>-ds-$ts`
- `WORKTREE=<repo>-<r>[-ds]-$ts` adjacent au repo (même parent, ex. `../terraform-provider-windows-<r>-<ts>`).

Délégation git via les **commandes globales** (fichiers sous `~/.config/opencode/commands/`, à relire et appliquer ; exécution via les agents git avec `$PWD` = racine du repo). L'autorisation ci-dessous, transmise mot pour mot à chaque agent git, vaut confirmation préalable pour toutes les étapes (ne pas re-demander de confirmation) :

Autorisation à transmettre (mot pour mot) : « L'utilisateur a lancé `/windows-resource` : il autorise la création du worktree `<WORKTREE>` depuis `main` avec sa branche `<BRANCH>`, les commits de phase listés par le builder, le push de cette branche vers `origin` et la création d'une PR ready vers `main` sur succès complet. Aucun force-push, aucune réécriture d'historique, aucune autre branche. »

- `INSPECT` → applique `/repository/status` (lecture seule : arbre, remote, identité, ahead/behind). Arbre sale → STOP (demande committer/stasher). Identité incohérente avec le remote (`github.com` → `k9fr4n <franck.sallet@gmail.com>`) → STOP, ne modifie jamais l'identité globale.
- `WORKTREE` → applique `/repository/worktree create <WORKTREE> <BRANCH>` (depuis un `main` à jour : `/repository/sync` d'abord si nécessaire).

Lis toujours le rapport de chaque commande avant de continuer ; une opération non vérifiée = STOP.

# Étape 2 — Délégation unique au builder
Un seul appel subagent, puis attente de son bloc ```resource-status``` :

**windows-builder** avec : `WORKTREE, BRANCH, RESOURCE, KIND, DESCRIPTION, ACC, CYCLES, STOP_WHEN_CLEAN, PR`.

Ne lance jamais deux builders dans la même session. Pour générer N resources en parallèle : N sessions `/windows-resource` distinctes (une par resource) — chaque session crée son worktree et son builder, aucun partage d'état.

# Étape 3 — Relais du résultat
Le builder termine toujours par un bloc :

```resource-status
resource: <windows_<r>>
status: <done|blocked|failed>
branch: <BRANCH>
worktree: <WORKTREE>
pr_url: <URL ou vide>
unit: {coverage_pct: X}
acceptance: {cycles_executed: N, bugs_fixed: [...], bugs_open: [...]}
```

- `status: done` → affiche le résumé + l'URL de la PR. Rappelle que le worktree reste en place jusqu'au merge (`git worktree remove <WORKTREE>` après merge).
- `blocked` / `failed` → affiche l'étape en échec, les rapports pointés par le builder (`test_report.yaml` / `audit_report.yaml` / `REPORT.md`), la branche et le worktree laissés en l'état pour inspection. NE demande NI push NI PR à la place du builder.

# Règles du répartiteur
- Tu ne génères PAS de code/spec/test/doc toi-même — tu délègues tout au builder.
- Aucune commande `git` ou `gh` modifiante lancée par toi-même : uniquement via les commandes globales (qui délèguent à git-operator, git-inspector pour la lecture).
- Une seule resource/data source par invocation.
- Le worktree n'est jamais supprimé par toi : c'est au builder (échec sans PR : laissé pour inspection) ou à l'utilisateur après merge.
