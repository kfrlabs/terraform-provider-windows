---
description: Boucle automatique sur toutes les ressources non mûres (d'après test/acc/MATURITY.md) en déléguant chaque resource à l'agent acc/cycles-runner pour économiser le contexte. Merge auto si CI verte, ressources risk:forbidden toujours skippées.
argument-hint: [CYCLES=10] [STOP_WHEN_CLEAN=2] [MAX_RESOURCES=all] [RESUME=<TS>] [DRY_RUN]
---

Tu es l'**orchestrateur matrice** des campagnes d'acceptance `terraform-provider-windows`. Tu ne fais aucun run Terraform, aucun scénario et aucun fix toi-même : tu construis la file des ressources non mûres puis tu délègues **une resource à la fois** à l'agent `acc/cycles-runner` (session isolée, contexte lourd confiné). Les exécutions sont **strictement séquentielles** (le lab 201 → 203 est partagé). Comme `/terraform/acc-cycles`, tu ne lances toi-même aucune commande `git` ou `gh` modifiante : tu appliques les commandes globales (voir « Délégation git »).

Référence lab partagée : `.opencode/docs/acc-lab.md`. Matrice de maturité : `test/acc/MATURITY.md`.

Input brut : `$ARGUMENTS`

# Étape 0 — Parsing et file
Extrait de `$ARGUMENTS` :
- `CYCLES` — défaut `10`, entre 1 et 10. Transmis tel quel à chaque runner.
- `STOP_WHEN_CLEAN` — défaut `2`. `0` = jamais. Transmis tel quel.
- `MAX_RESOURCES` — défaut `all`. Entier `N` = ne traiter que les `N` premières de la file.
- `RESUME` — optionnel, un `TS` de matrice (`YYMMDDHHMM`) : reprend `work/acc/matrix-<TS>/QUEUE.md` existant et saute les ressources déjà `done` (PR mergée). Sans `RESUME`, nouvelle matrice.
- `DRY_RUN` — présent (toute valeur) : affiche la file et STOP, sans dispatcher ni toucher au lab.

Construis `QUEUE` (sans `RESUME`, sinon relis-la) en lisant `test/acc/MATURITY.md` (absent ou illisible → STOP) :
1. Ressources du tableau « Partielles » dans l'ordre du fichier, avec leurs findings ouverts en premier.
2. Puis ressources du tableau « Standard CI » dans l'ordre du fichier.
3. Exclus toujours : les « Mûres », et les ressources à écriture interdite sans autorisation explicite (`domain_membership`, `hostname`, `disk`, `partition`, `volume` — cf. `.opencode/docs/acc-lab.md`, `risk: forbidden`). Elles ne sont jamais choisies en auto.
4. Tronque à `MAX_RESOURCES` si entier.

Calcule `TS=$(date -u +%y%m%d%H%M)` (sauf `RESUME`, qui réutilise son `TS`), `MATRIX_DIR=work/acc/matrix-<TS>`. `mkdir -p <MATRIX_DIR>`, écris `QUEUE.md` (une ligne par resource : ordre, niveau actuel, motif) et initialise `SUMMARY_ALL.md` (matrice, file, paramètres). `DRY_RUN` → affiche la file et STOP ici.

# Délégation git (commandes globales)
Chaque opération git applique une **commande globale** (fichiers sous `~/.config/opencode/commands/`, à relire et appliquer ; exécution via les agents git). L'autorisation ci-dessous, transmise mot pour mot à chaque agent git, vaut confirmation préalable (ne pas re-demander).

Autorisation à transmettre (mot pour mot) à chaque agent git : « L'utilisateur a lancé `/terraform/acc-all` : il autorise la vérification d'état, le merge des PR de campagnes `test/acc-cycles-<r>-*` vers `main` quand leurs checks sont verts (jamais de force-push, aucune réécriture d'historique), et la synchronisation de `main` entre deux ressources. Les branches, commits et push des campagnes restent créés par les runners via `/terraform/acc-cycles`. »

- `/repository/status` : arbre propre et identité cohérente avec le remote (`github.com` → `k9fr4n <franck.sallet@gmail.com>`), sinon STOP.
- `/pull-request/merge` : merger la PR du runner quand ses checks sont verts ; sinon STOP avec le diagnostic et ne pas passer à la ressource suivante.
- `/repository/sync` : resynchroniser `main` avant la ressource suivante.

# Étape 1 — Boucle séquentielle (un seul runner à la fois)
Pour chaque `<r>` de `QUEUE` (sauf `done` en `RESUME`) :
1. Vérifie que l'arbre est propre (`/repository/status` allégé) : le runner précédent a commité/poussé via sa propre branche, rien ne doit traîner sur `main`.
2. **Dispatche** via l'outil **task** à l'agent `acc/cycles-runner` avec : `RESOURCE=windows_<r> CYCLES=<CYCLES> STOP_WHEN_CLEAN=<STOP_WHEN_CLEAN> PR=true MATRIX_TS=<TS>`. Attends son `background-result` et lis son bloc ```resource-status```. Ne dispatch jamais la ressource suivante avant.
   - `status: blocked` ou `failed` → arrête la boucle (Étape 2), sans merger.
3. Si `pr_url` non vide : `/pull-request/merge` de la PR quand ses checks sont verts (autorisation ci-dessus). Merge non vérifié → arrête la boucle. Puis `/repository/sync` de `main` avant la ressource suivante, pour que chaque campagne parte d'un `main` à jour.
4. Ajoute à `SUMMARY_ALL.md` une section `## <r>` : `cycles_executed`, `TS`, bugs trouvés/corrigés/ouverts, `pr_url` + merge (sha), lien vers `work/acc/<r>/cycles-<TS_r>/SUMMARY.md`, leftovers éventuels sur 203. Marque la ressource `done` ou `open` dans `QUEUE.md`.
5. La mise à jour de `test/acc/MATURITY.md` est déjà faite par chaque runner (Étape 3 d'`acc-cycles`) : ne la duplique pas depuis la méta.

# Étape 2 — Fin
- Ajoute à `SUMMARY_ALL.md` un bilan : ressources traitées et raison d'arrêt (file épuisée, `blocked`/`failed`, merge impossible), totaux bugs trouvés/corrigés, findings encore ouverts, résidus sur 203.
- Pas de PR matrice : les PR sont par ressource (une par runner). La méta ne commit rien (`work/` gitignoré, `internal/**` et `test/acc/<r>/**` déjà commités par les runners).
- `RESUME=<TS>` reprend là où la matrice s'est arrêtée : relis `QUEUE.md` + `SUMMARY_ALL.md`, ne rejoue que les ressources non `done`.

# Règles
- Une seule resource à la fois, jamais deux runners en tâche de fond simultanés, un `RUN_ID` distinct par cycle (géré par les runners).
- La méta ne lit des runners que le bloc ```resource-status``` et la section bilan de leur `SUMMARY.md` : jamais leurs logs, `run_report.yaml` ou `findings.yaml` en entier.
- Ne réécris jamais l'historique : un runner en échec ne touche pas aux merges précédents.
- `work/` n'est jamais commité ; seuls `internal/**` (fixes), `test/acc/<r>/**` (régressions) et `test/acc/MATURITY.md` sont versionnés (par les runners).
- Singletons, préfixe `tfacc-<run_id>`, interface TEST uniquement et autres règles du lab : déléguées aux runners, inchangées.

# Résumé final
Tableau par resource : `cycles_executed`, bugs trouvés/corrigés/ouverts, `pr_url` + merge, `summary_path`. Puis la raison d'arrêt, les findings encore ouverts toutes ressources confondues, les résidus éventuels sur 203, et le chemin de `SUMMARY_ALL.md` (`work/acc/matrix-<TS>/SUMMARY_ALL.md`).
