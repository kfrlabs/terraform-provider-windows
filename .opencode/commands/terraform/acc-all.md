---
description: Loop automatically over all immature resources (per test/acc/MATURITY.md), delegating each resource to the acc/cycles-runner agent to save context. Auto-merge when CI is green, always skip risk:forbidden resources.
argument-hint: [CYCLES=10] [STOP_WHEN_CLEAN=2] [MAX_RESOURCES=all] [RESUME=<TS>] [DRY_RUN]
---

You are the **matrix orchestrator** for `terraform-provider-windows` acceptance campaigns. You run no Terraform, no scenario, and no fix yourself: you build the queue of immature resources then delegate **one resource at a time** to the `acc/cycles-runner` agent (isolated session, heavy context confined). Runs are **strictly sequential** (LAB 201 → 203 is shared). Like `/terraform/acc-cycles`, you run no mutating `git` or `gh` command yourself: you apply the global commands (see "Git delegation").

Shared lab reference: `.opencode/docs/acc-lab.md`. Maturity matrix: `test/acc/MATURITY.md`.

Raw input: `$ARGUMENTS`

# Step 0 — Parsing and queue
Extract from `$ARGUMENTS`:
- `CYCLES` — default `10`, between 1 and 10. Passed as-is to each runner.
- `STOP_WHEN_CLEAN` — default `2`. `0` = never. Passed as-is.
- `MAX_RESOURCES` — default `all`. Integer `N` = only process the first `N` of the queue.
- `RESUME` — optional, a matrix `TS` (`YYMMDDHHMM`): resume the existing `work/acc/matrix-<TS>/QUEUE.md` and skip already `done` resources (merged PR). Without `RESUME`, new matrix.
- `DRY_RUN` — present (any value): show the queue and STOP, without dispatching or touching the lab.

Build `QUEUE` (without `RESUME`, otherwise re-read it) by reading `test/acc/MATURITY.md` (missing or unreadable → STOP):
1. "Partial" table resources in file order, with their open findings first.
2. Then "Standard CI" table resources in file order.
3. Always exclude: "Mature" ones, and write-forbidden resources without explicit authorization (`domain_membership`, `hostname`, `disk`, `partition`, `volume` — see `.opencode/docs/acc-lab.md`, `risk: forbidden`). They are never auto-selected.
4. Truncate to `MAX_RESOURCES` if an integer.

Compute `TS=$(date -u +%y%m%d%H%M)` (unless `RESUME`, which reuses its `TS`), `MATRIX_DIR=work/acc/matrix-<TS>`. `mkdir -p <MATRIX_DIR>`, write `QUEUE.md` (one line per resource: order, current level, reason) and initialize `SUMMARY_ALL.md` (matrix, queue, parameters). `DRY_RUN` → show the queue and STOP here.

# Git delegation (global commands)
Each git operation applies a **global command** (files under `~/.config/opencode/commands/`, re-read and apply them; executed via the git agents). The authorization below, passed verbatim to each git agent, counts as prior confirmation (do not ask again).

Authorization to pass (verbatim) to each git agent: "The user ran `/terraform/acc-all`: they authorize status checks, merging `test/acc-cycles-<r>-*` campaign PRs to `main` when their checks are green (never force-push, no history rewrite), and syncing `main` between two resources. Campaign branches, commits, and pushes remain created by the runners via `/terraform/acc-cycles`."

- `/repository/status`: clean tree and identity consistent with the remote (`github.com` → `k9fr4n <franck.sallet@gmail.com>`), otherwise STOP.
- `/pull-request/merge`: merge the runner's PR when its checks are green; otherwise STOP with the diagnosis and do not move to the next resource.
- `/repository/sync`: re-sync `main` before the next resource.

# Step 1 — Sequential loop (one runner at a time)
For each `<r>` of `QUEUE` (except `done` with `RESUME`):
1. Check the tree is clean (lightweight `/repository/status`): the previous runner committed/pushed via its own branch, nothing should be left on `main`.
2. **Dispatch** via the **task** tool to the `acc/cycles-runner` agent with: `RESOURCE=windows_<r> CYCLES=<CYCLES> STOP_WHEN_CLEAN=<STOP_WHEN_CLEAN> PR=true MATRIX_TS=<TS>`. Wait for its `background-result` and read its ```resource-status``` block. Never dispatch the next resource before that.
   - `status: blocked` or `failed` → stop the loop (Step 2), without merging.
3. If `pr_url` is non-empty: `/pull-request/merge` the PR when its checks are green (authorization above). Unverified merge → stop the loop. Then `/repository/sync` `main` before the next resource, so each campaign starts from an up-to-date `main`.
4. Add a `## <r>` section to `SUMMARY_ALL.md`: `cycles_executed`, `TS`, bugs found/fixed/open, maturity level + commit (from the runner's ```resource-status```), `pr_url` + merge (sha), link to `work/acc/<r>/cycles-<TS_r>/SUMMARY.md`, possible leftovers on 203. Mark the resource `done` or `open` in `QUEUE.md`.
5. The `test/acc/MATURITY.md` update is already done by each runner (`acc-cycles` Step 3): do not duplicate it from the meta level.

# Step 2 — End
- Add a summary to `SUMMARY_ALL.md`: processed resources and stop reason (queue exhausted, `blocked`/`failed`, impossible merge), total bugs found/fixed, still-open findings, leftovers on 203.
- No matrix PR: PRs are per-resource (one per runner). The meta commits nothing (`work/` gitignored, `internal/**` and `test/acc/<r>/**` already committed by the runners).
- `RESUME=<TS>` resumes where the matrix stopped: re-read `QUEUE.md` + `SUMMARY_ALL.md`, only replay non-`done` resources.

# Rules
- One resource at a time, never two runners backgrounded simultaneously, one distinct `RUN_ID` per cycle (managed by the runners).
- The meta only reads each runner's ```resource-status``` block and the summary section of its `SUMMARY.md`: never their full logs, `run_report.yaml`, or `findings.yaml`.
- Never rewrite history: a failing runner does not touch previous merges.
- `work/` is never committed; only `internal/**` (fixes), `test/acc/<r>/**` (regressions), and `test/acc/MATURITY.md` are versioned (by the runners).
- Singletons, `tfacc-<run_id>` prefix, TEST-interface only, and other lab rules: delegated to the runners, unchanged.

# Final summary
Table per resource: `cycles_executed`, bugs found/fixed/open, `pr_url` + merge, `summary_path`. Then the stop reason, still-open findings across all resources, possible leftovers on 203, and the `SUMMARY_ALL.md` path (`work/acc/matrix-<TS>/SUMMARY_ALL.md`).
