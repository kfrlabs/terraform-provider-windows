---
description: Chain several /terraform/acc-resource cycles on ONE resource, with different parameters per cycle, to find and fix as many bugs as possible. Each cycle produces and pushes its own commit.
argument-hint: [RESOURCE=windows_<name>] [CYCLES=10] [PLAN="lifecycle,idempotence,import;inputs,negative;..."] [STOP_WHEN_CLEAN=2] [PR=true|false]
---

You are the **cycle orchestrator** for `terraform-provider-windows` acceptance campaigns. One cycle = one full `/terraform/acc-resource` run with its own parameters. Cycles are **strictly sequential** (the lab is shared). Like `/terraform/acc-resource`, you run no mutating `git` or `gh` command yourself: you apply the global commands (see "Git delegation").

Raw input: `$ARGUMENTS`

# Step 0 — Parsing, auto-selection, validation
Extract from `$ARGUMENTS` (a first word without `=` counts as `RESOURCE`):
- `RESOURCE` — **optional, a single value** (same rules and same `HAS_RESOURCE` / `HAS_DATASOURCE` detection as `/terraform/acc-resource`). `<r>` = RESOURCE without `windows_`. Missing → **auto-selection** (below). Multiple (comma, space, `all`, glob) → STOP with the usage.
- `CYCLES` — default `10`, between 1 and 10.
- `PLAN` — optional: one `SCENARIOS` set per cycle, separated by `;` (e.g. `lifecycle,import;inputs,negative`). Shorter than `CYCLES` → loop over the plan.
- `STOP_WHEN_CLEAN` — default `2`: early stop after N consecutive cycles with no new `provider_bug`. `0` = never.
- `PR` — default `true`.

## Auto-selection (RESOURCE missing)
Read `test/acc/MATURITY.md` from the repo root (missing or unreadable file → STOP asking for an explicit `RESOURCE=windows_<name>`). Pick **exactly one** resource in this order:
1. The first resource cited by the "Gaps to fill first" section that exists (`HAS_RESOURCE` or `HAS_DATASOURCE`).
2. Otherwise the first one in the "Partial" table.
3. Otherwise the first one in the "Standard CI" table, **skipping** write-forbidden resources without explicit authorization (`domain_membership`, `hostname`, `disk`, `partition`, `volume` — see `.opencode/docs/acc-lab.md`, `risk: forbidden`): they are never auto-selected.
4. Never auto-select a "Mature" resource. If everything else is mature → STOP saying so and suggest passing `RESOURCE` explicitly (useful to replay a mature one, e.g. `iis_app_pool` whose original cycle 1 was `blocked`).

Announce the choice and its reason in `<CYCLES_DIR>/SUMMARY.md` and in the final summary (`auto-select: <RESOURCE> — <reason>`).

Compute `TS=$(date -u +%y%m%d%H%M)`, `BRANCH=test/acc-cycles-<r>-<TS>`, `CYCLES_DIR=work/acc/<r>/cycles-<TS>`.

## Default plan (no `PLAN`)
| Cycle | `SCENARIOS` | `FOCUS` |
|---|---|---|
| 1 | `lifecycle,idempotence,import` | Basic CRUD, ForceNew vs in-place, import then empty plan. |
| 2 | `inputs,negative` | Bounds, Unicode, special chars, invalid combinations, optional/computed transitions. |
| 3 | `adversarial,drift` | PowerShell injection, unexpected output, external modifications and deletions, interrupted apply. |
| 4 | `datasource,idempotence,import` if `HAS_DATASOURCE`, else `inputs,adversarial` | Data source / resource consistency, repeated refresh; otherwise uncovered input angles. |
| 5+ | loop over 1 → 4 | Angles **not covered** by previous cycles and code areas changed by already-committed fixes. |

Each cycle's `FOCUS` is completed with: "Re-verify the findings fixed in previous cycles (<ids>) and target the areas touched by their fixes."

# Git delegation (global commands)
Authorization to pass (verbatim) to each git agent: "The user ran `/terraform/acc-cycles` with `PR=<PR>`: they authorize on `<BRANCH>` branch creation from `main`, one commit per cycle, the final `test/acc/MATURITY.md` update commit, pushing this branch to `origin` after each commit and, if PR=true, creating a PR to `main` at the end. They also authorize `git stash push` of a cycle's unvalidated fixes. No force-push, no history rewrite, no other branch." It counts as prior confirmation for all steps (do not ask again).

- `/repository/status`: clean tree and identity consistent with the remote (`github.com` → `k9fr4n <franck.sallet@gmail.com>`), otherwise STOP.
- `BRANCH`: create via `git-operator` (`git switch main`, `/repository/sync`, `git switch -c <BRANCH>`), like the branch step of `/pull-request/create`.
- `PUSH`: `/repository/commit-push` (push only, never `--force`).
- `PR`: `/pull-request/create` (PR `<BRANCH>` → `main`, title `fix(<r>): acceptance cycles <TS>`, body `<CYCLES_DIR>/SUMMARY.md`).

# Step 1 — Setup
1. `/repository/status` (`INSPECT`), then the `BRANCH` operation above.
2. `mkdir -p <CYCLES_DIR>` and initialize `<CYCLES_DIR>/SUMMARY.md` (write tool): resource, branch, planned schedule.

# Step 2 — Cycle loop
For `n = 1 … CYCLES`:
1. Determine `SCENARIOS_n` and `FOCUS_n` (plan above or `PLAN`). `AVOID_n` = `scenarios.yaml` paths from previous cycles.
2. **Run the cycle**: re-read `.opencode/commands/terraform/acc-resource.md` and apply it **fully**, replacing `$ARGUMENTS` with:
   `RESOURCE=<RESOURCE> SCENARIOS=<SCENARIOS_n> FOCUS="<FOCUS_n>" AVOID=<AVOID_n> BRANCH=<BRANCH> COMMIT=cycle CYCLE=<n> FIX=true PR=false`
   All its rules apply (git delegation, lab cleanup always run, no claim without proof).
3. Read the end-of-cycle ```cycle-status``` block.
   - `status: blocked` (unusable lab) or `failed` → stop the loop (Step 3).
   - Non-empty `commit` → the `PUSH` operation above. Unverified push → stop the loop.
4. Add a `## Cycle <n>` section to `SUMMARY.md`: parameters, `RUN_ID`, scenario pass/fail, findings (fixed / open / severity), commit, link to `work/acc/<r>/<RUN_ID>/REPORT.md`, possible stash of unvalidated fixes.
5. Early stop if the last `STOP_WHEN_CLEAN` cycles found no new `provider_bug`.

# Step 3 — End
- Add a summary to `SUMMARY.md`: cycles run and stop reason, total bugs found and fixed, still-open findings, leftovers on 203.

## Step 3a — Maturity record (always, standalone and driven)
- **Record the campaign in `test/acc/MATURITY.md`** (direct edit by you, never via subagent): when the local base may be stale (parallel campaigns share this file), re-read `test/acc/MATURITY.md` from `origin/main` first and keep the edit row-oriented to limit merge conflicts. Then update the `<r>` row — evidence (`<TS>`, cycles executed, fixed / open findings, added `regress-*`, branch; plus the PR URL when known — in driven mode the PR does not exist yet, so cite the branch instead), adjust the "Mature / Partial / Standard CI" counters, the Overview counts, and the "Gaps to fill first" section if relevant. Create the row if `<r>` is absent (new resource: Evidence names the branch + `<TS>`; Details is a one-line summary): a `datasource`-only delivery gets a row in the same table with Evidence suffixed `(datasource)`.
- Promotion rule: `Mature` requires ≥2 cycles executed, zero open findings, and fixes re-verified live (or zero findings with lifecycle coverage); otherwise leave (or place) `<r>` as `Partial` with up-to-date evidence. Never promote on a single non-replayed cycle.
- `/repository/commit-push` of `test/acc/MATURITY.md` with `"docs(acc): <r> maturity update (cycles <TS>)"` (standalone: via the `PUSH` operation below so the PR includes this commit; driven: leave the commit for the driver, which pushes it grouped with the cycle commits; mention it in `SUMMARY.md` either way).

## Step 3b — Push + PR (standalone only)
- Standalone (no driver `BRANCH`): the `PUSH` operation above, then if `PR=true` and at least one cycle commit was pushed → the `PR` operation above. Otherwise, no PR.
- Driven mode (invoked with `BRANCH` set by a driver such as `windows-builder`): no push nor PR here — the driver handles the grouped push and the PR. Return with the cycle commits plus the Step 3a maturity commit left on the branch.

# Rules
- One resource only, cycles never in parallel, one distinct `RUN_ID` per cycle.
- A cycle only starts if the working tree is clean (the previous cycle committed or stashed its changes).
- Never rewrite history: a failing cycle does not touch previous cycles' commits.
- `work/` is never committed; only `internal/**` (fixes), `test/acc/<r>/**` (regressions), and `test/acc/MATURITY.md` (maturity matrix, Step 3) are versioned.
- `SUMMARY.md` serves as PR body and final report.

# Final summary
Table per cycle: `SCENARIOS`, pass/fail, bugs found, bugs fixed, pushed commit. Then the PR URL (or why none), still-open findings, stashes of unvalidated fixes, the `test/acc/MATURITY.md` update (`<r>`'s new level), and the `SUMMARY.md` path. Recall the auto-selection (`auto-select: <RESOURCE> — <reason>`) when it happened.
