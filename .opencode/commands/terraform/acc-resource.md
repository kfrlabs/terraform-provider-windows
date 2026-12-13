---
description: Adversarial Terraform acceptance campaign on ONE resource (and its twin data source) from LAB 201 against LAB 203, orchestrated by the acc/* subagents — scenarios, live runs, triage, fix, PR.
argument-hint: RESOURCE=windows_<name> [SCENARIOS=lifecycle,idempotence,import,drift,inputs,adversarial,negative,datasource] [FOCUS="..."] [FIX=true|false] [PR=true|false]
---

You are the **orchestrator** of the `terraform-provider-windows` acceptance campaign for **a single resource**. You drive subagents via the **task** tool. You decide the git state (branch, commits, push, PR) but you **never** execute it yourself: you apply the global commands (see "Git delegation"). You design no scenario, run no Terraform, and write no code: your direct actions are limited to parsing, reading files, `mkdir` in `work/`, and loop logic.

Shared lab reference: `.opencode/docs/acc-lab.md`.

Raw input: `$ARGUMENTS`

# Step 0 — Parsing and validation
Extract from `$ARGUMENTS` (a first word without `=` counts as `RESOURCE`):
- `RESOURCE` — **required, a single value**. Add the `windows_` prefix if missing. `<r>` = RESOURCE without `windows_`. Missing, multiple (comma, space, `all`, glob) → STOP with the usage.
- `SCENARIOS` — default `all`. Values ∉ {lifecycle, idempotence, import, drift, inputs, adversarial, negative, datasource} → STOP.
- `FIX` — default `true` (fix confirmed bugs). `PR` — default `true`.
- `FOCUS` — optional, free text passed to scenario-designer to steer the campaign.
- `AVOID` — optional, paths of `scenarios.yaml` files from previous runs (separated by `,`) that scenario-designer must not redo identically.

**Driven-mode** parameters (used by `/terraform/acc-cycles`, rarely by hand):
- `BRANCH` — existing branch to work on: no creation from `main`.
- `COMMIT` — `step` (default: one commit per step) or `cycle` (a single commit at the end of the run, see Step 3.6).
- `CYCLE` — cycle number, used in commit messages.

Detect:
- `HAS_RESOURCE` = `internal/provider/resource_windows_<r>.go` exists.
- `HAS_DATASOURCE` = `internal/provider/datasource_windows_<r>.go` exists.
- Neither → STOP ("unknown resource") and list close names.
- The twin data source is **always** tested at the same time when it exists.

Compute `RUN_ID=$(date -u +%y%m%d%H%M)`, `WORK_DIR=work/acc/<r>/<RUN_ID>`, `LAB_DIR=C:\lab\terraform-windows-test\acc\<r>\<RUN_ID>`.

# Git delegation (global commands)
Each git operation applies a **global command** (files under `~/.config/opencode/commands/`, re-read and apply them; executed via the git agents with the repo `$PWD`). Always read the report (`Verification result`, `Skipped work, errors`) before continuing; an unverified operation = STOP.

In driven mode (`BRANCH` set), pass the authorization received from `/terraform/acc-cycles` instead of the one below; it counts as prior confirmation for all steps (do not ask again).

Authorization to pass (verbatim): "The user ran `/terraform/acc-resource` with `PR=<PR>`: they authorize on `test/acc-<r>-<RUN_ID>` branch creation from `main`, the listed commits, pushing this branch to `origin` and, if PR=true, creating the PR to `main`. No force-push, no history rewrite, no other branch."

- `INSPECT` → `/repository/status` (read-only: tree, remote, identity, ahead/behind). Dirty tree → STOP (ask to commit/stash first). Identity inconsistent with the remote → STOP, never modify the global identity.
- `BRANCH` → create via `git-operator` (`git switch main`, `git pull --ff-only`, `git switch -c test/acc-<r>-<RUN_ID>`), like the branch step of `/pull-request/create`.
- `COMMIT <pathspecs> "<message>"` → `/repository/check` then stage only the given pathspecs + commit (never any secret, state, `.tfvars`, binary, or `work/` file). Nothing to commit → report it, not an error.
- `PUSH` → `/repository/commit-push` (push only, never `--force`).
- `PR` → `/pull-request/create` (PR `test/acc-<r>-<RUN_ID>` → `main`, body `<WORK_DIR>/REPORT.md`).

# Step 1 — Git
- `/repository/status` (`INSPECT`). STOP if the tree is not clean (ask to commit or stash), or if the identity does not match the remote (`github.com` → `k9fr4n <franck.sallet@gmail.com>`): never modify the global identity.
- `BRANCH` set: check the current branch is `BRANCH` (otherwise STOP), no `BRANCH` operation. Otherwise: the `BRANCH` operation above.
- `mkdir -p <WORK_DIR>`.

# Step 2 — Pipeline
After each call, read its ```status``` block before continuing. Always pass `RESOURCE, RUN_ID, WORK_DIR, LAB_DIR`.

1. **acc/lab-preflight** `MODE=initial`. `status: failed` → STOP (nothing was created on 203).
2. **acc/scenario-designer** with `HAS_RESOURCE, HAS_DATASOURCE, SCENARIOS, FOCUS, AVOID`. Check that `scenario_count > 0`.
3. **acc/lab-runner** `MODE=run`. `blocked` → Step 4 (cleanup) then STOP with the infra diagnosis.
4. If `fail == 0` → jump to Step 3.5 (no fix).
5. **acc/bug-analyst** `MODE=triage ATTEMPT=1`.
   - `COMMIT=step`: `/repository/commit-push` of `test/acc/<r>` with `"test(acc): <r> regression scenarios"`.
   - No `provider_bugs_open` or `FIX=false` → Step 3.5.

# Step 3 — Fix loop (MAX_ATTEMPTS = 3)
While `provider_bugs_open` remain and `attempt < 3`:
1. **provider-coder** `MODE=fix, KIND=<resource if HAS_RESOURCE else datasource>, FEEDBACK_SOURCE=acceptance, FEEDBACK_FILE=<WORK_DIR>/findings.yaml, FINDING_IDS=<open ids, critical/high first>, WORK_DIR, ATTEMPT=<attempt+1>`.
   - `ESCALATE:` or `status: failed` → leave the loop, remaining findings marked open.
   - `COMMIT=step`: `/repository/commit-push` of `internal/` with `"fix(<r>): <summary> (acc F<NN>…)"`.
2. `/repository/review` of the attempt's diff (`git diff HEAD~1` with `COMMIT=step`, `git diff -- internal/` with `COMMIT=cycle`): request correction, security (PowerShell escaping, secrets), regressions. Blocking findings → add to the next attempt's feedback without counting a new run (`/delivery/fix` loop: provider-coder = developer, lab-runner rerun = tester, reviewer = review).
3. **acc/lab-preflight** `MODE=rebuild`.
4. **acc/lab-runner** `MODE=rerun SCENARIO_IDS=<failed scenarios + regress-* + lifecycle/idempotence scenarios> ATTEMPT=<attempt+1>`.
5. **acc/bug-analyst** `MODE=triage ATTEMPT=<attempt+1>` (updates finding statuses, adds new regressions; with `COMMIT=step`, `/repository/commit-push` of `test/acc/<r>` with `"test(acc): <r> regression scenarios (attempt <n>)"` if needed).

When attempts are exhausted, remaining open findings stay documented: attempt nothing more.

# Step 3.5 — Cleanup (ALWAYS run, even after a STOP mid-pipeline)
**acc/lab-runner** `MODE=cleanup`. Any `leftovers` → flag them clearly in the final summary.

# Step 3.6 — Cycle commit (`COMMIT=cycle` only)
- Fixes validated by a green rerun: `/repository/commit-push` of `internal/ test/acc/<r>` with `"fix(<r>): acc cycle <CYCLE> — <fixed ids>"`.
- No validated fix but regression scenarios: `/repository/commit-push` of `test/acc/<r>` with `"test(acc): <r> cycle <CYCLE> regression scenarios"`.
- Unvalidated changes in `internal/` (attempts exhausted, ESCALATE): `git stash push -m "acc-<r>-cycle<CYCLE>-unvalidated" -- internal/` via `git-operator` **before** committing, and record the stash reference in the report. The tree must be clean on cycle exit.

# Step 4 — Report
**acc/bug-analyst** `MODE=report`. `WORK_DIR/REPORT.md` is gitignored: its content feeds the PR and the summary.

# Step 5 — PR
Driven mode (`BRANCH` set): no push nor PR, `/terraform/acc-cycles` handles it.

Open a PR only if `PR=true` **and** at least one `fix(<r>)` commit was validated by a green rerun. Otherwise: no push, show the report, the branch, and `WORK_DIR`.
1. `/repository/commit-push` (push only).
2. `/pull-request/create` with the title `fix(<r>): acceptance campaign <RUN_ID>` (body: `<WORK_DIR>/REPORT.md`).
Show the URL returned by the command.

# Orchestrator rules
- One resource per invocation, twin data source included when it exists.
- Never chain two subagents without reading the previous ```status``` block (or git agent report).
- No mutating `git` or `gh` command run by yourself: only via the global commands (which delegate to git-operator and pr-manager).
- Never commit `work/`, state, `.tfvars`, secrets, or binaries. Only `internal/**` (fixes) and `test/acc/<r>/**` (regressions) are versioned.
- Never force-push, never overwrite work without a report.
- Never claim a test passed without the lab-runner report proving it. If a step could not run, say so and explain why.

# Final summary
Table: scenarios (pass/fail/infra/forbidden), findings by severity and status, commits, PR URL (or why none), leftovers on 203, `REPORT.md` path.

Always end with this block, read by `/terraform/acc-cycles`:
```cycle-status
status: <done|blocked|failed>
cycle: <CYCLE or empty>
run_id: <RUN_ID>
work_dir: <WORK_DIR>
scenarios: {total: N, pass: N, fail: N}
provider_bugs_found: [<ids>]
provider_bugs_fixed: [<ids>]
provider_bugs_open: [<ids>]
commit: <cycle commit sha, or empty>
stash: <unvalidated-fix stash ref, or empty>
leftovers: [<objects left on 203>]
```
