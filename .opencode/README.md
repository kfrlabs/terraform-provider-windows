# .opencode/

Project-local OpenCode V2 customizations for this repository. OpenCode is the only agent harness configured here.

- `agents/` — Markdown agent definitions, discovered as `.opencode/agents/<name>.md`.
  A nested path becomes part of the agent id (e.g. `.opencode/agents/acc/lab-runner.md` -> `acc/lab-runner`).
- `agents/windows-builder.md` — dedicated per-resource builder (one builder = one resource = one worktree, parallelizable).
- `commands/` — Markdown slash-command templates, discovered as `.opencode/commands/<name>.md`.
  A nested path becomes a namespaced command (e.g. `.opencode/commands/terraform/acc-resource.md` -> `/terraform/acc-resource`).
- `docs/` — shared reference material read by agents (not discovered by OpenCode).

Reference: https://opencode.ai/v2/docs/agents and https://opencode.ai/docs/commands

## `/windows-resource` — generate a resource (+ twin datasource) or data source

Thin dispatcher (`commands/windows-resource.md`): parses `RESOURCE DESCRIPTION [KIND] [DS] [ACC] [CYCLES] [STOP_WHEN_CLEAN] [PR]`,
creates an isolated worktree `../<repo>-<r>[-ds]-<ts>` with branch `feat/windows-<r>[-ds]-<ts>`, then delegates
everything to **one** `windows-builder` subagent. Run one `/windows-resource` session per resource to build in parallel.
With `KIND=resource` (default), the twin data source (same type name) is co-generated in the same delivery when the
spec judges it pertinent (`DS=false` opts out to resource-only).

Real orchestrator (`agents/windows-builder.md`, runs inside the worktree): drives five build subagents
(`win-spec-analyst` → `schema-architect` → `provider-coder` → `test-engineer` → `quality-gate`,
fix-loop capped at 3 attempts), a global `reviewer` pass, then a live acceptance campaign by applying
`commands/terraform/acc-cycles.md` on the same branch (`BRANCH=<BRANCH> COMMIT=cycle`, `PR=false`),
and finally pushes + opens the PR via the global git agents. Skipped only with `ACC=false`.

## `/terraform/acc-resource` — acceptance campaign on one resource

Orchestrator: `commands/terraform/acc-resource.md`. It runs a real Terraform CLI
campaign from LAB 201 against LAB 203 for exactly one resource, plus its twin data
source when it exists. Lab facts (hosts, build, run layout, safety rules) live in
`docs/acc-lab.md`.

| Step | Agent |
|---|---|
| Lab checks, cross-compile, upload, smoke | `acc/lab-preflight` |
| Scenario matrix and HCL | `acc/scenario-designer` |
| Real runs, verification on 203, cleanup | `acc/lab-runner` |
| Triage, minimal repro, root cause, regression scenario, final report | `acc/bug-analyst` |
| Fix (`FEEDBACK_SOURCE=acceptance`) | `provider-coder` |
| Diff review | `reviewer` (global) |

Run artifacts stay in `work/acc/<r>/<run_id>/` (gitignored); regression scenarios are
versioned under `test/acc/<r>/`.

## `/terraform/acc-cycles` — repeated campaigns on one resource

Orchestrator: `commands/terraform/acc-cycles.md`. It runs `/terraform/acc-resource`
several times in a row on the same resource and branch (`test/acc-cycles-<r>-<ts>`), with
different `SCENARIOS`/`FOCUS` per cycle (driven mode: `BRANCH=…`, `COMMIT=cycle`), each
validated cycle producing one commit pushed right away; the PR opens at the
end with `work/acc/<r>/cycles-<ts>/SUMMARY.md` as body. Without `RESOURCE`, it
auto-selects one resource from `test/acc/MATURITY.md` (lacunes first, never
`risk: forbidden`, never already mature) and updates that matrix in a final
`docs(acc)` commit.

Subagents never touch git. Orchestrators decide branches, commits and PRs but apply the
global commands (`/repository/status`, `/repository/check`, `/repository/commit-push`,
`/repository/review`, `/repository/worktree`, `/repository/sync`, `/pull-request/create`,
`/pull-request/merge`), executed via the global agents (`git-inspector`, `git-operator`,
`pr-manager`, `reviewer`), passing the user's authorization explicitly as pre-approval.
Fix loops follow `/delivery/fix` semantics (diagnose → narrow fix → test → review) with
the specialized agents (`provider-coder` = developer, `test-engineer` = tester).
Spec intake follows the `/issue/plan` grid (requirements, acceptance criteria, risks, tests).
