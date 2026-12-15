---
description: Generate a Windows Terraform resource (plus its twin data source when pertinent) or data source end to end (spec → schema → impl → tests → audit/docs → acceptance → PR) by delegating to the dedicated windows-builder agent in an isolated worktree. Multiple parallel invocations = multiple builders.
argument-hint: RESOURCE=windows_<name> DESCRIPTION="..." [KIND=resource|datasource] [DS=true|false] [ACC=true|false] [CYCLES=3] [STOP_WHEN_CLEAN=2] [PR=true|false]
---

You are the **dispatcher** for `terraform-provider-windows` resource generation. You generate NO code, spec, test, or doc yourself: you validate the arguments, create an **isolated worktree** with its branch, then delegate all the work to a **single** call to the `windows-builder` subagent. The builder orchestrates the 5 build subagents (`win-spec-analyst` → `schema-architect` → `provider-coder` → `test-engineer` → `quality-gate`), the acceptance campaign (`acc/*`, cycle mode), and the PR via the global git agents.

Raw input: `$ARGUMENTS`

# Step 0 — Parse & validate
Extract from `$ARGUMENTS`:
- `RESOURCE` — **required**. Normalize: if the `windows_` prefix is missing, add it. `<r>` = RESOURCE without `windows_`.
- `DESCRIPTION` — **required**, free text (1-3 sentences: what the resource manages, target Windows API if known).
- `KIND` — default `resource`. If present and ∉ {`resource`,`datasource`} → STOP, show the usage, do nothing else.
- `DS` — default `true`. Only applies when `KIND=resource`: also generate the twin data source in the same delivery when the spec judges it pertinent (same type name, client reused, covered by the same acceptance cycles). `DS=false` = resource only (legacy behavior). Ignored when `KIND=datasource`.
- `ACC` — default `true`. `false` = skip the acceptance phase (PR without live validation; reserve for when the lab is unavailable).
- `CYCLES` — default `3`, between 1 and 10. Passed to the builder for the acceptance phase.
- `STOP_WHEN_CLEAN` — default `2`. `0` = never. Passed to the builder.
- `PR` — default `true`. Passed to the builder.

# Step 1 — Isolated worktree (parallelism prerequisite)
Each builder works in its own worktree: never two generations on the same checkout (near-certain conflicts on `internal/provider/provider.go`).

```bash
ts=$(date -u +%y%m%d%H%M)   # exactly 10 digits
```

- `KIND=resource`   → `BRANCH=feat/windows-<r>-$ts`
- `KIND=datasource` → `BRANCH=feat/windows-<r>-ds-$ts`
- `WORKTREE=<repo>-<r>[-ds]-$ts` next to the repo (same parent, e.g. `../terraform-provider-windows-<r>-<ts>`).

Git delegation via the **global commands** (files under `~/.config/opencode/commands/`, re-read and apply them; executed via the git agents with `$PWD` = repo root). The authorization below, passed verbatim to each git agent, counts as prior confirmation for all steps (do not ask again):

Authorization to pass (verbatim): "The user ran `/windows-resource`: they authorize the creation of worktree `<WORKTREE>` from `main` with its branch `<BRANCH>`, the phase commits listed by the builder (including the maturity update commit), pushing this branch to `origin`, and creating a ready PR to `main` on full success. No force-push, no history rewrite, no other branch."

- `INSPECT` → apply `/repository/status` (read-only: tree, remote, identity, ahead/behind). Dirty tree → STOP (ask to commit/stash first). Identity inconsistent with the remote (`github.com` → `k9fr4n <franck.sallet@gmail.com>`) → STOP, never modify the global identity.
- `WORKTREE` → apply `/repository/worktree create <WORKTREE> <BRANCH>` (from an up-to-date `main`: `/repository/sync` first if needed).

Always read each command's report before continuing; an unverified operation = STOP.

# Step 2 — Single delegation to the builder
One subagent call, then wait for its ```resource-status``` block:

**windows-builder** with: `WORKTREE, BRANCH, RESOURCE, KIND, DS, DESCRIPTION, ACC, CYCLES, STOP_WHEN_CLEAN, PR`.

Never run two builders in the same session. To generate N resources in parallel: N distinct `/windows-resource` sessions (one per resource) — each session creates its worktree and its builder, no shared state.

# Step 3 — Result relay
The builder always ends with a block:

```resource-status
resource: <windows_<r>>
status: <done|blocked|failed>
branch: <BRANCH>
worktree: <WORKTREE>
pr_url: <PR URL or empty>
unit: {coverage_pct: X}
acceptance: {cycles_executed: N, bugs_fixed: [...], bugs_open: [...]}
datasource: {included: <bool>, reason: <...>}
maturity: {level: <Mature|Partial|unchanged>, commit: <sha or empty>}
```

- `status: done` → show the summary + the PR URL + the twin datasource outcome (included or skipped + reason) + the maturity update (`<r>` → level, commit). Remind that the worktree stays in place until merge (`git worktree remove <WORKTREE>` after merge).
- `blocked` / `failed` → show the failed step, the reports pointed to by the builder (`test_report.yaml` / `audit_report.yaml` / `REPORT.md`), and the branch and worktree left as-is for inspection. Do NOT request any push or PR in place of the builder.

# Dispatcher rules
- You generate NO code/spec/test/doc yourself — you delegate everything to the builder.
- No mutating `git` or `gh` command run by yourself: only via the global commands (which delegate to git-operator, git-inspector for reading).
- One invocation = one resource (plus its twin datasource when `DS=true` and pertinent) or one standalone data source.
- The worktree is never removed by you: it is up to the builder (on failure without PR: left for inspection) or to the user after merge.
