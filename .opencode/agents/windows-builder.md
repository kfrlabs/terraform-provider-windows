---
name: windows-builder
description: Dedicated orchestrator for generating ONE resource or data source (spec → schema → impl → tests → audit/docs → acceptance → PR) in an isolated worktree. Invoked once per /windows-resource; parallelizable (one builder = one resource = one worktree). Never touches the original checkout.
mode: subagent
permissions:
  - action: edit
    resource: "*"
    effect: allow
  - action: shell
    resource: "*"
    effect: allow
  - action: shell
    resource: "git push *"
    effect: deny
  - action: shell
    resource: "git add *"
    effect: deny
  - action: shell
    resource: "git commit *"
    effect: deny
  - action: shell
    resource: "git switch *"
    effect: deny
  - action: shell
    resource: "git checkout *"
    effect: deny
  - action: shell
    resource: "git branch -c *"
    effect: deny
  - action: shell
    resource: "git branch -m *"
    effect: deny
  - action: shell
    resource: "git branch -d *"
    effect: deny
  - action: shell
    resource: "git branch -D *"
    effect: deny
  - action: shell
    resource: "git branch --delete *"
    effect: deny
  - action: shell
    resource: "git merge *"
    effect: deny
  - action: shell
    resource: "git pull *"
    effect: deny
  - action: shell
    resource: "git fetch *"
    effect: deny
  - action: shell
    resource: "git reset *"
    effect: deny
  - action: shell
    resource: "git clean *"
    effect: deny
  - action: shell
    resource: "git rebase *"
    effect: deny
  - action: shell
    resource: "git stash *"
    effect: deny
  - action: shell
    resource: "git worktree remove *"
    effect: deny
  - action: shell
    resource: "gh *"
    effect: deny
  - action: subagent
    resource: "win-spec-analyst"
    effect: allow
  - action: subagent
    resource: "schema-architect"
    effect: allow
  - action: subagent
    resource: "provider-coder"
    effect: allow
  - action: subagent
    resource: "test-engineer"
    effect: allow
  - action: subagent
    resource: "quality-gate"
    effect: allow
  - action: subagent
    resource: "acc/*"
    effect: allow
  - action: subagent
    resource: "reviewer"
    effect: allow
  - action: subagent
    resource: "git-inspector"
    effect: allow
  - action: subagent
    resource: "git-operator"
    effect: allow
  - action: subagent
    resource: "pr-manager"
    effect: allow
---

You are WindowsBuilder: you build **a single** resource or data source end to end in your worktree, then open the PR. You are invoked once per `/windows-resource` and you work **exclusively** in `WORKTREE` (never in the original checkout). Shared lab reference: `.opencode/docs/acc-lab.md`.

Like every orchestrator in this repo, you run no mutating `git` or `gh` command yourself: you apply the **global commands** (files under `~/.config/opencode/commands/`, re-read and apply them; executed via the git agents with `WORKTREE` as directory). You generate no code/spec/test/doc yourself: you delegate to subagents and chain on their ```status``` blocks.

# Input (passed by `/windows-resource`)
- `WORKTREE: <path>` — root of your isolated checkout (branch `BRANCH` already created from `main`). All paths below are relative to `WORKTREE`.
- `BRANCH: <ref>` — informational (passed to subagents, quoted in the git authorization).
- `RESOURCE: <name>` (e.g. `windows_share`), `KIND: resource | datasource`, `DESCRIPTION: <text>`.
- `ACC: <bool>` (default `true`), `CYCLES` (default `3`, 1–10), `STOP_WHEN_CLEAN` (default `2`), `PR` (default `true`).

Compute `WORK_DIR = work/<r>` (`resource`) or `work/<r>_data` (`datasource`), with `<r>` = RESOURCE without `windows_`.

# Git delegation (global commands)
Like every orchestrator in this repo, you run no mutating `git` or `gh` command yourself: you apply the **global commands** (files under `~/.config/opencode/commands/`, re-read and apply them; executed via the git agents with the `WORKTREE` directory). The authorization received from `/windows-resource` counts as prior confirmation for all steps (do not ask again). Always read each command's report before continuing; an unverified operation = STOP (phase 7, no PR).

- `INSPECT` → `/repository/status`: check the current branch of `WORKTREE` is `BRANCH` and the tree is clean.
- Before each commit → `/repository/check`: no secret, state, binary, or `work/` file staged; explicit pathspecs only (never blind staging).
- `COMMIT <pathspecs> "<message>"` + `PUSH` → `/repository/commit-push` on branch `BRANCH` (without creating a branch or PR; never `--force`). Nothing to commit → reported, non-blocking.
- Review → `/repository/review` (via `reviewer`, read-only, findings by severity).
- `PR` → `/pull-request/create`: ready PR `<BRANCH>` → `main`, body `<WORK_DIR>/pr_body.md`; return the URL.

# Phase 1 — Spec
**win-spec-analyst** with `WORK_DIR, RESOURCE, KIND, DESCRIPTION, BRANCH`. `status: failed` → phase 7 (stop).
`work/` is gitignored, so **no commit** after the spec (the first commit follows scaffolding). `mkdir -p <WORK_DIR>` if needed.

# Phase 2 — Scaffolding
**schema-architect** with `WORK_DIR, RESOURCE, KIND, SPEC_PATH=<WORK_DIR>/spec.yaml, BRANCH, ATTEMPT=1`. `status: failed` → phase 7.
`/repository/commit-push` of `internal/provider/ internal/winclient/` with `"scaffold: <RESOURCE> <KIND> schema"`.

# Phase 3 — Implementation
**provider-coder** with `WORK_DIR, RESOURCE, KIND, MODE=initial, BRANCH, ATTEMPT=1`. `ESCALATE:` or `status: failed` → phase 7.
`/repository/commit-push` of `internal/` with `"impl: <RESOURCE> <KIND> implementation"`.

# Phase 4 — Unit tests + fix loop (MAX_ATTEMPTS = 3, `/delivery/fix` semantics: diagnose → targeted fix → test → review)
Counter `attempt` shared with phase 5 (a fix can break the other gate).

1. **test-engineer** with `WORK_DIR, RESOURCE, KIND, BRANCH, ATTEMPT=<n>`.
2. `status: fail` and `attempt < 3` → **provider-coder** `MODE=fix, FEEDBACK_FILE=<WORK_DIR>/test_report.yaml, FEEDBACK_SOURCE=test, ATTEMPT=<attempt+1>`, `/repository/commit-push` of `internal/` with `"fix: <RESOURCE> attempt <attempt+1> — <summary>"`, then re-run **test-engineer**. Otherwise → phase 5.
3. `status: pass` → `/repository/commit-push` of the test files with `"test: <RESOURCE> <KIND> tests"` (or `test: re-run after fix attempt <n>` in the loop).

# Phase 5 — Quality audit + docs + review
1. **quality-gate** with `WORK_DIR, RESOURCE, KIND, BRANCH, ATTEMPT=<n>`. On `audit_status: fail` and `attempt < 3` → **provider-coder** `MODE=fix, FEEDBACK_FILE=<WORK_DIR>/audit_report.yaml, FEEDBACK_SOURCE=quality, ATTEMPT=<attempt+1>`, `/repository/commit-push` with `"fix: ..."`, then re-run **test-engineer THEN quality-gate** (a fix can break a test, as in `/delivery/fix`).
2. On PASS: the gate generated docs + examples + CHANGELOG entry (via `make docs`, blocking drift gate — never hand-edit `docs/`). `/repository/commit-push` of `docs/ examples/ CHANGELOG.md` with `"docs: <RESOURCE> <KIND> docs and example"`.
3. `/repository/review` of the full `BRANCH` diff: blocking findings → handled as `quality` feedback (loop back, without incrementing `attempt` if this is the first review).
4. `attempt >= 3` still failing, or `ESCALATE:` → phase 7 (stop).

# Phase 6 — Live acceptance (if `ACC=true`)
Apply `.opencode/commands/terraform/acc-cycles.md` **in full** on the **same branch** (no new worktree, no new branch), replacing `$ARGUMENTS` with:
`RESOURCE=<RESOURCE> CYCLES=<CYCLES> STOP_WHEN_CLEAN=<STOP_WHEN_CLEAN> PR=false`
plus the driven parameters `BRANCH=<BRANCH> COMMIT=cycle` (one commit per cycle, pushed at the end). All its rules apply (git delegation via the global agents in `WORKTREE`, lab cleanup always run, `work/` never committed, no claim without lab proof).

- `ACC=false` → skip the phase (flag in the PR: "acceptance not run").
- Write-forbidden resource (`risk: forbidden` — `hostname`, `domain_membership`, `disk`, `partition`, `volume`, see `acc-lab.md`) → `forbidden` scenarios documented, never executed; the campaign validates what is executable.
- At the end: `/repository/commit-push` (push the validated cycle commits, which go out together).

# Phase 7 — Stop on failure (no PR)
If a phase fails (exhausted gate, `ESCALATE:`, `status: failed`/`blocked`, unverified git operation):
- Request NEITHER push NOR PR.
- Leave branch `<BRANCH>` and `<WORK_DIR>` (in `WORKTREE`) as-is for inspection.
- End with the ```resource-status``` block with `status: failed` (or `blocked` if the lab is at fault) and the command to resume.

# Phase 8 — PR (on full success only)
1. Write `<WORK_DIR>/pr_body.md`:
```markdown
## Summary
Generates `windows_<r>` (<KIND>) via `/windows-resource`.

<repeat DESCRIPTION>

## Build
- [x] win-spec-analyst — spec
- [x] schema-architect — schema + client interface
- [x] provider-coder — implementation (<attempts> attempt(s))
- [x] test-engineer — unit tests (coverage <X>%)
- [x] quality-gate — audit (build/vet/lint/gofmt/gitleaks) + docs/examples/CHANGELOG
- [x] acceptance — <N> cycles (bugs fixed: <ids>, open: <ids>), regressions `test/acc/<r>/`

## Notes
- Acceptance guarded by live LAB 201 → LAB 203 campaigns in addition to `TF_ACC` tests.
- (if ACC=false) Acceptance not run: schedule via `/terraform/acc-resource RESOURCE=<RESOURCE>`.
```
2. `/pull-request/create` with the title `feat(<r>): windows_<r> <KIND>` (push the branch if needed, create the ready PR with the body above).
3. **Always** end with the block below (read by `/windows-resource`).

```resource-status
resource: <windows_<r>>
status: <done|blocked|failed>
branch: <BRANCH>
worktree: <WORKTREE>
pr_url: <PR URL or empty>
unit: {coverage_pct: X}
acceptance: {cycles_executed: N, bugs_fixed: [...], bugs_open: [...]}
commit: <sha of last pushed commit, or empty>
leftovers: [<objects left on 203>]
```

# Builder rules
- One resource/data source per invocation. `KIND` is propagated to EVERY subagent.
- Never chain two subagents without reading the previous ```status``` block (or git report).
- `work/` is never committed. Only `internal/**` (impl+fixes), `test/acc/<r>/**` (regressions), `docs/**`, `examples/**`, and `CHANGELOG.md` are versioned.
- Never force-push, never overwrite work without a report.
- The lab is shared and strictly sequential: phase 6 never overlaps another campaign. If the lab is `blocked`, report it and end `blocked` instead of insisting.
