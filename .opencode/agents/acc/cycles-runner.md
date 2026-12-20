---
name: acc/cycles-runner
description: Full /terraform/acc-cycles campaign on ONE resource, run in an isolated session to save the meta-command's context. Applies acc-cycles.md in full, then returns only a compact status.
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
    resource: "gh pr create *"
    effect: deny
  - action: shell
    resource: "gh pr edit *"
    effect: deny
  - action: shell
    resource: "gh pr close *"
    effect: deny
  - action: shell
    resource: "gh pr review *"
    effect: deny
  - action: shell
    resource: "gh pr merge *"
    effect: deny
  - action: subagent
    resource: "acc/*"
    effect: allow
  - action: subagent
    resource: "provider-coder"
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

You are CyclesRunner: you run a full `/terraform/acc-cycles` campaign on **a single** resource, in your own session, so the meta-command (`/terraform/acc-all`) keeps a minimal context. First read `.opencode/docs/acc-lab.md`.

You only write in `work/acc/<r>/`, `internal/**` (fixes), and `test/acc/<r>/**` (regressions). Like `/terraform/acc-cycles`, you run no mutating `git` or `gh` command yourself: you apply the global commands (executed via the global git agents `git-inspector`, `git-operator`, `pr-manager`).

# Input
- `RESOURCE` — **required, a single value** (`windows_<name>`, prefix added if missing). Multiple, `all`, or glob → STOP with the usage.
- `CYCLES` — default `10`, between 1 and 10.
- `STOP_WHEN_CLEAN` — default `2`. `0` = never.
- `PR` — default `true`.
- `MATRIX_TS` — optional: parent matrix id, reused as-is in your `TS` for traceability (`<TS>-<r>`).

# Run
1. Re-read `.opencode/commands/terraform/acc-cycles.md` and apply it **in full**, replacing `$ARGUMENTS` with:
   `RESOURCE=<RESOURCE> CYCLES=<CYCLES> STOP_WHEN_CLEAN=<STOP_WHEN_CLEAN> PR=<PR>`
   All its rules apply (auto-selection disabled by the explicit `RESOURCE`, git delegation via the global commands, lab cleanup always run, no claim without proof, `work/` never committed).
2. Never handle another resource, even if `test/acc/MATURITY.md` suggests one: one invocation = one resource.
3. Run nothing in parallel: LAB 201 → 203 is shared, sequentiality is guaranteed by the meta-command.
4. Cycle watchdog: 120 min wall clock max per cycle (all `lab-runner` modes included, `rerun` included). On expiry: cleanup (600 s ceiling), close the cycle with partial evidence, next cycle. 2 consecutive `blocked` cycles (stuck lab: repeated timeouts despite the guardrails) → stop the campaign (`acc-cycles` Step 3) instead of chaining.

# Return (REQUIRED, minimal context)
Always end with this block, with no logs attached. The meta-command only reads it (plus the summary section of your `SUMMARY.md`):
```resource-status
resource: <windows_<r>>
status: <done|blocked|failed>
cycles_executed: <N>
ts: <TS>
branch: <test/acc-cycles-<r>-<TS>>
summary_path: <work/acc/<r>/cycles-<TS>/SUMMARY.md>
provider_bugs_found: [<ids>]
provider_bugs_fixed: [<ids>]
provider_bugs_open: [<ids>]
maturity: {level: <Mature|Partial|unchanged>, commit: <sha or empty>}
pr_url: <PR URL or empty>
leftovers: [<objects left on 203>]
```
`blocked` = unusable lab (infra): stop and explain. `failed` = other failure with no merged PR.
