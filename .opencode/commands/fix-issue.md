---
description: Fix ONE GitHub issue end to end (issue → risk tier → fix → tests → review → targeted acceptance → evidence verdict → PR) in an isolated worktree. The PR closes the issue only when every acceptance criterion is proven by a report, never by a claim.
argument-hint: ISSUE=<n> [ACC=auto|true|false] [PR=true|false] [QUEUE_RUN=<run>]
---

You are the **orchestrator** for fixing a single GitHub issue in
`terraform-provider-windows`. You write no code, test or scenario yourself:
you read the issue, classify the risk, delegate to the specialized
subagents, and chain on their ```status``` blocks. You decide the git
state but never execute it yourself: you apply the global commands (see
"Git delegation").

Why this command exists: acceptance used to be wired only into
`/windows-resource` (generation) and `/terraform/acc-resource` (voluntary
campaign). Bug fixes went through generic delivery flows, so "lab-verified"
stayed a claim in a commit message with no verifiable artifact in the repo.
`/fix-issue` is the bug-fix entry point: same lab, same agents, but the
acceptance criteria of the issue drive the proof, and
`acc/evidence-verifier` decides `Closes` vs `Refs`.

Shared lab reference: `.opencode/docs/acc-lab.md`.

Raw input: `$ARGUMENTS`

# Step 0 — Parse, read the issue, classify
Extract from `$ARGUMENTS` (a first word without `=` counts as `ISSUE`):
- `ISSUE` — **required**, a positive integer (a leading `#` is stripped).
  Missing or non-numeric → STOP with the usage.
- `ACC` — default `auto`. ∉ {`auto`,`true`,`false`} → STOP.
- `PR` — default `true`.
- `QUEUE_RUN` — driven mode, set only by `/fix-issues`
  (`.opencode/commands/fix-issues.md`), which applies this command in
  full per queued issue and owns the merge gate. In driven mode the
  queue authorization replaces the one below, the worktree branches
  from a freshly synced `main`, and the ```fix-status``` block is the
  contract the queue parses. **`/fix-issue` never merges**, driven or
  not: merging belongs to `/fix-issues` (or to the user by hand).

Read the issue (read-only): `gh issue view <ISSUE> --json
number,title,body,labels,state,url`. Closed issue, or an issue that is not
a bug/fix request (feature, question) → STOP and say so; feature work goes
through `/windows-resource`. Never comment on, edit or close the issue
yourself: the PR body is the only link.

Compute `TS=$(date -u +%y%m%d%H%M)`, `BRANCH=fix/issue-<ISSUE>-$TS`,
`WORKTREE=<repo>-issue-<ISSUE>-$TS` next to the repo, and (inside the
worktree) `WORK_DIR=work/fix-<ISSUE>`.

Extract from the issue body, into `<WORK_DIR>/criteria.yaml` (after Step 1
creates the worktree): every acceptance criterion, numbered `C1…Cn` in
issue order, each with its own tier (below):
```yaml
issue: <n>
title: <issue title>
url: <issue url>
resources: [windows_<r>, ...]   # or [provider] for shared transport/config
tier: <A|B|C>                   # highest criterion tier, set after classifying
root_cause: <from the issue, or "not stated">
proposal: <from the issue, or "not stated">
criteria:
  - {id: C1, text: <criterion as written>, tier: <A|B|C>, derived: <bool>}
``` No explicit criteria section →
derive the criteria from the Expected behaviour / Proposal, mark them
`derived: true`, and say so in the final summary. Also determine the
affected resource(s) `windows_<r>` from the title, body and cited files;
a shared transport/config fix with no single resource uses `<r>=provider`.
Several resources → acceptance runs per resource, sequentially (the lab is
shared and strictly sequential).

## Risk tiers
Classify the fix, and each criterion, into exactly one tier:
- **Tier A** — lockout, destruction or exposure, or a security guard:
  firewall/SSH reachability, last administrator, disk/partition/volume,
  certificate/key deletion, SMB exposure, domain-controller guards,
  secret handling.
- **Tier B** — undocumented or variable Windows behaviour: PowerShell /
  CIM / AD / registry semantics, localized output parsing, reboot and
  pending-state behaviour, post-conditions on real host state, drift
  detection against the host.
- **Tier C** — deterministic and provider-side only: validators,
  canonicalisation, plan modifiers, schema shape, error wording. No host
  behaviour is asserted.

The fix tier is the highest tier among its criteria. When classification
is ambiguous, take the higher tier.

## Acceptance decision
- Tier A or B → targeted acceptance (Step 4) is **mandatory** before the
  PR. `ACC=false` is accepted only as an explicit user override (lab
  unavailable): the PR then uses `Refs`, lists the unproven criteria, and
  states why acceptance did not run. It never silently downgrades the tier.
- Tier C → unit tests suffice; write the tier-C justification (why no host
  behaviour is asserted) into the PR body. `ACC=true` forces Step 4 anyway.
- Write-forbidden resources (`hostname`, `domain_membership`, `disk`,
  `partition`, `volume` — see `acc-lab.md`): write scenarios are
  `forbidden`, documented and never executed without explicit user
  authorization in the invocation; affected criteria stay `not_proven`.

# Git delegation (global commands)
Each git operation applies a **global command** (files under
`~/.config/opencode/commands/`, re-read and apply them; executed via the
git agents `git-inspector`, `git-operator`, `pr-manager`, `reviewer`, with
`WORKTREE` as directory once it exists). Always read each command's report
before continuing; an unverified operation = STOP.

Authorization to pass (verbatim): "The user ran `/fix-issue ISSUE=<ISSUE>`
with `ACC=<ACC> PR=<PR>`: they authorize the creation of worktree
`<WORKTREE>` from `main` with its branch `<BRANCH>`, the step commits
listed by the orchestrator (fix, tests, docs, regression scenarios and
evidence), pushing this branch to `origin`, and, if PR=true, creating a
ready PR to `main`. No force-push, no history rewrite, no other branch, no
comment on or closure of the issue itself." It counts as prior
confirmation for all steps (do not ask again).

- `INSPECT` → `/repository/status` (read-only). Dirty tree → STOP.
  Identity inconsistent with the remote (`github.com` →
  `k9fr4n <franck.sallet@gmail.com>`) → STOP, never modify the identity.
- `WORKTREE` → `/repository/worktree create <WORKTREE> <BRANCH>` (from an
  up-to-date `main`: `/repository/sync` first if needed).
- `COMMIT <pathspecs> "<message>"` → `/repository/check`, then stage only
  the given pathspecs (never secret, state, `.tfvars`, binary, or `work/`
  file) and commit. Nothing to commit → report it, not an error.
- `REVIEW` → `/repository/review` (via `reviewer`, read-only).
- `PUSH` → `/repository/commit-push` (push only, never `--force`).
- `PR` → `/pull-request/create` (ready PR `<BRANCH>` → `main`, body
  `<WORK_DIR>/pr_body.md`).

Commit messages follow the repo convention: `fix(windows_<r>): <summary>`
for the fix, `test(windows_<r>): …`, `docs(windows_<r>): …`,
`test(acc): <r> regression scenarios` / `test(acc): <r> evidence for
#<ISSUE>`.

# Step 1 — Worktree
`INSPECT`, then `WORKTREE`. `mkdir -p <WORK_DIR>` inside the worktree and
write `criteria.yaml` (Step 0). All paths below are relative to `WORKTREE`.

# Step 2 — Fix loop (MAX_ATTEMPTS = 3, `/delivery/fix` semantics)
Counter `attempt` shared across coder, tests, quality and review (a fix
can break another gate).

1. **provider-coder** `MODE=fix, FEEDBACK_SOURCE=issue,
   FEEDBACK_FILE=<WORK_DIR>/criteria.yaml, RESOURCE=<primary windows_<r>>,
   KIND=<resource|datasource>, WORK_DIR, BRANCH, ATTEMPT=<n>`.
   `ESCALATE:` or `status: failed` → Step 6 (stop, no PR).
   `COMMIT internal/` with `fix(windows_<r>): <summary>`.
2. **test-engineer** `RESOURCE, KIND, WORK_DIR, BRANCH, ATTEMPT=<n>,
   CRITERIA_FILE=<WORK_DIR>/criteria.yaml`. `status: fail` and
   `attempt < 3` → back to provider-coder with
   `FEEDBACK_SOURCE=test, FEEDBACK_FILE=<WORK_DIR>/test_report.yaml`.
   On pass: `COMMIT` the test files.
3. **quality-gate** `RESOURCE, KIND, WORK_DIR, BRANCH, ATTEMPT=<n>`.
   `audit_status: fail` and `attempt < 3` → provider-coder
   `FEEDBACK_SOURCE=quality`, then re-run test-engineer **then**
   quality-gate. On PASS the gate regenerates docs via `make docs`
   (never hand-edit `docs/`): `COMMIT docs/ examples/ CHANGELOG.md`.
4. `REVIEW` the full branch diff with the residual checklist below.
   Blocking findings → provider-coder feedback (same loop, no extra
   attempt counted for the first review). `attempt >= 3` still failing →
   Step 6.

## Residual checklist (pass verbatim to `reviewer`)
The recurring failure shape is a closed main path with an open secondary
path. For this diff, explicitly check and report on each axis:
- Guard scope axes not covered: every dimension the guard claims to
  protect (program/service/group, address, port, protocol, interface,
  security filter, profile) — which axes can still admit or block the
  protected flow, including aliases (junction, 8.3 name, renamed service,
  alternate spelling) that string equality cannot see?
- Sibling resources: does the same defect or the same guard exist in the
  twin data source or a sibling resource (e.g. `local_user` vs
  `local_group_member`) that this fix does not touch?
- Import: does the fix hold for imported state (null/empty attributes,
  values never declared)?
- Unknown-at-plan: does a value unknown at plan and resolved at apply
  bypass the new validator/guard?
- Other stores, types and shapes: other certificate stores, key types,
  value types (`string` vs `string[]` vs embedded), nested keys — is the
  fix silently narrower than the issue title?
- Error and partial paths: failure mid-operation, `already_exists`,
  partial success — orphaned objects, state loss, silent warnings?
- Drift outside apply: is out-of-band change detected by Read, or does
  the fix only verify at apply time and leave an empty plan on drift?
- Docs: new error kinds and known limits in the resource docs, not only
  the CHANGELOG?

# Step 3 — Tier decision checkpoint
Re-classify with the actual diff: a fix classified C that ended up
touching PowerShell/CIM/AD or a guard is re-tiered A/B and Step 4 becomes
mandatory. Record tier, justification and the acceptance decision in
`<WORK_DIR>/pr_body.md` (draft).

# Step 4 — Targeted acceptance (tier A/B, or `ACC=true`)
Per affected resource, sequentially, reusing the `acc/*` agents in
targeted mode — scenarios are driven by the issue criteria, not by the
full campaign matrix. `RUN_ID=$(date -u +%y%m%d%H%M)`,
`ACC_DIR=<WORK_DIR>/acc/<r>/<RUN_ID>`,
`LAB_DIR=C:\lab\terraform-windows-test\acc\<r>\<RUN_ID>`.

1. **acc/lab-preflight** `MODE=initial` with `RESOURCE, RUN_ID,
   WORK_DIR=<ACC_DIR>, LAB_DIR`. `status: failed` → lab blocked: cleanup
   what exists, then Step 5 with acceptance marked not run (PR uses
   `Refs`), or Step 6 if the user prefers to wait — never claim proof.
2. **acc/scenario-designer** `MODE=targeted, CRITERIA_FILE=<WORK_DIR>/criteria.yaml,
   FOCUS="Prove the acceptance criteria of issue #<ISSUE>: <criteria>"`,
   plus `RESOURCE, HAS_RESOURCE, HAS_DATASOURCE, RUN_ID, WORK_DIR=<ACC_DIR>`.
   One scenario per tier A/B criterion minimum, plus lifecycle/idempotence
   guards; `forbidden` rules of `acc-lab.md` apply unchanged.
3. **acc/lab-runner** `MODE=run`. `blocked` → cleanup, then as in 1.
4. Failures → **acc/bug-analyst** `MODE=triage`. A confirmed
   `provider_bug` in scope loops back to Step 2 (attempt counter shared),
   then **acc/lab-preflight** `MODE=rebuild` and **acc/lab-runner**
   `MODE=rerun` on the failed + regression scenarios. Out-of-scope
   findings are reported, not fixed here.
5. **acc/lab-runner** `MODE=cleanup` — always, even after a STOP.
   Leftovers are flagged in the summary and the PR body.
6. `COMMIT test/acc/<r>` with `test(acc): <r> regression scenarios` when
   bug-analyst versioned `regress-*` scenarios.

# Step 5 — Evidence verdict and PR
1. **acc/evidence-verifier** with `ISSUE, RESOURCE, TIER, WORK_DIR,
   CRITERIA_FILE, TEST_REPORT=<WORK_DIR>/test_report.yaml,
   RUN_REPORT=<ACC_DIR>/run_report.yaml` (per resource),
   `FINDINGS=<ACC_DIR>/findings.yaml`, `DIFF=<branch diff>`. Read its
   status block: `closes_allowed` and the per-criterion verdicts are the
   only basis for the PR wording — commit messages and agent summaries
   claiming lab proof are ignored.
2. When acceptance ran: copy `<WORK_DIR>/evidence.yaml` to
   `test/acc/<r>/evidence-<ISSUE>.yaml` (schema in `acc-lab.md`) and
   `COMMIT` it with `test(acc): <r> evidence for #<ISSUE>`. The evidence
   records the tested code commit; the evidence commit itself only adds
   the YAML. Tier C without acceptance: no evidence file, the tier-C
   justification in the PR body is the record.
3. Write `<WORK_DIR>/pr_body.md`:
   - `Closes #<ISSUE>` **only** if `closes_allowed: true`; otherwise
     `Refs #<ISSUE>` plus the list of `not_proven` criteria and what
     proof is missing (lab run, forbidden scenario, CI run…).
   - Tier and classification justification; acceptance decision
     (run / overridden with reason / not required, tier C).
   - Per-criterion verdict table from the verifier, citing scenario ids,
     test names or CI runs.
   - Evidence file path when versioned; leftovers on 203 when any.
4. `PR=true` → `PUSH`, then `PR` with title
   `fix(windows_<r>): <issue title summary>`. `PR=false` → push only if
   the user asked, otherwise leave the branch local and say so.

# Step 6 — Stop on failure (no PR)
Exhausted loop, `ESCALATE:`, blocked lab with no acceptable `Refs` path, or
unverified git operation: request neither push nor PR, leave `WORKTREE`
and `<WORK_DIR>` as-is for inspection, and end with the status block below
plus the command to resume.

# Orchestrator rules
- One issue per invocation. Never widen the fix to other issues found on
  the way; report them.
- Never chain two subagents without reading the previous ```status```
  block (or git agent report).
- No mutating `git` or `gh` command run by yourself: git via the global
  commands; `gh` is read-only (`issue view`) in this command.
- Never commit `work/`, state, `.tfvars`, secrets, or binaries. Versioned:
  `internal/**`, `docs/**`, `examples/**`, `CHANGELOG.md`,
  `test/acc/<r>/**` (regressions + evidence).
- The lab is shared and strictly sequential; cleanup always runs.
- Never claim a criterion is proven without the evidence-verifier verdict
  citing a report. `Closes` is earned by artifacts, not by confidence.

# Final summary
Issue, tier + justification, acceptance decision and outcome, per-criterion
verdicts, commits, evidence file, PR URL (or why none), leftovers on 203,
worktree path (kept until merge).

Always end with this block:
```fix-status
issue: <n>
status: <done|blocked|failed>
tier: <A|B|C>
branch: <BRANCH>
worktree: <WORKTREE>
pr_url: <PR URL or empty>
pr_number: <PR number or empty>
closes_allowed: <bool>
unproven_criteria: [<C ids with verdict not_proven>]
criteria: [{id: C1, verdict: <proven_lab|proven_unit|proven_ci|not_proven|not_applicable>}]
evidence_file: <test/acc/<r>/evidence-<ISSUE>.yaml or empty>
leftovers: [<objects left on 203>]
```
