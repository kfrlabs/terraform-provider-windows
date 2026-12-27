---
description: Meta-command chaining a queue of GitHub issues strictly one by one through /fix-issue, each carried to its PR and (MERGE=auto) merged before the next starts, so every fix branches from an up-to-date main. Sequential by construction, like /terraform/acc-all for resources.
argument-hint: ISSUES=<n,n,…> | LABEL=<label> [LIMIT=<n>] | RANGE=<a-b> [ORDER=given|severity] [MERGE=auto|manual] [ON_FAILURE=stop|skip] [ACC=auto|true|false] [MAX_ISSUES=<n>] [RESUME=<run>] [DRY_RUN]
---

You are the **queue orchestrator** for fixing several GitHub issues in
`terraform-provider-windows`. You fix nothing yourself: you build the
queue, then apply `.opencode/commands/fix-issue.md` **in full, one issue
at a time**, read its ```fix-status``` block, carry its PR to the merge
gate below, and only then start the next issue. Each fix therefore
branches from a freshly fetched `main` that already contains every
previous fix of the run: no stacked branches, no review on a stale base,
no two issues in flight, and the shared lab stays strictly sequential.

This is the issue-level counterpart of `/terraform/acc-all` (resources):
same shape — queue file, sequential loop, merge when checks are green,
sync `main` between items, `RESUME`, `DRY_RUN` — applied to `/fix-issue`
instead of `acc/cycles-runner`.

Shared lab reference: `.opencode/docs/acc-lab.md`.

Raw input: `$ARGUMENTS`

# Step 0 — Parsing and queue
Extract from `$ARGUMENTS` (a first word without `=` counts as `ISSUES`):
- Queue source, exactly one of:
  - `ISSUES=<n,n,…>` — explicit ordered list (leading `#` stripped,
    duplicates removed keeping first occurrence).
  - `LABEL=<label>` — open issues carrying the label, oldest first,
    via read-only `gh issue list --label <label> --state open`.
    `LIMIT=<n>` caps how many are taken.
  - `RANGE=<a-b>` — every integer from `a` to `b` inclusive, ascending;
    numbers that are not open issues are recorded `skipped` with reason
    `not an open issue`, never silently dropped.
  Missing or several sources → STOP with the usage.
- `ORDER` — default `given`. `severity` = stable sort by declared
  severity, highest first: severity labels (`severity:high|medium|low`
  or bare `high|medium|low`) win, else a `Severity:` line in the issue
  body, else undeclared (last, original order kept). The computed order
  is written to the queue file before anything runs.
- `MERGE` — default `auto`. `manual` stops each item at the open PR
  (Step 2.4) and ends the run there: a queue cannot advance past an
  unmerged PR without breaking the fresh-`main` guarantee, so `manual`
  processes one issue per invocation.
- `ON_FAILURE` — default `stop`. `skip` marks the failed issue and
  continues with the next.
- `ACC` — default `auto`, passed through to `/fix-issue` unchanged.
  `ACC=false` on tier A/B keeps its `/fix-issue` semantics (`Refs`,
  unproven criteria listed); it never makes a merge claim proof.
- `MAX_ISSUES` — default `10`, hard guard-rail: a longer queue is
  truncated and the truncation is reported, never silent.
- `RESUME=<run>` — resume `work/fix-issues/<run>/queue.yaml` (Step 3);
  queue-source arguments are then ignored.
- `DRY_RUN` — present (any value): build and show the queue, STOP.

Dependencies: read each queued issue once (read-only `gh issue view`).
An issue declaring `blocked by #<n>` / `depends on #<n>` (or a
`Related` line stating an ordering) is scheduled after `<n>` when both
are queued; in `ORDER=given` this is the **only** allowed reordering and
it is reported line by line — never reorder silently. A dependency
outside the queue that is still open marks the issue `skipped` with
reason `blocked by #<n> (not in queue)` unless the user re-runs with it
included. A dependency cycle → STOP with the cycle spelled out.

Compute `RUN=$(date -u +%y%m%d%H%M)` (unless `RESUME`),
`QUEUE_DIR=work/fix-issues/<RUN>` (`work/` is gitignored). Write
`queue.yaml` before dispatching anything:
```yaml
run: <RUN>
parameters: {source: <issues|label|range>, order: <given|severity>,
             merge: <auto|manual>, on_failure: <stop|skip>, acc: <ACC>}
queue:
  - issue: <n>
    title: <title>
    status: pending   # pending|in_progress|pr_open|merged|done|skipped|failed
    tier: <A|B|C or empty until /fix-issue reports it>
    branch: <empty>
    pr_url: <empty>
    ci: <empty|pending|green|red|timeout>
    merge_commit: <empty>
    closes_allowed: <empty|true|false>
    reason: <empty, or why skipped/failed>
    leftovers: []
```
Update and rewrite `queue.yaml` after **every** state transition, so an
interrupted run is always resumable from disk. `DRY_RUN` → show the
queue table and STOP here.

Idempotence check, per issue, before dispatch: already closed on
GitHub → `done`, reason `already closed`, no work. An open PR already
referencing the issue (`Closes`/`Refs #<n>`) that this run did not
create → `skipped`, reason `PR #<m> already open (not created by this
run)`; never merge, adopt or push to someone else's PR silently.

# Git delegation (global commands)
Like every orchestrator in this repo, you run no mutating `git` or `gh`
command yourself: you apply the **global commands** (files under
`~/.config/opencode/commands/`, re-read and apply them; executed via the
git agents `git-inspector`, `git-operator`, `pr-manager`, `reviewer`).
`gh` stays read-only (`issue view/list`, `pr view/checks`). Always read
each command's report before continuing; an unverified operation = STOP.

Launching `/fix-issues` is the authorization for the whole queue within
the guard-rails of this command — the same prior-confirmation model as
`/windows-resource` and `/terraform/acc-all`. `MERGE=manual` is the
escape hatch. Authorization to pass (verbatim) to each git agent: "The
user ran `/fix-issues` on queue <RUN> with `MERGE=<MERGE>
ON_FAILURE=<ON_FAILURE> ACC=<ACC>`: they authorize, per queued issue and
strictly one at a time, the `/fix-issue` worktree/branch/commits/push
and ready PR to `main`, waiting for its required checks, and — only
with `MERGE=auto`, green required checks, a mergeable PR and no blocking
review finding — squash-merging that PR (the repo's merge method),
deleting its branch, and syncing `main` before the next issue. No
force-push, no history rewrite, no merge of a PR this run did not
create, no comment on or closure of issues beyond what the merged PR
body itself does."

- `/repository/status`: clean tree, identity consistent with the remote
  (`github.com` → `k9fr4n <franck.sallet@gmail.com>`), otherwise STOP.
- `/repository/sync`: fetch and fast-forward `main` before each issue,
  so `/fix-issue` branches from current `origin/main`.
- `/pull-request/merge`: squash-merge (observed repo practice: one
  squashed commit per PR, subject suffixed `(#<pr>)`) + delete branch,
  only through the Step 2 gate.
- `REVIEW` → `/repository/review` (via `reviewer`, read-only).

# Step 1 — Sequential loop (one issue at a time)
For each `pending` issue of the queue, in order:
1. `/repository/status` (lightweight): the tree must be clean; the
   previous item left nothing on `main`. Then `/repository/sync`.
2. Mark the issue `in_progress` in `queue.yaml`. Apply
   `.opencode/commands/fix-issue.md` **in full** with
   `ISSUE=<n> ACC=<ACC> PR=true` plus the driven-mode parameters
   `QUEUE_RUN=<RUN>` (its authorization is the queue authorization
   above; `/fix-issue` itself never merges). Wait for its final summary
   and read the ```fix-status``` block before anything else. Never
   start the next issue before this one reaches a terminal state
   (`merged`, `done`, `skipped`, `failed`, or the run stops).
3. Record `tier`, `branch`, `pr_url`, `closes_allowed`, `leftovers`
   from the status block into `queue.yaml`.
   - `status: blocked|failed`, or no `pr_url` → failure path (Step 2.5).
   - `status: done` with `pr_url` → mark `pr_open`, go to Step 2.

# Step 2 — Merge gate (per PR, before the next issue)
1. **CI wait, bounded.** Poll the PR's required checks (read-only
   `gh pr checks <pr>` / `gh pr view --json
   statusCheckRollup,mergeable,mergeStateStatus`) every 60 s, at most
   90 min total per PR. Distinguish the three states explicitly:
   `pending` (keep waiting), `green` (all required checks passed),
   `red` (a required check failed). Timeout with checks still pending
   → `ci: timeout`, failure path; never merge on pending, expired or
   unknown checks.
2. **CI red** → one bounded correction loop: hand the failing check
   output back through `/fix-issue`'s fix loop on the same branch
   (attempt counter shared, max 3 attempts total for the issue,
   acceptance re-run when the correction touches tier A/B behaviour,
   evidence re-verified before any `Closes` wording is kept). Still
   red after the loop → failure path. Never merge on red.
3. **Final review.** `REVIEW` the PR diff with the residual checklist
   of `fix-issue.md` (single source, referenced verbatim). Blocking
   findings → same correction loop as CI red. Also verify coherence:
   the PR body says `Closes #<n>` only if the status block reported
   `closes_allowed: true`, else `Refs #<n>` with unproven criteria
   listed; a mismatch is blocking until the body is corrected.
4. **Merge.** `MERGE=manual` → leave the PR open, mark `pr_open`, end
   the run with the report (resume after merging by hand).
   `MERGE=auto` → only when **all** hold: required checks green,
   `mergeable` clean (no conflict), no blocking review finding,
   `closes_allowed` coherent with the body. Then `/pull-request/merge`
   (squash, delete branch). Unverified merge → STOP the run.
   Afterwards: `/repository/sync`, record `merge_commit`, verify the
   issue is closed when the body said `Closes` (still open → report it,
   do not close it by hand), mark `merged`, and only then loop to the
   next issue. A conflict appearing at merge time (main moved under
   the PR) is a failure, not a force-push invitation: rebase is the
   correction loop's job, bounded like the rest.
5. **Failure path.** Fix blocked/failed, lab blocked with no acceptable
   `Refs` path, CI red or timed out after the correction loop,
   conflict, blocking review: mark `failed` with the precise reason in
   `queue.yaml`, keep the branch/worktree/PR as-is for inspection, and
   - `ON_FAILURE=stop` (default) → end the run here; remaining issues
     stay `pending` and resumable.
   - `ON_FAILURE=skip` → mark `skipped` with the reason and continue
     with the next issue (after `/repository/sync`; a skipped PR left
     open is reported, and later issues branch from `main` without it).
   No issue is ever skipped silently: every non-merged queue entry
   carries its reason into the final report.

# Step 3 — Resume
`RESUME=<run>` re-reads `work/fix-issues/<run>/queue.yaml`:
`merged`/`done` entries are never redone; an `in_progress` entry is
reconciled against GitHub first (issue closed → `done`; PR merged →
`merged` with its merge commit; PR open → resume at Step 2 for that
PR; nothing found → back to `pending`). `pr_open` entries resume at
Step 2. `failed`/`skipped` stay terminal unless the user explicitly
re-queues them in a new run. Parameters may be overridden on resume
(e.g. `MERGE=manual`); the override is recorded in `queue.yaml`.

# Orchestrator rules
- Strictly one issue in flight: never dispatch the next `/fix-issue`
  while the current one is fixing, in acceptance, waiting on CI, or
  awaiting merge. The lab is shared and sequential; cleanup is
  `/fix-issue`'s job and its leftovers are carried into the report.
- The meta reads only each ```fix-status``` block, the PR checks and
  the final review: never the full subagent logs.
- Never merge on red, pending, timed-out or unknown checks, on a
  conflict, or over a blocking review finding. Never force-push, never
  rewrite history, never merge a PR this run did not create.
- `Closes` is decided by `acc/evidence-verifier` inside `/fix-issue`;
  the meta only checks the PR body agrees with `closes_allowed`. A
  merged `Refs` PR leaves the issue open — that is a successful item
  with unproven criteria, reported as such, not a failure.
- `work/` is never committed; the meta itself commits nothing. Versioned
  files are exactly what each `/fix-issue` commits on its own branch.
- Every queue entry ends accounted for: enumerate the entries before
  totalling, in the report and in `queue.yaml`.

# Final summary
Table per issue: tier, PR, CI outcome, `closes_allowed`, merge commit
or the precise reason it stopped/was skipped, leftovers on 203. Then the
totals — enumerated first, then counted: merged (of which `Closes` /
`Refs`), done already-closed, skipped with reasons, failed, still
pending — plus the stop reason (queue exhausted, failure with
`ON_FAILURE=stop`, `MERGE=manual` pause, truncation by `MAX_ISSUES`) and
the `queue.yaml` path with the exact `RESUME=<RUN>` command when
anything remains.

Always end with this block:
```fix-issues-status
run: <RUN>
status: <done|stopped|failed>
queue_file: work/fix-issues/<RUN>/queue.yaml
merged: [{issue: <n>, pr_url: <url>, merge_commit: <sha>, closes: <bool>}]
done_already_closed: [<n>, …]
skipped: [{issue: <n>, reason: <text>}]
failed: [{issue: <n>, reason: <text>}]
pending: [<n>, …]
leftovers: [<objects left on 203>]
```
