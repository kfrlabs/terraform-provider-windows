# regress-F02 — unsetting `account_expires` fails with `inconsistent result after apply`

## Context

F02 (run 2612070102, scenario `05-inputs-optional-transitions` step 7,
commit `ee2f6a5`) : step1 minimal → step2 sets flags + `account_expires`
→ step3 drops `account_expires` (`account_never_expires = true`) ; the step3
`apply` exits 1 with

> `Error: Provider produced inconsistent result after apply — ...
> .account_expires: was cty.StringVal("2029-06-30T12:00:00Z"), but now null`

while Windows WAS correctly updated (follow-up `plan` empty, `destroy` OK,
no orphan on 203).

Cause : `account_expires` is Optional+Computed with
`UseStateForUnknown()` (`internal/provider/resource_windows_local_user.go:456-461`).
With `account_expires` omitted from config, the plan carries the prior-state
value (`2029-06-30...`) instead of null; `Update` then applies
`-AccountNeverExpires` (`internal/winclient/local_user.go:472-474`), which
clears the expiry on Windows, and `Read`/`stateFromUser` maps the empty
expiry to null (`resource_windows_local_user.go:1119-1123`). Planned
`2029-...` vs actual `null` → Terraform aborts. `ModifyPlan`
(`resource_windows_local_user.go:551-575`) only handles `password_last_set`
and never reconciles `account_expires`. Minimal repro (2 file-sets) :
`work/acc/local_user/2612070102/repro/F02/` ; not re-applied live during
triage (needs a real `TF_VAR_password` apply), the campaign log
`logs/05-inputs-optional-transitions-7-apply-step3.log` is the lab
reproduction.

Fix direction : in `ModifyPlan`, when configured `account_never_expires` is
true and configured `account_expires` is null, force the planned
`account_expires` to null (override the `UseStateForUnknown` carry-over) —
the config explicitly says "never expires", so null is the only consistent
planned value. Mirror case to check : `account_never_expires` false with
`account_expires` omitted (plan should stay unknown-or-null, never resurrect
a stale date the user removed).

## Steps

Password via `TF_VAR_password` in the remote session only (16+ chars,
upper+lower+digit+symbol) ; name prefix paramétrable via `name_prefix`
(default `tfacc-f02`, `tfacc-f02-i1` fits the 20-char SAM limit). No secret,
no state committed.

1. `terraform init`, apply step 1 (`account_expires` set, as committed) —
   exit 0 ; probe 203 : `Expires` set.
2. Edit `main.tf` : `account_never_expires = true`, delete the
   `account_expires` line ; apply — must exit 0 (fails with exit 1
   before fix).
3. `terraform plan -detailed-exitcode` — must exit 0 (no changes).
4. `terraform destroy` — exit 0 ; no `tfacc-f02-i1` left on 203.
