# regress-F04 — successful `create_if_missing` fails with "Provider produced inconsistent result after apply" on `.plan`

## Context

Run 2612290156 (scenarios `08-lifecycle-c4-ultimate-success-restore-destroy`
and `09-lifecycle-c4-destroy-when-inactive`), tested commit
`14ce19886e023bd71b70c48373987d49e401ea38` on LAB 202 (172.18.122.202) via
LAB 201. Also present, byte-identical, on `origin/main` (`a5f2d11`): this is
a pre-existing provider bug, **not** a regression of the #620 fix (the #620
commits touch only the duplicated-plan *error* paths).

Minimal reproduction: `repro/F04/` of run 2612290156 (same config as
scenario 09). Both lab reproductions created and activated a fresh
duplicated Ultimate Performance plan on the host, recorded its GUID in
private state (`OwnedPlanGUID`), then failed at Terraform Core because the
provider wrote that fresh GUID into the Required-only `plan` attribute
instead of preserving the configured `"ultimate_performance"` spelling:

```
Error: Provider produced inconsistent result after apply
... .plan: was cty.StringVal("ultimate_performance"), but now
cty.StringVal("<fresh duplicated GUID>")
```

## Cause

`powerPlanStateToModel`
(`internal/provider/resource_windows_power_plan.go:1038-1046` at `14ce198`;
`1022-1030` on `origin/main`) preserves the configured `plan` spelling only
when `ResolvePowerPlanReference(prior.Plan)` equals the observed
`state.PlanGUID`. For `ultimate_performance` the resolution is the canonical
template GUID `e9a42b02-d5df-448d-aa00-03f14749eb61`, while a successful
`/duplicatescheme` returns a *fresh* GUID (`plan_guid = $effective`,
`duplicated_plan_guid = $duplicated` in
`internal/winclient/power_plan.go:426`), so the guard never matches on the
duplicated path, `planRef` stays the fresh GUID, and Core rejects the
response (tainted state `plan = plan_guid = <fresh GUID>`). The `plan`
schema attribute (line 190) is Required-only with no plan modifier, so
there is no legal way to change its planned value after apply.

## Steps

Prerequisite (verify first, abort if not met): the canonical Ultimate
Performance GUID `e9a42b02-d5df-448d-aa00-03f14749eb61` must be **absent**
from `powercfg /list` on the target, otherwise no duplication occurs and
the bug cannot trigger. Record the baseline GUID set and the originally
active plan (`powercfg /list`, `powercfg /getactivescheme`) before starting;
the originally active plan must be restored afterwards. A power plan has no
user-chosen name to prefix with `tfacc-<run_id>`: the duplicated plan gets a
fresh GUID and the template name, so lab safety is baseline GUID-diff
cleanup only (delete only non-baseline GUIDs, never the active plan).

1. `terraform init` → exit 0.
2. `terraform apply -auto-approve -input=false -no-color`
   - Pre-fix (buggy): exit 1, "Provider produced inconsistent result after
     apply" on `.plan` (was `"ultimate_performance"`, now the fresh GUID).
     The host now lists baseline + 1 plan, the fresh GUID is active, and
     state is tainted with `plan = plan_guid = <fresh GUID>` (private state
     `OwnedPlanGUID = <fresh GUID>` is already correct).
   - Post-fix expected: exit 0; `terraform output` shows
     `plan = "ultimate_performance"`, `plan_guid = <fresh GUID>` (host
     active GUID, count = baseline + 1).
3. Idempotence: `terraform plan -detailed-exitcode` → post-fix expected
   exit 0 (no changes). A Create-only fix without the Read-path companion
   (preserving the spelling when the active plan is the recorded owned
   duplicate) will show a perpetual diff / re-duplication churn here; that
   is a failure of this regression scenario.
4. External step (on the target): `powercfg /setactive <originally active
   GUID>` (e.g. Balanced `381b4222-f694-41f0-9685-ff5bb260df2e` on the lab
   baseline) → exit 0. This deactivates the duplicate so destroy-time
   deletion is legal.
5. `terraform destroy -auto-approve -input=false -no-color` → exit 0 both
   pre- and post-fix logic (Delete keys off private `OwnedPlanGUID`).
   Verify on the target: GUID set is exactly the baseline again (duplicate
   deleted), originally active plan still active.
6. Cleanup if step 2 failed pre-fix and steps 4-5 were not run: re-activate
   the originally active plan, then `powercfg /delete <fresh GUID>`, then
   verify the baseline GUID set. Never delete the active plan.

## Notes

- `restore_on_destroy = false` is deliberate (scenario 09 shape): it proves
  the literal C4 leg — duplicated GUID recorded in private state and removed
  on destroy when inactive — without conflating it with the separate,
  not-yet-reached predicted restore-snapshot risk for
  `restore_on_destroy = true` + `create_if_missing` in scenario 08.
- Host/user/key path are parameterizable via `var.windows_host`,
  `var.windows_username`, `var.windows_private_key_path` (key path only, no
  secret); `var.plan_ref` defaults to `ultimate_performance`. The same bug
  triggers with the canonical GUID configured directly.
- No state is versioned with this scenario; run it in an isolated lab
  directory.
- Do not confuse with `regress-F01`/`F02`/`F03` (restore_on_destroy snapshot
  findings from earlier campaigns): F04 is the successful-duplication
  state-projection bug above.
