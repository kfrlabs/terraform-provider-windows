# regress-F01 — upgrades to the catalog latest must not fail with "inconsistent result after apply"

## Context

Finding F01 (acc run `2612241015`, commit `5d28c88`, scenarios
`01-track-core-convergence` and `04-pinned-satisfied-and-pin-change`):
any in-place upgrade that reaches the catalog latest fails at apply:

```text
Error: Provider produced inconsistent result after apply
  .available_version: was cty.StringVal("8.9.9.1"), but now cty.StringVal("")
  .is_update_available: was cty.True, but now cty.False
```

The host really is upgraded by the failed apply (the following
`destroy` refresh settles to `installed_version=8.9.9.1`,
`available_version=""`, `is_update_available=false`), so only the
planned values are wrong.

## Root cause (fix direction for provider-coder)

`windowsWingetPackageResource.ModifyPlan`
(`internal/provider/resource_windows_winget_package.go`): Branch 1
(pinned mismatch, line 338) and Branch 2 (`track_latest` with a newer
available version, line 354) mark only `plan.InstalledVersion` unknown.
`available_version` and `is_update_available` are Computed +
`UseStateForUnknown` (schema lines 243-266), so their prior-state
values (`"8.9.9.1"` / `true`) are planned as known; `Update`
(lines 597-600) then legitimately recomputes both (`""` / `false` once
the package is at the latest and the upgrade-probe row disappears),
which Terraform core rejects against the known planned values.

The code followed `work/winget_package/spec.yaml:291` ("ONLY
installed_version is marked unknown") — that spec mechanism is still a
provider bug once `Update` rewrites the availability pair. Fix:
in both branches also set
`plan.AvailableVersion = types.StringUnknown()` and
`plan.IsUpdateAvailable = types.BoolUnknown()` before `resp.Plan.Set`.
Do not touch the guards: satisfied pin, already-latest/equal track,
and drift-blind `false+null` must still mark nothing (no-change plans,
proven by run `2612241015` scenarios 02/03 and 04 phase A). `Create`
is unaffected (early return on null plan; computed attrs unknown).

Unit coverage to add alongside: extend
`TestWingetModifyPlan_PinMismatchForcesUpdate` and
`TestWingetModifyPlan_TrackLatest`, which currently assert only
`InstalledVersion` unknown-ness, to assert all three attributes are
unknown in the triggering cases and all stay known otherwise.

## Steps (LAB 201 -> LAB 203, per acc-lab.md / acc/lab-runner)

Precondition for each of the two lives below: fresh state and the
package absent on LAB 203
(`winget uninstall --id Notepad++.Notepad++ --exact --source winget`,
exit 0 or NO_APPLICATIONS_FOUND both acceptable), otherwise Create
fails `already_installed`. Terraform runs on LAB 201 with
`TF_CLI_CONFIG_FILE` pointing at the run's `terraform.rc`
(dev_override to the provider under test), `-input=false` everywhere.
Versions are variables (`var.old_version` / `var.new_version`,
defaults `8.9.8.1` / `8.9.9.1`, the catalog pair validated on LAB 203
2026-12-24); if the catalog latest moves, repoint both variables to
the current old/latest pair — the pinned life only exercises the bug
while `var.new_version` is still the catalog latest.

### Life T — tracked upgrade (ModifyPlan Branch 2)

1. `main.tf` (phase A, pinned old): `init`, `validate`,
   `apply -auto-approve` — expected exit 0,
   `installed_version=8.9.8.1`, `available_version` non-empty newer,
   `is_update_available=true`.
2. Re-`plan -detailed-exitcode` on phase A — expected exit 0
   (satisfied pin stays drift-blind; negative control).
3. Replace `main.tf` with `track-main.tf.example`:
   `plan -detailed-exitcode` — expected exit 2, in-place update, and
   the resource block shows `installed_version`,
   `available_version` and `is_update_available` all
   `(known after apply)`. Before the fix only `installed_version` is.
4. `apply -auto-approve` — expected **exit 0** (before fix: exit 1,
   inconsistent-result error above).
5. Assert outputs/state: `installed_version` equals the
   `available_version` recorded before this apply,
   `is_update_available=false`, `available_version=""`,
   `track_latest=true`. Final `plan -detailed-exitcode` — exit 0.
6. `destroy -auto-approve` — exit 0; verify on LAB 203 that
   `winget list --id <package_id> --exact` reports absent.

### Life P — pinned upgrade (ModifyPlan Branch 1)

Fresh state + package absent again, then steps 1-2 as above, then
replace `main.tf` with `pinned-main.tf.example` (pin raised to
`var.new_version`): plan exit 2 with the same three
`(known after apply)` attributes, apply **exit 0** (before fix:
exit 1, same error), `installed_version == var.new_version`,
`is_update_available=false`, final plan exit 0, destroy exit 0,
package absent on LAB 203.

## Notes

- No secret anywhere (provider block carries only the acc-lab.md SSH
  key path); no state file is versioned.
- tfacc naming exception: `package_id` is a fixed winget catalog id
  and cannot carry a `tfacc-` prefix; retarget via
  `var.package_id` / `var.wp_source` / version variables and always clean
  up with the exact id/source.
- The twin data source needs no fix: it is read-only and deferred
  until after apply in these shapes.
