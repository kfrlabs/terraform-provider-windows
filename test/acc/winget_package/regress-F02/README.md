# regress-F02 — pin-clear to catalog latest must not fail with "inconsistent result after apply"

## Context

Finding F02 (acc cycle 2, run `2612241045`, commit `5a1a20b`,
scenario `09-inputs-pinclear-upgrades-latest`, attempt 2): clearing a
version pin (`version = "8.9.8.1"` -> omitted/null, `track_latest`
omitted) is documented ADR-WP-5 behaviour — the in-place Update
upgrades to the catalog latest without `--version`. Live, the apply
exits 1:

```text
Error: Provider produced inconsistent result after apply
  .available_version: was cty.StringVal("8.9.9.1"), but now cty.StringVal("")
  .installed_version: was cty.StringVal("8.9.8.1"), but now cty.StringVal("8.9.9.1")
  .is_update_available: was cty.True, but now cty.False
```

The host really is upgraded by the failed apply (`winget list` on
LAB 203 afterwards shows `8.9.9.1`), so only the planned values are
wrong. This is the residual of F01 (cycle 1, fixed in `5a1a20b`):
that fix marked the recomputed trio unknown in ModifyPlan Branch 1
(pinned mismatch) and Branch 2 (track_latest with newer available)
only. Pin-clear reaches `Update` through Branch 3 (fallthrough),
which marks nothing.

## Root cause (fix direction for provider-coder)

In `windowsWingetPackageResource.ModifyPlan`
(`internal/provider/resource_windows_winget_package.go:324-369` at
`5a1a20b`):

- Branch 1 (lines 336-348) and Branch 2 (lines 351-366) mark
  `InstalledVersion`/`AvailableVersion`/`IsUpdateAvailable` unknown
  (lines 343-345, 361-363 — the F01 fix).
- Pin-clear — prior state `Version` known non-null (`"8.9.8.1"`),
  plan `Version` null, plan `track_latest` false (default settle for
  omitted) — matches neither branch: Branch 1 needs a non-null plan
  version, Branch 2 needs plan `track_latest=true`. Branch 3
  (lines 367-369) marks nothing, so the plan carries the prior-state
  trio (`8.9.8.1` / `8.9.9.1` / `true`, via `UseStateForUnknown` on
  the Computed schema attributes) as known. The plan log for the
  failing run shows only `version = "8.9.8.1" -> null` on the
  resource (6 unchanged attributes hidden).
- `Update` (`resource_windows_winget_package.go:510-613`) then takes
  case 4 (legacy `false+null`, lines 543-554, 583-589), runs
  `winget upgrade` without `--version`, and unconditionally rewrites
  the trio (and `Name`) from the post-upgrade remote state
  (lines 605-610): `8.9.9.1` / `""` / `false`. Terraform core rejects
  any non-unknown planned value that differs from the applied value.

Fix scope (exact guards in `work/acc/winget_package/2612241045/findings.yaml`
F02 — summary):

- Mark the trio (and `name`, rewritten by the same Update block)
  unknown not only in Branches 1/2, but whenever a config diff has
  already triggered an Update that reaches `client.Update`
  (Update cases 1/2/4) — pin-clear is the proven instance
  (prior-state `version` known non-empty -> plan `version` null).
  This covers, by the same guard, a `track_latest` change whose
  Branch-2 newer-version guard fails and a timeouts-only change;
  the marking decision must be computed before the Branch 1/2 early
  returns (`satisfied pin` line 340-341, Branch-2 guards lines
  352-360) or those paths bypass it again.
- Do NOT mark on the true->false freeze (Update case 3, Read-only,
  lines 566-582; mirror its exact condition: plan version null,
  plan track not-true, prior state track known-true) and do NOT mark
  on the legacy/import settle (prior state `track_latest` /
  `version` null -> plan default `false` / null): a track diff only
  counts when both sides are known non-null. Marking there would
  manufacture a perpetual update and break drift-blind `false+null`
  (ADR-WP-5) and the no-change settled plans.

Unit coverage to add alongside (see findings.yaml F02
`unit_test_requirements` for the full matrix): pin-clear marks the
trio; legacy null-track/null-version settle marks nothing;
true->false freeze marks nothing; timeouts-only diff marks the trio;
`track_latest` false->true with Branch-2 guard failing marks the
trio; satisfied pin / `false+null` no-change marks nothing.

## Steps (LAB 201 -> LAB 203, per acc-lab.md / acc/lab-runner)

Precondition: fresh state and the package absent on LAB 203
(`winget uninstall --id Notepad++.Notepad++ --exact --source winget`,
exit 0 or NO_APPLICATIONS_FOUND both acceptable), otherwise Create
fails `already_installed`. Terraform runs on LAB 201 with
`TF_CLI_CONFIG_FILE` pointing at the run's `terraform.rc`
(dev_override to the provider under test), `-input=false` everywhere.
Versions are variables (`var.old_version` / `var.new_version`,
defaults `8.9.8.1` / `8.9.9.1`, catalog pair validated on LAB 203
2026-12-24); if the catalog latest moves, repoint both variables.
The bug only exercises while `var.old_version` is strictly older
than the catalog latest: at latest, the pin-clear upgrade is a
no-op, the trio does not change, and even the broken provider
passes spuriously.

1. `main.tf` (phase A, pinned old, `track_latest` omitted): `init`,
   `validate`, `apply -auto-approve` — expected exit 0,
   `installed_version=8.9.8.1`, `available_version` non-empty newer
   (record it as A1; design-time `8.9.9.1`),
   `is_update_available=true`, `track_latest=false` (default settle).
2. Re-`plan -detailed-exitcode` on phase A — expected exit 0
   (satisfied pin stays drift-blind; negative control).
3. Replace `main.tf` with `pinclear-main.tf.example` (pin removed,
   `track_latest` still omitted): `plan -detailed-exitcode` —
   expected exit 2, in-place update (no replacement), `version`
   `<old> -> null`, and the resource block shows
   `installed_version`, `available_version` and
   `is_update_available` all `(known after apply)`. Before the fix
   none of the trio is shown (prior-state known values, hidden).
4. `apply -auto-approve` — expected **exit 0** (before fix: exit 1
   with the inconsistent-result error above, while the host does
   upgrade). Assert: `installed_version` equals A1 recorded in
   step 1, `available_version=""`, `is_update_available=false`,
   `version=null`, `track_latest=false`.
5. Final `plan -detailed-exitcode` — expected exit 0 (settled
   `false+null` must not re-mark or permadiff).
6. `destroy -auto-approve` — exit 0; verify on LAB 203 that
   `winget list --id <package_id> --exact` reports absent.

## Notes

- No secret anywhere (provider block carries only the acc-lab.md SSH
  key path); no state file is versioned.
- tfacc naming exception: `package_id` is a fixed winget catalog id
  and cannot carry a `tfacc-` prefix; retarget via
  `var.package_id` / `var.wp_source` / version variables and always
  clean up with the exact id/source.
- The twin data source needs no fix: it is read-only and re-read
  during apply. The phase shape above therefore uses the resource
  only (minimal repro); cycle-2 scenario 09 additionally carried a
  data source mirroring the same values.
- Freeze, timeouts-only and legacy-settle behaviour are covered by
  unit tests (findings.yaml F02), not by extra lives here: the
  freeze live shape already passed in cycle 2 scenario 08.
