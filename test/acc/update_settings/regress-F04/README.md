# F04 — ConfigValidator falsely rejects variable-derived companion attributes as missing

## Context

Run `2612241039` (cycle 3), rerun attempt 1: scenario
`11-adversarial-concurrent-singleton-blocks` (literal WSUS URLs) and
`regress-F02` passed after the F02/F03 fixes, but `regress-F03` failed
before ever reaching the host:

```text
Error: Missing required companion attribute
  with windows_update_settings.a, on main.tf line 12
  wsus_server_url must be configured when use_wsus_server is true.
```

`regress-F03/main.tf` interpolates both WSUS URLs from `var.prefix`
(`"http://${var.prefix}-conca.example:8530"`). The literal twin
scenario 11 passes; the variable form is rejected at `validate` **and**
at `plan` (exit 1), even with the variable supplied via `-var`,
`TF_VAR_*`, or its default.

## Reproduced (independent triage, attempt 2)

Minimal single-block repro on LAB 201 against the run's provider
binary (Terraform v1.16.5, `commit 48ba708+dirty` = the F02/F03 fix
worktree), validate/plan only — no apply, no host mutation, repro
folders deleted from LAB 201 afterwards
(`work/acc/update_settings/2612241039/repro/F04/`, logs in
`logs/repro-F04/`):

| Case | Command | Exit | Result |
| --- | --- | --- | --- |
| var form | `validate` | 1 | `wsus_server_url` + `wsus_status_server_url must be configured when use_wsus_server is true` (`03-var-validate.log`) |
| var form | `validate -var prefix=tfacc-2612241039` | 1 | same errors (`05-var-validate-vararg.log`) |
| var form | `plan -var prefix=tfacc-2612241039` | 1 | same errors (`06-var-plan-vararg.log`) |
| var form | `plan` with `TF_VAR_prefix` set | 1 | same errors (`08-var-plan-tfvar.log`) |
| var form | `plan` (variable default only) | 1 | same errors (`09-var-plan-default.log`) |
| literal twin | `validate` | 0 | `Success! The configuration is valid` (`04-literal-validate.log`) |
| literal twin | `plan` | 0 | `Plan: 1 to add` (`07-literal-plan.log`) |

The rerun harness independently saw the same shape on
`regress-F03`: validate exit 1, plus diagnostic `plan` (TF_VAR) and
`apply` (`-var`) runs both exit 1 with the four companion errors
(`logs/regress-F03/diag-plan-tfvar.log`, `diag-apply.log`).

## Root cause

`internal/provider/resource_windows_update_settings.go`,
`windowsUpdateSettingsConfigValidator.ValidateResource`:

- The type comment (lines 506-508) promises: *"Unknown values are
  skipped (they resolve later)."*
- But the helper `isSet` (lines 564-575) returns
  `!IsNull() && !IsUnknown()` for bool/string/int companions, so an
  **unknown** companion is conflated with a **null** (known-absent)
  companion.
- The pair loop (lines 601-614) then errors on `!isSet(companion)`,
  i.e. on unknown companions too. Trigger handling is correct
  (`isTrue`, lines 576-579, requires a known `true`), and the
  `scheduled_install_*` rule in the same function correctly guards
  with `!auOptions.IsUnknown()` (line 619) — only the 12
  enabled→companion pairs (lines 585-600) lack the unknown skip.
- Variable-derived values are unknown in the config handed to
  `ValidateResourceConfig` (at `terraform validate`, and empirically
  also during the validation phase of `plan`/`apply` on Terraform
  1.16.5), so every pair with a literal-`true` trigger and a
  var/local/data-derived companion is falsely rejected. Affected
  companions: all string companions (`wsus_server_url`,
  `wsus_status_server_url`, `target_group`, the four scan sources)
  and all int companions (`detection_frequency_hours`,
  `reschedule_wait_time_minutes`,
  `always_auto_reboot_at_scheduled_time_minutes`,
  `reboot_relaunch_timeout_minutes`, `reboot_warning_timeout_minutes`,
  `active_hours_start`/`end`, `active_hours_max_range`,
  `defer_quality_updates_period_in_days`,
  `deadline_for_quality_updates_days`, `deadline_grace_period_days`).

Unit-test gap: `resource_windows_update_settings_test.go` covers
unknown *trigger* (`TestUpdateSettingsConfigValidator_TriggerFalseOrPartialCompanions`,
lines 719-725) and unknown `au_options` (lines 759-765) deferring,
but has no case with a known-true trigger and an unknown companion.

Sibling precedent for the correct pattern (skip/error-only-on-null):

- `fileCrossFieldValidator`,
  `internal/provider/resource_windows_file_validators.go:122-132`
  (issue #518): guards `!IsUnknown()` on both sides before erroring
  on `IsNull()`, with the comment that var/local/ternary-derived
  unknowns at validate time must defer.
- `capabilityConfigValidator`,
  `internal/provider/resource_windows_capability.go:192-205`:
  returns early if trigger or companion `IsUnknown()`; errors only
  when the companion `IsNull()`.
- `languagePackConfigValidator`,
  `internal/provider/resource_windows_language_pack.go:288-292`:
  same early return on any unknown input.
- Same file, same validator: scheduled rule at line 619 and the
  string validators at lines 152/185 already skip unknowns.

## Expected outcome after the fix

1. `windowsUpdateSettingsConfigValidator` errors on a companion only
   when the companion is **known-absent (null)** while its trigger is
   known `true`. An unknown companion is skipped for that pair (other
   known-null companions in the same pair must still error).
2. This scenario: `validate` exit 0, `plan` exit 0 (`1 to add`),
   `apply` exit 0, second `plan` exit 0 (no changes), `destroy`
   exit 0. Pre-fix, `validate`/`plan` exit 1 as shown above.
3. Known-null companions still fail (existing unit tests
   `TestUpdateSettingsConfigValidator_CompanionPairs` keep passing),
   and a new unit test covers known-true trigger + unknown
   string/int companion deferring (no diagnostic).
4. Optional defence in depth (mirroring windows_file's #518
   apply-time backstop, `resource_windows_file.go:474-489`): if a
   companion that was unknown at validation resolves to null in the
   plan for a known-true trigger, reject it in Create/Update (or
   ModifyPlan) with the same message, so a
   `use_wsus_server = true` + `wsus_server_url = var.x == null`
   config cannot silently write `UseWUServer=1` without URLs. The
   sibling capability/language_pack validators do not have this
   backstop; it is hardening, not required for the reported failure.

## Steps

Run on LAB 201 against LAB 203 with the run's provider binary
(`TF_CLI_CONFIG_FILE` → run `terraform.rc`):

1. Copy this folder to LAB 201 under the run's `LAB_DIR`
   (e.g. `regress-F04\`), init exit 0.
2. Ensure 203 baseline first (ROOT/AU present, ROOT empty,
   `AUOptions=3` only).
3. `terraform -chdir=<folder> validate -no-color` —
   expected exit 0 **after the fix** (exit 1 pre-fix). Also
   `plan -input=false -no-color -var prefix=tfacc-<run_id> -var detection_hours=8`
   — expected exit 0 / `Plan: 1 to add` after the fix (exit 1 pre-fix).
4. `terraform -chdir=<folder> apply -auto-approve -input=false -no-color -var prefix=tfacc-<run_id> -var detection_hours=8`
   — expected exit 0.
5. `terraform -chdir=<folder> plan -detailed-exitcode -input=false -no-color -var prefix=tfacc-<run_id> -var detection_hours=8`
   — expected exit 0 (no changes).
6. `terraform -chdir=<folder> destroy -auto-approve -input=false -no-color -var prefix=tfacc-<run_id> -var detection_hours=8`
   — expected exit 0; probe 203: all managed values absent.
7. Cleanup on 203: rewrite `AUOptions=3` baseline (ROOT empty, AU
   only `AUOptions=3`). Delete the copied folder on 201. No state
   is versioned here.

## Notes

- **Do not "fix" this regression scenario by switching to literals.**
  Literal companions are the shape that already passes (scenario 11);
  the variable-derived form is the test subject. The same applies to
  `regress-F03/main.tf`: keep its `var.prefix` interpolation and let
  the provider fix unblock it — its README step
  `-var prefix=tfacc-<run_id>` stays correct.
- Severity: **high** — plan/apply (CRUD) is rejected before any host
  contact for the mainstream pattern of variable-derived WSUS URLs /
  companion values, with a false "must be configured" diagnostic on
  attributes that are configured. Not critical: no host mutation, no
  state corruption, and literal values work around it. The
  diagnostic-only reading (medium) would understate that `plan`
  itself exits 1, not just `validate`.
- No secrets: provider auth is the lab key-path block only; the WSUS
  URLs are unresolvable `*.example` markers — the provider never
  contacts them (registry-only CRUD).
