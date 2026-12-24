# F01 — shipped data-source example uses invalid block-form `timeouts {}`

## Context

Run `2612240935`, scenario `02-lifecycle-inplace-datasource-twin`
(resource + twin data source): `terraform validate` exited 1 before
any host write, and the scenario never exercised the twin data
source live.

```text
Error: Unsupported block type
  on main.tf line 22, in data "windows_update_settings" "current":
  22:   timeouts {
Blocks of type "timeouts" are not expected here. Did you mean to define
argument "timeouts"? If so, use the equals sign to assign it a value.
```

The scenario config was copied verbatim from the shipped example
`examples/data-sources/windows_update_settings/data-source.tf:22-26`,
so this is **not** a pure scenario-authoring error (contrast
`test/acc/iis_binding/regress-F40`, where every in-repo example
already used the correct form): the repo example itself is invalid,
and the generated docs replicate it
(`docs/data-sources/update_settings.md:40-44`, Example Usage).

Root cause chain, at commit `cfba1de` (the lab binary commit):

- Schema: `internal/provider/datasource_windows_update_settings.go:366`
  sets `"timeouts": dstimeouts.Attributes(ctx)` — a
  `SingleNestedAttribute`, configured as `timeouts = { ... }`, not a
  block. The twin resource example already uses that form
  (`examples/resources/windows_update_settings/resource.tf:37`).
- Broken example: `examples/data-sources/windows_update_settings/data-source.tf:23-25`
  uses the block form `timeouts { read = "10m" }`. It is the only
  `timeouts {` block under `examples/`; all 29 other examples use
  `timeouts = {`.
- Generated docs: `docs/data-sources/update_settings.md:40-44`
  embeds the same block (generated from the example; regenerate,
  never hand-edit `docs/`).
- Same invalid snippet also sits in the provider's own acceptance
  test: `internal/provider/datasource_windows_update_settings_acc_test.go:73-77`,
  so `TestAccWindowsUpdateSettingsDataSource_Basic` could not pass
  as written.

## Reproduced (validate-only, no write to 203)

Minimal repro in `work/acc/update_settings/2612240935/repro/F01/`
(data block copied verbatim from the shipped example, lab provider
block, no resource), replayed on LAB 201 with the run's provider
binary (Terraform v1.16.5):

- broken form: `init` exit 0, `validate` **exit 1** —
  `Error: Unsupported block type ... on main.tf line 5 ...
  Blocks of type "timeouts" are not expected here. Did you mean to
  define argument "timeouts"?`
  (`logs/repro-F01/F01-broken-validate.log`)
- positive control (`repro/F01-fixed/`, identical except
  `timeouts = { read = "10m" }`): `init` exit 0, `validate` **exit 0**
  — `Success! The configuration is valid`
  (`logs/repro-F01/F01-fixed-validate.log`)

`validate` contacts no host: nothing was applied or changed on
203, and the repro folders on 201 were removed afterwards (logs
kept under `logs/repro-F01/`).

## Expected outcome after the fix

1. `examples/data-sources/windows_update_settings/data-source.tf`
   uses `timeouts = { read = "10m" }`; `make docs` regenerates
   `docs/data-sources/update_settings.md` with the same form; the
   Go acceptance-test config in
   `datasource_windows_update_settings_acc_test.go` uses the equals
   form too. (Fix owned by provider-coder; this scenario only
   guards the behaviour.)
2. This scenario (`provider.tf` + `main.tf` here, corrected form):
   `terraform init` exit 0 and `terraform validate` exit 0.
3. Drift guard for the shipped example itself: confirm no
   block-form remains, e.g.
   `grep -rn 'timeouts {' examples/ docs/data-sources/update_settings.md internal/provider/datasource_windows_update_settings_acc_test.go`
   returns nothing. A versioned copy cannot auto-track the example
   file, so this grep is part of the regression check.
4. Scenario-side follow-up (next cycle, not part of the provider
   fix): `02-lifecycle-inplace-datasource-twin` step1/step2
   `main.tf` in the work dir must switch to
   `timeouts = { read = "5m" }` before re-running, so the twin
   data source is finally exercised live.

## Optional live read (not the F01 assertion)

`terraform validate` above is the regression assertion and proves
nothing about a live read (per lab rules). A live data-source read
additionally requires `wuauserv` Running on 203 (documented
fail-closed COM behaviour; baseline on 203 is Stopped) and pays a
COM pending-update search bounded by `timeouts.read`. Only run it
guarded (start/stop `wuauserv` externally, restore baseline), and
treat a stopped-service/COM error as documented behaviour, not an
F01 failure: the pass signal is `pending_update_count ==
length(pending_update_titles)` in state/outputs.

## Steps

1. Copy this folder to LAB 201 under the run's `LAB_DIR`
   (e.g. `regress-F01\`), with `TF_CLI_CONFIG_FILE` pointing at the
   run's `terraform.rc` (dev override to the run's provider binary).
2. `terraform -chdir=<folder> init -input=false -no-color` —
   expected exit 0.
3. `terraform -chdir=<folder> validate -no-color` — expected
   exit 0, `Success! The configuration is valid`. With the old
   example's block form this step exits 1 (see above).
4. Run the step-3 grep of "Expected outcome" against the repo —
   expected: no matches.
5. Cleanup: no apply happens in the primary path, so there is
   nothing on 203 to destroy; delete the copied folder (including
   `.terraform/`) on 201 afterwards. No state is versioned here.

## Notes

- No secrets: provider auth is the lab key-path block only; no
  sensitive attributes exist on this data source.
- No Windows object is created by a data source, so there is no
  `tfacc-` object name to enforce; the `prefix` variable
  (default `tfacc`, pass `tfacc-<run_id>` under the harness) is
  carried for log/folder bookkeeping and surfaced as the
  `regression_prefix` output.
- Severity: medium — fail-fast at `validate` with Terraform's own
  hint and a trivial workaround (omit `timeouts` or use `=`), so
  no CRUD/state impact; but the documented data-source usage with
  an explicit read timeout was unusable as shipped, it blocked
  scenario 02's live twin coverage for the cycle, and the same
  invalid snippet in the Go acceptance test kept that test from
  ever passing as written.
