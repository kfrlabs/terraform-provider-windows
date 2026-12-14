# regress-F04 — Datasource missing-module diagnostic loses the `module_not_found` kind

## Context

F04 (run 2612140945, scenario `03-ds-missing-module`, commit `236c153`):
a data-only config looking up `Environment` in bogus module
`NoSuchModuleTFACC2612140945` failed closed (`apply` exit 1, no object
created, `203=no-residue`) but the diagnostic did NOT contain the literal
kind string `module_not_found`:

```
Error: Data source not found: windows_dsc_resource (NoSuchModuleTFACC2612140945|Environment)

No DSC resource "Environment" in module "NoSuchModuleTFACC2612140945" was found on
the target host. ...
```

The scenario expected `exit 1, error_regex module_not_found`, and the repo
acceptance test `TestAccWindowsDSCResourceDataSource_NotFound`
(`internal/provider/datasource_windows_dsc_resource_acc_test.go:126`)
expects `module_not_found` too, so it would fail live the same way.

Minimal live repro: `work/acc/dsc_resource/2612140945/repro/F04/`
(data-only lookup in `NoSuchModuleREPROF01`, `apply` exit 1 without the
kind string, `destroy` exit 0 with nothing to destroy, 203 `no-residue`).

Root cause: `DSCResourceClient.Read` maps a gone module/resource during
preflight to `(nil, nil)` (`internal/winclient/dsc_resource.go:517-519`),
which is correct for the *resource* handler (drop from state,
`resource_windows_dsc_resource.go:435-439`) but destroys the error kind.
The *datasource* handler (`datasource_windows_dsc_resource.go:225-238`)
only reaches `addDSCDiag` — the one place that appends `Kind: <kind>` to
the diagnostic (`resource_windows_dsc_resource.go:846-848`) — on
`err != nil`, which never happens for a missing module; it falls into the
generic `result == nil` branch whose text carries no kind string. The unit
test `TestDSCDataSource_Read_ModuleNotFoundKind` passes only because it
injects the typed error directly, bypassing the winclient `(nil, nil)`
mapping, so unit tests mask the live bug.

## Steps

Prefix parameterizable via `var.key_prefix` (default `tfacc-f04`). No
secret, no versioned state.

1. `terraform init` → expect exit 0.
2. `terraform apply -auto-approve -input=false -no-color` → expect exit 1
   and the error output matching `module_not_found` (fail closed: no
   object created).
3. `terraform destroy -auto-approve -input=false -no-color` → expect
   exit 0, nothing to destroy.
4. Verify no residue on 203:
   ```powershell
   [Environment]::GetEnvironmentVariable('<prefix>-missing','Machine')
   ```
   must return `$null` (the datasource never Sets, so nothing can leak;
   this only guards against regressions that converge by accident).

## Fix approach (for provider-coder)

Make `DSCResourceClient.Read` propagate the typed
`module_not_found` / `resource_not_found` preflight error instead of
`(nil, nil)`, and move the `(nil → RemoveResource)` mapping into the
resource `Read` handler (`resource_windows_dsc_resource.go:435-439`:
branch on `IsDSCResourceError(err, ModuleNotFound|ResourceNotFound)` →
`resp.State.RemoveResource(ctx)`). The datasource then receives the typed
error and `addDSCDiag` emits `Kind: module_not_found` as the unit tests
already require. Update `TestDSCRead_MissingResourceReturnsNil`
(`internal/winclient/dsc_resource_test.go:678`), the
`DSCResourceErrorResourceNotFound` doc comment
(`dsc_resource_types.go:54-57`), and keep the datasource generic
`result == nil` branch as a defensive fallback. Alternative: add a
separate `ReadForDataSource` (or a strict flag) that never swallows the
kind; do NOT have the datasource re-run preflight itself (duplicated
logic, version-resolution drift).
