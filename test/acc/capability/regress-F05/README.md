# regress-F05 — data source must hard-error for a catalog-absent capability name

## Context

`Get-WindowsCapability -Online -Name <absent>` on Windows Server 2025 does
not error and does not return `$null`: it returns one object with
`Name=$null`, `DisplayName=$null`, `State=NotPresent` (verified live on
LAB 203, run 2612182344; a catalog-known `NotPresent` capability such as
`WMIC~~~~` returns its real non-empty `Name`). The winclient
`Read` (`internal/winclient/capability.go`, `psCapabilityReadBody` +
`Read`) accepted that empty-Name object as a catalog-known capability,
and the data source projection
(`internal/provider/datasource_windows_capability.go`) fell back to the
configured name for `id`/`name` when the host returned none. Net effect:
`terraform plan` on a bogus name exited 0 with
`Read complete [id=<bogus>]`, `installed=false`,
`install_state=NotPresent` — a fabricated success for a capability that
does not exist, violating the documented contract ("errors only when
the host enumerates no object for the name") and the repo acc test
`TestAccWindowsCapabilityDataSource_NotFound`.

## Steps (read-only; mutates nothing on 203)

1. Copy `provider.tf` + `main.tf` to a fresh folder on 201 (e.g.
   `LAB_DIR\regress-F05\`); point `TF_CLI_CONFIG_FILE` at the campaign
   `terraform.rc` (dev_overrides to the fixed provider build).
2. `terraform init -input=false` → **expected exit 0**.
3. `terraform plan -input=false -no-color` →
   **expected exit 1** with
   `Data source not found: windows_capability "tfacc-NoSuchCapability~~~~0.0.1.0"`.
   Buggy behaviour: exit 0, `Read complete [id=tfacc-NoSuchCapability~~~~0.0.1.0]`.
4. No apply/destroy step (data source). Remove the folder on 201.

## Expected

- Step 3: exit 1, `Data source not found` (Kind `not_found`).
- 203 untouched (a data source read manages no lifecycle; verify e.g.
  `App.StepsRecorder~~~~0.0.1.0` still `Installed`).

## Targeted fix

Treat an empty host `Name` as catalog-absent: in the winclient Read
script/Go projection an empty-`Name` payload maps to `(nil, nil)` /
`not_found` (the provider-layer data source handler already hard-errors
on that; removing the empty-name configured fallback in the data source
projection, and the unit test that pins it
`TestCapabilityDSRead_EmptyHostNameFallsBackToConfigured`, completes the
fix). Catalog-known `NotPresent` capabilities (non-empty `Name`) must
keep succeeding with `installed=false`.
