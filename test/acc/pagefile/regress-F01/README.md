# regress-F01 — default automatic-managed `?:\pagefile.sys` must be readable

## Context

Run `2612200914` (commit `1e15abd`), scenarios `01`–`07` all failed at
their first step with the identical error, before any mutation. Scenario
`08-import-invalid-id` passed because it never reads the live host
(empty/whitespace import IDs are rejected locally).

LAB 203's original pending configuration is the stock Windows
automatic-managed state:

- `Win32_ComputerSystem.AutomaticManagedPagefile = True`
- `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management`
  `PagingFiles` (REG_MULTI_SZ) = `?:\pagefile.sys` — a single field, **no**
  initial/maximum sizes
- 0 `Win32_PageFileSetting` rows
- active `C:\pagefile.sys` = 1280 MB (unchanged throughout; never reboot)

Before the fix, every host-reading operation dies parsing that sentinel:

```text
Error: Error reading pre-existing windows_pagefile state [unknown]
cannot parse PagingFiles entry "?:\pagefile.sys": expected '<drive>:\pagefile.sys <initial> <maximum>'
Context: entry=?:\pagefile.sys
Kind: unknown
```

```text
Error: Error importing windows_pagefile [unknown]
cannot parse PagingFiles entry "?:\pagefile.sys": expected '<drive>:\pagefile.sys <initial> <maximum>'
Context: entry=?:\pagefile.sys
Kind: unknown
```

Minimal repro (run `2612200914`, `repro/F01/`, replayed on LAB 201 → 203):
this directory's `automatic_managed = true` + `restore_on_destroy = true`
config. `apply` exits 1 with the pre-existing-state error above and
`import windows_pagefile.this current` exits 1 with the import error
above; `destroy` then exits 0 (0 resources) and the pending probe on 203
is unchanged. Cause chain:

- `ParsePagingFilesValue` (`internal/winclient/pagefile.go:632-643`)
  rejects any entry whose field count is not exactly 3, so the
  single-field sentinel `?:\pagefile.sys` fails before the `?` wildcard
  handling in `driveLetterFromPath` (lines 602-624) is ever reached.
- `pagefilePayloadToState` (lines 819-860) calls the parser
  unconditionally at line 825, *before* the automatic-mode projection at
  lines 854-855 that discards pending volumes. The comment at lines
  813-816 ("automatic mode projects no volumes … regardless of vestigial
  entries") is therefore defeated for this entry shape.
- Unit fixtures only ever used the sized form `?:\pagefile.sys 0 0`
  (`pagefile_client_impl_test.go:311-315`, `852-884`), never the real
  unsized sentinel, and the automatic-projection test
  (`TestPagefileRead_AutomaticProjectsEmpty`, lines 757-782) used a sized
  vestigial `C:\pagefile.sys 0 0`.

Affected paths (all funnel through `Read` → `readState` →
`pagefilePayloadToState`): resource Create pre-existing snapshot
(`internal/provider/resource_windows_pagefile.go:558-563`), Read/refresh
(lines 626-630), Update snapshot capture (lines 688-692), ImportState
(lines 843-847), the datasource twin, and the winclient `Set`
pre-flight/idempotence read. In practice the resource is unusable on a
host still in its default automatic-managed pending state.

## Preconditions

- LAB 201 is the Terraform controller, LAB 203 the target (see
  `.opencode/docs/acc-lab.md`); `TF_CLI_CONFIG_FILE` points at a
  `terraform.rc` with `dev_overrides` for `kfrlabs/windows` to the
  provider binary under test.
- 203 is in the original pending state above. Probe it first (step 5
  script) and record the values.
- **Never reboot 203.** Assert the *pending* configuration only; the
  active pagefile must remain whatever it was before the run.
- `restore_on_destroy = true` is set in `main.tf`, so destroy re-applies
  the snapshot taken at Create/import (the automatic original).

## Steps

1. `terraform init -input=false -no-color` — expected exit 0.
2. `terraform validate -no-color` — expected exit 0.
3. `terraform apply -auto-approve -input=false -no-color` — expected
   exit 0, `Apply complete! Resources: 1 added.` State:
   `automatic_managed=true`, `volumes=[]`, totals `0/0`,
   `reboot_required=false` (automatic pending + an active pagefile).
   Before the fix: exit 1, `Error reading pre-existing windows_pagefile
   state` / `cannot parse PagingFiles entry "?:\pagefile.sys"`.
4. `terraform plan -detailed-exitcode -input=false -no-color` — expected
   exit 0 (`No changes`).
5. Pending-state probe on 203 (PowerShell, read-only):

   ```powershell
   $cs = Get-CimInstance Win32_ComputerSystem
   $pf = @((Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' -Name PagingFiles).PagingFiles)
   $u = @(Get-CimInstance Win32_PageFileUsage)
   Write-Output ("PENDING Auto=" + $cs.AutomaticManagedPagefile + " PagingFiles=" + ($pf -join '|') + " Settings=" + (@(Get-CimInstance Win32_PageFileSetting).Count) + " Active=" + (($u | ForEach-Object { $_.Name + ':' + $_.AllocatedBaseSize }) -join '|'))
   ```

   Expected on LAB 203: `PENDING Auto=True PagingFiles=?:\pagefile.sys
   Settings=0 Active=C:\pagefile.sys:1280` (the active size is
   host-specific — assert it is unchanged from the pre-run probe).
6. `terraform destroy -auto-approve -input=false -no-color` — expected
   exit 0; destroy restores the Create-time automatic snapshot.
7. Repeat step 5 — expected: identical original pending state
   (`Auto=True`, `PagingFiles=?:\pagefile.sys`, 0 settings, active
   unchanged). No reboot at any point.
8. Import variant (covers the second failing path, scenario
   `06-import-automatic-original` of run `2612200914`): with no state,
   `terraform import -input=false -no-color windows_pagefile.this current`
   — expected exit 0 after the fix (before: exit 1,
   `Error importing windows_pagefile` with the same parse error). A
   following `plan -detailed-exitcode` must exit 2 diffing **only**
   `restore_on_destroy` (imported state carries `false`, config `true`);
   `apply` converges it with no pending write, a second plan exits 0,
   and `destroy` restores the import-time automatic snapshot. Repeat
   step 5 again.

## Expected outcome

- Steps 3 and 8 exit 0 after the fix (exit 1 with the parse error above
  before it), plans converge to empty, and every pending probe shows the
  untouched original automatic configuration.
- No reboot, no active-pagefile change, no leftover objects on 203: the
  pagefile is a singleton, so nothing carries a `tfacc-` name (the
  `name_prefix` variable in `main.tf` exists only to keep the versioned
  scenario shape uniform). Remove the run folder on 201 (`LAB_DIR`
  subfolder) and any local state afterwards.
- If a probe ever diverges (it must not in this scenario), restore the
  original pending state before leaving the lab and re-probe:

  ```powershell
  $mmPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
  $cs = Get-CimInstance Win32_ComputerSystem
  $cs.AutomaticManagedPagefile = $true
  Set-CimInstance -InputObject $cs
  Set-ItemProperty -Path $mmPath -Name PagingFiles -Type MultiString -Value @('?:\pagefile.sys')
  ```

## Targeted remediation

Make the reader accept the documented automatic-managed sentinel while
keeping genuinely malformed entries fatal:

- In `ParsePagingFilesValue` (`internal/winclient/pagefile.go:632-670`),
  special-case the single-field wildcard entry `?:\pagefile.sys`
  (resolved through `driveLetterFromPath` + `systemDrive`, lines
  602-624) as a `0 0` system-managed volume instead of rejecting it for
  `len(fields) != 3`. A single-field entry with a concrete drive, a
  wildcard without a resolvable system drive, and the existing
  two-field (`C:\pagefile.sys 1024`) / four-field / non-numeric cases
  must remain errors.
- And/or in `pagefilePayloadToState` (lines 819-860), do not let a
  parse failure abort the read when `AutomaticManaged` is true: the
  projection at lines 854-855 already discards pending volumes in that
  mode, so its "regardless of vestigial entries" contract should hold
  for the `?:` sentinel too. Keep non-automatic reads strict.
- Add unit coverage beside `TestParsePagingFilesValue` and
  `TestPagefileRead_AutomaticProjectsEmpty`: unsized `?:\pagefile.sys`
  parses to one `0 0` volume on the system drive (no error); an
  automatic payload carrying only that entry reads back with
  `Volumes=[]`, totals `0/0`, no error. Re-run this scenario live:
  apply, empty plan, destroy, import variant, pending probes.
