# regress-F03 — custom → automatic switch by omitting `volumes` must apply in place

Run `2612200914` attempt 2, scenario `02-lifecycle-automatic-switch`
step 3. The schema documents `automatic_managed = true` with volumes
"unset or empty", and the config validator accepts a null `volumes`
in automatic mode — but the switch from a custom-managed state fails:

```text
Error: Invalid windows_pagefile configuration [automatic_managed_conflict]
automatic_managed is true: volumes must be unset or empty (Windows manages
the pagefile size for all drives)
Context: automatic_managed=true, volumes_count=1
Kind: automatic_managed_conflict
```

Minimal repro (run `2612200914`, `repro/F03/`, replayed on LAB 201 →
203): apply custom `C:` 512/1024, then replace the config with this
directory's `main.tf` (`automatic_managed = true`, no `volumes`):

- `plan` exits 2 `~ update in-place` with `automatic_managed`
  `false -> true` and `volumes` hidden-unchanged; `show -json`
  confirms the *planned* volumes are still the prior-state list
  `[C: 512/1024]` while planned `automatic_managed` is `true`.
- `apply` exits 1 with the error above; the host pending config is
  untouched (still custom, `Settings=1`).

Mechanism: `windowsPagefileVolumesPlanModifier.PlanModifyList`
(`internal/provider/resource_windows_pagefile.go:169-174`) reuses the
prior-state volumes whenever the config value is null — unconditionally,
without consulting `automatic_managed`. The reuse was designed to let
an already-automatic host settle (`volumes` computed-unknown →
prior empty list), but on a custom → automatic flip it synthesises
`automatic_managed=true` + `volumes_count=1`, which `Update` then
rejects via `pagefileModelToInput` →
`winclient.ValidatePagefileInput`
(`internal/winclient/pagefile.go:481-488`) before any host write.
(Create from scratch works because planned volumes stay unknown and
are skipped; explicit `volumes = []` also works around it, but unset
is a documented spelling and the config validator explicitly allows
it.)

## Preconditions

- LAB 201 is the Terraform controller, LAB 203 the target (see
  `.opencode/docs/acc-lab.md`); `TF_CLI_CONFIG_FILE` points at a
  `terraform.rc` with `dev_overrides` for `kfrlabs/windows` to the
  provider binary under test.
- 203 is in the original pending state
  (`Auto=True PagingFiles=?:\pagefile.sys Settings=0
  Active=C:\pagefile.sys:1280`). Probe it first (step 7 script).
- **Never reboot 203.** Assert the *pending* configuration only.
- `restore_on_destroy = true` in both phase configs below, so the
  Create-time snapshot is the original automatic configuration and
  the final destroy restores it.

## Steps

1. Seed custom mode: temporarily set `main.tf` to

   ```hcl
   resource "windows_pagefile" "this" {
     automatic_managed  = false
     restore_on_destroy = true

     volumes = [
       {
         drive_letter    = "C:"
         initial_size_mb = 512
         maximum_size_mb = 1024
       },
     ]
   }
   ```

   then `terraform init -input=false -no-color` (exit 0) and
   `terraform apply -auto-approve -input=false -no-color` (exit 0;
   pending probe shows `Auto=False PagingFiles=C:\pagefile.sys 512 1024
   Settings=1`).
2. Restore `main.tf` to the versioned file in this directory
   (`automatic_managed = true`, `volumes` omitted — do **not** add
   `volumes = []`; unset is the spelling under regression).
3. `terraform plan -detailed-exitcode -input=false -no-color` —
   expected exit 2 before applying (in-place update,
   `automatic_managed false -> true`; after the fix the planned
   `volumes` must already be the empty list, visible in
   `terraform show -json tfplan` if saved with `-out=tfplan`).
4. `terraform apply -auto-approve -input=false -no-color` —
   **expected exit 0 after the fix** (in-place switch, same resource
   id; pending becomes automatic). Before the fix: exit 1,
   `automatic_managed_conflict` with `volumes_count=1`, no host write.
5. `terraform plan -detailed-exitcode -input=false -no-color` —
   expected exit 0 (`No changes`): state projects `volumes=[]`,
   totals 0/0 in automatic mode and must stay settled.
6. `terraform destroy -auto-approve -input=false -no-color` —
   expected exit 0; destroy re-applies the Create-time snapshot.
7. Pending-state probe on 203 (PowerShell, read-only) before and after
   the run:

   ```powershell
   $cs = Get-CimInstance Win32_ComputerSystem
   $pf = @((Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' -Name PagingFiles).PagingFiles)
   $u = @(Get-CimInstance Win32_PageFileUsage)
   Write-Output ("PENDING Auto=" + $cs.AutomaticManagedPagefile + " PagingFiles=" + ($pf -join '|') + " Settings=" + (@(Get-CimInstance Win32_PageFileSetting).Count) + " Active=" + (($u | ForEach-Object { $_.Name + ':' + $_.AllocatedBaseSize }) -join '|'))
   ```

   Expected after destroy: `PENDING Auto=True
   PagingFiles=?:\pagefile.sys Settings=0 Active=C:\pagefile.sys:1280`.
   (Step 4's post-switch probe shows `Auto=True` with `PagingFiles`
   verbatim-reported — a vestigial `C:` entry masked by the automatic
   projection is not a failure at that checkpoint; the strict
   `?:\pagefile.sys` / 0-settings assertion applies after destroy.)

## Expected outcome

- Step 4 exits 0 after the fix (exit 1 with
  `automatic_managed_conflict, volumes_count=1` before it); steps 5-7
  confirm convergence and restoration of the original automatic
  pending state.
- No reboot at any point, active pagefile unchanged, no leftover
  objects on 203 (singleton; the `name_prefix` variable exists only
  to keep the versioned scenario shape uniform). Remove the run
  folder on 201 afterwards.
- If a probe ever diverges after destroy, restore the original
  pending state before leaving the lab and re-probe:

  ```powershell
  $mmPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
  $cs = Get-CimInstance Win32_ComputerSystem
  $cs.AutomaticManagedPagefile = $true
  Set-CimInstance -InputObject $cs
  Set-ItemProperty -Path $mmPath -Name PagingFiles -Type MultiString -Value @('?:\pagefile.sys')
  ```

## Targeted remediation

In `windowsPagefileVolumesPlanModifier.PlanModifyList`
(`internal/provider/resource_windows_pagefile.go:169-174`), consult
the sibling `automatic_managed` before the reuse-prior-state branch:
read it from `req.Config` (falling back to `req.Plan`) via
`GetAttribute`; when it is known `true`, set the planned volumes to
the typed empty list instead of the prior state
(`types.ListValue(pagefileVolumeElementObjectType(), []attr.Value{})`),
so a custom → automatic flip plans `volumes=[]` and
`pagefileModelToInput` / `ValidatePagefileInput` see a consistent
input. Keep the reuse branch for the non-automatic cases it was
designed for (already-automatic settling, import-adopted state), and
treat unknown/null `automatic_managed` conservatively (null takes the
schema default `false` → reuse; unknown → leave planned value
untouched). Optionally add the same defence in
`pagefileModelToInput` (drop volumes when automatic, mirroring
`pagefileSnapshotToInput:941-945`), but the plan modifier is the
primary fix — fixing only the input conversion would leave the plan
claiming `volumes=[C:]` against the automatic `[]` state projection.
Add unit coverage beside
`TestWindowsPagefileVolumesPlanModifier_UseStateWhenUnconfigured`:
config-null volumes + prior non-empty state + `automatic_managed=true`
plans the empty list; the same with `false` reuses prior state. Then
re-run this scenario live: seed, switch apply exit 0, empty plan,
destroy, pending probes, never reboot.
