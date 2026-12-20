# regress-F02 — non-canonical `drive_letter` spelling must converge with an empty plan

Run `2612200914` attempt 2, scenario `01-lifecycle-custom-inplace` step 3
(config `drive_letter = "c"`, sizes 1024/1024 identical to state). The
schema validator accepts every spelling (`^[A-Za-z]:?$`), the schema
docs promise canonical state spelling `C:`, and the volumes plan
modifier canonicalises the planned list — yet every plan exits 2.

Minimal repro (run `2612200914`, `repro/F02/`, replayed on LAB 201 →
203): apply the canonical `C:` 1024/1024 config, change only the
spelling to `"c"`, then:

- `plan -detailed-exitcode` → exit 2, `~ update in-place` showing only
  `active_volumes`/`reboot_required`/`total_*` → `(known after apply)`
  with `volumes` hidden-unchanged. `show -json` confirms planned
  `volumes` are byte-identical to prior state (`C:` 1024/1024/false);
  only the computed-only attributes are planned unknown.
- `apply` → exit 0 (pending config unchanged on the host:
  `Auto=False PagingFiles=C:\pagefile.sys 1024 1024 Settings=1`).
- `plan -detailed-exitcode` again → still exit 2. **Perpetual diff.**

Mechanism: the framework (`server_planresourcechange.go`) compares the
proposed planned state with prior state *before* attribute plan
modifiers run and, finding `volumes` config `"c"` ≠ state `"C:"`, marks
every computed-only attribute unknown (`MarkComputedNilsAsUnknown`).
The provider's volumes modifier then canonicalises `"c"` → `"C:"`, but
nothing restores the computed attributes (`total_initial_size_mb`,
`total_maximum_size_mb`, `reboot_required`, `active_volumes` — schema
lines 322-365 of `internal/provider/resource_windows_pagefile.go` —
have no `UseStateForUnknown` plan modifiers, unlike `id` and
`automatic_managed`). Core therefore plans an update on every plan.

## Preconditions

- LAB 201 is the Terraform controller, LAB 203 the target (see
  `.opencode/docs/acc-lab.md`); `TF_CLI_CONFIG_FILE` points at a
  `terraform.rc` with `dev_overrides` for `kfrlabs/windows` to the
  provider binary under test.
- 203 is in the original pending state
  (`Auto=True PagingFiles=?:\pagefile.sys Settings=0
  Active=C:\pagefile.sys:1280`). Probe it first (step 5 script).
- **Never reboot 203.** Assert the *pending* configuration only.
- `restore_on_destroy = true` is set in `main.tf`.

## Steps

1. `terraform init -input=false -no-color` — expected exit 0.
2. `terraform apply -auto-approve -input=false -no-color` — expected
   exit 0. State volumes project canonically as `C:` 1024/1024 even
   though the config spells `"c"`. (Equivalent two-phase variant: first
   apply with `drive_letter = "C:"`, then edit to `"c"` — this is the
   exact run-2612200914 repro.)
3. `terraform plan -detailed-exitcode -input=false -no-color` —
   **expected exit 0 (`No changes`) after the fix.** Before the fix:
   exit 2, `Plan: 0 to add, 1 to change, 0 to destroy` with only the
   computed attributes flipping to `(known after apply)`, repeatably.
4. `terraform apply -auto-approve -input=false -no-color` again —
   expected exit 0, no pending change.
5. `terraform plan -detailed-exitcode -input=false -no-color` —
   expected exit 0 again (guards against a one-shot-only fix).
6. Pending-state probe on 203 (PowerShell, read-only):

   ```powershell
   $cs = Get-CimInstance Win32_ComputerSystem
   $pf = @((Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' -Name PagingFiles).PagingFiles)
   $u = @(Get-CimInstance Win32_PageFileUsage)
   Write-Output ("PENDING Auto=" + $cs.AutomaticManagedPagefile + " PagingFiles=" + ($pf -join '|') + " Settings=" + (@(Get-CimInstance Win32_PageFileSetting).Count) + " Active=" + (($u | ForEach-Object { $_.Name + ':' + $_.AllocatedBaseSize }) -join '|'))
   ```

   Expected on LAB 203: `PENDING Auto=False
   PagingFiles=C:\pagefile.sys 1024 1024 Settings=1
   Active=C:\pagefile.sys:1280` (custom mode materialises one
   `Win32_PageFileSetting` row; active size is host-specific — assert
   unchanged from the pre-run probe).
7. `terraform destroy -auto-approve -input=false -no-color` — expected
   exit 0; destroy restores the Create-time automatic snapshot.
8. Repeat step 6 — expected: `PENDING Auto=True
   PagingFiles=?:\pagefile.sys Settings=0 Active=C:\pagefile.sys:1280`.

## Expected outcome

- Steps 3 and 5 exit 0 after the fix (exit 2 with the perpetual
  update-in-place before it).
- No reboot, no active-pagefile change, no leftover objects on 203:
  the pagefile is a singleton, so nothing carries a `tfacc-` name (the
  `name_prefix` variable in `main.tf` exists only to keep the versioned
  scenario shape uniform). Remove the run folder on 201 afterwards.
- If a probe ever diverges, restore the original pending state before
  leaving the lab and re-probe:

  ```powershell
  $mmPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
  $cs = Get-CimInstance Win32_ComputerSystem
  $cs.AutomaticManagedPagefile = $true
  Set-CimInstance -InputObject $cs
  Set-ItemProperty -Path $mmPath -Name PagingFiles -Type MultiString -Value @('?:\pagefile.sys')
  ```

## Targeted remediation

Give the four computed-only attributes
(`total_initial_size_mb`, `total_maximum_size_mb`, `reboot_required`,
`active_volumes` in `windowsPagefileSchemaDefinition`,
`internal/provider/resource_windows_pagefile.go:322-365`) a
`UseStateForUnknown` plan modifier (the `int64planmodifier` /
`boolplanmodifier` / `listplanmodifier` equivalents, as already used
for `id` and `automatic_managed`), so values the framework marked
unknown before plan modifiers ran are restored from prior state when
the post-modifier plan equals state. Apply always overwrites these
from the live host read, so reusing prior state in the plan is safe.
Keep the volumes canonicalisation modifier unchanged. Add a unit case
asserting the computed attributes carry the modifier (or an
`ApplyResourceChange`-level plan test with config `"c"` vs state
`"C:"` yielding no change). Then re-run this scenario live: apply,
plan exit 0, re-apply, plan exit 0, destroy, pending probes, never
reboot.
