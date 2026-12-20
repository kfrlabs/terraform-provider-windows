# regress-F09 — unsorted `volumes` create/update must not fail with "inconsistent result after apply"

Run `2612201043` attempt 2, scenarios
`02-inputs-recheck-f02-create-unsorted-noncanonical` (step1-apply) and
`11-inputs-reorder-plus-resize-genuine-change` (step5-apply), on commit
`116a5d2`. Both failed with Terraform core's `Provider produced
inconsistent result after apply` even though `verify_ps` on LAB 203
proved the intended pending configuration was written to the host.

Minimal isolated repro (bug-analyst triage attempt 2,
`work/acc/pagefile/2612201043/repro/F09/`): CREATE only, canonical
spellings, unsorted order `[E: 256/512, C: 512/1024]` — apply exit 1
(`.volumes[0].drive_letter: was cty.StringVal("E:"), but now
cty.StringVal("C:")`, all six leaves at both indexes), host pending
written (`C:\pagefile.sys 512 1024|E:\pagefile.sys 256 512
Settings=2`), destroy exit 0, original pending restored, never rebooted.
So order alone is sufficient; spelling is not required.

## Mechanism (one root cause, two manifestations)

`windowsPagefileVolumesPlanModifier.PlanModifyList`
(`internal/provider/resource_windows_pagefile.go:232-371`) tries sorted
candidates through the `pagefileVolumesCandidateAllowed` guard
(`:432-481`) and, when none is admitted, leaves the planned list equal
to config. That is correct for core's planned-vs-config rule
(`AssertPlanValid`): a sorted planned leaf that matches neither config
nor prior state at the same index is an invalid plan. No candidate is
admitted when:

- **Create, unsorted config** (phase A below): there is no prior state,
  so any reordering changes leaves at every index.
- **Update, reorder + genuine resize** (phase B below): the resized
  element lands at an index where its new size matches neither config
  nor prior state at that index (scenario 11 step4 plan showed the
  config-order diff `[C: -> E: 256/768, E: -> C: 512/1024]`).

But the state projection used by Create/Update
(`pagefileStateToModel`, `:1424-1501`, sorts at `:1450-1452` and
`:1472-1474`; the winclient layer also sorts at
`internal/winclient/pagefile.go:566,594,695`) always returns volumes
sorted by canonical drive letter. Core then requires the applied value
to equal the planned value and rejects the sorted result as
inconsistent. The cycle-1 F02 unit tests
(`TestWindowsPagefileVolumesPlanModifier_CreateProjectionSecondPassConverges`,
`TestWindowsPagefileVolumesPlanModifier_GenuineChangeNotRewritten`,
`internal/provider/resource_windows_pagefile_test.go:1066-1180`) chain
modifier + projection in memory and assert second-plan convergence,
bypassing core's apply-time consistency check — which is why this was
unit-covered but not live-covered until cycle 2. A pure reorder of
otherwise unchanged volumes is unaffected (the sorted candidate equals
prior state whole-list and is admitted; the plan goes empty).

The schema promises this cannot happen for a valid config:
`volumes` is documented "sorted canonically by drive letter"
(`internal/provider/resource_windows_pagefile.go:543-544`,
`docs/resources/pagefile.md:105`), and the validator accepts any order
and any `A-Z` spelling with optional colon (`^[A-Za-z]:?$`).

## Preconditions

- LAB 201 is the Terraform controller, LAB 203 the target (see
  `.opencode/docs/acc-lab.md`); `TF_CLI_CONFIG_FILE` points at a
  `terraform.rc` with `dev_overrides` for `kfrlabs/windows` to the
  provider binary under test.
- 203 is in the original pending state
  (`Auto=True PagingFiles=?:\pagefile.sys Settings=0
  Active=C:\pagefile.sys:1280`). Probe it first (step 6 script).
- **Never reboot 203.** Assert the *pending* configuration only.
- `restore_on_destroy = true` is set in `main.tf`.

## Steps

### Phase A — create unsorted + non-canonical (config as shipped in `main.tf`)

1. `terraform init -input=false -no-color` — expected exit 0.
2. `terraform apply -auto-approve -input=false -no-color` —
   **expected exit 0 after the fix.** Before the fix: exit 1,
   `Provider produced inconsistent result after apply`
   (`.volumes[0].drive_letter: was cty.StringVal("e:"), but now …`),
   although the host pending write succeeded (step 6 probe).
3. `terraform apply -auto-approve -input=false -no-color` again
   (converge; absorbs the transient `reboot_required` refresh) —
   expected exit 0.
4. `terraform plan -detailed-exitcode -input=false -no-color` —
   **expected exit 0.**
5. Minimal variant isolating order alone: change spellings to canonical
   `E:`/`C:` with sizes `256/512`, `512/1024` (keep the reversed order)
   in a scratch copy, destroy phase A first, then apply — expected
   exit 0 after the fix, exit 1 inconsistent before it (this is the
   triage `repro/F09` config).

### Phase B — update: reorder + resize (edit `main.tf`, then apply)

Replace the `volumes` block with the reversed order and one resized
maximum (state after phase A is sorted `[c 768/1536, e: 256/512]` with
configured spellings preserved; totals 1024/2048):

```hcl
  volumes = [
    {
      drive_letter    = "E:"
      initial_size_mb = 256
      maximum_size_mb = 768
    },
    {
      drive_letter    = "C:"
      initial_size_mb = 768
      maximum_size_mb = 1536
    },
  ]
```

6. `terraform plan -detailed-exitcode -input=false -no-color` —
   expected exit 2 with a `volumes` diff (genuine change, both before
   and after the fix; the plan itself is not the bug).
7. `terraform apply -auto-approve -input=false -no-color` —
   **expected exit 0 after the fix.** Before the fix: exit 1
   inconsistent (planned `[E: 256/768, C: 768/1536]` vs applied sorted
   `[C: 768/1536, E: 256/768]`, e.g. `.volumes[1].maximum_size_mb: was
   cty.NumberIntVal(1536), but now cty.NumberIntVal(768)`), host pending
   written anyway.
8. `terraform apply -auto-approve -input=false -no-color` again —
   expected exit 0.
9. `terraform plan -detailed-exitcode -input=false -no-color` —
   **expected exit 0.**
10. Pending-state probe on 203 (PowerShell, read-only):

    ```powershell
    $cs = Get-CimInstance Win32_ComputerSystem
    $pf = @((Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' -Name PagingFiles).PagingFiles)
    $u = @(Get-CimInstance Win32_PageFileUsage)
    Write-Output ("PENDING Auto=" + $cs.AutomaticManagedPagefile + " PagingFiles=" + ($pf -join '|') + " Settings=" + (@(Get-CimInstance Win32_PageFileSetting).Count) + " Active=" + (($u | ForEach-Object { $_.Name + ':' + $_.AllocatedBaseSize }) -join '|'))
    ```

    Expected after phase A: `PENDING Auto=False
    PagingFiles=C:\pagefile.sys 768 1536|E:\pagefile.sys 256 512
    Settings=2 Active=C:\pagefile.sys:1280` (active size is
    host-specific — assert unchanged from the pre-run probe).
    Expected after phase B: `PENDING Auto=False
    PagingFiles=C:\pagefile.sys 768 1536|E:\pagefile.sys 256 768
    Settings=2 Active=C:\pagefile.sys:1280`.
11. `terraform destroy -auto-approve -input=false -no-color` — expected
    exit 0; destroy restores the Create-time automatic snapshot.
12. Repeat step 10 — expected: `PENDING Auto=True
    PagingFiles=?:\pagefile.sys Settings=0 Active=C:\pagefile.sys:1280`.

## Expected outcome

- Phase A steps 2–4 exit 0 and phase B steps 7–9 exit 0 after the fix
  (exit 1 "inconsistent result after apply" before it, in both phases).
- No reboot, no active-pagefile change, no leftover objects on 203: the
  pagefile is a singleton, so nothing carries a `tfacc-` name (the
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

## Targeted remediation (constraints for the fix, not implemented here)

Core requires, in every path: planned value valid against config
(`AssertPlanValid`) **and** applied state equal to planned state for
every known planned leaf. Sorting only in the plan cannot satisfy this
on create or on a genuine reorder+resize (no admissible candidate), so
the fix must make the applied order equal the planned order in
Create/Update — e.g. order the Create/Update projection by the planned
`volumes` (keyed by canonical drive letter, spelling map already
plan-derived), keeping the sorted projection for Read/import/datasource
where no planned value constrains the result. The immediate
post-apply state then shows planned (config) order until the next
refresh sorts it; second-plan convergence must be re-pinned by a unit
test that simulates that Read between apply and re-plan, plus a live
re-run of this scenario. Changing `volumes` from `ListNestedAttribute`
to a set type would also remove ordering sensitivity but is a breaking
schema/state change and must be flagged as such, not smuggled into a
bugfix. Do not merely reject unsorted configs at validation: the schema
documents sorted state, unsorted is currently accepted, and a
validation tightening would force a spurious two-apply sort-then-resize
workflow.
