# regress-F05 — prerelease pin installed despite `allow_prerelease = false`

## Context

F05 (cycle 2, run `2612240843`, scenario `12-negative-prerelease-without-allow`,
commit `20c9d0c`): applying a prerelease pin with the gate explicitly off
succeeds instead of failing:

> `windows_powershell_module.acc: Creation complete after 2s [id=Pester]`
> `Apply complete! Resources: 1 added, 0 changed, 0 destroyed.`

The following plan is empty (exit 0, detailed-exitcode 0 — the pin is claimed
satisfied) and `verify_ps` on LAB 203 found Pester present in AllUsers scope
after the supposedly rejected install. The documented contract
(`internal/winclient/powershell_module_types.go`, `PowershellModuleErrorVersionNotAvailable`):
"returned when the pinned version is absent from the repository (including a
prerelease pin requested without allow_prerelease)".

A direct pwsh 7 probe on LAB 203 (run `2612240843`,
`work/acc/powershell_module/2612240843/repro/probe-taxonomy/probe-output.log`)
confirmed the mechanism outside Terraform:
`Find-PSResource -Name Pester -Version 6.1.0-rc1` **without** `-Prerelease`
returns the rc1 package, and `Install-PSResource -Version 6.1.0-rc1` without
`-Prerelease` **succeeds** (`Version=6.1.0 Prerelease=rc1 IsPrerelease=True`).
An explicit prerelease `-Version` therefore bypasses PSResourceGet's
prerelease filter, so merely omitting `-Prerelease` when
`allow_prerelease = false` does not enforce the gate. A minimal Terraform
replay of this exact config (`repro/F05/replay.log`) reproduced the success
(apply exit 0, plan exit 0; destroy afterwards removed the install).

## Preconditions

- LAB 203 target with pwsh >= 7.4 + Microsoft.PowerShell.PSResourceGet,
  `PSGallery` registered, Pester absent in AllUsers scope before step1.
- The `tfacc-` prefix cannot apply to the real gallery module name; isolation
  is by exact module name/version per scenario state. `var.name_prefix`
  (default `tfacc-2612240843`) is retained for lab signalling only.
- No secrets in these files; no state is versioned (state stays in the step
  folder on the lab controller).

## Steps (expected post-fix outcome; pre-fix failure marked)

1. `terraform -chdir=step1 init -input=false -no-color` → exit 0;
   `validate` → exit 0; `apply -auto-approve` → **post-fix exit 1** with
   `Error: windows_powershell_module Create error [version_not_available]`
   carrying the hint to set `allow_prerelease = true`.
   Pre-fix: apply exit 0, `Creation complete` (quoted above).
2. `terraform -chdir=step1 plan -detailed-exitcode` → exit 2
   (create still pending; no state was written claiming the pin).
   Pre-fix: plan exit 0 (empty — rc1 installed and adopted as satisfying).
3. Verify on 203 (pwsh 7): `Get-InstalledPSResource -Name Pester -Scope AllUsers`
   → no match. Pre-fix: `6.1.0` with `Prerelease=rc1` present.
4. `terraform -chdir=step1 destroy -auto-approve` → exit 0 (no-op).

Adoption leg (guards fix completeness): seed `Pester 6.1.0-rc1` in AllUsers
host-side (`Install-PSResource -Name Pester -Version 6.1.0-rc1 -Prerelease
-Scope AllUsers ...`), reset the step1 state to empty, and repeat steps 1–2.
Post-fix the apply must still fail with `version_not_available` (an
already-present prerelease pin must not be silently adopted while
`allow_prerelease = false`) and the seeded rc1 must remain untouched
host-side; remove the seed with prerelease-aware `Uninstall-PSResource`
afterwards. A fix placed only on the install call misses this leg.
