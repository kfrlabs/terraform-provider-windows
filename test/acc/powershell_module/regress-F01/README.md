# regress-F01 — prerelease pin → stable pin of the same numeric base fails to converge

## Context

F01 (run `2612240801`, scenario `04-lifecycle-prerelease-pin`, commit `4ca26a8`):
create `Pester 6.1.0-rc1` with `allow_prerelease = true` succeeds and the
next plan is empty, but the in-place update to stable `6.1.0` fails:

> `Error: windows_powershell_module Update error [install_failed]`
> `Install-PSResource reported success for 'Pester' but no matching module is`
> `present in AllUsers scope after install.`
> `Context: host=172.18.122.203, name=Pester, operation=update, phase=postcheck,`
> `repository=PSGallery`

Direct probe on LAB 203 (pwsh 7, `work/acc/powershell_module/2612240801/repro/F01/probe.ps1`
+ `probe-output.log`) showed the mechanism: with only `6.1.0-rc1` present,
`Get-InstalledPSResource -Version 6.1.0` finds nothing (correct), and
`Install-PSResource -Version 6.1.0` (no `-Reinstall`) emits the warning
`Resource 'Pester' with version '6.1.0' is already installed. If you would
like to reinstall, please run the cmdlet again with the -Reinstall parameter`
and installs nothing — PSResourceGet treats the same-numeric-base prerelease
as already installed. The provider's post-install check then (correctly)
reports `install_failed`. The same probe with `-Reinstall` installed stable
`6.1.0` and `Get-InstalledPSResource -Version 6.1.0` then returned count 1.

Minimal Terraform repro (same step1/step2 configs, `repro/F01/replay.log`):
step1 apply exit 0, empty plan, step2 apply exit 1 with the exact
`[install_failed] phase=postcheck` diagnostic above. Reproduced pre-fix.

Note on side-by-side semantics: PSResourceGet keeps a single slot per
numeric version, so a same-base prerelease/stable transition necessarily
replaces the previous version (probe: after `-Reinstall` of stable `6.1.0`,
`6.1.0-rc1` was no longer returned). The original scenario 04 expectation
"both versions present pre-destroy" is therefore unattainable for same-base
transitions; different numeric versions (e.g. 5.4.0 + 5.5.0) still install
side-by-side. Post-fix verification below asserts convergence per step, not
both-present.

## Preconditions

- LAB 203 target with pwsh >= 7.4 + Microsoft.PowerShell.PSResourceGet,
  `PSGallery` registered, Pester absent in AllUsers scope before step1
  (`Get-InstalledPSResource -Name Pester -Scope AllUsers` → no match).
- The `tfacc-` prefix cannot apply to real gallery module names; isolation
  is by exact module name/version per scenario state. `var.name_prefix`
  (default `tfacc-2612240801`) is retained for lab signalling only.
- No secrets in these files; no state is versioned (state stays in each
  step folder on the lab controller).

## Steps (expected post-fix outcome; pre-fix failure marked)

1. `terraform -chdir=step1 init -input=false -no-color` → exit 0;
   `validate` → exit 0; `apply -auto-approve` → exit 0
   (`installed_version = "6.1.0-rc1"`); `plan -detailed-exitcode` → exit 0.
2. Copy `step1/terraform.tfstate` to `step2/terraform.tfstate`.
   `terraform -chdir=step2 init -input=false -no-color` → exit 0;
   `validate` → exit 0; `apply -auto-approve` → **post-fix exit 0** with
   `installed_version = "6.1.0"` in place (no replacement);
   `plan -detailed-exitcode` → exit 0.
   Pre-fix: apply exit 1, `[install_failed] phase=postcheck` (quoted above).
3. Copy `step2/terraform.tfstate` to `step3/terraform.tfstate`.
   `terraform -chdir=step3 init/validate` → exit 0;
   `apply -auto-approve` → **post-fix exit 0** with
   `installed_version = "6.1.0-rc1"` (symmetric stable → prerelease);
   `plan -detailed-exitcode` → exit 0.
4. `terraform -chdir=step3 destroy -auto-approve` → exit 0 (removes the
   pinned `6.1.0-rc1`). Then verify on 203 (pwsh 7) that no Pester version
   remains in AllUsers scope; if a same-base stable residue is reported by
   the fix implementation, remove it with prerelease-aware
   `Uninstall-PSResource -Scope AllUsers` and record the observation.
