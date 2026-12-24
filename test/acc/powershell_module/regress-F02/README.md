# regress-F02 — clearing the version pin fails with "inconsistent result after apply"

## Context

F02 (run `2612240801`, scenario `07-lifecycle-unpin-repin`, commit `4ca26a8`):
create pinned `Pester 5.4.0`, then clear the pin (unpinned config). The
unpin update reinstalls the gallery latest, but apply fails:

> `Error: Provider produced inconsistent result after apply`
> `... .installed_version: was cty.StringVal("5.4.0"), but now`
> `cty.StringVal("6.3.0").`

(6.3.0 was the PSGallery latest at run time; the exact latest at verification
time is runtime-determined and may differ.)

Mechanism: `installed_version` is `Computed` with `UseStateForUnknown`, and
`ModifyPlan` leaves the planned value untouched for unpinned configs
(drift-blind branch). That is correct for a steady-state unpinned resource,
but wrong for the pin-cleared transition: the planned `installed_version`
stays the known state value `5.4.0` while `Update` reinstalls latest and
returns a different known value, which Terraform core rightly rejects.

Minimal Terraform repro (same step1/step2 configs, `repro/F02/replay.log`):
step1 apply exit 0, step2 apply exit 1 with the exact inconsistent-result
diagnostic above; step2 destroy exit 0. Reproduced pre-fix.

## Preconditions

- LAB 203 target with pwsh >= 7.4 + Microsoft.PowerShell.PSResourceGet,
  `PSGallery` registered, Pester absent in AllUsers scope before step1.
- The `tfacc-` prefix cannot apply to real gallery module names; isolation
  is by exact module name/version per scenario state. `var.name_prefix`
  (default `tfacc-2612240801`) is retained for lab signalling only.
- No secrets in these files; no state is versioned (state stays in each
  step folder on the lab controller).

## Steps (expected post-fix outcome; pre-fix failure marked)

1. `terraform -chdir=step1 init -input=false -no-color` → exit 0;
   `validate` → exit 0; `apply -auto-approve` → exit 0
   (`installed_version = "5.4.0"`); `plan -detailed-exitcode` → exit 0.
2. Copy `step1/terraform.tfstate` to `step2/terraform.tfstate`.
   `terraform -chdir=step2 init/validate` → exit 0;
   `show` in step1 (before copying) must show `id = "Pester"`.
   `apply -auto-approve` → **post-fix exit 0**: in-place update, `version`
   null, `installed_version` = gallery latest at run time, `id` still
   `Pester`; `plan -detailed-exitcode` in step2 → exit 0 (drift-blind).
   Pre-fix: apply exit 1, inconsistent result quoted above (plan shows
   `installed_version` unchanged/hidden instead of `(known after apply)`).
3. Copy `step2/terraform.tfstate` to `step3/terraform.tfstate`.
   `terraform -chdir=step3 init/validate` → exit 0;
   `apply -auto-approve` → exit 0 with `installed_version = "5.5.0"`;
   `plan -detailed-exitcode` → exit 0.
4. `terraform -chdir=step3 destroy -auto-approve` → exit 0 (removes only
   the `5.5.0` pin). Then remove every remaining AllUsers Pester version
   installed by steps 1-2 (5.4.0 side-by-side and the run-time latest) with
   prerelease-aware `Uninstall-PSResource -Scope AllUsers` under pwsh 7 on
   203, and verify `Get-InstalledPSResource -Name Pester -Scope AllUsers`
   returns no match.
