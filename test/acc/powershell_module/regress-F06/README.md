# regress-F06 — nonexistent pinned version surfaces `install_failed` instead of `version_not_available`

## Context

F06 (cycle 2, run `2612240843`, scenarios
`13-negative-nonexistent-version-update` and
`17-negative-nonexistent-module-taxonomy`, commit `20c9d0c`): both pinned
nonexistent legs fail with the wrong diagnostic kind:

> `Error: windows_powershell_module Update error [install_failed]`
> `Package(s) 'Pester' could not be installed from repository 'PSGallery'.`
> (scenario 13, pin updated 5.4.0 → 9.9.9)

> `Error: windows_powershell_module Create error [install_failed]`
> `Package(s) 'TfAccNoSuch2612240843' could not be installed from repository 'PSGallery'.`
> (scenario 17, pinned fake module)

Expected per the winclient taxonomy: a pinned version the repository cannot
supply is `version_not_available`; the unpinned fake-module leg correctly
stays `install_failed` (scenario 17 leg 2 passed) and must keep doing so.
Behaviour other than the diagnostic kind is correct in both scenarios: the
applies fail, no state is written (following plan is still a create /
reverting the pin applies cleanly), and nothing is installed or orphaned —
severity is therefore medium (misleading diagnostic).

A direct pwsh 7 probe on LAB 203 (run `2612240843`,
`work/acc/powershell_module/2612240843/repro/probe-taxonomy/probe-output.log`)
captured the raw engine error for all three legs (Pester 9.9.9, pinned fake,
unpinned fake) — identical in every case:

> `MESSAGE: Package(s) '<name>' could not be installed from repository 'PSGallery'.`
> `FQID: InstallPackageFailure,Microsoft.PowerShell.PSResourceGet.Cmdlets.InstallPSResource`
> `TYPE: Microsoft.PowerShell.PSResourceGet.UtilClasses.ResourceNotFoundException`

That message matches none of the classifier patterns in
`Classify-PowerShellModule` (the `version_not_available` pattern needs a
version/not-found phrasing, the `not_found` pattern needs "No match was
found" / "package…not installed", and the `install_failed` pattern needs
install…fail/error/cannot/unable), so it classifies as `unknown` and
`Emit-PSMInstallErr` remaps `unknown → install_failed` regardless of the pin;
the intended `not_found` + pin → `version_not_available` remap never fires.
A minimal Terraform replay of the pinned-fake config (`repro/F06/replay.log`)
reproduced `[install_failed]` (apply exit 1, following plan exit 2).

## Preconditions

- LAB 203 target with pwsh >= 7.4 + Microsoft.PowerShell.PSResourceGet,
  `PSGallery` registered; Pester and `TfAccNoSuch2612240843` absent in
  AllUsers scope before step1/step3.
- `var.name_prefix` (default `tfacc-2612240843`) is retained for lab
  signalling; the synthetic fake module name carries the run id.
- No secrets in these files; no state is versioned (state stays in each
  step folder on the lab controller).

## Steps (expected post-fix outcome; pre-fix failure marked)

1. `terraform -chdir=step1 init/validate` → exit 0;
   `apply -auto-approve` → **post-fix exit 1** with
   `[version_not_available]`. Pre-fix: `[install_failed]`.
   `plan -detailed-exitcode` → exit 2 (no state written). `destroy` → exit 0.
2. `terraform -chdir=step2 init/validate` → exit 0 (fresh state);
   `apply -auto-approve` → exit 1 with `[install_failed]` — this leg already
   passes pre-fix and must not change. `plan -detailed-exitcode` → exit 2.
3. `terraform -chdir=step3 init/validate` → exit 0;
   `apply -auto-approve` → exit 0 (`installed_version = "5.4.0"`);
   `plan -detailed-exitcode` → exit 0.
4. Copy `step3/terraform.tfstate` to `step4/terraform.tfstate`.
   `terraform -chdir=step4 init/validate` → exit 0;
   `plan -detailed-exitcode` → exit 2 (in-place update);
   `apply -auto-approve` → **post-fix exit 1** with
   `[version_not_available]`. Pre-fix: `[install_failed]`.
5. Re-apply the step3 config against the step4 state (copy `main.tf` back or
   copy state step4 → step3): apply exit 0 (no-op; prior state untouched),
   `plan -detailed-exitcode` → exit 0, and `Pester 5.4.0` still present in
   AllUsers on 203.
6. `terraform -chdir=step3 destroy -auto-approve` → exit 0 (removes the
   5.4.0 pin). Verify on 203 (pwsh 7) that no Pester version remains in
   AllUsers scope.
