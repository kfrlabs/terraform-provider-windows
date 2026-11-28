# Regression F10 — silent orphan under parallel same-site destroy (lost-update race)

## Context

Finding F10 (run `2611281737`, scenario `31-adv-mass-parallel-delete`):
destroying 10 bindings on one site under default parallelism destroyed 8,
failed 2 loudly with the F08 `applicationHost.config` file-lock (bk1, bk2),
and reported `cjk` as "Destruction complete" while the host retained
`*:18330` — the state dropped a binding that still exists. The file-lock
errors prove the contention window (concurrent WebAdministration deletes +
direct fallback-XML `Save` on the same file); the `cjk` removal was
overwritten by a sibling `Save` after its own cmdlet call succeeded (lost
update). The host was cleaned afterwards only via authoritative
`Remove-Website` (out-of-band); the partial state in `LAB_DIR` is kept as
evidence. Minimal reproduction in
`work/acc/iis_binding/2611281737/repro/F10`.

## Cause (no code changed here — pointer for `provider-coder`)

Structural: `Delete` (`internal/winclient/iis_binding.go` lines ~796-893)
assumes success once the cmdlet (or fallback `Save`) returns and never
verifies absence afterwards — unlike the loud F08 error path, a lost update
is silent and corrupts the state/host correspondence. The existing
concurrent-destroy recheck (lines ~875-886) only runs after a failure, not
after success.

Suggested fix: verify-after-delete — after a delete reports success,
re-resolve `$target` (same `Test-BindingIdentity` match) and retry bounded
times while still present before returning success, converting the silent
lost update into convergence or a loud retryable outcome. Complement with
the F08 fix (lock-tolerant fallback `Save`); both stem from unsynchronised
concurrent writers on one site's bindings. If verification retries prove
insufficient, serialise same-site binding deletes provider-side.

## Reproduction steps (LAB 201 -> LAB 203)

Terraform runs on 201 with `TF_CLI_CONFIG_FILE` pointing at the run's
`terraform.rc` (dev_override to the run's provider binary), per
`acc/lab-runner`. The prefix is configurable via
`-var site_prefix=...` (default `tfacc`). Ports 18342-18344 are dedicated
to this scenario (cycle 4 used 18301-18338).

1. `terraform init -input=false -no-color` — expected: exit 0.
2. `terraform apply -auto-approve -input=false -no-color` — expected:
   exit 0, 1 site + 3 bindings.
3. `terraform plan -detailed-exitcode -input=false -no-color` — expected:
   detailed-exit 0, "No changes".
4. `terraform destroy -auto-approve -input=false -no-color` — expected
   after fix: exit 0 with every binding verifiably gone. Before fix:
   timing-dependent — either exit 1 with an `applicationHost.config`
   file-lock (F08), or exit 0 with a host-side orphan the state dropped
   (F10). Repeat apply/destroy cycles until observed.
5. Verify on 203 after EVERY destroy:
   `Get-WebBinding -Name '<prefix>-regress-f10'` must be empty (any
   remaining binding is an F10 orphan); `Remove-Website` is the
   authoritative cleanup for orphans.

## Expected

- After fix: destroy converges with zero host-side residue across repeated
  parallel apply/destroy cycles — no loud lock failures, no silent orphans.
