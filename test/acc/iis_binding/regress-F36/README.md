# F36 — corrected import flow: seed, import, state-rm, empty plan (run 2612131912, scenario 06)

## Context

Run `2612131912`, scenario `06-import`: the seed binding was created under
`windows_iis_binding.seed` (file_set `step1`), then the identical host
object was imported under `windows_iis_binding.imported` (file_set `main`).
The `main` file_set drops the `seed` address without a
`terraform state rm windows_iis_binding.seed` step, so `plan` can never be
empty (`0 to add, 0 to change, 1 to destroy` — the orphaned seed address).
The provider behaved correctly throughout (bad-ID rejected, import
succeeded, destroy tolerated the double-tracked binding and cleaned 203).

## Steps

1. `terraform -chdir=step1 init && terraform -chdir=step1 apply -auto-approve`
   — expected: exit 0 (site + `windows_iis_binding.seed`).
2. Copy state to the import dir (same backend isolation as the lab runner):
   `cp step1/terraform.tfstate main/terraform.tfstate` — or run both
   file_sets against one state dir as the campaign does.
3. `terraform -chdir=main import windows_iis_binding.imported '<site>|http|<binding_information>'`
   — expected: exit 0, `Import successful!` (get the ID from step 1 outputs).
4. `terraform -chdir=main state rm windows_iis_binding.seed` — drops the
   stale seed address now managed as `imported` (the missing step).
5. `terraform -chdir=main plan -detailed-exitcode` — expected: exit 0, empty
   plan (this is the assertion the original scenario failed).
6. `terraform -chdir=main destroy -auto-approve` — expected: exit 0, nothing
   left on 203 (`Get-WebBinding -Name 'tfacc-<suffix>'` empty).

## Pass criteria

Step 5 exits 0 with no changes; step 6 exits 0 with no orphan. No provider
change involved — scenario bug only.

## References

- Run evidence: `work/acc/iis_binding/2612131912/logs/06-import/`
  (`05-plan.log` shows the 1-destroy plan; `06-destroy.log` shows the clean
  3-object destroy).
- No secrets, no state committed; names `tfacc-` prefixed
  (`site_suffix` variable, default `f36`).
