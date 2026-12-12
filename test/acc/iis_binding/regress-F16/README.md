# Regression F16 — trio 3 sites DISTINCTS, 1 apply, first-try vert

## Context

Finding F16 (runs `2611280624` scenario `01`, `2611282210` scenario `31`,
`2612120126` scenario `01`, `2612120347`/`2612120534` scenario `01`,
`2612120705` scenario `01-f16-trio-parallel`): concurrent creates of DISTINCT
sites failed with `NullReference` (site-side concurrent-writer race on the
global `applicationHost.config`, `runSiteWrite` in
`internal/winclient/iis_site.go` retried only `IISConfigChangedOnDisk`) or
with a lost-update TOCTOU (`already_exists`, victim rotating `f16b` then
`f16c`, cycle-3/attempt-1). Fix: global IIS write lock serialising every
site+binding mutation (fail-fast `while waiting for the global IIS write
lock` before any server touch) + kept retries.

Validation (rule 2-preuves fraiches first-try, race timing): 1re preuve
`2612120347` rerun-a2 (30 s first-try) + 2e preuve `2612120705` 01 (~30 s
first-try, 6 added, sites 5/11/18 s serialised, bindings 16/13/10 s, plan
empty, destroy ~32 s, zero `already_exists`/`NullReference`/
`disposed-ServerManager`/lock-wait). F16 -> FIXED (high), this cycle.

## Reproduction steps (LAB 201 -> LAB 203)

Terraform runs on 201 with `TF_CLI_CONFIG_FILE` pointing at the run's
`terraform.rc` (dev_override to the run's provider binary), per
`.opencode/docs/acc-lab.md`. No secret transits (no sensitive attribute).

1. `terraform init -input=false -no-color`
2. `terraform validate -no-color`
3. `terraform apply -input=false -no-color -auto-approve` — PASS signal:
   exit 0 **first try**, `6 added`, no `already_exists` / `NullReference` /
   `disposed-ServerManager` / `while waiting for the global IIS write lock`
   in the log (a `Still creating... [00m10s elapsed]` line alone is normal
   progress, not a hang).
4. Verify on 203: 3 bindings present
   (`Import-Module WebAdministration;` count over the 3 `*-regress-f16-*`
   sites must be 3).
5. `terraform plan -input=false -no-color -detailed-exitcode` — expect
   `detailed_exit 0` (empty diff).
6. `terraform destroy -input=false -no-color -auto-approve` — exit 0.
7. Cleanup/verify on 203: no `*-regress-f16-*` site remains; sweep clean.

Any `NullReference`, `already_exists` on a fresh state, or
`disposed-ServerManager` under default parallelism = F16 regression:
reopen with 2e preuve. A silent `Still creating...` past the 3 m create
deadline is family F14 (hang), not F16 — classify there.
