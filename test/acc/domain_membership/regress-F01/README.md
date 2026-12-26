# Regression F01 — Read nulls the resource id on refresh

## Bug

Run `2612251827`, scenarios 01-05: the first plan/refresh after a successful
join (Create) exits 2 with spurious drift `- id = "lab.priv" -> null`, and
after `terraform import` the saved state has an empty/null `id` even though
`ImportState` set it. In scenarios 02/03 the id drift was the only drifted
attribute, so this is isolated from the legitimate informational
`pending_reboot`/`secure_channel_ok` refresh flips.

## Cause (see work/acc/domain_membership/2612251827/findings.yaml F01)

Originally `domainMembershipModelFromState`
(`internal/provider/resource_windows_domain_membership.go`) never set `ID`;
`Read` (lines 508-509) persists that model unchanged. `Create` patches the
id afterwards (lines 450-451), which is why the apply output looks right
until the next refresh. Fixed: the projection now preserves `prior.ID`
(lines 886-900), falling back to the lower-cased domain via
`domainMembershipFallbackID` (lines 856-876) only when the prior id is
null/unknown/empty. Verified live in run 2612251827 attempt 2
(regress-F01 PASS).

## Steps (LAB 201 -> LAB 203, standard provider block, dev override binary)

Prerequisites (authorized guarded scope only, as in run 2612251827):
host in WORKGROUP baseline, MGMT DNS pointing at the lab DC out-of-band,
`TF_VAR_domain_join_password` set in the runner session (never a literal,
never `-var`).

1. `terraform init -input=false -no-color` — expected exit 0.
2. `terraform apply -auto-approve -input=false -no-color` — expected exit 0,
   `Creation complete ... [id=lab.priv]`, output `resource_id = "lab.priv"`.
   `restart=false`: no reboot is scheduled by the provider.
   `resource_pending_reboot` / `resource_secure_channel_ok` in this output
   are informational recorded-only values (F03): record them verbatim, do
   not assert either direction pre-reboot — `Add-Computer` can establish
   the secure channel before any reboot, and in run 2612251827 both
   `true` (regress-F01/F02, scenario 02) and `false` (scenario 04 rerun,
   05 attempt 1) were observed pre-reboot from the same code path.
3. Reboot the host out-of-band (`Restart-Computer -Force`; SSH disconnect is
   expected), then poll SSH as `adminlocalecritel` until it answers.
4. `terraform plan -input=false -no-color -detailed-exitcode` — F01 is
   judged on the id only: the refresh line must stay
   `Refreshing state... [id=lab.priv]` and there must be NO
   `id = "lab.priv" -> null` drift line. Before fix: that drift (exit 2,
   the bug signature). AFTER FIX the exit may still be 2 for one run if
   the informational `pending_reboot` / `secure_channel_ok` refresh flip
   (e.g. `secure_channel_ok false -> true`, as in run 2612251827 scenario
   04 rerun plan05) — that flip alone is not F01 and must not fail this
   regression. Do NOT read refreshed values from `terraform output` after
   this plain plan (F04): a plain plan persists nothing, so outputs still
   show pre-refresh state.
5. Persist any informational flip, then re-check convergence:
   `terraform apply -auto-approve -input=false -no-color` (exit 0; a
   no-op when step 4 already exited 0), read outputs only now, then
   `terraform plan -input=false -no-color -detailed-exitcode` and
   `terraform plan -refresh-only -input=false -no-color -detailed-exitcode`
   — expected AFTER FIX: both exit 0 `No changes`, no id drift. (In run
   2612251827 scenario 04 attempt 1 the refresh-only plan exited 2 on the
   id drift alone; in the attempt-2 rerun of regress-F01 steps 4-5
   exited 0 directly because the pre-reboot secure value was already
   `true`.)
6. `terraform state show windows_domain_membership.this` (on 201; state is
   secret material, do not copy it anywhere) — expected `id = "lab.priv"`.
7. `terraform destroy -auto-approve -input=false -no-color` — expected
   exit 0 (unjoins to WORKGROUP). Reboot out-of-band, wait for SSH, verify
   on 203: `PartOfDomain=false, Domain=WORKGROUP`; restore the MGMT DNS
   baseline pair and remove the stale AD computer account on the DC.

Import variant (also covered by run 2612251827 scenario 05, and executed
live in the attempt-2 regress-F01 rerun via a state backup/restore on 201
so the original state could then be destroyed normally): with the host
joined, `terraform state rm windows_domain_membership.this`, then
`terraform import windows_domain_membership.this lab.priv`, then
`terraform state show windows_domain_membership.this` — expected
`id = "lab.priv"` (before fix: empty/null, because the post-import refresh
Read nulls it). Do not apply a config with `join_credential` after import
(the documented replacement gap); destroy of the imported resource is a
no-op by design and the host stays joined (restore the backup, or unjoin
out-of-band, to return to the WORKGROUP baseline).
