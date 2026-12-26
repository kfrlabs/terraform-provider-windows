# Regression F02-cycle2 — unresolvable -Server classifies as Kind: unknown

## Bug

Run `2612252011` (cycle 2), scenario 10 leg c: `Add-Computer -Server
<host>.invalid` fails in DC location with "The specified server name
<host>.invalid cannot be resolved.", but the provider diagnostic ends
with `Kind: unknown` instead of the documented `domain_not_found` kind
(`DomainMembershipErrorDomainNotFound`,
`internal/winclient/domain_membership_types.go`). Correctly fail-closed
(exit 1, no state, WORKGROUP intact, no AD account) — only the Kind is
wrong. The cycle-2 designer expectation already allowed this outcome
via `accept_also`; this regression promotes the Kind to the assertion.

Cause: `Classify-DomainMembership`
(`internal/winclient/domain_membership.go` lines 62-63) matches
`\b1355\b|either does not exist or could not be contacted|cannot find the domain`
and `\b53\b` + `network path was not found`. A DNS-resolution failure
from the DC locator matches neither. See
`work/acc/domain_membership/2612252011/findings.yaml` F02 (cycle-2-local
id) and `repro/F02/` there.

## Steps (LAB 201 -> LAB 203, standard provider block, dev override binary)

Guarded must-fail join attempt, as authorized for run 2612252011
scenario 10. Prerequisites: host in WORKGROUP baseline;
`TF_VAR_domain_join_password` set in the runner session (never a
literal, never `-var`).

DNS prep is NOT required for this scenario and the runner must not rely
on it: the bogus `-Server` name (`tfacc-nonexistent-dc.invalid`) must
stay unresolvable, which is exactly the failure under test. Run 2612252011
rerun attempt 1 proved both shapes live — the standalone regress-F02
pass ran with baseline MGMT DNS (no prep) and scenario 10 leg c ran
under the shared prep-to-204 harness; both yielded the same
`domain_not_found` outcome, because prep to the `lab.priv` DC does not
make an `.invalid` name resolve. So: do not prep solely for F02; if the
runner's harness preps globally, restore the baseline pair
(`195.200.97.54, 195.200.116.151`) afterwards and verify. (Contrast
F01/F03, where prep to 204 is required to reach the credential/OU
checks.)

1. `terraform init -input=false -no-color` — expected exit 0.
2. `terraform apply -auto-approve -input=false -no-color` — expected
   exit 1. The diagnostic must contain "cannot be resolved" AND
   `Kind: domain_not_found`.
   BEFORE FIX: `Kind: unknown` (the bug signature).
3. Immediately verify no half-join: on 203 `PartOfDomain=false,
   Domain=WORKGROUP`; on the DC `Get-ADComputer <host>` returns nothing;
   `terraform state list` is empty.
4. `terraform destroy -auto-approve -input=false -no-color` — expected
   exit 0 (no-op on the empty state left by the failed Create).

Unit-level expectation for the fix: classification of the verbatim
message "The specified server name tfacc-nonexistent-dc.invalid cannot
be resolved." yields `domain_not_found`. Keep the pattern scoped
(e.g. an AND pair with `server name`) so generic DNS-resolution texts
outside a join are not swept in.
