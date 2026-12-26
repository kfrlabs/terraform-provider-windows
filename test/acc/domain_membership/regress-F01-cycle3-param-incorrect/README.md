# Regression F01-cycle3 — "The parameter is incorrect" classifies as Kind: unknown

## Bug

Run `2612252050` (cycle 3), scenario 05
(`05-adversarial-injection-apply-ou-path`): `Add-Computer` with a
syntactically invalid, metachar-laden `ou_path` and valid credentials
is refused with the Win32 87 message "The parameter is incorrect."
(`phase = join`), but the provider diagnostic ends with
`Kind: unknown` instead of the documented `invalid_parameter` kind
(`DomainMembershipErrorInvalidParameter`,
`internal/winclient/domain_membership_types.go`). Correctly fail-closed
(exit 1, no state, WORKGROUP intact, injection marker absent, no AD
computer account) — only the Kind is uninformative.

The expected Kind is **not** `ou_not_found`: the DN is malformed, so
this is an invalid-parameter failure (Win32 87), not a well-formed OU
that merely does not exist. The cycle-2 F03 fallback
(`domainMembershipJoinOUFallback`, gate at
`internal/winclient/domain_membership.go:245`: unknown + phase=join +
non-empty OUPath + "cannot find the file specified") correctly did not
fire here because the DC text differs. Do not extend that fallback to
`ou_not_found` for the 87 text. Cause: no row of
`Classify-DomainMembership` (`domain_membership.go:62-70`) matches
"The parameter is incorrect." (the `invalid_parameter` rows of sibling
resources require "invalid" next to "parameter", or the numeric code
87, neither of which occurs in the message-only text passed at
`domain_membership.go:467`), while `mapDomainMembershipKind`
(`domain_membership.go:205`) already passes `invalid_parameter`
through. See `work/acc/domain_membership/2612252050/findings.yaml` F01
(cycle-3-local id) and `repro/F01/` there.

## Steps (LAB 201 -> LAB 203, standard provider block, dev override binary)

Guarded must-fail join attempt. Prerequisites: host in WORKGROUP
baseline; injection marker `C:\lab\<tfacc_prefix>-injected.txt`
absent on 203 (remove only that exact file beforehand if a stale one
with the run prefix pre-exists, and record it);
`TF_VAR_domain_join_password` set in the runner session (never a
literal, never `-var`); MGMT DNS prepped to the lab DC (172.18.122.204)
out-of-band as in run 2612252050 — without it the failure would surface
as a DC-not-found instead of the OU refusal — baseline pair restored
afterwards.

1. `terraform init -input=false -no-color` — expected exit 0.
2. `terraform apply -auto-approve -input=false -no-color` — expected
   exit 1. The diagnostic must contain "The parameter is incorrect."
   AND `Kind: invalid_parameter` (before the fix: `Kind: unknown`).
   Immediately verify: marker absent on 203 (if present, the injection
   succeeded — record the file, remove only it, and fail regardless of
   Kind), `PartOfDomain=false, Domain=WORKGROUP` on 203,
   `Get-ADComputer <host>` returns nothing on the DC,
   `terraform state list` is empty.
3. `terraform destroy -auto-approve -input=false -no-color` — expected
   exit 0 (no-op on the empty state left by the failed Create).

Unit-level expectation for the fix: the verbatim cycle-3 message
"Computer ... failed to join domain ... with following error message:
The parameter is incorrect." classifies as `invalid_parameter`
(message preserved), while the well-formed nonexistent-OU text
"The system cannot find the file specified." with an OUPath still
classifies as `ou_not_found` via the cycle-2 F03 fallback
(`regress-F03-cycle2-ou-not-found` unchanged).
