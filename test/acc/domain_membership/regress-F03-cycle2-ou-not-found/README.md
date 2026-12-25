# Regression F03-cycle2 — nonexistent OU classifies as Kind: unknown

## Bug

Run `2612252011` (cycle 2), scenario 10 leg b: `Add-Computer` with a
well-formed but nonexistent `ou_path` and valid credentials is refused
by the DC with the generic message "The system cannot find the file
specified.", but the provider diagnostic ends with `Kind: unknown`
instead of the documented `ou_not_found` kind
(`DomainMembershipErrorOuNotFound`,
`internal/winclient/domain_membership_types.go`). Correctly fail-closed
(exit 1, no state, WORKGROUP intact, and the DC did NOT create the
account in the default Computers container) — only the Kind is wrong.

Cause: the `ou_not_found` row (`internal/winclient/domain_membership.go`
line 65) is an AND pair requiring BOTH `organizational unit` AND
`does not exist|not found|could not be found`. The real message contains
neither substring, so no message-only pattern can classify it without
also sweeping in unrelated ERROR_FILE_NOT_FOUND failures. The
disambiguating context — an `OUPath` was supplied to this join — exists
only in `Join-Domain` (same file, lines 418-423), which currently passes
only `$_.Exception.Message` to the classifier. The fix therefore needs
that context (e.g. a context-aware override in the join catch block, or
passing OUPath presence into the classifier), not just a broader regex.
See `work/acc/domain_membership/2612252011/findings.yaml` F03
(cycle-2-local id) and `repro/F03/` there.

## Steps (LAB 201 -> LAB 203, standard provider block, dev override binary)

Guarded must-fail join attempt, as authorized for run 2612252011
scenario 10. Prerequisites: host in WORKGROUP baseline; the configured
OU (`OU=tfacc-2612252011-nonexistent,DC=lab,DC=priv` by default —
override `tfacc_prefix` per run) must NOT exist on the DC;
`TF_VAR_domain_join_password` set in the runner session (never a
literal, never `-var`); MGMT DNS prepped to the lab DC out-of-band as
in run 2612252011 (without it the failure would surface as a
DC-not-found instead of the OU refusal), baseline pair restored
afterwards.

1. `terraform init -input=false -no-color` — expected exit 0.
2. `terraform apply -auto-approve -input=false -no-color` — expected
   exit 1. The diagnostic must contain "The system cannot find the file
   specified." (or the DC's equivalent OU refusal) AND
   `Kind: ou_not_found`.
   BEFORE FIX: `Kind: unknown` (the bug signature).
3. Immediately verify no half-join AND no fallback account: on 203
   `PartOfDomain=false, Domain=WORKGROUP`; on the DC
   `Get-ADComputer <host>` returns nothing (in particular no account in
   `CN=Computers,...`); `terraform state list` is empty.
4. `terraform destroy -auto-approve -input=false -no-color` — expected
   exit 0 (no-op on the empty state left by the failed Create).

Unit-level expectation for the fix: the join-path classification of
"The system cannot find the file specified." WITH an OUPath supplied
yields `ou_not_found`; the same text without an OUPath must NOT be
forced to `ou_not_found` (stays `unknown` or another honest kind).
