# Regression F01-cycle2 — wrong join password classifies as Kind: unknown

## Bug

Run `2612252011` (cycle 2), scenario 10 leg a: `Add-Computer` with a wrong
password fails with the message "The user name or password is
incorrect.", but the provider diagnostic ends with `Kind: unknown`
instead of the documented `bad_credentials` kind
(`DomainMembershipErrorBadCredentials`, `internal/winclient/domain_membership_types.go`).
The failure itself is correctly fail-closed (exit 1, no state, host stays
in WORKGROUP, no AD computer account) — only the structured Kind is
wrong, which breaks any automation/hint branching on the kind.

Cause: `Classify-DomainMembership`
(`internal/winclient/domain_membership.go` line 61) matches
`\b1326\b|unknown user name or bad password|Logon failure`. None of these
substrings occur in the real Server 2025 `Add-Computer` exception text;
the unit fixtures use the synthetic text "Logon failure (1326)", which
is why this escaped. See
`work/acc/domain_membership/2612252011/findings.yaml` F01 (cycle-2-local
id; not cycle-1 F01) and `repro/F01/` there.

## Steps (LAB 201 -> LAB 203, standard provider block, dev override binary)

Guarded must-fail join attempt, as authorized for run 2612252011
scenario 10. Prerequisites: host in WORKGROUP baseline.

**DNS prep is REQUIRED (runner out-of-band, not Terraform/provider logic).**
Before the apply, point 203's MGMT DNS at the lab DC (204) and verify
`lab.priv` resolves to it, e.g. on 203:
`Set-DnsClientServerAddress -InterfaceAlias MGMT -ServerAddresses 172.18.122.204`
then `Resolve-DnsName lab.priv` must return `172.18.122.204`.
Without this prep the join fails earlier at DC location with "The
specified domain either does not exist or could not be contacted." /
`Kind: domain_not_found` (correct for that text) and the credential
path is never reached, so `bad_credentials` is not exercised at all.
This was proven live in run 2612252011 rerun attempt 1: the no-prep
pass failed at the DC locator, and only the prep pass exercised the
credential check. (An earlier draft of this README wrongly stated no
prep was strictly required; that assumption is disproved.) After the
run, restore the baseline DNS pair
(`195.200.97.54, 195.200.116.151`) on the MGMT interface and verify.

1. DNS prep as above (out-of-band on 203; verify `lab.priv` resolves
   to `172.18.122.204`).
2. `terraform init -input=false -no-color` — expected exit 0.
3. `terraform apply -auto-approve -input=false -no-color` — expected
   exit 1. The diagnostic must contain "The user name or password is
   incorrect." AND `Kind: bad_credentials`.
   BEFORE FIX: `Kind: unknown` (the bug signature).
4. Immediately verify no half-join: on 203 `PartOfDomain=false,
   Domain=WORKGROUP`; on the DC `Get-ADComputer <host>` returns nothing;
   `terraform state list` is empty.
5. `terraform destroy -auto-approve -input=false -no-color` — expected
   exit 0 (no-op on the empty state left by the failed Create).
6. Restore the baseline MGMT DNS pair (step "DNS prep" above) and verify.

Unit-level expectation for the fix: classification of the verbatim
message "The user name or password is incorrect." yields
`bad_credentials`, without regressing the existing fixtures
("Logon failure (1326)", "unknown user name or bad password").
Preferring a Win32 code from the exception (NativeErrorCode/HResult,
as `certificate.go`/`storage_common.go` classifiers do) over message
text is acceptable if the coder verifies the code is present on the
real `Add-Computer` exception; a message-pattern addition
(`user name or password is incorrect`) is the minimum fix.
