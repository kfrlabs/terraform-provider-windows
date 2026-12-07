# regress-F01 — well-formed but nonexistent SID member must fail EC-3

## Context

F01 (run 2612071517, scenario `14-inputs-format-upn-sid` step 2, commit
`05300ca`): `member = "S-1-5-21-9999999999-9999999999-9999999999-9999"`
(a syntactically well-formed but nonexistent SID) passes `validate` and
`apply` exits 0:

> `windows_local_group_member.m: Creation complete after 0s [id=...-1142/S-1-5-21-9999999999-9999999999-9999999999-9999]`
> `Apply complete! Resources: 2 added.`

The state is a phantom: the live probe on 203 shows `Get-LocalGroupMember`
returns `MEMBER:S-1-5-21-4294967295-4294967295-4294967295-9999` — Windows
clamped each `9999999999` subauthority to DWORD max `4294967295` and stored
that instead. The provider `Get` compares with `strings.EqualFold` against
the input SID (`internal/winclient/local_group_member.go:337-348`), so it
never matches; the next refresh silently drops the member and `destroy`
plans only 1 resource (the group):

> `windows_local_group_member.m: Refreshing state...`
> `Plan: 0 to add, 0 to change, 1 to destroy.`

The `Add` minimal-state fallback
(`internal/winclient/local_group_member.go:510-519`) masked the
inconsistency at Create time by returning the unresolved input SID as if
the read-back had succeeded. The `Add-LocalGroupMember` classifier itself
never fired because Windows reported success.

Cause chain:
- `resolveMemberSID` skips any `S-`-prefixed identity without validation
  (`internal/winclient/local_group_member.go:363-366`), so no EC-3
  pre-resolution ever runs for SID input.
- `Add` step 4 does not verify the read-back actually found the member
  (`internal/winclient/local_group_member.go:505-520`): `state == nil`
  after a successful `Add` is treated as "unlikely" instead of as a hard
  error, so a phantom state is persisted.

Minimal repro: `work/acc/local_group_member/2612071517/repro/F01/`
(step-2 config copy; campaign replay logs archived in
`logs/14-inputs-format-upn-sid/14-REPRO-step2-*.log`, identical outcome).

## Steps

1. `terraform init`, `terraform apply -auto-approve -input=false -no-color`
   — must exit 1 with `EC-3` / `member_unresolvable` on attribute `member`
   (fails with exit 0 and a phantom state before fix).
2. `terraform destroy -auto-approve -input=false -no-color` — exit 0 ;
   no `tfacc-f01-sidghost` group left on 203.

All group names carry the `tfacc-` prefix (paramétrable via `name_prefix`).
No secret, no state file committed.
