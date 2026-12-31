# regress-F02 — `managed_by` in sAMAccountName form must update cleanly

## Context

F02 (run `2612301832`, scenario `07-managed-by-forms` step 3):
switching an existing group's `managed_by` to the manager's
sAMAccountName failed with
`Cannot find an object with identity: 'tfacc-2612301832-mgr' under:
'DC=lab,DC=priv'` (`Kind: not_found`, `operation=resolve_managed_by`),
although `Get-ADUser -Identity '<that sAMAccountName>'` finds the
user. Live probe on LAB-AD-01 (PowerShell 5.1): `Get-ADObject
-Identity '<sAMAccountName>'` fails, while `Get-ADObject -LDAPFilter
"(sAMAccountName=<escaped>)"` works; raw `Set-ADGroup -ManagedBy
<sAMAccountName>` also works — only the provider's pre-resolution
(`resolveManagedByDN`) is stricter than AD. Same root cause and same
fix helper as F01 (SID form). See
`work/acc/ad_group/2612301832/findings.yaml` (F02).

## Steps

In this folder (isolated state, no secret literals — the manager uses
`password_not_required = true`; object names use the parameterizable
`prefix` variable, sAMAccountNames ≤ 20 chars):

1. `terraform init -input=false -no-color`, then apply `main.tf`
   (manager + group with `managed_by = manager.distinguished_name`) →
   **expected: exit 0**; empty plan afterwards.
2. `Copy-Item step2\main.tf .` then apply
   (`managed_by = manager.sam_account_name`, same object) →
   **expected after fix: exit 0**, `1 changed` (form-only switch);
   before fix: exit 1 with the `Cannot find an object with identity:
   '<prefix>mgr'` error above, AD `ManagedBy` unchanged.
   `terraform output group_managed_by` equals
   `manager_sam_account_name`; `group_id`/`group_sid` unchanged;
   external check: AD `ManagedBy` still equals the manager DN;
   `terraform plan -detailed-exitcode` → **expected: exit 0** (empty —
   refresh preserves the sAMAccountName form, no perpetual DN diff).
3. `Copy-Item step3\main.tf .` then apply (back to DN form) →
   **expected: exit 0**; empty plan afterwards; ids unchanged.
4. `terraform destroy -auto-approve -input=false -no-color` →
   **expected: exit 0** (group destroyed before manager). Verify on
   LAB-AD-01 that both objects are absent.

No state file is versioned.
