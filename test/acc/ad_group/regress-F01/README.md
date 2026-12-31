# regress-F01 — `managed_by` in SID form must create the group

## Context

F01 (run `2612301832`, scenario `07-managed-by-forms` step 1): creating
a group with `managed_by = windows_ad_user.manager.sid` failed with
`Cannot find an object with identity: 'S-1-5-21-...-1358' under:
'DC=lab,DC=priv'` (`Kind: not_found`, `operation=resolve_managed_by`),
although the manager user existed. Live probe on LAB-AD-01 (PowerShell
5.1, ActiveDirectory module): `Get-ADObject -Identity '<SID string>'`
fails for a SID string, while `Get-ADObject -Identity` works for DN
and GUID forms, `Get-ADUser -Identity '<SID string>'` works, and
`Get-ADObject -LDAPFilter "(objectSid=<SID string>)"` works. Raw
`New-ADGroup`/`Set-ADGroup -ManagedBy <SID string>` also works — only
the provider's pre-resolution (`resolveManagedByDN`) is stricter than
AD. See `work/acc/ad_group/2612301832/findings.yaml` (F01).

## Steps

In this folder (isolated state, no secret literals — the manager uses
`password_not_required = true`; object names use the parameterizable
`prefix` variable, sAMAccountNames ≤ 20 chars):

1. `terraform init -input=false -no-color`, then apply `main.tf`
   (manager + group with `managed_by = manager.sid`) →
   **expected after fix: exit 0**; before fix: exit 1 with the
   `Cannot find an object with identity: 'S-1-5-21-...'` error above
   and no group created.
   External check on LAB-AD-01: `Get-ADGroup -Identity '<prefix>mbf'
   -Properties ManagedBy` → **expected: `ManagedBy` equals the manager
   DN**; `terraform output group_managed_by` equals `manager_sid`
   (configured form preserved).
   `terraform plan -detailed-exitcode` → **expected: exit 0** (empty;
   refresh preserves the SID form — no perpetual diff to the DN).
2. `Copy-Item step2\main.tf .` then apply (same manager, GUID form) →
   **expected: exit 0**, `1 changed`;
   `terraform output group_managed_by` equals `manager_id`;
   `group_id`/`group_sid` unchanged; empty plan afterwards.
3. `terraform destroy -auto-approve -input=false -no-color` →
   **expected: exit 0** (group destroyed before manager). Verify on
   LAB-AD-01 that both objects are absent
   (`Get-ADGroup`/`Get-ADUser -Identity '<prefix>mbf'`/`'<prefix>mgr'`
   both not-found).

No state file is versioned.
