# regress-F03 — clearing `account_expiration_date` must succeed (never expires)

## Context

F03 (run `2612262331`, scenario `07-lifecycle-update-many-rename-enable`
step 3, commit `a5f27c9`): removing `account_expiration_date` from
config failed the apply (`operation=update_clear`, "Illegal modify
operation. Some aspect of the modification is not permitted",
`Kind: unknown`); externally the expiration stayed at `12/31/2098`
(local rendering of `2099-01-01T00:00:00Z`).

Minimal repro: `work/acc/ad_user/2612262331/repro/F03/`
(`logs/repro/repro-F03-04-apply-clear.log`, identical error).

Root cause: `adUserUpdateDiff` treats expiration removal like a plain
string clear and appends the LDAP name `accountExpires` to the
`-Clear` list (`internal/winclient/ad_user.go:837`, rendered by
`buildADUserClearBody` at `:776`). `accountExpires` is not a deletable
LDAP attribute, so `Set-ADUser -Clear accountExpires` is an illegal
modify. Live probes on LAB-AD-01 (run `2612262331` triage,
`logs/repro/probe204-upn-move-expiration.out`): `-Clear accountExpires`
fails exactly as above, while
`Set-ADUser -AccountExpirationDate $null` succeeds and reads back as
never-expires. Sibling `-Clear` names (`middleName`, `o`,
`physicalDeliveryOfficeName`, `userWorkStations` — campaign scenario
03 passed) are ordinary deletable attributes and are not affected;
`accountExpires` is the special case.

## Steps

In this folder (isolated state, sensitive `TF_VAR_user_password` only,
`sAMAccountName` from the parameterizable `prefix` variable, ≤ 20 chars):

1. `terraform init -input=false -no-color`, apply `main.tf` →
   **expected: exit 0**. External check on LAB-AD-01:
   `Get-ADUser -Identity '<prefix>r3' -Properties AccountExpirationDate`
   → **expected: non-null** (2099-01-01 UTC).
   `terraform plan -detailed-exitcode` → **expected: exit 0** (empty).
2. `Copy-Item step2\main.tf .` then apply →
   **expected after fix: exit 0** (`1 changed`); before fix: exit 1,
   `operation=update_clear` "Illegal modify operation".
   External check → **expected: `AccountExpirationDate` empty/null**
   (never expires). `terraform plan -detailed-exitcode` →
   **expected: exit 0** (empty — the clear must converge, no
   perpetual diff).
3. `terraform destroy -auto-approve -input=false -no-color` →
   **expected: exit 0**; verify the user is absent in AD
   (`Get-ADUser` not found).

No state file is versioned.
