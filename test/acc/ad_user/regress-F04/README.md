# regress-F04 — omitted `user_principal_name`/`display_name` stay empty in AD, plan converges

## Context

F04 (run `2612262331`, scenario `08-idempotence-empty-plan-defaults`):
with UPN/display omitted, the apply and empty plans passed, but the
scenario's external check expected an "AD-generated" UPN/display name
and found both empty (`user_principal_name=""`,
`display_name=""`), matching the schema text "AD generates a default
UPN when omitted" (`internal/provider/resource_windows_ad_user.go:434`)
and "AD generates one from name/given+surname when omitted" (`:483`).

Live evidence (minimal repro `work/acc/ad_user/2612262331/repro/F04/`,
`logs/repro/repro-F04-*.log`; direct probe in
`logs/repro/probe204-upn-move-expiration.out`):
`Get-ADUser -Properties UserPrincipalName,DisplayName` on LAB-AD-01
returns empty for a user created without them — both via Terraform
(`UPN=[] Display=[] Given=[Ada] Surname=[Lovelace]`) and via a direct
`New-ADUser` without `-UserPrincipalName`/`-DisplayName`. The AD
server / RSAT cmdlet does **not** generate them (that is an ADUC GUI
behaviour); the provider faithfully omits the parameters when empty
(`internal/winclient/ad_user.go:657`) and reads back `""`. So the
documented contract is false; CRUD and idempotence are unaffected.

Fix direction (provider-coder): correct the schema descriptions (and
regenerate `docs/resources/ad_user.md`) to state that omitted
UPN/display_name are stored empty in AD — do not invent generation in
the winclient. This scenario locks the true behaviour either way.

## Steps

In this folder (isolated state, no secret — `password_not_required`,
`sAMAccountName` from the parameterizable `prefix` variable, ≤ 20 chars):

1. `terraform init -input=false -no-color`, apply `main.tf` →
   **expected: exit 0** (`1 added`).
   `terraform plan -detailed-exitcode` → **expected: exit 0** (empty,
   twice in a row; repeated apply is a no-op).
2. External check on LAB-AD-01:
   `Get-ADUser -Identity '<prefix>r4' -Properties UserPrincipalName,DisplayName,GivenName,Surname`
   → **expected: `UserPrincipalName` and `DisplayName` empty,
   `GivenName=Ada`, `Surname=Lovelace`** (explicitly assert emptiness
   with `-Properties`; a regression that starts generating values, or
   a perpetual diff, must fail here).
3. `terraform destroy -auto-approve -input=false -no-color` →
   **expected: exit 0**; verify absent in AD.

No state file is versioned.
