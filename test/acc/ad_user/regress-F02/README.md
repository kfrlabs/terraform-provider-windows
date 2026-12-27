# regress-F02 — `path` move must apply cleanly (no inconsistent `distinguished_name`)

## Context

F02 (run `2612262331`, scenario `06-lifecycle-move-to-ou`): the campaign
failed in the move phase (`operation=move`, "the object's parent is
either uninstantiated or deleted"). Triage showed that campaign surface
was a missing OU fixture: the external OU-creation script terminated on
its existence check before creating the OU (with
`$ErrorActionPreference='Stop'`, a `Get-ADOrganizationalUnit
-ErrorAction SilentlyContinue` in an `if` condition terminates the
script — proven live on LAB-AD-01).

With the OU correctly pre-created, the minimal repro
(`work/acc/ad_user/2612262331/repro/F02/`, logs in
`logs/repro/repro-F02-05-apply-move.log`) exposes the provider bug:
`Move-ADObject` succeeds in AD (the DN really changes to the OU), the
final read returns the new DN, but Terraform rejects the apply with
"Provider produced inconsistent result after apply …
`.distinguished_name`: was `CN=…,CN=Users,…`, but now
`CN=…,OU=…,DC=lab,DC=priv`". A CN rename change hits the identical
mechanism (rename sub-probe in `repro/F02/rename/`,
`logs/repro/repro-RN-03-apply-rename.log`).

Root cause: `distinguished_name` is `Computed` with
`UseStateForUnknown` (`internal/provider/resource_windows_ad_user.go:763`),
so on update the plan carries the prior DN as a known value;
`ModifyPlan` returns early on update (`:828`) and never marks the DN
unknown when `path` (move) or `name` (rename) changes. The post-apply
read legitimately returns a different DN, which Terraform core rightly
rejects against the known planned value.

## Steps

In this folder (isolated state, no secret literals — `user_password`
is a sensitive `TF_VAR_user_password`; object names use the
parameterizable `prefix` variable, sAMAccountName ≤ 20 chars):

1. On LAB-AD-01, create the single tfacc OU (script MUST set
   `$ErrorActionPreference='Continue'` first, or use
   `-ErrorAction SilentlyContinue` inside a `try/catch`, so the
   not-found probe cannot terminate it):

   ```powershell
   $ErrorActionPreference='Continue'
   Import-Module ActiveDirectory
   $ou='OU=tfacc-2612262331-or2,DC=lab,DC=priv'  # adapt to var.prefix
   if (-not (Get-ADOrganizationalUnit -Server 172.18.122.204 -Identity $ou -ErrorAction SilentlyContinue)) {
     New-ADOrganizationalUnit -Server 172.18.122.204 -Name 'tfacc-2612262331-or2' -Path 'DC=lab,DC=priv' -ProtectedFromAccidentalDeletion $false -ErrorAction Stop | Out-Null
   }
   ```

2. `terraform init -input=false -no-color`, then apply `main.tf`
   (create in `CN=Users`) → **expected: exit 0**.
   `terraform plan -detailed-exitcode` → **expected: exit 0** (empty).
3. `Copy-Item step2\main.tf .` then apply → **expected after fix:
   exit 0** (`1 changed`); before fix: exit 1, inconsistent-result on
   `distinguished_name` (AD DN already moved). External check on
   LAB-AD-01: `Get-ADUser -Identity '<prefix>r2'` → **expected:
   `DistinguishedName` ends with `,OU=<prefix>or2,DC=lab,DC=priv`**,
   same `ObjectGuid`/`SID` as step 1.
   `terraform plan -detailed-exitcode` → **expected: exit 0** (empty).
4. `Copy-Item step3\main.tf .` then apply (move back) → **expected:
   exit 0**, DN back under `CN=Users`; empty plan after.
   Optional rename leg: set `name = "<prefix>r2 Renamed"` keeping
   `sam_account_name` — **expected: exit 0** and DN CN updated (same
   DN-unknown mechanism; broken before fix exactly like the move).
5. `terraform destroy -auto-approve -input=false -no-color` →
   **expected: exit 0**. Then remove the now-empty OU on LAB-AD-01
   (`Remove-ADOrganizationalUnit -Confirm:$false`) and verify with
   `Get-ADUser`/`Get-ADOrganizationalUnit` that both user and OU are
   absent.

No state file is versioned.
