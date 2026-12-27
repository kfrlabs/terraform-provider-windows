# regress-F23 — resource `path`/`manager` preserve configured spelling, data source surfaces AD-canonical spelling (compare canonically, not textually)

## Context

F23 (run `2612270233`, scenario `11-datasource-twin-spelling-surface`,
steptext leg): with the resource configured in the AD-accepted
*unescaped* DN spelling (bare `#` in the OU RDN and in the manager CN),
the resource state keeps that configured spelling for `path` and
`manager` (F19 mechanism B — the spelling-preserving echo accepted in
cycle 3), while the twin data source surfaces the AD-returned canonical
*escaped* spelling for the same attributes:

- resource `path`    = `OU=<prefix>OU (A #B),DC=lab,DC=priv` (configured)
- DS `path`          = `OU=<prefix>OU (A \#B),DC=lab,DC=priv` (AD canonical)
- resource `manager` = `CN=<prefix>m23 #Hash,CN=Users,DC=lab,DC=priv` (configured)
- DS `manager`       = `CN=<prefix>m23 \#Hash,CN=Users,DC=lab,DC=priv` (AD canonical)
- both `distinguished_name` values are AD-canonical escaped; `name` stays raw.

So the natural twin-consistency assertion `windows_ad_user.x.path ==
data.windows_ad_user.x.path` (and likewise for `manager`) fails
textually for unescaped configuration even though both sides denote the
same DN and every plan converges empty. That behaviour is the accepted
F19 design (canonicalising the resource's *configured* `path`/`manager`
in state would violate plan==state on create; the data source has no
configured spelling to echo for these Computed-only attributes), so no
behaviour change is proposed. The defect is documentary: the data-source
schema descriptions for `distinguished_name`/`path`/`manager`
(`internal/provider/datasource_windows_ad_user.go`) do not state that
they surface the AD-returned canonical escaped spelling regardless of
lookup spelling, nor warn that the resource twin may preserve a
configured unescaped spelling for `path`/`manager` — users must compare
DN-valued attributes canonically (or configure the escaped form) rather
than textually. This is an F04-class (schema-text) defect, severity low.

Fix direction (provider-coder): amend the schema descriptions only — DS
`distinguished_name`/`path`/`manager` to state AD-canonical escaped
return values, and resource `path`/`manager` (which already document
configured-spelling preservation) to cross-note the twin difference —
then regenerate `docs/` (`make docs`). Do not change winclient reads,
the F19 echo, or `ModifyPlan`.

Related but distinct (F22, scenario_error, no regress): scenario 11
step1 also failed on `pair_dn_and_name`, which asserted the *planned*
value of a data source looked up by an unescaped literal DN. That
attribute's planned value is the config string, so the precondition
fails during planning before any provider read; live repros show the
provider returns the AD-canonical DN for every lookup spelling and
timing. Do not assert `by_dn_unesc.distinguished_name` in a precondition.

## Fixtures (external, on the DC, created before the leg and removed afterwards)

With `<prefix>` = the `prefix` variable value (default
`tfacc-2612270233-`), on LAB-AD-01 (PowerShell 5.1, ActiveDirectory module):

```powershell
New-ADOrganizationalUnit -Server <DC> -Name '<prefix>OU (A #B)' `
  -Path 'DC=lab,DC=priv' -ProtectedFromAccidentalDeletion $false
New-ADUser -Server <DC> -Name '<prefix>m23 #Hash' -SamAccountName '<prefix>m23' `
  -Enabled $false -PasswordNotRequired $true -Path 'CN=Users,DC=lab,DC=priv'
```

Expected fixture read-backs: OU DN contains `\#B`; manager DN contains
`\#Hash`. Removal after the leg: `Remove-ADUser -Identity '<prefix>m23'`,
then `Remove-ADOrganizationalUnit -Identity 'OU=<prefix>OU (A \#B),DC=lab,DC=priv'`,
verifying absence in AD after each removal.

## Steps

1. `terraform init -input=false -no-color` (or dev-override equivalent),
   `terraform apply -auto-approve -input=false -no-color` →
   **expected: exit 0**. The `twin_spellings` output preconditions must
   hold with the mechanism-B expectations in `main.tf` (resource
   configured spelling; DS canonical escaped; DNs canonical on both
   twins; raw `name`).
2. `terraform plan -input=false -no-color -detailed-exitcode` →
   **expected: exit 0** (no changes; run twice for refresh stability).
3. External check on the DC:
   `Get-ADUser -Identity '<prefix>t23' -Properties Name,DistinguishedName,Manager` →
   **expected: `Name` = `<prefix>t23 #Hash` (raw), DN =
   `CN=<prefix>t23 \#Hash,OU=<prefix>OU (A \#B),DC=lab,DC=priv`, Manager =
   `CN=<prefix>m23 \#Hash,CN=Users,DC=lab,DC=priv`** (AD canonical).
4. `terraform destroy -auto-approve -input=false -no-color` →
   **expected: exit 0**; verify the user absent in AD, then remove the
   OU and manager fixtures and verify their absence.

No state file and no secret is versioned (`password_not_required`).
