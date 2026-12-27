# regress-F19 — DN-valued `path`/`manager` in AD-accepted unescaped form must converge, not fail create with "inconsistent result"

## Context

F19 (run `2612270133`, discovered while adjudicating scenario
`01-adversarial-dn-injection-roundtrip`): Active Directory accepts DN
strings with a bare `#` in an RDN value — in `-Path`/`-TargetPath`, in
`-Manager`, and in `New-ADUser` — but always returns the canonical
escaped form on read (`\#Hash`, `\#B`). The provider stores the read
values verbatim (`distinguished_name`, its parent DN as `path`, and
`manager`) and has no plan-time DN normalisation for `path`/`manager`,
so a planned known value in unescaped form never equals the applied
read-back:

- Pre-fix minimal provider repros (201 → 204, run `2612270133` triage,
  `work/acc/ad_user/2612270133/repro/DNunesc|DNesc|DNmgr/`):
  - `path` unescaped (`OU=...OU (A #B),...`), create: apply exit 1,
    `Provider produced inconsistent result after apply ... .path: was
    "...(A #B)..." but now "...(A \#B)..."`; resource tainted, next
    plan is destroy+create replacement, re-apply fails identically.
  - `manager` unescaped, create: same inconsistent-result error on
    `.manager`; swapping the config to the escaped form converges
    (apply 0, detailed plan 0).
  - Update legs (escaped create, then swap config to unescaped): same
    inconsistent-result error on `.path` / `.manager`, plan exit 2.
  - Escaped forms (`\#B`, `\#Hash`) converge pre-fix: apply 0,
    detailed-exitcode plan 0, destroy 0. TF state then carries
    `name = "<prefix>dn1 #Hash"` (raw, unescaped — correct: `Name` is
    not a DN), `distinguished_name` with `\#Hash`/`\#B`, `path` with
    `\#B`, `manager` with `\#Hash`.
- Raw AD probes on 204 (`probes/p_dn.ps1`): `Name`/`OU Name` read back
  unescaped; every DN/`Manager` read-back is escaped, for both
  unescaped and escaped input. The campaign-01 external scripts that
  expected *unescaped* DN strings were therefore wrong about AD's
  canonical form (that part is a scenario defect, finding F18) — but a
  user supplying the unescaped form in `path`/`manager` config breaks
  at create/update in the provider, which is this finding.

Schema anchors: `path`
(`internal/provider/resource_windows_ad_user.go:449-459`, only
`LengthAtLeast(1)` + `UseStateForUnknown`) and `manager`
(`:610-621`, DN-shape regex that permits a bare `#`); read-back mapping
in `internal/winclient/ad_user.go:433-438,459` +
`internal/provider/resource_windows_ad_user.go:1274,1296,1313`.

Fix direction (provider-coder): normalise planned `path`/`manager` DNs
to the canonical form AD returns (escape `, = + < > # ; \` and
leading/trailing space inside each RDN value, honouring sequences that
are already escaped; the normaliser must be idempotent on canonical
input such as `CN=Doe\, John,...`) via plan modifiers, so the planned
value equals the applied read-back. Do not merely reject the unescaped
form at plan: AD accepts it, and rejecting an AD-legal, unambiguous
input would be a behaviour regression vs the raw cmdlets. The same
normalisation question applies to any other DN-valued input added
later; `distinguished_name` itself is computed-only and needs none.

## Fixtures (external, on the DC, created before either leg and removed afterwards)

With `<prefix>` = the `prefix` variable value (default
`tfacc-2612270133-`), on LAB-AD-01 (PowerShell 5.1, ActiveDirectory module):

```powershell
New-ADOrganizationalUnit -Server <DC> -Name '<prefix>OU (A #B)' `
  -Path 'DC=lab,DC=priv' -ProtectedFromAccidentalDeletion $false
New-ADUser -Server <DC> -Name '<prefix>mgr #Hash' -SamAccountName '<prefix>mg9' `
  -Enabled $false -PasswordNotRequired $true -Path 'CN=Users,DC=lab,DC=priv'
```

Expected fixture read-backs: OU `Name` = `<prefix>OU (A #B)` (unescaped),
OU DN contains `\#B`; manager user `Name` = `<prefix>mgr #Hash`, DN
contains `\#Hash`. Removal after the leg:
`Remove-ADUser -Identity '<prefix>mg9'`, then
`Remove-ADOrganizationalUnit -Identity 'OU=<prefix>OU (A \#B),DC=lab,DC=priv'`
(escaped identity also accepted unescaped), verifying absence in AD.

## Steps

Main leg (`main.tf`, unescaped `path` and `manager`, user CN with ` #Hash`):

1. `terraform init -input=false -no-color` (or dev-override equivalent),
   `terraform plan -input=false -no-color` →
   **expected after the fix: exit 0**, with planned `path`/`manager`
   shown in canonical escaped form. Before the fix this plan also
   exits 0 (the known planned values are taken at face value) and the
   apply fails instead — that is the bug.
2. `terraform apply -auto-approve -input=false -no-color` →
   **expected after the fix: exit 0** (Creation complete). Before the
   fix: exit 1, inconsistent result on `.path` (or `.manager`), resource
   tainted.
3. `terraform plan -input=false -no-color -detailed-exitcode` →
   **expected: exit 0** (No changes).
4. External check on the DC: `Get-ADUser -Identity '<prefix>dn1'
   -Properties Name,DistinguishedName,Manager` →
   **expected: Name = `<prefix>dn1 #Hash` (raw), DN =
   `CN=<prefix>dn1 \#Hash,OU=<prefix>OU (A \#B),DC=lab,DC=priv`,
   Manager = `CN=<prefix>mgr \#Hash,CN=Users,DC=lab,DC=priv`**, and
   `terraform show` agrees (`name` raw; `path`/`manager`/`distinguished_name`
   escaped).
5. `terraform destroy -auto-approve -input=false -no-color` →
   **expected: exit 0**; verify the user absent in AD, then remove the
   OU and manager fixtures and verify their absence.

Control leg (`step2/main.tf`, escaped canonical forms; copy `provider.tf`
next to it or point `-chdir` at a merged folder, fixtures as above):

1. Apply → **expected: exit 0** (also true pre-fix).
2. Detailed plan → **expected: exit 0** (empty; normalisation is
   idempotent on already-escaped input).
3. External read-back identical to main-leg step 4; destroy →
   **expected: exit 0**; remove fixtures, verify absent.

No state file and no secret is versioned (`password_not_required`).
