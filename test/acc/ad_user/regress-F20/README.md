# regress-F20 — over-limit plain-string attributes must be rejected at plan time, not fail at apply

## Context

F20 (run `2612270133`, scenarios
`02-adversarial-text-injection-all-fields` and the `employee_id` leg of
`01-adversarial-dn-injection-roundtrip`): hostile-text payloads in
`department` (67 and 70 chars), `employee_id` (60 and 63 chars) and
`initials` (7 chars) were rejected by Active Directory itself, and the
provider surfaced a faithful typed apply-time error
(`Kind: invalid_input`, "A value for the attribute was not in the
acceptable range of values" — the post-F10 classifier mapping). No
injection occurred (sentinel files absent, no partial user on create).
The payloads are not charset contrivances: they are pure length
overruns of hard AD `rangeUpper` limits, pinned live on LAB-AD-01 two
independent ways (run `2612270133` triage):

- AD schema (`CN=Schema,CN=Configuration,DC=lab,DC=priv`
  `attributeSchema.rangeUpper`, via DirectorySearcher):
  `givenName 64, sn 64, initials 6, department 64, company 64,
  physicalDeliveryOfficeName (office) 128, employeeID 16,
  division 256, employeeNumber 512` (all syntax `2.5.5.12`
  DirectoryString); also `title 128, description 1024,
  userPrincipalName 1024, displayName 256, middleName 64, o 64`,
  contact/address attributes 40–2048 (see triage probe output).
- Raw `Set-ADUser` boundary probes on 204: at-limit values stored
  verbatim, limit+1 rejected with the identical "acceptable range"
  message, for every attribute above. Hostile characters at/under the
  limit are AD-legal and stored verbatim (e.g. the exact 16-char
  scenario-02 step2 `employee_id` payload, `Initials "A'$(x)"` at
  6 chars), so no charset validator is wanted or justified.

The provider schema carries validators only for `title`
(`UTF8LengthAtMost(128)`), `description`
(`UTF8LengthAtMost(1024)`) and `user_principal_name`
(`UTF8LengthAtMost(1024)`) — the post-F10 set
(`internal/provider/resource_windows_ad_user.go:438-439,500-502,564-566`).
The nine attributes in this scenario have no length validator at all
(`given_name :460-465, surname :466-471, initials :472-477,
department :568-573, division :574-579, company :580-585,
office :592-597, employee_id :598-603, employee_number :604-609`), so
over-limit values pass `validate`/`plan` and fail only at apply. This
is the F10 class (cycle 2, fixed for title/description/UPN) recurring
on the attributes F10's audit remnant explicitly left unpinned.

Pre-fix provider repro (201 → 204, run `2612270133` triage,
`work/acc/ad_user/2612270133/repro/F20bad|F20ok/`): all-nine-over-limit
config — validate 0, plan 0, apply 1 (`Kind: invalid_input` acceptable
range), no object persisted on 204, destroy (no state) 0. At-limit
control — apply 0, detailed plan 0, AD read-back lengths exactly
64/64/6/64/64/128/16/256/512, destroy 0.

Fix direction (provider-coder): add `stringvalidator.UTF8LengthAtMost`
(rune-count, mirroring the F10 fix — not byte-counting
`LengthAtMost`) with the pinned limits to the nine attributes:
`given_name 64, surname 64, initials 6, department 64, company 64,
office 128, employee_id 16, division 256, employee_number 512`.
The same live schema probe pins `display_name 256` (`lDAPDisplayName
displayName`) and `other_name 64`/`organization (o) 64` for the same
audit sweep (schema-pinned in triage; behavioural boundary not
re-probed there) — include them if the sweep is taken, but this
regression's confirmed failing cases are the nine above. Do not add
charset validators: DirectoryString payloads with `' " $() \`` `` ;``
etc. are stored verbatim by AD within the length limits (campaign
sentinel checks pass). Empty-string clearing is unaffected
(`UTF8LengthAtMost` permits `""`; clearing goes through `-Clear`).

## Steps

Negative leg (`main.tf`, nine attributes one rune over their limits):

1. `terraform init -input=false -no-color` (or dev-override equivalent),
   `terraform validate -no-color` and
   `terraform plan -input=false -no-color` →
   **expected after the fix: exit 1** with an "Invalid Attribute Value
   Length" diagnostic per attribute stating its UTF-8 limit
   (64/64/6/64/64/128/16/256/512). Before the fix validate and plan
   both exit 0 and the apply exits 1 with `Kind: invalid_input` —
   that apply-time-only failure is the bug.
2. Confirm on LAB-AD-01 that no user was created:
   `Get-ADUser -Identity '<prefix>r20'` → **expected: absent**.
   Do **not** run `terraform destroy` expecting exit 0 against this
   intentionally-invalid config: destroy re-validates the config and
   must exit 1 with the same diagnostics (or skip destroy, since
   nothing was created).

Positive control leg (`step2/main.tf`, all nine at exactly their limits;
copy `provider.tf` next to it or use a merged folder):

1. Apply → **expected: exit 0**;
   `terraform plan -input=false -no-color -detailed-exitcode` →
   **expected: exit 0** (empty).
2. External check: `Get-ADUser -Identity '<prefix>r20' -Properties
   GivenName,Surname,Initials,Department,Company,Office,EmployeeID,Division,EmployeeNumber`
   → **expected lengths 64, 64, 6, 64, 64, 128, 16, 256, 512**,
   stored verbatim.
3. `terraform destroy -auto-approve -input=false -no-color` →
   **expected: exit 0**; verify absent in AD.

No state file and no secret is versioned (`password_not_required`).
