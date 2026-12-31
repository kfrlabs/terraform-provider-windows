# regress-F03 — clearing `managed_by` with a true empty string

## Context

F03 (run `2612301832`, scenario `07-managed-by-forms` step 5): the
campaign failed with `Cannot find an object with identity: '""'`
(literal two double-quote characters) and the plan showed
`managed_by -> "\"\""`. Triage isolated the cause to the **scenario
HCL**, not the provider: `scenarios/07-managed-by-forms/step5/main.tf`
contained `managed_by = "\"\""`, i.e. the two-character string `""`,
not the empty string. Triage re-ran the clear leg minimally on
LAB-AD-01 with a true `""`: plan `managed_by -> ""`, apply exit 0,
next plan empty, destroy clean — the provider's clear path
(`adGroupUpdateDiff` empty → `-Clear managedBy`, no resolution) is
correct. See `work/acc/ad_group/2612301832/findings.yaml` (F03).

## Steps

In this folder (isolated state, no secret literals — the manager uses
`password_not_required = true`; object names use the parameterizable
`prefix` variable, sAMAccountNames ≤ 20 chars):

1. `terraform init -input=false -no-color`, then apply `main.tf`
   (manager + group with `managed_by = manager.distinguished_name`) →
   **expected: exit 0**; empty plan afterwards.
2. `Copy-Item step2\main.tf .` then apply (`managed_by = ""`, a true
   empty string) → **expected: exit 0**, `1 changed`, plan shows
   `managed_by -> ""` (NOT `-> "\"\""`);
   `terraform output group_managed_by` equals `""`, `group_id`/
   `group_sid` unchanged. External check on LAB-AD-01:
   `Get-ADGroup -Identity '<prefix>mbf' -Properties ManagedBy` →
   **expected: empty**.
   `terraform plan -detailed-exitcode` → **expected: exit 0** (empty).
   (With the erroneous literal `"\"\""` the apply instead fails with
   `Cannot find an object with identity: '""'` — that input is a
   two-character identity string, not a clear.)
3. `terraform destroy -auto-approve -input=false -no-color` →
   **expected: exit 0** (group destroyed before manager). Verify on
   LAB-AD-01 that both objects are absent.

No state file is versioned.
