# regress-532-destroy-guards: protected and non-empty OU destroy fail with a typed, actionable error

Issue #532 criterion C3. Run `2612310810` (cycle 1), binary built from
`3865681`, LAB 201 to LAB-AD-01 (204), Terraform 1.16.5.

## Steps

1. `s1`: create `guard` with the default protection; plan exit 0.
2. `terraform destroy`: fails, OU still present in AD. Diagnostic:
   `the organizational unit is protected from accidental deletion; set
   protected_from_accidental_deletion = false and apply first, then destroy`,
   `step = delete_protected`, `Kind: protected_from_accidental_deletion`.
3. `s2`: unprotect (1 changed), then create a child OU under `guard` out of
   band.
4. `terraform destroy`: fails, OU and child still present. Diagnostic:
   `the organizational unit still contains child objects; empty it (move or
   delete its children) before destroying it`, `step = delete_non_empty`,
   `Kind: non_empty`. The destroy is never recursive.
5. Remove the child out of band, `terraform destroy`: 1 destroyed; 0 OU left.

## Run

Copy `provider.tf` and the step file as `main.tf` into one directory on
LAB 201, point `TF_CLI_CONFIG_FILE` at a `terraform.rc` with a
`dev_overrides` entry for the provider binary, then for each step:
`terraform apply -auto-approve` followed by
`terraform plan -detailed-exitcode` (expected exit 0). Rename the
`tfacc-<run_id>-` prefix before replaying so names cannot collide with
leftovers. Verify creation and deletion against AD itself
(`Get-ADOrganizationalUnit -Filter "Name -like 'tfacc-<run_id>-*'"`), not
only Terraform state.
