# regress-532-drift: out-of-band rename, attribute change and managedBy are reconciled by GUID

Issue #532 criteria C1 (drift) and C2. Run `2612310850` (cycle 3), binary
built from `3865681`, LAB 201 to LAB-AD-01 (204), Terraform 1.16.5.

## Steps

1. `s1`: create `home` (no `path`, domain root) and protected `drift` under
   it; plan exit 0.
2. Out of band on the DC: rename `home` to `tfacc-<run_id>-renamed-oob`, set
   its `l` to `Brest` and `managedBy` to `CN=Administrator,CN=Users,...`,
   move it under an unmanaged `tfacc-<run_id>-elsewhere` OU, and create an
   unmanaged `tfacc-<run_id>-canary` OU.
3. `terraform plan`: 2 to change, 0 to add/destroy. Resources are tracked
   by objectGUID across the rename/move; `home` plans `name` back,
   `city` and `managed_by` back to `""`; `drift` plans its `path` and
   `distinguished_name` as known after apply.
4. `terraform apply`: 2 changed; next plan exit 0. `home` stays under
   `elsewhere`: its `path` is not configured, so a move of an OU whose
   `path` is omitted is not drift (documented Optional+Computed contract).
   The canary is untouched.
5. `s2`: unprotect `drift` (1 changed, plan exit 0), destroy (2 destroyed),
   then remove `elsewhere` and `canary` out of band; 0 OU left.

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
