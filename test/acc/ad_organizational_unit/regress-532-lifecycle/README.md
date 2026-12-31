# regress-532-lifecycle: create, update, clear, rename, move, destroy with an empty second plan

Issue #532 criteria C1 and C2. Run `2612310810` (cycle 1), binary built from
`3865681`, LAB 201 to LAB-AD-01 (204), Terraform 1.16.5.

## Steps

| Step | Change | Observed |
|---|---|---|
| `s1` | create two parent OUs and `x1` under `pa` with every scalar attribute set | 3 added; plan exit 0 |
| `s2` | rename `x1` to `x2` and update every attribute in place | 1 changed (no replacement); plan exit 0 |
| `s3` | move `x2` from `pa` to `pb` while protected (default `true`) | 1 changed, protection lifted and restored; plan exit 0 |
| `s4` | drop every optional attribute (clears `description`, `display_name`, `street`, `l`, `st`, `postalCode`, `c`) | 1 changed; AD attributes empty; plan exit 0 |
| `s5` | `protected_from_accidental_deletion = false` | 1 changed; plan exit 0 |
| destroy | | 3 destroyed; 0 `tfacc-2612310810-*` OU left in AD |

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
