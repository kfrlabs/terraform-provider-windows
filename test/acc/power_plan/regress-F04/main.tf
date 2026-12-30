# regress-F04: successful create_if_missing (duplicated plan) must not fail
# with "Provider produced inconsistent result after apply" on .plan.
# See README.md. restore_on_destroy=false is deliberate: it isolates the
# literal #620-C4 leg (duplicated GUID recorded in private state, deleted on
# destroy when inactive) from the separate predicted restore-snapshot risk.

variable "plan_ref" {
  type    = string
  default = "ultimate_performance"
}

resource "windows_power_plan" "this" {
  plan               = var.plan_ref
  create_if_missing  = true
  restore_on_destroy = false
  settings = [
    { subgroup = "SUB_DISK", setting = "DISKIDLE", ac_value = 0 },
  ]
}

output "plan" {
  value = windows_power_plan.this.plan
}

output "plan_guid" {
  value = windows_power_plan.this.plan_guid
}

output "plan_name" {
  value = windows_power_plan.this.plan_name
}
