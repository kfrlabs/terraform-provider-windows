# regress-F03: restore_on_destroy must revert present values on the managed
# plan when it differs from the origin active plan.
#
# Minimal trigger: a single apply + destroy, no update, no external drift.

variable "ac_value" {
  type    = number
  default = 45
}

resource "windows_power_plan" "test" {
  plan = "balanced"

  settings = [
    { subgroup = "SUB_DISK", setting = "DISKIDLE", ac_value = var.ac_value },
  ]

  restore_on_destroy = true
}
