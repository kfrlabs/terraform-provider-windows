# regress-F02 step2: add HIBERNATEIDLE ac_value on Balanced (baseline proven absent).
variable "ac_value" {
  type    = number
  default = 84600
}

resource "windows_power_plan" "test" {
  plan = "balanced"

  settings = [
    { subgroup = "SUB_SLEEP", setting = "HIBERNATEIDLE", ac_value = var.ac_value },
  ]

  restore_on_destroy = true
}
