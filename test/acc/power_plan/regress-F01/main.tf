# regress-F01: restore_on_destroy leaves DC/AC values orphaned when the baseline is absent

variable "ac_value" {
  type    = number
  default = 82800
}

variable "dc_value" {
  type    = number
  default = 86400
}

resource "windows_power_plan" "test" {
  plan = "high_performance"

  settings = [
    { subgroup = "SUB_SLEEP", setting = "HIBERNATEIDLE", ac_value = var.ac_value, dc_value = var.dc_value },
  ]

  restore_on_destroy = true
}
