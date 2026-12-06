# regress-F03: re-converge after out-of-band drift must succeed in one
# apply. Pre-fix, the Set converges on 203 but apply exits 1 with
# "Provider produced inconsistent result after apply" because the plan
# pins the drifted pre-apply current_state_json while the post-Set Get
# returns the converged value; a second apply self-heals.
variable "key_prefix" {
  type    = string
  default = "tfacc-f03"
}

resource "windows_dsc_resource" "t" {
  module_name   = "PSDesiredStateConfiguration"
  resource_name = "Registry"

  properties = {
    Ensure    = "Present"
    Key       = "HKEY_LOCAL_MACHINE\\SOFTWARE\\${var.key_prefix}"
    ValueName = "AccTest"
    ValueType = "String"
    ValueData = ["managed"]
  }

  destroy_properties = {
    Ensure    = "Absent"
    Key       = "HKEY_LOCAL_MACHINE\\SOFTWARE\\${var.key_prefix}"
    ValueName = "AccTest"
  }
}
