# regress-F02: two sibling windows_dsc_resource instances must converge
# concurrently. Pre-fix, parallel Invoke-DscResource executions collide
# inside the single-flight DSC engine ("The Invoke-DscResource cmdlet is
# in progress") and apply or destroy exits 1.
variable "key_prefix" {
  type    = string
  default = "tfacc-f02"
}

resource "windows_dsc_resource" "a" {
  module_name   = "PSDesiredStateConfiguration"
  resource_name = "Registry"

  properties = {
    Ensure    = "Present"
    Key       = "HKEY_LOCAL_MACHINE\\SOFTWARE\\${var.key_prefix}a"
    ValueName = "AccTest"
    ValueType = "String"
    ValueData = ["member-a"]
  }

  destroy_properties = {
    Ensure    = "Absent"
    Key       = "HKEY_LOCAL_MACHINE\\SOFTWARE\\${var.key_prefix}a"
    ValueName = "AccTest"
  }
}

resource "windows_dsc_resource" "b" {
  module_name   = "PSDesiredStateConfiguration"
  resource_name = "Registry"

  properties = {
    Ensure    = "Present"
    Key       = "HKEY_LOCAL_MACHINE\\SOFTWARE\\${var.key_prefix}b"
    ValueName = "AccTest"
    ValueType = "String"
    ValueData = ["member-b"]
  }

  destroy_properties = {
    Ensure    = "Absent"
    Key       = "HKEY_LOCAL_MACHINE\\SOFTWARE\\${var.key_prefix}b"
    ValueName = "AccTest"
  }
}
