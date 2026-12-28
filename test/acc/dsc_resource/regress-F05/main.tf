# regress-F05: a depth>1 embedded value supplied through
# properties_wo_object must be refused with the structural one-nesting-level
# diagnostic (naming the nested KEY only, never the value), before any host
# object is created. The marker arrives ONLY via TF_VAR (no default).
variable "key_prefix" {
  type    = string
  default = "tfacc-f05"
}

variable "dsc689_str_marker" {
  type      = string
  sensitive = true
}

resource "windows_dsc_resource" "t" {
  module_name   = "PackageManagement"
  resource_name = "PackageManagement"

  properties = {
    Ensure = "Absent"
    Name   = "${var.key_prefix}-pm"
  }

  properties_wo_object = {
    AdditionalParameters = {
      Outer = {
        PrivateKey = var.dsc689_str_marker
      }
    }
  }
  properties_wo_version = 1
}
