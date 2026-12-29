# No secret in this file: key-auth path only, as in every lab scenario.
# Override host/user/key path with TF_VAR_windows_host etc. when the target
# is not the default lab host. The tfacc-<run_id> naming rule does not apply
# to a power plan GUID (the duplicated plan gets a fresh GUID and the
# template name); lab safety here is baseline GUID-diff + restore of the
# originally active plan, see README.md.

variable "windows_host" {
  type    = string
  default = "172.18.122.203"
}

variable "windows_username" {
  type    = string
  default = "adminlocalecritel"
}

variable "windows_private_key_path" {
  type    = string
  default = "C:/Users/adminlocalecritel/.ssh/id_lab203_rsa"
}

terraform {
  required_providers {
    windows = { source = "kfrlabs/windows" }
  }
}

provider "windows" {
  host             = var.windows_host
  port             = 22
  username         = var.windows_username
  private_key_path = var.windows_private_key_path
}
