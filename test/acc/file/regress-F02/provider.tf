terraform {
  required_providers {
    windows = { source = "kfrlabs/windows" }
  }
}

provider "windows" {
  host             = "172.18.122.203"
  port             = 22
  username         = "adminlocalecritel"
  private_key_path = "C:/Users/adminlocalecritel/.ssh/id_lab203_rsa"
}

variable "name_prefix" {
  type    = string
  default = "tfacc-f02"
}

# Write-only probe value: NEVER hardcode it in a .tf file. Pass it via
# TF_VAR_wo_probe so it never appears in config source, plan/apply logs
# (terraform-core echoes the offending config line in every diagnostic
# snippet) or state. Dummy non-credential value (cf. risk_notes).
variable "wo_probe" {
  type      = string
  sensitive = true
}
