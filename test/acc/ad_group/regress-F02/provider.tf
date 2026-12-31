terraform {
  required_providers {
    windows = { source = "kfrlabs/windows" }
  }
}

# Regression scenario for windows_ad_group (run 2612301832, LAB-AD-01 204):
# direct-to-DC provider block (the SSH identity is already a domain
# account, so no active_directory{} credential block is needed).
provider "windows" {
  host             = "172.18.122.204"
  port             = 22
  username         = "adminlocalecritel"
  private_key_path = "C:/Users/adminlocalecritel/.ssh/id_lab203_rsa"
}

variable "prefix" {
  type        = string
  default     = "tfacc-2612301832-"
  description = "Object-name prefix (tfacc-<run_id>-). sAMAccountNames built from it must stay <= 20 chars."
}
