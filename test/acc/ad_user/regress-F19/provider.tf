terraform {
  required_providers {
    windows = { source = "kfrlabs/windows" }
  }
}

# Regression scenario for windows_ad_user (run 2612270133, LAB-AD-01 204):
# SSH directly to the DC as a domain account; active_directory pins the
# DC only (no username/password: the SSH identity is already a domain
# account). No secret: password_not_required is used throughout.
provider "windows" {
  host             = "172.18.122.204"
  port             = 22
  username         = "adminlocalecritel"
  private_key_path = "C:/Users/adminlocalecritel/.ssh/id_lab203_rsa"

  active_directory {
    server = "172.18.122.204"
  }
}

variable "prefix" {
  type        = string
  default     = "tfacc-2612270133-"
  description = "Object-name prefix (tfacc-<run_id>-). sAMAccountNames built from it must stay <= 20 chars."
}
