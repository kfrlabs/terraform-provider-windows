terraform {
  required_providers {
    windows = { source = "kfrlabs/windows" }
  }
}

# Regression scenario for windows_ad_organizational_unit (issue #532,
# LAB-AD-01 204): SSH directly to the DC as a domain account;
# active_directory pins the DC only. No secret in this scenario.
provider "windows" {
  host             = "172.18.122.204"
  port             = 22
  username         = "adminlocalecritel"
  private_key_path = "C:/Users/adminlocalecritel/.ssh/id_lab203_rsa"

  active_directory {
    server = "172.18.122.204"
  }
}
