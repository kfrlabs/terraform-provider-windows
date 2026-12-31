terraform {
  required_providers {
    windows = {
      source  = "kfrlabs/windows"
      version = "~> 0.1"
    }
  }
}

# The active_directory block supplies the second-hop domain controller
# and service credential AD cmdlets need when the SSH target is a member
# server rather than a domain controller (ADR-0015). Omit it only when
# the SSH target is itself a domain controller running RSAT-AD-PowerShell.
provider "windows" {
  host     = var.windows_host
  username = var.windows_username
  password = var.windows_password

  active_directory {
    server   = "dc01.example.com"
    username = "EXAMPLE\\svc-terraform"
    password = var.windows_ad_password
  }
}

# Read the current direct members of an existing group (group accepts a
# distinguished name, objectGUID, SID or sAMAccountName; e.g.
# windows_ad_group.example.id also works). Reading changes nothing in AD.
data "windows_ad_group_membership" "example" {
  group = "appadmins"
}

output "ad_group_membership_info" {
  value = data.windows_ad_group_membership.example
}
