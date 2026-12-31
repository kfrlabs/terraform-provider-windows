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

# Look up an existing group by sAMAccountName (exactly one of
# sam_account_name, distinguished_name or object_guid must be set).
data "windows_ad_group" "example" {
  sam_account_name = "developers"
}

output "ad_group_info" {
  value = data.windows_ad_group.example
}
