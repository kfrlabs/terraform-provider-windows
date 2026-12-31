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

# The OU holding the group, created at the domain root. The group
# below references its distinguished_name instead of a literal DN
# string, so Terraform creates the OU before the group.
resource "windows_ad_organizational_unit" "servers" {
  name        = "Servers"
  path        = "DC=example,DC=com"
  description = "Servers managed by Terraform"
}

# A security group in the Servers OU.
resource "windows_ad_group" "developers" {
  name             = "Developers"
  scope            = "Global"
  category         = "Security"
  sam_account_name = "developers"
  path             = windows_ad_organizational_unit.servers.distinguished_name
  description      = "Developers group managed by Terraform"
  display_name     = "Developers"
}
