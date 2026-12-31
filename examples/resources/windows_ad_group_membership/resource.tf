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

# The group whose complete direct membership is managed below.
resource "windows_ad_group" "app_admins" {
  name             = "AppAdmins"
  scope            = "Global"
  category         = "Security"
  sam_account_name = "appadmins"
  path             = "DC=example,DC=com"
  description      = "Application administrators"
}

# One member of the group: a user account.
resource "windows_ad_user" "jdoe" {
  name                     = "Jane Doe"
  sam_account_name         = "jdoe"
  user_principal_name      = "jdoe@example.com"
  enabled                  = true
  password_wo              = var.jdoe_password
  password_wo_version      = 1
  change_password_at_logon = true
}

# Another member: a nested group.
resource "windows_ad_group" "ops" {
  name             = "Ops"
  scope            = "Global"
  category         = "Security"
  sam_account_name = "ops"
  path             = "DC=example,DC=com"
  description      = "Operations team"
}

# The authoritative membership of AppAdmins: exactly these direct members,
# nothing more. Members added out-of-band are removed on the next apply,
# an empty set empties the group, and destroying this resource empties the
# group while leaving the group object itself untouched. Declare exactly
# one windows_ad_group_membership per group.
resource "windows_ad_group_membership" "app_admins" {
  group = windows_ad_group.app_admins.id

  members = [
    windows_ad_user.jdoe.id,
    windows_ad_group.ops.id,
  ]
}
