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

# Minimal realistic user: created disabled, the WriteOnly password is
# applied via stdin (never stored in state), then the account is enabled.
# Bump password_wo_version to force a password rotation on a later apply.
resource "windows_ad_user" "jdoe" {
  name                     = "Jane Doe"
  sam_account_name         = "jdoe"
  user_principal_name      = "jdoe@example.com"
  given_name               = "Jane"
  surname                  = "Doe"
  display_name             = "Jane Doe"
  path                     = "OU=People,DC=example,DC=com"
  email_address            = "jdoe@example.com"
  enabled                  = true
  password_wo              = var.jdoe_password
  password_wo_version      = 1
  change_password_at_logon = true
}
