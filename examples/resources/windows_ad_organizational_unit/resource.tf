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

# An organizational unit under OU=People. path is the parent DN; omit
# it to create the OU at the domain root. The OU is protected from
# accidental deletion by default: set
# protected_from_accidental_deletion = false (and apply) before a
# destroy can succeed, and empty the OU first — it is never deleted
# recursively.
resource "windows_ad_organizational_unit" "sales" {
  name             = "Sales"
  path             = "OU=People,DC=example,DC=com"
  description      = "Sales department"
  display_name     = "Sales"
  street_address   = "1 Main St"
  city             = "Paris"
  state            = "Ile-de-France"
  postal_code      = "75001"
  country          = "FR"
}
