terraform {
  required_providers {
    windows = {
      source  = "kfrlabs/windows"
      version = "~> 0.1"
    }
  }
}

provider "windows" {
  host     = var.windows_host
  username = var.windows_username
  password = var.windows_password
}

# Minimal example: manage the machine-wide PowerShell 7 profile that
# auto-loads a module installed by windows_powershell_module. The path is
# resolved host-side from edition x profile_type (never configured), the
# guarded Get-Module check keeps new sessions working if the module is
# removed out of band, and content is written verbatim (utf8bom default,
# which Windows PowerShell 5.1 needs to parse non-ASCII content).
resource "windows_powershell_profile" "machine_wide" {
  edition      = "pwsh"
  profile_type = "all_users_all_hosts"

  content = <<-EOT
    # Managed by Terraform. Do not edit by hand.
    if (Get-Module -ListAvailable -Name PSWindowsUpdate) {
      Import-Module PSWindowsUpdate
    }
  EOT
}
