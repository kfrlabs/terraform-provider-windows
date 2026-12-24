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

# Look up the observed metadata (resolved path, SHA-256, size, last write
# time) of an existing PowerShell profile file without managing it.
# Metadata-only: profile content is never returned. CurrentUser profile
# types resolve against the SSH session account's profile, not an
# interactive operator's.
data "windows_powershell_profile" "example" {
  edition      = "pwsh"
  profile_type = "all_users_all_hosts"
}

output "powershell_profile_info" {
  value = data.windows_powershell_profile.example
}
