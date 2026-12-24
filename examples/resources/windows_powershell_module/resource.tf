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

# Minimal example: ensure PSWindowsUpdate is present machine-wide
# (AllUsers scope) from the default PSGallery repository. Unpinned, any
# already-present AllUsers version is adopted as-is; the latest version is
# installed only when none is present. The target host must run
# PowerShell 7.4+ (pwsh) with Microsoft.PowerShell.PSResourceGet, and
# PSGallery must already be registered on the host.
resource "windows_powershell_module" "pswindowsupdate" {
  name = "PSWindowsUpdate"
}

# Pinned version: install an exact Pester version. Changing or clearing the
# pin later updates the module in place.
resource "windows_powershell_module" "pester" {
  name    = "Pester"
  version = "5.5.0"
}
