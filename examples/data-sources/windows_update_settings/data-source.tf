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

# Singleton — no lookup keys required. Reads the current client-side
# Windows Update configuration without managing it, plus the pending
# reboot flag and the COM pending-update enumeration (count, titles in
# searcher order, last scan/install times). Absent registry values
# surface as null (Not Configured); explicit false/0 stays known.
# The COM search can take minutes, so timeouts.read bounds it explicitly.
data "windows_update_settings" "current" {
  timeouts = {
    read = "10m"
  }
}

output "reboot_required" {
  value = data.windows_update_settings.current.reboot_required
}

output "pending_update_count" {
  value = data.windows_update_settings.current.pending_update_count
}

output "pending_update_titles" {
  value = data.windows_update_settings.current.pending_update_titles
}

output "last_scan_time" {
  value = data.windows_update_settings.current.last_scan_time
}

output "last_install_time" {
  value = data.windows_update_settings.current.last_install_time
}
