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

# Minimal example: point the client at an intranet WSUS service with
# client-side targeting, and schedule Automatic Updates installs.
# Every attribute is tri-state: omit one to leave its registry value
# Not Configured (deleted on apply), or set false/0 to write Disabled
# (DWORD 0). Destroy removes every managed value (Not Configured).
# The provider never reboots the host and never forces a scan.
resource "windows_update_settings" "this" {
  use_wsus_server                     = true
  wsus_server_url                     = "http://wsus.corp.local:8530"
  wsus_status_server_url              = "http://wsus.corp.local:8530/status"
  target_group_enabled                = true
  target_group                        = "Servers"
  no_auto_update                      = false
  au_options                          = 4
  scheduled_install_day               = 1
  scheduled_install_time              = 3
  scheduled_install_every_week        = true
  no_auto_reboot_with_logged_on_users = true

  # Bound every remote operation explicitly: without this block each
  # operation defaults to 10 minutes.
  timeouts = {
    create = "10m"
    read   = "10m"
    update = "10m"
    delete = "10m"
  }
}
