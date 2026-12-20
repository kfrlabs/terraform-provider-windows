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

# Singleton — no lookup keys required. Reads the pending pagefile
# configuration (automatic_managed flag plus per-volume volumes and
# totals) without managing it; active_volumes shows the runtime
# pagefiles actually in use since the last boot, and reboot_required
# reports whether pending changes still need a reboot to take effect.
data "windows_pagefile" "current" {}

output "automatic_managed" {
  value = data.windows_pagefile.current.automatic_managed
}

output "volumes" {
  value = data.windows_pagefile.current.volumes
}

output "total_initial_size_mb" {
  value = data.windows_pagefile.current.total_initial_size_mb
}

output "total_maximum_size_mb" {
  value = data.windows_pagefile.current.total_maximum_size_mb
}

output "reboot_required" {
  value = data.windows_pagefile.current.reboot_required
}

output "active_volumes" {
  value = data.windows_pagefile.current.active_volumes
}

output "id" {
  value = data.windows_pagefile.current.id
}
