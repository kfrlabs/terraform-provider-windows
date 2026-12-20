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

# Minimal example: set a custom pagefile size on the C: volume and no
# pagefile on the D: volume. The pagefile configuration is a singleton —
# this resource writes the pending configuration (registry PagingFiles
# plus the AutomaticManagedPagefile flag) in place and never provisions
# anything new. Changes only take effect after a reboot of the target
# host (reboot_required reports this; the provider never reboots).
# Destroy is a no-op unless restore_on_destroy re-applies the
# pre-existing pending configuration captured at creation time.
resource "windows_pagefile" "this" {
  automatic_managed = false

  volumes = [
    {
      drive_letter    = "C:"
      initial_size_mb = 4096
      maximum_size_mb = 8192
    },
    {
      drive_letter = "D:"
      no_pagefile  = true
    },
  ]

  restore_on_destroy = true

  # Bound every remote operation explicitly: without this block each
  # operation defaults to 10 minutes, and a stalled CIM query, registry
  # write or read-back surfaces a timeout diagnostic instead of blocking
  # Terraform indefinitely.
  timeouts = {
    create = "10m"
    read   = "10m"
    update = "10m"
    delete = "10m"
  }
}

output "reboot_required" {
  value       = windows_pagefile.this.reboot_required
  description = "True when the pending pagefile configuration differs from the active runtime state (a reboot is required to take effect)."
}

output "total_maximum_size_mb" {
  value       = windows_pagefile.this.total_maximum_size_mb
  description = "Sum of maximum_size_mb over all sized pending volumes."
}
