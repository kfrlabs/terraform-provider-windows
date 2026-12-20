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

# Minimal example: install the OpenSSH Server capability (Feature on Demand)
# from the default payload locations / Windows Update.
resource "windows_capability" "openssh_server" {
  name = "OpenSSH.Server~~~~0.0.1.0"
}

# Offline example: install an RSAT capability from an on-host FoD payload
# source without contacting Windows Update (limit_access requires source).
resource "windows_capability" "rsat_dns" {
  name         = "Rsat.Dns.Tools~~~~0.0.1.0"
  source       = "D:\\FoD\\sources"
  limit_access = true
}
