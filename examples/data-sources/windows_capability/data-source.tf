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

# Look up the OpenSSH Server capability state without managing its lifecycle.
data "windows_capability" "example" {
  name = "OpenSSH.Server~~~~0.0.1.0"
}

output "capability_info" {
  value = data.windows_capability.example
}
