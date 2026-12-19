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

# Singleton — no lookup keys required.
data "windows_ssh_server" "current" {}

output "port" {
  value = data.windows_ssh_server.current.port
}

output "service_state" {
  value = data.windows_ssh_server.current.service_state
}

output "config_hash" {
  value = data.windows_ssh_server.current.config_hash
}

output "effective_config" {
  value = data.windows_ssh_server.current.effective_config
}

output "host_keys" {
  value = data.windows_ssh_server.current.host_keys
}
