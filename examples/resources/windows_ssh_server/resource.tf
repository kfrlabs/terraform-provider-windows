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

# Minimal example: harden sshd in place (key-only auth on the default port).
# The OpenSSH Server configuration is a singleton — this resource applies in
# place (atomic temp-file write, `sshd -t` validation, restart only on
# effective config change) and never provisions anything new.
resource "windows_ssh_server" "this" {
  port                    = 22
  password_authentication = false
  pubkey_authentication   = true

  authorized_keys = {
    Administrator = "ssh-ed25519 AAAA... administrator@example"
  }
}

# Advanced alternative (singleton: keep only one windows_ssh_server block —
# uncomment this INSTEAD of the minimal block above to run sshd on a custom
# port with the managed firewall rule, service control and strict key modes).
# Changing the port drops the provider's own SSH session: the apply completes
# server-side first, then the client reconnects with the new endpoint.
# resource "windows_ssh_server" "this" {
#   port                    = 2222
#   password_authentication = false
#   pubkey_authentication   = true
#   permit_empty_passwords  = false
#   strict_modes            = true
#   service_startup         = "Automatic"
#   service_state           = "running"
#   firewall_enabled        = true
#
#   authorized_keys = {
#     Administrator = "ssh-ed25519 AAAA... administrator@example"
#   }
# }

output "ssh_server_port" {
  value       = windows_ssh_server.this.port
  description = "Effective sshd Port."
}

output "ssh_server_config_hash" {
  value       = windows_ssh_server.this.config_hash
  description = "SHA256 of the effective global sshd_config directives."
}
