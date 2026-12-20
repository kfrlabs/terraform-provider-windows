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

# Enhanced alternative (singleton: keep only one windows_ssh_server block —
# uncomment INSTEAD of the blocks above). Shows the full surface: managed
# host keys (strict ACLs applied to the generated temp key before swap),
# subsystems, managed Match blocks, extra marker-block lines, advanced
# crypto/auth directives and per-user authorized_keys. Connection-safe:
# keep the port and your in-use auth method unchanged (or expect the
# provider's own SSH session to drop and reconnect), and keep a second
# session open while trialling auth/crypto changes. This resource never
# installs or uninstalls OpenSSH: if sshd is missing, install it first with
# windows_capability (name = "OpenSSH.Server~~~~0.0.1.0") or windows_feature.
# resource "windows_ssh_server" "this" {
#   port                    = 22
#   password_authentication = false
#   pubkey_authentication   = true
#   strict_modes            = true
#   service_startup         = "Automatic"
#   service_state           = "running"
#   firewall_enabled        = true
#
#   kex_algorithms          = ["curve25519-sha256", "diffie-hellman-group14-sha256"]
#   ciphers                 = ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"]
#   macs                    = ["hmac-sha2-256-etm@openssh.com"]
#   max_auth_tries          = 3
#   login_grace_time        = 30
#   client_alive_interval   = 300
#   client_alive_count_max  = 3
#
#   subsystems = [
#     { name = "sftp", command = "sftp-server.exe" },
#   ]
#
#   extra_config_lines = [
#     "AllowAgentForwarding no",
#   ]
#
#   match_blocks = [
#     {
#       criteria = "User alice"
#       directives = {
#         password_authentication = "no"
#       }
#     },
#   ]
#
#   host_keys = [
#     { type = "rsa", bits = 3072 },
#     { type = "ecdsa", bits = 256 },
#     { type = "ed25519" },
#   ]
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

output "ssh_server_authorized_keys_paths" {
  value       = windows_ssh_server.this.authorized_keys_paths
  description = "Username to authorized_keys file path for managed key blocks."
}
