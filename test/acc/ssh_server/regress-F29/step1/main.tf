# regress-F29 step1: gap-4 lists SET on the connection-safe preamble.
# Apply must succeed and the follow-up plan must be empty. Step2 omits
# every list and must then also plan empty (F29 null-preserve contract).
resource "windows_ssh_server" "this" {
  port                    = 22
  password_authentication = true
  pubkey_authentication   = true
  permit_empty_passwords  = false
  strict_modes            = true
  service_startup         = "Automatic"
  service_state           = "running"
  firewall_enabled        = true

  kex_algorithms      = ["ecdh-sha2-nistp384", "curve25519-sha256@libssh.org"]
  ciphers             = ["aes256-gcm@openssh.com"]
  macs                = ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com"]
  host_key_algorithms = ["rsa-sha2-512", "ssh-ed25519"]
  subsystems = [
    { name = "sftp", command = "sftp-server.exe" },
  ]
}
