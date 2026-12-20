# regress-F37: a comment-only change to ssh_host_ed25519_key.pub is NOT
# key-material drift. Post-fix contract: host_key_fingerprints projects
# bare SHA256 tokens (same semantics as host_keys[].fingerprint), so
# the drifted-comment plan stays detailed-exit 0 on resource AND twin
# datasource, and the .pub restore also plans 0.
# Regressed @cd8ea02: host_key_fingerprints held whole ssh-keygen -l
# lines (comment included) — comment-only drift exited plan 2 naming
# only host_key_fingerprints, twice per drift round-trip.
# Shape: Cycle-3 03 step2 verbatim (proven live): types-only host_keys
# (bits omitted, files preserved, no rotation token) + VERBOSE + twin.
resource "windows_ssh_server" "this" {
  port                    = 22
  password_authentication = true
  pubkey_authentication   = true
  permit_empty_passwords  = false
  strict_modes            = true
  service_startup         = "Automatic"
  service_state           = "running"
  firewall_enabled        = true

  log_level = "VERBOSE"

  host_keys = [
    { type = "rsa" },
    { type = "ecdsa" },
    { type = "ed25519" },
  ]
}

data "windows_ssh_server" "current" {}

output "res_host_key_fingerprints" {
  value = windows_ssh_server.this.host_key_fingerprints
}

output "ds_host_key_fingerprints" {
  value = data.windows_ssh_server.current.host_key_fingerprints
}
