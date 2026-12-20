# regress-F23: mono-RSA host-key rotation must never report false
# success over a dead sshd (F23a) and must never swap in a loose-ACL
# private key (F23b).
#
# Seed: RUN 2612192203 campaign scenario 01-hostkey-token-rsa step1 /
# work/acc/ssh_server/2612192203/repro/F23 (commit e0055c5), adjusted
# per findings.yaml RUN 2612200028 (F23a/F23b fix contract):
#   - the rotate token is a variable with NO stale run id baked in;
#     the runner passes a fresh tfacc-<run_id> token per run (any
#     non-null token rotates on Create from fresh state);
#   - no fingerprint is hardcoded anywhere (the live baseline on 203
#     may already be a previously rotated RSA key);
#   - connection-safe pins only (port 22, both auth methods on,
#     service running, firewall on); the ONLY lever is the mono-RSA
#     host_keys list + the rotation token, which is exactly the
#     campaign shape that killed sshd at e0055c5.
# WARNING: mono-RSA has NO fallback host-key type during the rotation
# window. A console operator (or equivalent out-of-band recovery path
# on 203) MUST be standing by before apply — see README.md.
variable "rotate_token" {
  type        = string
  description = "Fresh rotation token per run (runner passes tfacc-<run_id>-f23). Any non-null token rotates defined keys once on Create."
  default     = "tfacc-regress-f23"
}

resource "windows_ssh_server" "this" {
  port                    = 22
  password_authentication = true
  pubkey_authentication   = true
  permit_empty_passwords  = false
  strict_modes            = true
  service_startup         = "Automatic"
  service_state           = "running"
  firewall_enabled        = true
  host_keys = [
    { type = "rsa" },
  ]
  host_key_regenerate_on_change = var.rotate_token
}

output "rsa_fingerprint" {
  value = windows_ssh_server.this.host_keys[0].fingerprint
}
