# regress-F35 step1: ONE managed match_block on the connection-safe
# preamble. Post-fix contract: CREATE must return the planned block
# (consistent result), follow-up plan empty. Regressed @cd8ea02:
# apply writes the segment correctly to sshd_config but returns
# match_blocks=null -> "Provider produced inconsistent result after
# apply ... .match_blocks: was [...] but now null".
variable "run_id" {
  type    = string
  default = "2612200339"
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

  log_level = "VERBOSE"

  host_keys = [
    { type = "rsa" },
    { type = "ecdsa" },
    { type = "ed25519" },
  ]

  extra_config_lines = [
    "# tfacc-${var.run_id}-F35 extra v1",
    "AllowTcpForwarding no",
  ]

  # Nonexistent user: this Match block can never apply to adminlocalecritel.
  match_blocks = [
    {
      criteria = "User tfacc-match-${var.run_id}"
      directives = {
        log_level      = "VERBOSE"
        max_auth_tries = "9"
      }
    },
  ]
}
