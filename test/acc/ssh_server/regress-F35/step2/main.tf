# regress-F35 step2: UPDATE to TWO managed match_blocks (+ extra v2).
# Post-fix contract: UPDATE returns both blocks (consistent), follow-up
# plan empty, file holds exactly 2 BEGIN/END match segments.
# Regressed @cd8ea02: returned state held only the 2nd (Group) block —
# block 1 vanished (element 0 criteria/directives inconsistent-result),
# and the file accumulated a 3rd BEGIN segment.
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
    "# tfacc-${var.run_id}-F35 extra v2",
    "X11Forwarding no",
  ]

  # Nonexistent user/group: neither block can apply to adminlocalecritel.
  match_blocks = [
    {
      criteria = "User tfacc-match-${var.run_id}"
      directives = {
        log_level      = "ERROR"
        max_auth_tries = "7"
      }
    },
    {
      criteria = "Group tfacc-matchgrp-${var.run_id}"
      directives = {
        allow_tcp_forwarding = "no"
        max_sessions         = "5"
      }
    },
  ]
}
