# regress-F35 step3: step2 verbatim with match_blocks OMITTED (null =
# preserve). Plan-only F29 leg: detailed-exitcode MUST be 0 (no
# replacement, no known-after-apply trio). In Cycle 3 this leg never
# ran clean: the preceding CREATE had tainted the resource (F35), so
# step1b planned a replacement instead of an omit plan.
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
}
