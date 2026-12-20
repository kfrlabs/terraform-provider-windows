# regress-F29 step2: identical preamble, every gap-4 list OMITTED (null).
# Plan -detailed-exitcode MUST be 0 (F29 regression shows exit 2 with
# "(known after apply)" diffs on the regressed code @5585aaa).
resource "windows_ssh_server" "this" {
  port                    = 22
  password_authentication = true
  pubkey_authentication   = true
  permit_empty_passwords  = false
  strict_modes            = true
  service_startup         = "Automatic"
  service_state           = "running"
  firewall_enabled        = true
}
