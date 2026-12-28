# C3 (issue #688) old-port leg: first firewall apply with the sweep
# armed (migrate_legacy_firewall_rule omitted = migrate). Seeded
# out-of-band before this apply: (a) a legacy-fingerprint rule left on
# the previous sshd port TCP/2222 (GUID name, Any profile/addresses/
# alias, unscoped security - only the port differs) - must NEVER be
# swept, because the fingerprint binds to the effective port at sweep
# time; (b) a current-port TCP/22 legacy control - must be SWEPT,
# proving the sweep ran. sshd stays on port 22 throughout; the 2222
# rule is an inert extra Allow with no listener, removed by cleanup.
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
