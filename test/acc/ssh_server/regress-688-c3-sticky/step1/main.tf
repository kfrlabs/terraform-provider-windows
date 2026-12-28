# C3 (issue #688) re-arm leg, step1: explicit opt-out. A true legacy
# fingerprint rule seeded before this apply must SURVIVE (opt-out),
# and the successful apply must record the sticky one-time marker so
# that retiring the opt-out in step2 does NOT re-arm the sweep for
# this resource instance. Only destroying and recreating the resource
# re-arms the sweep (documented semantics under test).
resource "windows_ssh_server" "this" {
  port                    = 22
  password_authentication = true
  pubkey_authentication   = true
  permit_empty_passwords  = false
  strict_modes            = true
  service_startup         = "Automatic"
  service_state           = "running"
  firewall_enabled        = true

  migrate_legacy_firewall_rule = false
}
