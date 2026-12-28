# C1 (issue #688), security leg: first firewall apply with the sweep
# armed (migrate_legacy_firewall_rule omitted = migrate). Seeded
# out-of-band before this apply: (a) a foreign same-DisplayName rule
# with a user-scoped security filter (LocalUser exactly
# 'D:(A;;CC;;;BA)', auth/encryption left NotRequired) - must SURVIVE the
# sweep; (b) a true pre-#581 legacy fingerprint control rule on TCP/22
# - must be SWEPT, proving the sweep actually ran. Port stays 22,
# both auth methods stay on.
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
