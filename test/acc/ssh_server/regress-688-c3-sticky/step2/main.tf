# C3 re-arm leg, step2: migrate_legacy_firewall_rule omitted (null =
# migrate by default). The false -> null transition is itself a plan
# diff, so the following apply is a real Update whose firewall block
# runs; with the sticky marker recorded by the step1 opt-out apply the
# sweep gate must stay OFF for this instance (seeded legacy rules
# survive the update AND the destroy). Destroy + recreate (later steps
# in scenarios.yaml reuse this same file_set) starts a fresh instance
# with no marker, which re-arms the sweep - proving the documented
# re-arm semantics end to end.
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
