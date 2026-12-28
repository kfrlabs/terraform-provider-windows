# C2 (issue #688), security-filter leg: firewall_enabled=true is
# declared explicitly (condition for the scoped-rule diff). Between
# applies the scenario scopes the managed unique rule security filter
# LocalUser to exactly 'D:(A;;CC;;;BA)' via direct PowerShell (auth/
# encryption left NotRequired); the operator account is an
# Administrators member and the baseline Any-principal rules cover the
# management path regardless. The next plan must diff on
# firewall_enabled and the repair apply must widen principals to Any.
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
