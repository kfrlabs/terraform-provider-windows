# C2 (issue #688), interface-alias leg: firewall_enabled=true is
# declared explicitly, which is the documented condition for the
# scoped-rule diff to materialise (undeclared Optional+Computed would
# plan from refreshed state and show no diff). Between applies the
# scenario scopes the managed unique rule to the TEST alias only via
# direct PowerShell; the baseline Any-alias rules keep covering the
# MGMT management path throughout, and the very next plan/apply is a
# fresh SSH connection proving liveness before the repair apply runs.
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
