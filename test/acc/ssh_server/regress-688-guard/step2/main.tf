# Guard step2: identical to step1 except strict_modes=false. The
# step1 -> step2 transition is an in-place update (singleton, no
# replacement) and restarts sshd via the provider detached-restart
# path. Connection safety is unchanged (port 22, both auth methods on).
resource "windows_ssh_server" "this" {
  port                    = 22
  password_authentication = true
  pubkey_authentication   = true
  permit_empty_passwords  = false
  strict_modes            = false
  service_startup         = "Automatic"
  service_state           = "running"
  firewall_enabled        = true
}

# Twin data source consistency (read-only singleton view). depends_on
# defers the read until windows_ssh_server.this has created the unique
# firewall rule in the first apply, so ds_firewall_enabled records true
# instead of the pre-create false that made the first plan diff
# false -> true on the output alone (F01 scenario_error, not a defect).
data "windows_ssh_server" "this" {
  depends_on = [windows_ssh_server.this]
}

output "ds_firewall_enabled" {
  value = data.windows_ssh_server.this.firewall_enabled
}

output "ds_port" {
  value = data.windows_ssh_server.this.port
}
