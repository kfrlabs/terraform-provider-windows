# regress-F02: a config-changing apply that restarts sshd must report success
# (exit 0, Emit-OK received), not a transport error with a tainted state.
variable "strict_modes" {
  type    = bool
  default = false
}

resource "windows_ssh_server" "this" {
  password_authentication = true
  pubkey_authentication   = true
  permit_empty_passwords  = false
  strict_modes            = var.strict_modes
  service_state           = "running"
}
