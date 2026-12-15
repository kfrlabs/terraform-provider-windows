# regress-F01: destroy with a managed key present must not touch unmanaged admin keys
# (no rewrite of their bytes, no owner/ACL change, no file delete).
# Lab admin keys live in C:/ProgramData/ssh/administrators_authorized_keys with NO
# terraform BEGIN/END markers. The managed tfacc-2612152200 key below lands in the
# SAME shared file inside a BEGIN/END block for user adminlocalecritel (admin
# accounts resolve via Test-IsAdminUser, internal/winclient/ssh_server.go).
# Connection-safe pins only: port/firewall/startup stay null (untouched), both
# auth methods stay on, service stays running. strict_modes rides
# var.strict_modes (default true = Delete-restored default) so apply/destroy are
# restart-free and this scenario stays independent of the regress-F02 restart bug:
# pass -var="strict_modes=<live value>" if the live host currently differs.
variable "strict_modes" {
  type    = bool
  default = true
}

resource "windows_ssh_server" "this" {
  password_authentication = true
  pubkey_authentication   = true
  permit_empty_passwords  = false
  strict_modes            = var.strict_modes
  service_state           = "running"
  authorized_keys = {
    # Dummy public key: no private counterpart exists, it is never used for
    # login. Only the marker block presence/absence is asserted.
    adminlocalecritel = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMtZmFrZS1rZXktZm9yLXRlc3Rpbmctb25seQ tfacc-2612152200-managed"
  }
}
