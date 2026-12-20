# regress-F17: non-ASCII authorized_keys content (accented letter + emoji
# in the comment token) must be rejected cleanly BEFORE any transport or
# write: apply exit 1, invalid_config, keys file byte-identical, no state.
# Pre-fix the apply wrote the block with Set-Content -Encoding ascii
# (non-ASCII replaced by '?') and only then failed inconsistent with the
# mangled block already on disk (see README Context).
# The literal non-ASCII characters live only in this file, never in the
# PowerShell asserts in README.md. var.prefix is the tfacc run-id marker
# prefix (substitute tfacc-<RUN> on reuse, see README).
# Connection-safe pins only: port/firewall/startup stay null (untouched),
# both auth methods stay on, service stays running. Only an inert dummy
# blob for adminlocalecritel is used; no Windows user is created.
variable "prefix" {
  type    = string
  default = "tfacc-2612181945"
}

resource "windows_ssh_server" "this" {
  password_authentication = true
  pubkey_authentication   = true
  permit_empty_passwords  = false
  strict_modes            = true
  service_state           = "running"

  authorized_keys = {
    adminlocalecritel = "ssh-ed25519 AAAAINERTUNI1 ${var.prefix}-café-key-🔑"
  }
}
