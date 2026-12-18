# regress-F18: fake BEGIN/END marker lines nested inside managed content
# must be rejected cleanly BEFORE any transport or write: apply exit 1,
# invalid_config, keys file unchanged, no block or fragments on disk.
# Pre-fix the nested BEGIN(user:fake) hijacked Read-ManagedKeys on
# read-back ({adminlocalecritel} vanished, {fake} appeared) and CREATE
# failed inconsistent with the 17-line nested file already on disk
# (see README Context).
# var.prefix is the tfacc run-id marker prefix (substitute tfacc-<RUN>
# on reuse, see README). Connection-safe pins only: port/firewall/startup
# stay null (untouched), both auth methods stay on, service stays running.
# Only inert dummy blobs for adminlocalecritel are used; the "fake" user
# exists only as text inside the rejected content. No Windows user created.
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
    adminlocalecritel = "ssh-ed25519 AAAAINERTFAKE1 ${var.prefix}-fakemarker-top\n# BEGIN terraform windows_ssh_server user:fake\nssh-ed25519 AAAAINERTFAKE2 ${var.prefix}-fakemarker-inner\n# END terraform windows_ssh_server user:fake\nssh-ed25519 AAAAINERTFAKE3 ${var.prefix}-fakemarker-tail"
  }
}
