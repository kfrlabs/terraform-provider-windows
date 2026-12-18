# regress-F16: managed -> EMPTY MAP {} -> attribute omitted (null config).
# Applying authorized_keys = {} after a managed key exists must exit 0 with
# an empty-map (MapValEmpty) state and strip the managed block server-side.
# Pre-fix it failed exit 1 with "was cty.MapValEmpty(cty.String), but now
# null" after a correctly landed strip (see README Context).
# var.keys_mode selects managed/empty/omitted; var.prefix is the tfacc
# run-id marker prefix (substitute tfacc-<RUN> on reuse, see README).
# Connection-safe pins only: port/firewall/startup stay null (untouched),
# both auth methods stay on, service stays running, strict_modes converged
# at true so no restart is involved. Only an inert dummy key for
# adminlocalecritel is ever managed; no Windows user is created.
variable "prefix" {
  type    = string
  default = "tfacc-2612181945"
}

variable "keys_mode" {
  type    = string
  default = "managed"
}

resource "windows_ssh_server" "this" {
  password_authentication = true
  pubkey_authentication   = true
  permit_empty_passwords  = false
  strict_modes            = true
  service_state           = "running"

  authorized_keys = var.keys_mode == "managed" ? { adminlocalecritel = "ssh-ed25519 AAAAINERTEM01 ${var.prefix}-empty-mgr" } : var.keys_mode == "empty" ? tomap({}) : null
}
