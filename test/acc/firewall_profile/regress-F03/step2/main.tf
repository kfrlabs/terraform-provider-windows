# Regression F03 step2: tightening (Public default inbound Block) on a host with
# ZERO enabled inbound Block rules and a covering Allow (system sshd rule plus the
# tfacc Service=sshd fixture from the README). After the F03 fix this must be
# certified (exit 0); before the fix the guard's Block enumeration throws
# ObjectNotFound and the apply is refused would_lock_out (Action=4 message).
variable "name_prefix" {
  description = "Prefix for test objects (external fixture rules are named <name_prefix>-regress-f03-*; this singleton itself creates none)."
  type        = string
  default     = "tfacc"
}

resource "windows_firewall_profile" "this" {
  name                   = "Public"
  default_inbound_action = "Block"
  restore_on_destroy     = true
}
