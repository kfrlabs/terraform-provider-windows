# Regression F04 step2: tightening attempt (C3). With a covering Allow present
# but a competing enabled Block fixture (Service=sshd = probed session service,
# InterfaceType=Wireless) created externally per the README, this apply MUST be
# refused with would_lock_out via competing-Block logic.
variable "name_prefix" {
  description = "Prefix for test objects (external fixture rules are named <name_prefix>-regress-f04-*; this singleton itself creates none)."
  type        = string
  default     = "tfacc"
}

resource "windows_firewall_profile" "this" {
  name                   = "Public"
  default_inbound_action = "Block"
  restore_on_destroy     = true
}
