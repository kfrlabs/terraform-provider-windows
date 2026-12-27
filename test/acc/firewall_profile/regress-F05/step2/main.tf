# Regression F05 step2: tightening (C1 exclusion side). The only Block fixture is
# scoped Service=sshd2 (fallback wuauserv), provably unrelated to the probed
# session service 'sshd', so the #685 guard must exclude it via the probed name
# and certify this apply (exit 0). The README restores Allow immediately after.
variable "name_prefix" {
  description = "Prefix for test objects (external fixture rules are named <name_prefix>-regress-f05-*; this singleton itself creates none)."
  type        = string
  default     = "tfacc"
}

resource "windows_firewall_profile" "this" {
  name                   = "Public"
  default_inbound_action = "Block"
  restore_on_destroy     = true
}
