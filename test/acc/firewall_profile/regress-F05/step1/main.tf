# Regression F05 step1: SSH-carrying profile (Public) at baseline explicit Allow.
# restore_on_destroy snapshots the baseline for the final destroy.
variable "name_prefix" {
  description = "Prefix for test objects (external fixture rules are named <name_prefix>-regress-f05-*; this singleton itself creates none)."
  type        = string
  default     = "tfacc"
}

resource "windows_firewall_profile" "this" {
  name                   = "Public"
  default_inbound_action = "Allow"
  restore_on_destroy     = true
}
