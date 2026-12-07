# Regression for F01: case/whitespace duplicates in disabled_interface_aliases
# must converge instead of failing with "inconsistent result after apply".
# Config ["TEST", "test", " TEST "] dedupes (case-insensitive + trim) to a
# single TEST exclusion. Permissive direction only (excluded = no longer
# filtered), never the MGMT interface.
variable "name_prefix" {
  description = "Prefix for test objects (unused: firewall_profile is a singleton, nothing is provisioned)."
  type        = string
  default     = "tfacc"
}

resource "windows_firewall_profile" "probe" {
  name                       = "Private"
  disabled_interface_aliases = ["TEST", "test", " TEST "]
  restore_on_destroy         = true
}
