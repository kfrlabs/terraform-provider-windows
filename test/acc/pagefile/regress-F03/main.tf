# regress-F03: flipping a custom-managed host back to automatic by
# OMITTING `volumes` (the documented spelling: "volumes must then be
# unset or empty") must apply cleanly in place.
# Pre-fix expected: apply exit 1,
#   Error: Invalid windows_pagefile configuration [automatic_managed_conflict]
#   automatic_managed is true: volumes must be unset or empty
#   Context: automatic_managed=true, volumes_count=1
# because the volumes plan modifier reuses the prior-state volumes when
# the config value is null, regardless of automatic_managed=true.
# Post-fix expected: the switch apply exits 0, pending becomes
# Auto=True, an empty follow-up plan exits 0, and destroy restores the
# original automatic pending configuration. NEVER reboot 203.
# README.md gives the required seed-first step sequence (this file is
# the SECOND-phase config; do not apply it before seeding custom mode).
variable "name_prefix" {
  description = "Prefix for test objects (unused: windows_pagefile is a singleton, nothing is provisioned)."
  type        = string
  default     = "tfacc"
}

resource "windows_pagefile" "this" {
  automatic_managed  = true
  restore_on_destroy = true
}
