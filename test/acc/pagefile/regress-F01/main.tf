# regress-F01 / repro-F01: default Windows automatic-managed pending state.
# Live pending on LAB 203: AutomaticManagedPagefile=True,
# PagingFiles = ["?:\pagefile.sys"] (single field, no sizes), 0 settings.
# Pre-fix expected: apply/import/read exit 1 with
#   cannot parse PagingFiles entry "?:\pagefile.sys": expected '<drive>:\pagefile.sys <initial> <maximum>'
# Post-fix expected: apply exit 0 (no pending change), empty plan,
# import exit 0, destroy exit 0 restoring the same automatic pending
# state. NEVER reboot 203; assert pending state only.
variable "name_prefix" {
  description = "Prefix for test objects (unused: windows_pagefile is a singleton, nothing is provisioned)."
  type        = string
  default     = "tfacc"
}

resource "windows_pagefile" "this" {
  automatic_managed  = true
  restore_on_destroy = true
}
