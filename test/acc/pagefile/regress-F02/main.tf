# regress-F02: a non-canonical drive_letter spelling ("c", lowercase, no
# colon) with sizes identical to state must converge canonically to "C:"
# with an EMPTY plan. The validator accepts all spellings (C, c:, C:) and
# the volumes plan modifier canonicalises the planned list, and state
# always projects C:.
# Pre-fix expected: every plan after apply exits 2 ("update in-place"
# showing only total_*/reboot_required/active_volumes becoming known
# after apply, volumes hidden-unchanged) - a perpetual diff, even though
# the planned volumes in `show -json` are identical to prior state.
# Post-fix expected: apply exit 0, plan -detailed-exitcode exit 0.
# NEVER reboot 203; assert pending state only.
variable "name_prefix" {
  description = "Prefix for test objects (unused: windows_pagefile is a singleton, nothing is provisioned)."
  type        = string
  default     = "tfacc"
}

resource "windows_pagefile" "this" {
  automatic_managed  = false
  restore_on_destroy = true

  volumes = [
    {
      drive_letter    = "c"
      initial_size_mb = 1024
      maximum_size_mb = 1024
    },
  ]
}
