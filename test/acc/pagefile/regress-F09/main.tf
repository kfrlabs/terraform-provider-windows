# regress-F09 phase A (CREATE): volumes deliberately UNSORTED and
# NON-CANONICAL ([{e: 256/512}, {c 768/1536}]: lowercase, mixed colon
# presence, reversed order). The schema docs promise the resource state
# is "sorted canonically by drive letter", so this valid config must apply.
# Pre-fix expected: apply exit 1, "Provider produced inconsistent result
# after apply" (.volumes[0].drive_letter was "e:", now "c"; every leaf at
# both indexes mismatches) even though verify_ps on the host shows the
# intended pending config WAS written (C:\pagefile.sys 768 1536|
# E:\pagefile.sys 256 512, Settings=2). Mechanism: the volumes plan
# modifier correctly leaves the planned list equal to config (core's
# AssertPlanValid forbids a sorted planned leaf with no matching prior
# state on create), but the Create state projection sorts the list, and
# core requires the applied value to equal the planned value.
# Post-fix expected: apply exit 0, converge-apply exit 0, plan exit 0.
# Phase B (UPDATE reorder+resize) is an edit to this file, see README.md.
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
      drive_letter    = "e:"
      initial_size_mb = 256
      maximum_size_mb = 512
    },
    {
      drive_letter    = "c"
      initial_size_mb = 768
      maximum_size_mb = 1536
    },
  ]
}
