# Regression F01 (run 2612071252, scenario 01-inputs-size-floor-granularity):
# exact-floor maximum_size_bytes (1 MiB) accepted at plan but rejected at
# apply because the host rounds 1048576 -> 1052672 (+4 KiB) and the provider
# verifies with an exact match; the host-rounded snapshot (1052672, not a
# multiple of 64 KiB) then poisons restore_on_destroy (invalid_size).
# Post-fix: apply exits 0 (host rounding tolerated, state normalized to the
# PLANNED 1048576 with a Host-rounded warning), follow-up plan is empty
# (exit 0), destroy exits 0 and restores the pre-existing values.
# Cycle-3 residual R01 (run 2612071327, still open): apply-once + destroy are
# fixed, but Read stores the raw rounded 1052672 so refresh flips the state
# and the rounding modifier carries it into the plan (phantom update,
# before=after=1052672); re-apply then fails [invalid_size]. Target fix:
# normalize the rounded read-back in Read (state = nearest valid multiple)
# so the plan stays empty. See README.md.
variable "name_prefix" {
  description = "Prefix for test objects (unused: eventlog is a singleton, the pre-existing Application log is tuned in place)."
  type        = string
  default     = "tfacc"
}

resource "windows_eventlog" "size_floor" {
  name               = "Application"
  maximum_size_bytes = 1048576
  retention          = "retain"
  restore_on_destroy = true
}
