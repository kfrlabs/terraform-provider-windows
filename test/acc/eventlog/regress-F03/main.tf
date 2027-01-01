# Regression F03 (run 2701011307, scenario 04-c3-policy-nonconverging-destroy;
# issue #621 criterion C3): destroy with restore_on_destroy against a
# non-converging host must fail loud and keep resource+snapshot for retry.
#
# System baseline on LAB 203: Circular, 20971520 bytes, enabled,
# %SystemRoot%\System32\Winevt\Logs\System.evtx, no policy key.
# Managed config deviates to 67108864 (64 MiB); the Create-time private
# snapshot is the 20971520 baseline. An external reversible policy-value
# simulation (see README.md) then makes the effective size 50331648
# (48 MiB), so Restore's SaveChanges cannot converge effectively:
# destroy #1 must FAIL with a verify mismatch and keep state; after
# policy removal plus one guarded EventLog restart, the retry destroy
# must succeed and restore the baseline exactly.
#
# The folded data source has no depends_on by design: it is a
# point-in-time read at plan/refresh time, so at first apply it reports
# the pre-apply baseline (20971520). Do not assert DS == resource at
# apply time (see run 2701011307 finding F02 in the acc work dir).
variable "name_prefix" {
  description = "Prefix for test objects (unused: eventlog is a singleton, the pre-existing System log is tuned in place)."
  type        = string
  default     = "tfacc"
}

resource "windows_eventlog" "sys" {
  name               = "System"
  maximum_size_bytes = 67108864
  retention          = "overwrite"
  enabled            = true

  restore_on_destroy = true
}

data "windows_eventlog" "sys" {
  name = "System"
}

output "ds_maximum_size_bytes" {
  value = data.windows_eventlog.sys.maximum_size_bytes
}

output "ds_policy_override" {
  value = data.windows_eventlog.sys.policy_override
}

output "res_restore_snapshot_captured" {
  value = windows_eventlog.sys.restore_snapshot_captured
}
