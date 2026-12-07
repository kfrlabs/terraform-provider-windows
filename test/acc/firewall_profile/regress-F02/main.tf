# Regression for F02 (FIXED cycle 3, verified live in rerun 2612070457):
# forward-slash log_file_name is rejected at plan time with an
# "Invalid log file path" diagnostic and no remote write happens.
# NOTE: with var interpolation the value is unknown at validate, so
# validate exits 0 and the rejection surfaces at plan (exit 1); a
# literal slash path is rejected already at validate (exit 1).
variable "name_prefix" {
  description = "Prefix for test objects (used inside the log file name)."
  type        = string
  default     = "tfacc"
}

resource "windows_firewall_profile" "probe" {
  name               = "Private"
  restore_on_destroy = true
  log_file_name      = "C:/Logs/${var.name_prefix}-slash-reject.log"
}
