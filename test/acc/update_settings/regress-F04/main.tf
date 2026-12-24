# F04 regression: ConfigValidators must skip a companion attribute whose
# value is unknown at validate/plan-validation time (e.g. interpolated
# from input variables), instead of reporting it as missing. The trigger
# attributes below are known literals (true); every companion value is
# variable-derived, which is exactly the shape that was falsely rejected
# with "Missing required companion attribute" even when the variables
# were supplied (-var / TF_VAR / default). Do NOT rewrite these as
# literals to work around the bug: the variable form is the test subject
# (a literal twin passes even on the buggy provider).
variable "prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix for the WSUS URL markers below; pass -var prefix=tfacc-<run_id> under the acc harness."
}

variable "detection_hours" {
  type        = number
  default     = 8
  description = "Variable-derived int companion for detection_frequency_enabled; pass -var detection_hours=8 under the acc harness."
}

resource "windows_update_settings" "this" {
  use_wsus_server               = true
  wsus_server_url               = "http://${var.prefix}-f04.example:8530"
  wsus_status_server_url        = "http://${var.prefix}-f04.example:8530/status"
  detection_frequency_enabled   = true
  detection_frequency_hours     = var.detection_hours
  au_options                    = 2
}

output "regression_prefix" {
  value = var.prefix
}
