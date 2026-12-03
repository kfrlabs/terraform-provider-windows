# Regression for F01: non-canonical case must converge and stick.
# The live zone is expected to be UTC before the run (campaign origin zone);
# "utc" matches it case-insensitively, so apply is a remote no-op and
# destroy (restore_on_destroy) is a no-op as well.
variable "name_prefix" {
  description = "Prefix for test objects (unused: timezone is a singleton, nothing is provisioned)."
  type        = string
  default     = "tfacc"
}

resource "windows_timezone" "this" {
  timezone_id        = "utc"
  restore_on_destroy = true
}
