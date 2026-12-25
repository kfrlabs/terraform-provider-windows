# Regression F04-cycle2 (run 2612252011): a negative per-operation timeout
# must be rejected at plan time instead of planning cleanly.
# Before the fix, `timeouts = { create = "-5m" }` planned with
# detailed-exitcode 2 (framework timeouts validator accepts any
# time.ParseDuration-parsable string, including negatives). Applied, it
# would expire the operation context immediately with a misleading
# timeout diagnostic instead of a validation error. PLAN ONLY — never apply.
# The password below is a CLEARLY FAKE literal; no remote call is made.
# This is a singleton resource: there is no tfacc-<run_id> object name to
# parameterize.

variable "domain_name" {
  type        = string
  default     = "lab.priv"
  description = "DNS name of the domain in the (never applied) plan."
}

variable "create_timeout" {
  type        = string
  default     = "-5m"
  description = "Deliberately negative create timeout. Plan must reject it as non-positive after the fix."
}

resource "windows_domain_membership" "this" {
  domain = var.domain_name

  timeouts = { create = var.create_timeout }

  join_credential = {
    username = "LAB\\administrator"
    password = "WrongPass!234"
  }
}
