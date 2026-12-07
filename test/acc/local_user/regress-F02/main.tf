# regress-F02: unsetting account_expires (back to account_never_expires=true) must converge.
# Step 1 (apply): create WITH expiry + account_never_expires=false.
# Step 2 (apply): drop account_expires, account_never_expires=true.
# Post-fix: both applies exit 0 and the final plan is empty (detailed-exit 0).
variable "name_prefix" {
  type    = string
  default = "tfacc-f02"
}

variable "password" {
  type        = string
  sensitive   = true
  description = "Password for the probe account (via TF_VAR_password, never in files)."
}

resource "windows_local_user" "trans" {
  name                         = "${var.name_prefix}-i1"
  full_name                    = "Transitions Probe"
  description                  = "regress f02 step1"
  password_wo                  = var.password
  password_wo_version          = 1
  enabled                      = false
  password_never_expires       = true
  user_may_not_change_password = true
  # Step 1: account_never_expires = false + account_expires set.
  # Step 2: account_never_expires = true (line below), account_expires omitted.
  account_never_expires = false
  account_expires       = "2029-06-30T12:00:00Z"
}
