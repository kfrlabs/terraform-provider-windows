# Regression #541, step 1 (lab run 2612260637): rotate join_credential.username.
# Acceptance criterion 2: the username change must be an in-place, state-only
# update - no replacement, no destroy/create, no Add-Computer (the old
# ForceNew behaviour failed here with already_joined), no reboot.
#
# TF_VAR_domain_join_password still holds user A's password (pwA) in this
# step: the config password does not change, only the username does. The
# persisted password (pwA, under username B) intentionally does NOT match
# B's AD password yet (B was created with its own setup-only password pwB1,
# which never enters Terraform). That mismatch is safe only because Update
# performs no remote authentication: it sends no credential to the host and
# never calls Join/Unjoin - it persists the plan credential to state and
# re-reads the live host (see Update in
# internal/provider/resource_windows_domain_membership.go). Step 2 aligns
# B's AD password and the config password together (pwB2). Contingency: if
# the campaign aborts after this step, align B's AD password to pwA
# out-of-band BEFORE any terraform destroy, or the unjoin will fail with
# bad_credentials. See README.md.

variable "domain_join_password" {
  type        = string
  sensitive   = true
  description = "Join password for the current step, supplied by the lab runner via TF_VAR_domain_join_password. Never a literal."
}

variable "domain_name" {
  type        = string
  default     = "lab.priv"
  description = "DNS name of the domain to join. The resource id is its lower-cased form."
}

variable "join_username" {
  type        = string
  default     = "LAB\\tfacc541-joiner2"
  description = "Domain account after the step-1 username rotation. Temporary lab account tfacc541-joiner2 on LAB-AD-01."
}

resource "windows_domain_membership" "this" {
  domain = var.domain_name

  join_credential = {
    username = var.join_username
    password = var.domain_join_password
  }

  restart               = false
  unjoin_on_destroy     = true
  unjoin_workgroup_name = "WORKGROUP"
}

output "resource_id" {
  value = windows_domain_membership.this.id
}

output "domain" {
  value = windows_domain_membership.this.domain
}

output "join_username" {
  value = windows_domain_membership.this.join_credential.username
}

output "unjoin_on_destroy" {
  value = windows_domain_membership.this.unjoin_on_destroy
}

# Informational recorded-only outputs: read only after a saving apply.
output "resource_pending_reboot" {
  value = windows_domain_membership.this.pending_reboot
}

output "resource_secure_channel_ok" {
  value = windows_domain_membership.this.secure_channel_ok
}
