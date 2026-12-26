# Regression #541, step 4 (lab run 2612260637): switch password_wo -> password.
# Acceptance criterion 5: switching back to the persisted password is an
# in-place update, the new password is stored in state (boolean state check:
# password_is_nonempty=true), and unjoin_on_destroy flips false -> true in
# the same apply. The flip back is required, not optional: without it the
# step-6 destroy would be a no-op, and with password_wo still configured the
# unjoin validator would reject unjoin_on_destroy=true at plan time.
#
# Before this step the runner aligns B's AD password to pwB4 out-of-band,
# then sets TF_VAR_domain_join_password=pwB4. Step 5 reuses this exact file;
# only the AD password and TF_VAR value change there (pwB5).
# restart=false: no reboot anywhere in the rotation chain.

variable "domain_join_password" {
  type        = string
  sensitive   = true
  description = "Join password for the current step (pwB4, step 5: pwB5), supplied by the lab runner via TF_VAR_domain_join_password. Never a literal."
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
