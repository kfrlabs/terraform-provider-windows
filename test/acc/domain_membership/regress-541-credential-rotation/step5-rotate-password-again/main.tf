# Regression #541, step 5 (lab run 2612260637): rotate password again.
# Acceptance criterion 6: a second password rotation (pwB4 -> pwB5) is again
# an in-place, state-only update with an empty follow-up plan, and pwB5 is
# the value persisted in state. Step 6 (terraform destroy, no config change)
# then proves criterion 7: the unjoin authenticates with this rotated,
# persisted password - neither the initial join password nor any earlier
# rotation was ever used remotely after step 0.
#
# The .tf content is intentionally identical to step4-switch-back/main.tf:
# the only changes in this step are out-of-band/in-session - the runner
# aligns B's AD password to pwB5 on LAB-AD-01, then sets
# TF_VAR_domain_join_password=pwB5 in the LAB 201 session, then applies.
# restart=false: no reboot anywhere in the rotation chain.

variable "domain_join_password" {
  type        = string
  sensitive   = true
  description = "Join password for the current step (pwB5), supplied by the lab runner via TF_VAR_domain_join_password. Never a literal."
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
