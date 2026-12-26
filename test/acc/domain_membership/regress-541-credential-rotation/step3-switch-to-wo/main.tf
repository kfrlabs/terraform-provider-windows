# Regression #541, step 3 (lab run 2612260637): switch password -> password_wo.
# Acceptance criterion 4: password_wo replaces the persisted password in
# place, and the persisted password is purged to null in state (the WriteOnly
# value itself is never stored). Judged on LAB 201 by a boolean-only state
# check (password_is_null=true) - the runner never prints state (see
# README.md "Secret handling").
#
# Validator coupling (required, not optional): unjoin_on_destroy must flip
# true -> false in this same apply, because the ConfigValidator rejects
# unjoin_on_destroy=true combined with password_wo (the WriteOnly value is
# unavailable at destroy time: DeleteRequest carries no Config). Consequence
# accepted for this step only: a destroy in the step-3 state is a no-op and
# leaves the host joined; no destroy is planned here, and step 4 switches
# back before the step-6 destroy. The plan diff for this step is driven by
# the persisted password going pwB2 -> null plus the unjoin flip; password_wo
# on its own produces no plan change and has no remote effect.
#
# Before this step the runner aligns B's AD password to pwB3 out-of-band,
# then sets TF_VAR_domain_join_password=pwB3 (the same variable feeds
# password_wo here). restart=false: no reboot anywhere in the rotation chain.

variable "domain_join_password" {
  type        = string
  sensitive   = true
  description = "Write-only join password for this step (pwB3), supplied by the lab runner via TF_VAR_domain_join_password. Never a literal, never persisted in state."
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
    username    = var.join_username
    password_wo = var.domain_join_password
  }

  restart               = false
  unjoin_on_destroy     = false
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
