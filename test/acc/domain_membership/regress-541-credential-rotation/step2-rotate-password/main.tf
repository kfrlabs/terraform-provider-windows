# Regression #541, step 2 (lab run 2612260637): rotate join_credential.password.
# Acceptance criterion 3: the password change must be an in-place, state-only
# update and the rotated value must be the one persisted in state (proven at
# step 6, where destroy unjoins with it). Before this step the runner aligns
# B's AD password to the new value (pwB2) out-of-band on LAB-AD-01
# (Set-ADAccountPassword), then sets TF_VAR_domain_join_password=pwB2, so the
# credential persisted by this apply is the account's real AD password from
# this point on.
#
# No secret literal: pwB2 comes from TF_VAR_domain_join_password in the
# runner session on LAB 201. restart=false: no reboot is scheduled and the
# runner does not reboot between rotation steps.

variable "domain_join_password" {
  type        = string
  sensitive   = true
  description = "Join password for the current step (pwB2), supplied by the lab runner via TF_VAR_domain_join_password. Never a literal."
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
