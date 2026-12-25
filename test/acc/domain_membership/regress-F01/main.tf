# Regression F01 (run 2612251827): Read must preserve the resource id.
# Before the fix, domainMembershipModelFromState never set ID, so the first
# plan/refresh after Create (and after Import, via the post-import refresh)
# showed spurious drift: id = "lab.priv" -> null, detailed-exitcode 2.
# restart=false is used on purpose: in run 2612251827 scenarios 02/03 the
# id drift was the ONLY drifted attribute, isolating this bug from the
# legitimate informational pending_reboot/secure_channel_ok flips.
# No secret literal: the join password comes from TF_VAR_domain_join_password.
# This is a singleton resource: there is no tfacc-<run_id> object name to
# parameterize (the AD computer account takes the host hostname).

variable "domain_join_password" {
  type        = string
  sensitive   = true
  description = "Domain join password, supplied by the lab runner via TF_VAR_domain_join_password. Never a literal."
}

variable "domain_name" {
  type        = string
  default     = "lab.priv"
  description = "DNS name of the domain to join. The resource id is its lower-cased form."
}

variable "join_username" {
  type        = string
  default     = "LAB\\administrator"
  description = "Domain account used for the join/unjoin."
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

# Informational recorded-only outputs (F03): pre-reboot either direction is
# legitimate; assert F01 on the persisted id / absence of id drift, never on
# these values, and never read them after a plain (non-saving) plan (F04).
output "resource_pending_reboot" {
  value = windows_domain_membership.this.pending_reboot
}

output "resource_secure_channel_ok" {
  value = windows_domain_membership.this.secure_channel_ok
}
