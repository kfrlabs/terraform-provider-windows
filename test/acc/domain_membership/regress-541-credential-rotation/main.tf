# Regression #541, step 0 (lab run 2612260637): initial domain join.
# One chained scenario, one Terraform state, in the scenario root directory.
# The runner swaps this file in as main.tf, keeps the state, applies, then
# reboots LAB 203 out-of-band. Later steps swap in stepN-*/main.tf the same
# way; the state is never destroyed between steps except at the final destroy.
#
# No secret literal: the initial join password for LAB\tfacc541-joiner comes
# from TF_VAR_domain_join_password in the runner PowerShell session on LAB 201
# (set by the runner per step, never via -var, never logged).
# restart=false everywhere in this campaign: the provider never schedules a
# reboot; the two required reboots are performed out-of-band by the runner.
# This is a singleton resource: there is no tfacc-<run_id> object name to
# parameterize (the AD computer account takes the host hostname
# WIN-G6T8CUJDV62; the tfacc541-* names are the temporary join accounts).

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
  default     = "LAB\\tfacc541-joiner"
  description = "Domain account used for the join (step 0) and unjoin. Temporary lab account tfacc541-joiner on LAB-AD-01."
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

# Informational recorded-only outputs (regress-F01/F03): read them only
# after a saving apply, never after a plain plan (regress-F01 F04), and
# never assert either direction.
output "resource_pending_reboot" {
  value = windows_domain_membership.this.pending_reboot
}

output "resource_secure_channel_ok" {
  value = windows_domain_membership.this.secure_channel_ok
}
