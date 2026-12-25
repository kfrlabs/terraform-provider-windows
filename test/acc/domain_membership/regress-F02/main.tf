# Regression F02 (run 2612251827): data source dns_host_name/fqdn contract.
# The schema documents dns_host_name as "Fully qualified host name
# (Win32_ComputerSystem.DNSHostName)" and fqdn as its alias, but LAB 203's
# Win32_ComputerSystem.DNSHostName is the unqualified host name even when
# domain-joined, so the verbatim passthrough returned the short name.
# Expected after the fix: when joined, dns_host_name and fqdn equal
# "<computer_name>.<domain>"; in a workgroup they stay unqualified.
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

data "windows_domain_membership" "current" {
  depends_on = [windows_domain_membership.this]
}

output "ds_computer_name" {
  value = data.windows_domain_membership.current.computer_name
}

output "ds_domain" {
  value = data.windows_domain_membership.current.domain
}

output "ds_dns_host_name" {
  value = data.windows_domain_membership.current.dns_host_name
}

output "ds_fqdn" {
  value = data.windows_domain_membership.current.fqdn
}
