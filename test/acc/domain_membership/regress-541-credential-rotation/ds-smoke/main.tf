# Regression #541, optional data-source smoke (lab run 2612260637).
# Read-only singleton data source: no credential, no lookup keys, no writes
# on LAB 203. Run in this separate directory (its own state, terraform
# -chdir=ds-smoke) at two points of the chained scenario:
#   phase 1 - while joined, after the step-0 out-of-band reboot;
#   phase 2 - after the step-6 destroy out-of-band reboot (host back in
#             WORKGROUP).
# It is smoke only: the #541 acceptance criteria are judged on the resource
# chain in ../ (steps 0-6). Provider block: see provider.tf in this folder
# (identical block, host LAB 203 - the DC 204 is never a managed target).

data "windows_domain_membership" "current" {}

output "machine_id" {
  value = data.windows_domain_membership.current.id
}

output "part_of_domain" {
  value = data.windows_domain_membership.current.part_of_domain
}

output "domain" {
  value = data.windows_domain_membership.current.domain
}

output "workgroup" {
  value = data.windows_domain_membership.current.workgroup
}

output "netbios_domain" {
  value = data.windows_domain_membership.current.netbios_domain
}

output "computer_name" {
  value = data.windows_domain_membership.current.computer_name
}

output "dns_host_name" {
  value = data.windows_domain_membership.current.dns_host_name
}

output "fqdn" {
  value = data.windows_domain_membership.current.fqdn
}

output "domain_role" {
  value = data.windows_domain_membership.current.domain_role
}

output "pending_reboot" {
  value = data.windows_domain_membership.current.pending_reboot
}

output "secure_channel_ok" {
  value = data.windows_domain_membership.current.secure_channel_ok
}
