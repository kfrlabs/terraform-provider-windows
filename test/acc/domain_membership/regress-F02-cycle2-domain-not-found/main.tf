# Regression F02-cycle2 (run 2612252011): an unresolvable -Server must be
# classified Kind: domain_not_found, not Kind: unknown.
# Live DC-locator text is "The specified server name <server> cannot be
# resolved." — the classifier row only knew 1355/53 and "either does not
# exist or could not be contacted", none of which appear in that message.
# No secret literal: the join password comes from TF_VAR_domain_join_password.
# The bogus server name carries the tfacc- prefix, parameterizable via
# var.tfacc_prefix (pass the run's prefix, e.g. -var tfacc_prefix=tfacc-2612252011
# is NOT needed with the default below; override only to namespace-check).

variable "domain_join_password" {
  type        = string
  sensitive   = true
  description = "Domain join password, supplied by the lab runner via TF_VAR_domain_join_password. Never a literal."
}

variable "domain_name" {
  type        = string
  default     = "lab.priv"
  description = "DNS name of the domain to (attempt to) join via a bogus server. Must fail with domain_not_found."
}

variable "tfacc_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix for the deliberately bogus server name (inert config string, never resolved/created)."
}

resource "windows_domain_membership" "this" {
  domain = var.domain_name
  server = "${var.tfacc_prefix}-nonexistent-dc.invalid"

  join_credential = {
    username = "LAB\\administrator"
    password = var.domain_join_password
  }

  restart = false
}
