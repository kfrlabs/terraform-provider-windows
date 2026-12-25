# Regression F03-cycle2 (run 2612252011): a well-formed but nonexistent
# ou_path must be classified Kind: ou_not_found, not Kind: unknown.
# Live DC text is the generic "The system cannot find the file specified."
# with no OU mention — a message-only pattern row cannot classify this
# safely; the fix must use the Join context (an OUPath was supplied).
# No secret literal: the join password comes from TF_VAR_domain_join_password.
# The OU name carries the tfacc- prefix, parameterizable via
# var.tfacc_prefix (override with the run's prefix when re-running;
# the OU must NOT exist on the DC).

variable "domain_join_password" {
  type        = string
  sensitive   = true
  description = "Domain join password, supplied by the lab runner via TF_VAR_domain_join_password. Never a literal."
}

variable "domain_name" {
  type        = string
  default     = "lab.priv"
  description = "DNS name of the domain to (attempt to) join into a nonexistent OU. Must fail with ou_not_found."
}

variable "tfacc_prefix" {
  type        = string
  default     = "tfacc-2612252011"
  description = "Prefix for the deliberately nonexistent OU name (inert config string; the OU is never created)."
}

resource "windows_domain_membership" "this" {
  domain  = var.domain_name
  ou_path = "OU=${var.tfacc_prefix}-nonexistent,DC=lab,DC=priv"

  join_credential = {
    username = "LAB\\administrator"
    password = var.domain_join_password
  }

  restart = false
}
