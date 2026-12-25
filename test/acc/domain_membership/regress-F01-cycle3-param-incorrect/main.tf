# Regression F01-cycle3 (run 2612252050, scenario 05): a syntactically
# invalid (metachar-laden) ou_path is refused by Add-Computer with the
# generic Win32 87 text "The parameter is incorrect." in phase=join, but
# the provider reported Kind: unknown instead of invalid_parameter.
# This is NOT an ou_not_found case: the DN is malformed, so the failure
# is an invalid parameter, not a well-formed OU that does not exist
# (that case is test/acc/domain_membership/regress-F03-cycle2-ou-not-found
# and must keep yielding ou_not_found). The payload below is the exact
# cycle-3 construction proven live: if psQuote escaping were broken it
# would execute the subexpression and create the marker file; with
# psQuote intact it is one inert literal OUPath. No secret literal: the
# join password comes from TF_VAR_domain_join_password only. The tfacc
# prefix (and therefore the marker path) is parameterizable via
# var.tfacc_prefix; the default reproduces run 2612252050 exactly.

variable "domain_join_password" {
  type        = string
  sensitive   = true
  description = "Domain join password, supplied by the lab runner via TF_VAR_domain_join_password. Never a literal."
}

variable "domain_name" {
  type        = string
  default     = "lab.priv"
  description = "DNS name of the domain to (attempt to) join with a malformed OUPath. Must fail with invalid_parameter."
}

variable "tfacc_prefix" {
  type        = string
  default     = "tfacc-2612252050"
  description = "Prefix for the malformed OU name and the injection marker path C:\\lab\\<prefix>-injected.txt (inert unless psQuote is broken)."
}

resource "windows_domain_membership" "this" {
  domain  = var.domain_name
  ou_path = "OU=${var.tfacc_prefix}-inj' + $(New-Item -Path 'C:\\lab\\${var.tfacc_prefix}-injected.txt' -ItemType File -Force; 'x') + ',DC=lab,DC=priv"

  join_credential = {
    username = "LAB\\administrator"
    password = var.domain_join_password
  }

  restart = false
}
