# Regression F01-cycle2 (run 2612252011): a wrong join password must be
# classified Kind: bad_credentials, not Kind: unknown.
# Live Add-Computer text on Windows Server 2025 is "The user name or
# password is incorrect." — the classifier row (domain_membership.go)
# only knew "unknown user name or bad password", "Logon failure" and
# the bare code 1326, none of which appear in that message.
# The password below is a CLEARLY FAKE literal; a wrong password is the
# point of this regression. No real secret is referenced.
# Runner prerequisite (out-of-band, not Terraform logic): before apply,
# point the target's MGMT DNS at the lab DC (172.18.122.204) and verify
# lab.priv resolves to it; without that prep the join fails at DC
# location (Kind: domain_not_found) before the credential check. Restore
# the baseline DNS pair (195.200.97.54, 195.200.116.151) afterwards.
# See README.md "DNS prep is REQUIRED".
# This is a singleton resource: there is no tfacc-<run_id> object name to
# parameterize (the AD computer account takes the host hostname).

variable "domain_name" {
  type        = string
  default     = "lab.priv"
  description = "DNS name of the domain to (attempt to) join. Must fail with bad_credentials."
}

resource "windows_domain_membership" "this" {
  domain = var.domain_name

  join_credential = {
    username = "LAB\\administrator"
    password = "WrongPass!234"
  }

  restart = false
}
