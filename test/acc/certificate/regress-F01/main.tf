# Regression F01 (#612 follow-up, lab run 2612311507, scenario
# 02-c2b-distinct-thumbprints): destroying one of two DISTINCT-thumbprint
# certificates that share ONE persisted key container in LocalMachine\My
# must keep the shared key and warn naming the survivor.
#
# Fixtures are minted host-side at run time (see README): certificate A via
# New-SelfSignedCertificate (legacy-CSP Strong container), certificate B via
# CertificateRequest.CreateSelfSigned on A's opened CngKey, stored in the
# same LocalMachine\My store. cert-a.pem / cert-b.pem are the PUBLIC
# certificates exported host-side into the lab copy of this scenario
# (generated lab-side, never committed, no key material, no state).
# Thumbprints are variables for the same reason; the fixture subject prefix
# is var.cert_prefix (host-side script uses the same value, e.g.
# tfacc-<run_id>).
#
# Expected sequence (README): import both; destroy a -> exit 0 WITH
# "Private key kept on destroy: still in use" naming
# <B>|LocalMachine|My, B still keyed and able to sign/verify; destroy b ->
# exit 0 without the warning, shared container actually gone.

variable "a_thumb" {
  type        = string
  description = "Thumbprint of fixture certificate A (lab-generated, distinct-thumbprint leg)."
}

variable "b_thumb" {
  type        = string
  description = "Thumbprint of fixture certificate B (lab-generated, same shared container as A)."
}

variable "cert_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix for fixture certificates on the target (host-side fixture script; use tfacc-<run_id> in the lab)."
}

resource "windows_certificate" "a" {
  store_location  = "LocalMachine"
  store_name      = "My"
  certificate_pem = file("${path.module}/cert-a.pem")
}

resource "windows_certificate" "b" {
  store_location  = "LocalMachine"
  store_name      = "My"
  certificate_pem = file("${path.module}/cert-b.pem")
}
