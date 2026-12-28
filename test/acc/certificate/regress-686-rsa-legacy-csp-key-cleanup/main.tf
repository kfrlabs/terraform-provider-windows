# Regression #686 (round 2, F01/F05): a legacy-CSP RSA key imported from a
# PFX must be DELETED by the provider on destroy (delete_private_key=true,
# the default), not merely reported. At a5392b3 the provider's own-object
# CSP route (PersistKeyInCsp=$false + Clear() + Dispose() on
# $cert.PrivateKey, in the persistent SSH PowerShell session) completed
# without deleting the LM-RSA container file, the RSA proof gate threw
# [key_delete_failed] step=confirm-failed, and the cert stayed stuck in
# the store (run 2612272307 rerun scenarios 01/02/07/09-destroy).
#
# Post-fix expected behavior: apply exit 0 (leaf stored keyed, exactly one
# new LM-RSA container file), plan -detailed-exitcode 0, destroy exit 0,
# cert absent from LocalMachine/My AND the LM-RSA container file absent
# (no new container files remain vs the pre-apply snapshot). A destroy
# exit 1 with the cert/container still present, or exit 0 with the
# container file still present, is the bug.
#
# cert.pfx is generated lab-side on LAB 203 at run time (openssl, exact
# commands in README) and transferred to the lab-side copy of this
# scenario; it is NEVER committed to this repository. Its password is
# the documented throwaway value tfacc686regress (README), passed only
# via TF_VAR_pfx_password_wo, never a real secret. Fix at 8510267:
# fresh-CSP-by-modulus deletion (direct RSACryptoServiceProvider type
# test) gated by Confirm/managed proof discrimination. The multi-cert
# create-cleanup leg (extra keyed cert in the same bundle) needs a
# .NET-collection-export bundle generated on the lab host - see README
# "Leg 2" (lab copy only; this file keeps the Leg-1 cert.pfx path).
variable "cert_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix for Windows objects created by this scenario."
}

variable "pfx_password_wo" {
  type        = string
  sensitive   = true
  description = "Password of the throwaway cert.pfx fixture (set via TF_VAR_pfx_password_wo)."
}

resource "windows_certificate" "test" {
  store_location   = "LocalMachine"
  store_name       = "My"
  pfx_base64_wo    = filebase64("${path.module}/cert.pfx")
  pfx_password_wo  = var.pfx_password_wo
  pfx_wo_version   = 1
  exportable       = false
  friendly_name      = "${var.cert_prefix}-regress-686"
  delete_private_key = true
}
