# Regression F14: an unprotected PFX imported into CurrentUser\My must NEVER
# be silently orphaned by destroy (delete_private_key defaults to true).
# Post-fix expected behavior (verified run 2612060106 attempt 2): the FIRST
# destroy FAILS LOUDLY with exit 1 [key_delete_failed] step=delete_key
# ('Keyset does not exist' via GetRSAPrivateKey), the state is CONSERVED
# (tfstate resources=1) and the cert stays present (HasPrivateKey=True).
# After manual Remove-Item of the expected residue, re-destroy exits 0.
# A first-destroy exit 0 with the object still present would be the BUG.
variable "cert_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix for Windows objects created by this scenario."
}

resource "windows_certificate" "test" {
  store_location = "CurrentUser"
  store_name     = "My"
  pfx_base64_wo  = filebase64("${path.module}/cert.pfx")
  pfx_wo_version = 1
  friendly_name  = "${var.cert_prefix}-regress-f14"
}
