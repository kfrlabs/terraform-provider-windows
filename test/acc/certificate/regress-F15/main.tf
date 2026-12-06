# Regression F15: destroy must succeed when the private key is already gone.
# A PFX imported into LocalMachine\My whose key-container file was deleted
# out-of-band (entry kept) must be removed by destroy instead of failing
# loudly at step delete_key. Pre-fix behavior: destroy exits 1
# [key_delete_failed] ('Keyset does not exist' via GetRSAPrivateKey) and the
# entry plus a stale state are left behind.
variable "cert_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix for Windows objects created by this scenario."
}

resource "windows_certificate" "test" {
  pfx_base64_wo = filebase64("${path.module}/cert.pfx")
  pfx_wo_version = 1
  friendly_name  = "${var.cert_prefix}-regress-f15"
}
