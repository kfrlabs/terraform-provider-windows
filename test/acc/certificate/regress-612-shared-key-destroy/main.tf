# Regression #612: destroying one windows_certificate must not delete a
# private key still used by another certificate sharing the same
# persisted key container.
#
# Fixtures are pre-created host-side (see README): certificate S exists
# in BOTH LocalMachine\My and LocalMachine\WebHosting backed by ONE
# shared CNG container; U is unshared in My; V is unshared in My and
# imported with delete_private_key = false. cert-s.pem / cert-u.pem /
# cert-v.pem are the PUBLIC certificates exported host-side (no key
# material) and are generated in the lab copy of this scenario at run
# time — never committed. Thumbprints are variables for the same reason.
#
# Expected sequence (README): import all four entries; destroy s_my ->
# exit 0 WITH "Private key kept on destroy: still in use" warning naming
# the WebHosting survivor, survivor still keyed and able to sign;
# destroy s_web -> exit 0 without the warning, shared container gone;
# destroy unshared -> exit 0, key deleted; destroy keepkey -> exit 0,
# certificate gone, key kept (delete_private_key = false).

variable "s_thumb" {
  type        = string
  description = "Thumbprint of the shared fixture certificate (lab-generated)."
}

variable "u_thumb" {
  type        = string
  description = "Thumbprint of the unshared fixture certificate (lab-generated)."
}

variable "v_thumb" {
  type        = string
  description = "Thumbprint of the delete_private_key=false fixture (lab-generated)."
}

resource "windows_certificate" "s_my" {
  store_location  = "LocalMachine"
  store_name      = "My"
  certificate_pem = file("${path.module}/cert-s.pem")
}

resource "windows_certificate" "s_web" {
  store_location  = "LocalMachine"
  store_name      = "WebHosting"
  certificate_pem = file("${path.module}/cert-s.pem")
}

resource "windows_certificate" "unshared" {
  store_location  = "LocalMachine"
  store_name      = "My"
  certificate_pem = file("${path.module}/cert-u.pem")
}

resource "windows_certificate" "keepkey" {
  store_location     = "LocalMachine"
  store_name         = "My"
  certificate_pem    = file("${path.module}/cert-v.pem")
  delete_private_key = false
}
