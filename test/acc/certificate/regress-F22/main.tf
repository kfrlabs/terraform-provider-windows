# Regression F22: a store_name with a trailing space must not fail Create with
# "inconsistent result after apply" (winclient trims, state diverges from plan).
variable "cert_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix for Windows objects created by this scenario."
}

resource "windows_certificate" "test" {
  store_name      = "${var.cert_prefix}-regress-f22 "
  certificate_pem = file("${path.module}/cert.pem")
  friendly_name   = "${var.cert_prefix}-regress-f22"
}
