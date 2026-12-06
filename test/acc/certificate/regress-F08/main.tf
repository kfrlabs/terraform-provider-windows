# Regression F08: a PEM spelling that differs textually from the provider's
# normalised form must not fail Create with "inconsistent result after apply".
variable "cert_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix for Windows objects created by this scenario."
}

resource "windows_certificate" "test" {
  certificate_pem = file("${path.module}/cert.pem")
  friendly_name   = "${var.cert_prefix}-regress-f08"
}
