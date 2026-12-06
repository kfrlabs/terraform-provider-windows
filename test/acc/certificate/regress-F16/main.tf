# Regression F16: certificate_pem with a UTF-8 BOM must be accepted.
variable "cert_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix for Windows objects created by this scenario."
}

resource "windows_certificate" "test" {
  certificate_pem = file("${path.module}/cert.pem")
  friendly_name   = "${var.cert_prefix}-regress-f16"
}
