# Regression F23: a store_name with an embedded line feed must be rejected
# plan-time (a store with a control character in its name must never be created).
variable "cert_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix for Windows objects created by this scenario."
}

resource "windows_certificate" "test" {
  store_name      = "${var.cert_prefix}-regress-f23\nX"
  certificate_pem = file("${path.module}/cert.pem")
  friendly_name   = "${var.cert_prefix}-regress-f23"
}
