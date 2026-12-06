# Regression F12: exportable=true with certificate_pem (and default store)
# must be rejected at plan time, not only at apply time.
variable "cert_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix for Windows objects created by this scenario."
}

resource "windows_certificate" "test" {
  certificate_pem = file("${path.module}/cert.pem")
  exportable      = true
  friendly_name   = "${var.cert_prefix}-regress-f12"
}
