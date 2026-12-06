# Regression F13: a truncated-DER PEM must fail Create with
# [corrupt_certificate], not [store_not_found].
variable "cert_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix for Windows objects created by this scenario."
}

resource "windows_certificate" "test" {
  certificate_pem = file("${path.module}/cert.pem")
  friendly_name   = "${var.cert_prefix}-regress-f13-never-created"
}
