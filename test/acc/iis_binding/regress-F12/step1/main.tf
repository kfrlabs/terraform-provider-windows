# Regression F12 step1: https binding on a BACKTICK host, SNI off, real
# cert attached. The cert is minted out-of-band before step1 (see README.md)
# and resolved via the data source in both steps.
variable "site_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix of Windows objects created by this scenario."
}

data "windows_certificate" "cert" {
  subject     = "CN=${var.site_prefix}-regress-f12-https.example.com"
  most_recent = true
}

resource "windows_iis_site" "host" {
  name          = "${var.site_prefix}-regress-f12"
  physical_path = "C:\\inetpub\\wwwroot"
}

resource "windows_iis_binding" "main" {
  site_name              = windows_iis_site.host.name
  protocol               = "https"
  port                   = 18347
  host_header            = "${var.site_prefix}-regress-f12-back`tick.example.com"
  require_sni            = false
  certificate_thumbprint = data.windows_certificate.cert.thumbprint
}
