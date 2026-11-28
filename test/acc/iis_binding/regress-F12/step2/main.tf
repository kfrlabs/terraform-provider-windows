# Regression F12 step2: in-place require_sni flip on the backtick host.
# Expected after fix: exit 0 in place. Before fix: exit 1 "Cannot find
# binding" (Update has no F06 fallback) with the old binding intact.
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
  require_sni            = true
  certificate_thumbprint = data.windows_certificate.cert.thumbprint
}
