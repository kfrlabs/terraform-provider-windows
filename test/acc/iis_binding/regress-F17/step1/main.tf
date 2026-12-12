# Regression F17 step1: ATTACH a real cert on a PLAIN host (native in-place path).
# The cert is minted out-of-band before step1 (see README.md) and resolved
# via the data source in both steps. EQUALS-form timeouts only (F30 statute).
variable "site_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix of Windows objects created by this scenario."
}

data "windows_certificate" "cert" {
  subject     = "CN=${var.site_prefix}-regress-f17-https.example.com"
  most_recent = true
}

resource "windows_iis_site" "host" {
  name          = "${var.site_prefix}-regress-f17"
  physical_path = "C:\\inetpub\\wwwroot"
}

resource "windows_iis_binding" "main" {
  site_name              = windows_iis_site.host.name
  protocol               = "https"
  port                   = 18348
  host_header            = "${var.site_prefix}-regress-f17.example.com"
  require_sni            = true
  certificate_thumbprint = data.windows_certificate.cert.thumbprint

  timeouts = {
    create = "3m"
    update = "3m"
  }
}
