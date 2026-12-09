# Regression F24 step2: ATTACH via a grouped UPPERCASE space-separated
# spelling (F09-family spelling path). Expected: 1 changed in place, then an
# empty plan on re-run.
variable "site_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix of Windows objects created by this scenario."
}

data "windows_certificate" "cert" {
  subject     = "CN=${var.site_prefix}-regress-f24-https.example.com"
  most_recent = true
}

resource "windows_iis_site" "host" {
  name          = "${var.site_prefix}-regress-f24"
  physical_path = "C:\\inetpub\\wwwroot"
}

resource "windows_iis_binding" "main" {
  site_name              = windows_iis_site.host.name
  protocol               = "https"
  port                   = 18998
  host_header            = "${var.site_prefix}-regress-f24.example.com"
  require_sni            = true
  certificate_thumbprint = join(" ", [for i in range(0, 40, 4) : substr(data.windows_certificate.cert.thumbprint, i, 4)])
}
