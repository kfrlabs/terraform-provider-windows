# Regression F09 step3: DETACH via explicit null (in-place removal).
# Expected after fix: exit 0, state projects null, host shows sslFlags 1
# with an EMPTY certificateHash.
variable "site_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix of Windows objects created by this scenario."
}

data "windows_certificate" "cert" {
  subject     = "CN=${var.site_prefix}-regress-f09-https.example.com"
  most_recent = true
}

resource "windows_iis_site" "host" {
  name          = "${var.site_prefix}-regress-f09"
  physical_path = "C:\\inetpub\\wwwroot"
}

resource "windows_iis_binding" "main" {
  site_name              = windows_iis_site.host.name
  protocol               = "https"
  port                   = 18341
  host_header            = "${var.site_prefix}-regress-f09.example.com"
  require_sni            = true
  certificate_thumbprint = null
}
