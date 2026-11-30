# Regression F20: create https+SNI+cert on a backtick host must converge.
# Before the fix, apply fails with "Value does not fall within the expected
# range" (step=create) AFTER New-WebBinding succeeded, leaving the binding
# orphaned outside the state (see README.md). NOT an F12 facet: no Remove
# runs on the Create path, and the ForceNew fix for in-place flips cannot
# cover direct creates.
variable "site_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix of Windows objects created by this scenario."
}

data "windows_certificate" "cert" {
  subject     = "CN=${var.site_prefix}-regress-f20-https.example.com"
  most_recent = true
}

resource "windows_iis_site" "host" {
  name          = "${var.site_prefix}-regress-f20"
  physical_path = "C:\\inetpub\\wwwroot"
}

resource "windows_iis_binding" "main" {
  site_name              = windows_iis_site.host.name
  protocol               = "https"
  port                   = 18554
  host_header            = "${var.site_prefix}-regress-f20-qu`ote.example.com"
  require_sni            = true
  certificate_thumbprint = data.windows_certificate.cert.thumbprint
  timeouts = {
    create = "3m"
    read   = "3m"
    update = "3m"
    delete = "3m"
  }
}
