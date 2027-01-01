# Regression F632-2/F632-3, step2: nil-RequireSNI in-place update.
# require_sni references a same-step-created site, so it is UNKNOWN at plan
# ("known after apply") and modelToIISBindingUpdateInput sends nil to the
# winclient; the script sentinel must keep the observed sslFlags=2
# bit-for-bit while the certificate rotates A -> B. See ../README.md.

variable "run_id" {
  type        = string
  default     = "regress"
  description = "Run-unique suffix for object names (tfacc-<run_id>-*)."
}

data "windows_certificate" "cert_b" {
  subject     = "CN=tfacc-${var.run_id}-c3b.example.com"
  most_recent = true
}

resource "windows_iis_site" "host" {
  name          = "tfacc-${var.run_id}-c3"
  physical_path = "C:\\inetpub\\wwwroot"
}

resource "windows_iis_site" "src" {
  name          = "tfacc-${var.run_id}-c3src"
  physical_path = "C:\\inetpub\\wwwroot"
}

resource "windows_iis_binding" "main" {
  site_name              = windows_iis_site.host.name
  protocol               = "https"
  port                   = 18646
  host_header            = "tfacc-${var.run_id}-c3.example.com"
  require_sni            = windows_iis_site.src.state == "Stopped"
  certificate_thumbprint = data.windows_certificate.cert_b.thumbprint
}
