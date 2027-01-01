# Regression F632-2, step1: create https binding, require_sni=true,
# certA (host sslFlags must be exactly 1). See ../README.md for the full
# step sequence including the out-of-band sslFlags=2 precondition and the
# F632-6 re-adjudication of the step2 expectations (host 2 -> 3).

variable "run_id" {
  type        = string
  default     = "regress"
  description = "Run-unique suffix for object names (tfacc-<run_id>-*)."
}

data "windows_certificate" "cert_a" {
  subject     = "CN=tfacc-${var.run_id}-c3a.example.com"
  most_recent = true
}

resource "windows_iis_site" "host" {
  name          = "tfacc-${var.run_id}-c3"
  physical_path = "C:\\inetpub\\wwwroot"
}

resource "windows_iis_binding" "main" {
  site_name              = windows_iis_site.host.name
  protocol               = "https"
  port                   = 18646
  host_header            = "tfacc-${var.run_id}-c3.example.com"
  require_sni            = true
  certificate_thumbprint = data.windows_certificate.cert_a.thumbprint
}
