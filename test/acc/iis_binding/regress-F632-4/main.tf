# Regression F632-4: refresh of a CCS binding (sslFlags bit 1 set out-of-band)
# must not clear certificate_thumbprint and invent a diff; the data source
# must then expose the full observed ssl_flags=3. Post-fix plan after the
# out-of-band set-3 is output-only: detailed-exit=2 ("ssl_flags = 1 -> 3",
# zero resource changes, no +certificate_thumbprint), then a no-op apply
# with terraform output ssl_flags == 3. See README.md (F632-7).

variable "run_id" {
  type        = string
  default     = "regress"
  description = "Run-unique suffix for object names (tfacc-<run_id>-*)."
}

data "windows_certificate" "cert" {
  subject     = "CN=tfacc-${var.run_id}-ds.example.com"
  most_recent = true
}

resource "windows_iis_site" "host" {
  name          = "tfacc-${var.run_id}-ds"
  physical_path = "C:\\inetpub\\wwwroot"
}

resource "windows_iis_binding" "main" {
  site_name              = windows_iis_site.host.name
  protocol               = "https"
  port                   = 18649
  host_header            = "tfacc-${var.run_id}-ds.example.com"
  require_sni            = true
  certificate_thumbprint = data.windows_certificate.cert.thumbprint
}

data "windows_iis_binding" "obs" {
  site_name           = "tfacc-${var.run_id}-ds"
  binding_information = "*:18649:tfacc-${var.run_id}-ds.example.com"
  protocol            = "https"

  depends_on = [windows_iis_binding.main]
}

output "ssl_flags" {
  value = data.windows_iis_binding.obs.ssl_flags
}
