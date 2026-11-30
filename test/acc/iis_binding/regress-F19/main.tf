# Regression F19 (negative): require_sni=true with host_header OMITTED must be
# rejected at plan time, exactly like an explicit empty host_header.
# Nothing is created.
variable "site_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix of Windows objects created by this scenario."
}

resource "windows_iis_site" "host" {
  name          = "${var.site_prefix}-regress-f19"
  physical_path = "C:\\inetpub\\wwwroot"
}

resource "windows_iis_binding" "main" {
  site_name   = windows_iis_site.host.name
  protocol    = "https"
  port        = 18553
  require_sni = true
}
