# Regression F24 step1: https + SNI, NO certificate yet (SNI flag only).
# The cert is minted out-of-band before step1 (see README.md) and resolved
# via the data source in step2.
variable "site_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix of Windows objects created by this scenario."
}

resource "windows_iis_site" "host" {
  name          = "${var.site_prefix}-regress-f24"
  physical_path = "C:\\inetpub\\wwwroot"
}

resource "windows_iis_binding" "main" {
  site_name   = windows_iis_site.host.name
  protocol    = "https"
  port        = 18998
  host_header = "${var.site_prefix}-regress-f24.example.com"
  require_sni = true
}
