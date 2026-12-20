# F35 regression: a protocol filter that does not match the observed binding
# must fail with "not the requested", not "does not exist".
# Site name is tfacc- prefixed and parameterizable via var.site_suffix.
variable "site_suffix" {
  type    = string
  default = "f35"
}

resource "windows_iis_site" "host" {
  name          = "tfacc-${var.site_suffix}"
  physical_path = "C:/inetpub/wwwroot"
}

resource "windows_iis_binding" "https" {
  site_name   = windows_iis_site.host.name
  protocol    = "https"
  port        = 18455
  host_header = "tfacc-${var.site_suffix}.example.com"
  require_sni = true
}

data "windows_iis_binding" "lookup" {
  site_name           = windows_iis_binding.https.site_name
  binding_information = windows_iis_binding.https.binding_information
  protocol            = "http"
}
