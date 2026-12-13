# F36 step1 (seed): creates the host-side binding under the seed address.
variable "site_suffix" {
  type    = string
  default = "f36"
}

resource "windows_iis_site" "host" {
  name          = "tfacc-${var.site_suffix}"
  physical_path = "C:\\inetpub\\wwwroot"
}

resource "windows_iis_binding" "seed" {
  site_name   = windows_iis_site.host.name
  protocol    = "http"
  ip_address  = "*"
  port        = 18086
  host_header = "tfacc-${var.site_suffix}.example.com"
}
