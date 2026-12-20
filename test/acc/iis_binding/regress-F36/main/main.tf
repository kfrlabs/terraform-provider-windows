# F36 main: identical host object under the import target address.
# The import step adopts the seed-created binding here; after
# `terraform state rm windows_iis_binding.seed` the seed address is gone
# from state, so plan is empty (see README steps 4-5).
variable "site_suffix" {
  type    = string
  default = "f36"
}

resource "windows_iis_site" "host" {
  name          = "tfacc-${var.site_suffix}"
  physical_path = "C:\\inetpub\\wwwroot"
}

resource "windows_iis_binding" "imported" {
  site_name   = windows_iis_site.host.name
  protocol    = "http"
  ip_address  = "*"
  port        = 18086
  host_header = "tfacc-${var.site_suffix}.example.com"
}
