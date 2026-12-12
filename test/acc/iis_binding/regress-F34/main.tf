# F34 burst: 5 parallel bindings on one site.
# Site name is tfacc- prefixed and parameterizable via var.site_suffix.
variable "site_suffix" {
  type    = string
  default = "f34"
}

resource "windows_iis_site" "s" {
  name          = "tfacc-${var.site_suffix}"
  physical_path = "C:/inetpub/wwwroot"
}

resource "windows_iis_binding" "b1" {
  site_name   = windows_iis_site.s.name
  protocol    = "http"
  port        = 18462
  host_header = "tfacc-${var.site_suffix}-1.example.com"
}

resource "windows_iis_binding" "b2" {
  site_name   = windows_iis_site.s.name
  protocol    = "http"
  port        = 18463
  host_header = "tfacc-${var.site_suffix}-2.example.com"
}

resource "windows_iis_binding" "b3" {
  site_name   = windows_iis_site.s.name
  protocol    = "http"
  port        = 18464
  host_header = "tfacc-${var.site_suffix}-3.example.com"
}

resource "windows_iis_binding" "b4" {
  site_name   = windows_iis_site.s.name
  protocol    = "http"
  port        = 18465
  host_header = "tfacc-${var.site_suffix}-4.example.com"
}

resource "windows_iis_binding" "b5" {
  site_name   = windows_iis_site.s.name
  protocol    = "http"
  port        = 18466
  host_header = "tfacc-${var.site_suffix}-5.example.com"
}
