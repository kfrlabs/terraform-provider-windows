terraform {
  required_providers {
    windows = {
      source = "local/windows"
    }
  }
}

resource "windows_iis_site" "f19" {
  name          = "tfacc-f19"
  physical_path = "C:\\inetpub\\wwwroot"
}

resource "windows_iis_binding" "f19" {
  site_name   = windows_iis_site.f19.name
  protocol    = "HTTP"
  port        = 18099
  host_header = "f19.example.com"
}
