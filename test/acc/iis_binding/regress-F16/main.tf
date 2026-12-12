# Regression F16: concurrent creates of DISTINCT sites must not fail.
# 3 DISTINCT sites x 1 http binding in ONE apply, default parallelism.
# Ports 19831-19833: clear of every forbidden range (18341-18348, 18401-18418,
# 19311, 19399, 19402, 18432, 18445, 18475, 18618, 19501-19512, 19621-19644,
# 19711-19713, 19741-19746, 19751-19758, 19801-19812) and of 22/80/443/3389.
# EQUALS-form timeouts only (F30 statute). Prefix via var.site_prefix.
variable "site_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix of Windows objects created by this scenario."
}

resource "windows_iis_site" "a" {
  name          = "${var.site_prefix}-regress-f16-a"
  physical_path = "C:\\inetpub\\wwwroot"

  timeouts = {
    create = "3m"
    delete = "10m"
  }
}

resource "windows_iis_site" "b" {
  name          = "${var.site_prefix}-regress-f16-b"
  physical_path = "C:\\inetpub\\wwwroot"

  timeouts = {
    create = "3m"
    delete = "10m"
  }
}

resource "windows_iis_site" "c" {
  name          = "${var.site_prefix}-regress-f16-c"
  physical_path = "C:\\inetpub\\wwwroot"

  timeouts = {
    create = "3m"
    delete = "10m"
  }
}

resource "windows_iis_binding" "a" {
  site_name   = windows_iis_site.a.name
  protocol    = "http"
  port        = 19831
  host_header = "${var.site_prefix}-regress-f16-a.example.com"

  timeouts = {
    create = "3m"
    delete = "10m"
  }
}

resource "windows_iis_binding" "b" {
  site_name   = windows_iis_site.b.name
  protocol    = "http"
  port        = 19832
  host_header = "${var.site_prefix}-regress-f16-b.example.com"

  timeouts = {
    create = "3m"
    delete = "10m"
  }
}

resource "windows_iis_binding" "c" {
  site_name   = windows_iis_site.c.name
  protocol    = "http"
  port        = 19833
  host_header = "${var.site_prefix}-regress-f16-c.example.com"

  timeouts = {
    create = "3m"
    delete = "10m"
  }
}
