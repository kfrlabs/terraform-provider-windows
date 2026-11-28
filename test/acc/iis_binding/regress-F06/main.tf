# Regression F06: a backtick host header must be deletable.
# Before the fix, Delete fails with "Cannot find binding" and the binding
# can only be removed out-of-band via Remove-Website (see README.md).
variable "site_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix of Windows objects created by this scenario."
}

resource "windows_iis_site" "host" {
  name          = "${var.site_prefix}-regress-f06"
  physical_path = "C:\\inetpub\\wwwroot"
}

resource "windows_iis_binding" "backtick" {
  site_name   = windows_iis_site.host.name
  protocol    = "http"
  port        = 18271
  host_header = "${var.site_prefix}-regress-f06-back`tick.example.com"
}
