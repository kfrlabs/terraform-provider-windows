# Regression F10: 3 bindings on ONE site, destroyed concurrently under
# default parallelism. bk1 forces the F06 XML-fallback Save path, cjk is the
# binding that went silent-orphan in cycle 4, dollar is a plain cmdlet-path
# sibling contending on the same applicationHost.config.
# Timing-dependent by nature: repeat apply/destroy until a destroy either
# fails loud (F08 file-lock) or leaves a host-side binding the state dropped
# (F10). After EVERY destroy, verify on 203:
#   Get-WebBinding -Name '<prefix>-regress-f10'  # must be empty (F10 = orphan)
variable "site_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix of Windows objects created by this scenario."
}

resource "windows_iis_site" "host" {
  name          = "${var.site_prefix}-regress-f10"
  physical_path = "C:\\inetpub\\wwwroot"
}

resource "windows_iis_binding" "bk1" {
  site_name   = windows_iis_site.host.name
  protocol    = "http"
  port        = 18342
  host_header = "${var.site_prefix}-regress-f10-m1`a.example.com"
}

resource "windows_iis_binding" "cjk" {
  site_name   = windows_iis_site.host.name
  protocol    = "http"
  port        = 18343
  host_header = "${var.site_prefix}-regress-f10-m日本語.example.com"
}

resource "windows_iis_binding" "dollar" {
  site_name   = windows_iis_site.host.name
  protocol    = "http"
  port        = 18344
  host_header = "${var.site_prefix}-regress-f10-mdoll$home.example.com"
}
