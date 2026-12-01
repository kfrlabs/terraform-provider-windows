# Regression F11: two validator-legal hostile headers. Apply + empty plan
# prove psQuote neutralisation (verbatim round-trip, no execution). Destroy
# is the failing step: sub -> "Value does not fall within the expected
# range", brace -> "Input string was not in a correct format" (raw .NET
# errors from Remove-WebBinding -HostHeader).
# NOTE: HCL '$${HOME}' renders the literal '${HOME}'.
variable "site_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix of Windows objects created by this scenario."
}

resource "windows_iis_site" "host" {
  name          = "${var.site_prefix}-regress-f11"
  physical_path = "C:\\inetpub\\wwwroot"
}

resource "windows_iis_binding" "sub" {
  site_name   = windows_iis_site.host.name
  protocol    = "http"
  port        = 18345
  host_header = "${var.site_prefix}-regress-f11-s$(whoami).example.com"
}

resource "windows_iis_binding" "brace" {
  site_name   = windows_iis_site.host.name
  protocol    = "http"
  port        = 18346
  host_header = "${var.site_prefix}-regress-f11-s$${HOME}.example.com"
}
