# Regression F24 step3: DETACH via explicit empty string (the spelling the
# plan-time validator accepts as "no certificate", same as null).
# Expected after fix: exit 0 in place, state keeps "", host shows sslFlags 1
# with an EMPTY certificateHash, then an empty plan.
# Before fix: exit 1, "Provider produced inconsistent result after apply:
# .certificate_thumbprint: was cty.StringVal(""), but now null".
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
  site_name              = windows_iis_site.host.name
  protocol               = "https"
  port                   = 18998
  host_header            = "${var.site_prefix}-regress-f24.example.com"
  require_sni            = true
  certificate_thumbprint = ""
}
