# Regression F17 step2: DETACH via explicit null on the PLAIN host.
# Same binding, certificate detached via `certificate_thumbprint = null`,
# require_sni kept true (cert-less SNI is legal, so the update stays on the
# native in-place remove+re-add path exercising detach-clear). Before the
# fix: silent hang to the update deadline (~190 s, zero provider output).
# After the fix: exit 0 fast, or a LOUD detach-clear-* signed error — never
# a silent hang. EQUALS-form timeouts only (F30 statute).
variable "site_prefix" {
  type        = string
  default     = "tfacc"
  description = "Prefix of Windows objects created by this scenario."
}

data "windows_certificate" "cert" {
  subject     = "CN=${var.site_prefix}-regress-f17-https.example.com"
  most_recent = true
}

resource "windows_iis_site" "host" {
  name          = "${var.site_prefix}-regress-f17"
  physical_path = "C:\\inetpub\\wwwroot"
}

resource "windows_iis_binding" "main" {
  site_name              = windows_iis_site.host.name
  protocol               = "https"
  port                   = 18348
  host_header            = "${var.site_prefix}-regress-f17.example.com"
  require_sni            = true
  certificate_thumbprint = null

  timeouts = {
    create = "3m"
    update = "3m"
  }
}
