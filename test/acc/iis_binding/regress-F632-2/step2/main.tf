# Regression F632-2, step2: CCS in-place update, certificate rotates A -> B.
# require_sni is UNKNOWN at plan ("known after apply") because it references
# windows_iis_site.src, created earlier in this same apply — plan-shape
# documentation only. By Update time src.state is Stopped, so the expression
# resolves to known true and the winclient receives true, not the unmanaged
# sentinel: this step is nil-labelled at plan only and is not C3 host proof.
# Expected post-fix behaviour: apply completes with no inconsistent-result,
# host sslFlags goes 2 -> 3 (bit 1 preserved, bit 0 set per resolved true;
# TFACC_SSLFLAGS=3), and TF state holds certificate_thumbprint=<certB> with
# require_sni=true. See ../README.md (F632-6).

variable "run_id" {
  type        = string
  default     = "regress"
  description = "Run-unique suffix for object names (tfacc-<run_id>-*)."
}

data "windows_certificate" "cert_b" {
  subject     = "CN=tfacc-${var.run_id}-c3b.example.com"
  most_recent = true
}

resource "windows_iis_site" "host" {
  name          = "tfacc-${var.run_id}-c3"
  physical_path = "C:\\inetpub\\wwwroot"
}

resource "windows_iis_site" "src" {
  name          = "tfacc-${var.run_id}-c3src"
  physical_path = "C:\\inetpub\\wwwroot"
}

resource "windows_iis_binding" "main" {
  site_name              = windows_iis_site.host.name
  protocol               = "https"
  port                   = 18646
  host_header            = "tfacc-${var.run_id}-c3.example.com"
  require_sni            = windows_iis_site.src.state == "Stopped"
  certificate_thumbprint = data.windows_certificate.cert_b.thumbprint
}
