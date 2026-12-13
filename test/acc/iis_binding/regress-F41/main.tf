# F41 regression: solo bare-IPv6 binding must persist the CANONICAL
# bracketed binding_information. Run 2612132025 scenario 04 + the F39 solo
# replay prove a bare `::1` create converges (6 s solo, empty follow-up
# plan), but state keeps the host-native UNBRACKETED spelling
# (`::1:19061:...` in the resource id, `::1:19061:...` on 203) instead of
# the documented canonical `[::1]:port:host`.
# The lifecycle postcondition below fails pre-fix (apply records the
# binding, the spelling check aborts) and passes post-fix; destroy still
# cleans either way. Site name is tfacc- prefixed and parameterizable via
# var.site_suffix. The short create timeout only bounds the client-side
# wait (stall guard for the F39 flake family), not the emitted script.
variable "site_suffix" {
  type    = string
  default = "f41"
}

resource "windows_iis_site" "host" {
  name          = "tfacc-${var.site_suffix}"
  physical_path = "C:/inetpub/wwwroot"
}

resource "windows_iis_binding" "ipv6" {
  site_name   = windows_iis_site.host.name
  protocol    = "http"
  ip_address  = "::1"
  port        = 19063
  host_header = "tfacc-${var.site_suffix}.example.com"

  timeouts = {
    create = "4m"
    read   = "2m"
    update = "4m"
    delete = "5m"
  }

  lifecycle {
    postcondition {
      condition     = self.binding_information == "[::1]:19063:tfacc-${var.site_suffix}.example.com"
      error_message = "binding_information must be the canonical bracketed form, got: ${self.binding_information}"
    }
  }
}
