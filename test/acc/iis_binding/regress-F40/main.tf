# F40 regression: fixed 06-inputs-optional-transitions (scenario_error).
# The cycle-2 scenario used `timeouts {}` BLOCKS, which the provider schema
# rejects (timeouts is a `timeouts.Attributes` argument: `timeouts = {}` —
# see examples/resources/windows_iis_binding/resource.tf). This version uses
# the repo-canonical `=` form (proven live by the 06-probe run) and keeps the
# original coverage: uppercase HTTPS canonicalised, lowercase "webhosting"
# warning-only without a certificate, omitted require_sni defaulting false,
# custom timeouts on resource + twin datasource, filtered lookup agreement.
# Site name is tfacc- prefixed and parameterizable via var.site_suffix.
variable "site_suffix" {
  type    = string
  default = "f40"
}

resource "windows_iis_site" "host" {
  name          = "tfacc-${var.site_suffix}"
  physical_path = "C:/inetpub/wwwroot"
}

resource "windows_iis_binding" "web" {
  site_name              = windows_iis_site.host.name
  protocol               = "HTTPS"
  port                   = 19062
  host_header            = "tfacc-${var.site_suffix}.example.com"
  certificate_store_name = "webhosting"

  timeouts = {
    create = "5m"
    read   = "2m"
    update = "5m"
    delete = "5m"
  }
}

data "windows_iis_binding" "lookup" {
  site_name           = windows_iis_binding.web.site_name
  binding_information = windows_iis_binding.web.binding_information
  protocol            = "https"

  timeouts = {
    read = "2m"
  }
}
