# regress-F04: datasource lookup of Environment in a bogus module must fail
# closed with a diagnostic carrying the literal kind string module_not_found
# (never a silent empty result, never a created object).
variable "key_prefix" {
  type    = string
  default = "tfacc-f04"
}

data "windows_dsc_resource" "missing" {
  module_name   = "NoSuchModuleTFACC"
  resource_name = "Environment"

  properties = {
    Ensure = "Present"
    Name   = "${var.key_prefix}-missing"
    Value  = "x"
  }
}

output "missing_id" {
  value = data.windows_dsc_resource.missing.id
}
