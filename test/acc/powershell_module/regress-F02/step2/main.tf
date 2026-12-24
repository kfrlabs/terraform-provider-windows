# regress-F02/step2: pin cleared (unpinned update reinstalls gallery latest).
# This transition fails pre-fix with "Provider produced inconsistent result
# after apply ... .installed_version: was 5.4.0, but now <latest>" (README.md).
variable "name_prefix" {
  type    = string
  default = "tfacc-2612240801"
}

output "name_prefix" {
  value = var.name_prefix
}

resource "windows_powershell_module" "acc" {
  name = "Pester"
}
