# regress-F01/step1: prerelease pin (6.1.0-rc1, verified on PSGallery for Pester).
# The tfacc- prefix cannot apply to real gallery module names; the variable is
# retained (and echoed) for lab isolation signalling only.
variable "name_prefix" {
  type    = string
  default = "tfacc-2612240801"
}

output "name_prefix" {
  value = var.name_prefix
}

resource "windows_powershell_module" "acc" {
  name             = "Pester"
  version          = "6.1.0-rc1"
  allow_prerelease = true
}
