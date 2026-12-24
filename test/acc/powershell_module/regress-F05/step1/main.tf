# regress-F05/step1: prerelease pin without allow_prerelease must be rejected
# at apply with version_not_available (carrying the allow_prerelease hint),
# never installed. The tfacc- prefix cannot apply to the real gallery module
# name Pester; the variable is retained (and echoed) for lab isolation
# signalling only.
variable "name_prefix" {
  type    = string
  default = "tfacc-2612240843"
}

output "name_prefix" {
  value = var.name_prefix
}

resource "windows_powershell_module" "acc" {
  name             = "Pester"
  version          = "6.1.0-rc1"
  allow_prerelease = false
}
