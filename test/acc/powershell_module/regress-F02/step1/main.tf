# regress-F02/step1: pinned Pester 5.4.0.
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
  name    = "Pester"
  version = "5.4.0"
}
