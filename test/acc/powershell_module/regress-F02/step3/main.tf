# regress-F02/step3: re-pin in place to 5.5.0 after the unpin step.
variable "name_prefix" {
  type    = string
  default = "tfacc-2612240801"
}

output "name_prefix" {
  value = var.name_prefix
}

resource "windows_powershell_module" "acc" {
  name    = "Pester"
  version = "5.5.0"
}
