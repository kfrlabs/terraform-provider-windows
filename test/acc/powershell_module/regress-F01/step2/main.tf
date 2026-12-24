# regress-F01/step2: in-place update prerelease pin -> stable pin of the same
# numeric base (6.1.0-rc1 -> 6.1.0). This is the transition that fails pre-fix
# with [install_failed] phase=postcheck (see README.md).
variable "name_prefix" {
  type    = string
  default = "tfacc-2612240801"
}

output "name_prefix" {
  value = var.name_prefix
}

resource "windows_powershell_module" "acc" {
  name    = "Pester"
  version = "6.1.0"
}
