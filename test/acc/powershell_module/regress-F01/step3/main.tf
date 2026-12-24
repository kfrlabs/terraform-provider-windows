# regress-F01/step3: symmetric in-place update stable pin -> prerelease pin
# of the same numeric base (6.1.0 -> 6.1.0-rc1). Expected to converge post-fix.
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
