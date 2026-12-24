# regress-F06/step1: pinned nonexistent module must fail at apply with
# version_not_available (not install_failed) and write no state. The tfacc-
# prefix signal is parameterizable via variable; the synthetic module name
# carries the run id.
variable "name_prefix" {
  type    = string
  default = "tfacc-2612240843"
}

output "name_prefix" {
  value = var.name_prefix
}

resource "windows_powershell_module" "acc" {
  name    = "TfAccNoSuch2612240843"
  version = "1.0.0"
}
