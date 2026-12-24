# regress-F06/step4: nonexistent pinned version on update (9.9.9 is absent
# from PSGallery) must fail at apply with version_not_available (not
# install_failed), leaving the step3 state/host at 5.4.0 untouched.
variable "name_prefix" {
  type    = string
  default = "tfacc-2612240843"
}

output "name_prefix" {
  value = var.name_prefix
}

resource "windows_powershell_module" "acc" {
  name    = "Pester"
  version = "9.9.9"
}
