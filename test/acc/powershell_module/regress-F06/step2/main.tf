# regress-F06/step2: unpinned nonexistent module must keep failing at apply
# with install_failed (the not_found+no-pin mapping). This leg guards the
# F06 fix against over-broadly remapping every install failure to
# version_not_available.
variable "name_prefix" {
  type    = string
  default = "tfacc-2612240843"
}

output "name_prefix" {
  value = var.name_prefix
}

resource "windows_powershell_module" "acc" {
  name = "TfAccNoSuch2612240843"
}
