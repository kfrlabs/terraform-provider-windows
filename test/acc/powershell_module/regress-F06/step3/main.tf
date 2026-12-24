# regress-F06/step3: baseline pin for the nonexistent-version update leg
# (step4). Create must succeed; step4's failed update must leave this
# state and host version untouched.
variable "name_prefix" {
  type    = string
  default = "tfacc-2612240843"
}

output "name_prefix" {
  value = var.name_prefix
}

resource "windows_powershell_module" "acc" {
  name    = "Pester"
  version = "5.4.0"
}
