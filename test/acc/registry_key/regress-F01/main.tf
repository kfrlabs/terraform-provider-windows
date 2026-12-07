# Regression F01: whitespace-only registry key path must be rejected at plan.
variable "test_path" {
  type        = string
  default     = "   "
  description = "Chemin teste. Defaut '   ' (blancs uniquement) : le plan doit etre rejete. Passer une valeur valide (ex. 'SOFTWARE\\tfacc-regress-f01') pour verifier le cas passant."
}

resource "windows_registry_key" "k" {
  hive                  = "HKCU"
  path                  = var.test_path
  delete_key_on_destroy = true
  recursive             = true
}
