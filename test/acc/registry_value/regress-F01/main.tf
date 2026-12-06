# Regression scenario for F01 (contrat B+): a non-canonical lowercase `hive`
# spelling must be REJECTED AT PLAN with an explicit diagnostic (uppercase
# required) instead of crashing with "Provider produced invalid plan"
# (normalising plan modifier rewriting a Required-only attribute, which
# Terraform core v1.16.5 forbids).
variable "name_prefix" {
  type    = string
  default = "tfacc-f01"
}

resource "windows_registry_value" "v" {
  hive         = "hkcu"
  path         = "SOFTWARE\\${var.name_prefix}-lowerhive"
  name         = "v1"
  type         = "REG_SZ"
  value_string = "hello-regress-f01"
}
