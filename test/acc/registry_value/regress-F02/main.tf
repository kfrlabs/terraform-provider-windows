# Regression scenario for F02 (contrat B+): twin resource
# windows_registry_key carries the same hiveNormalizePlanModifier on its
# Required-only `hive` attribute, so a lowercase `hive` must be REJECTED AT
# PLAN with an explicit diagnostic (uppercase required) instead of crashing
# with "Provider produced invalid plan".
variable "name_prefix" {
  type    = string
  default = "tfacc-f02"
}

resource "windows_registry_key" "k" {
  hive = "hkcu"
  path = "SOFTWARE\\${var.name_prefix}-lowerhive"
}
