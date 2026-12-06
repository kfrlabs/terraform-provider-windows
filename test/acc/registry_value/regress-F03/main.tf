# Regression scenario for F03: REG_EXPAND_SZ with
# expand_environment_variables=true must not crash apply with
# "Provider produced inconsistent result after apply".
#
# Root cause (run 2612061951, scenario 15-expand-name-transition step2,
# commit fa42c8c): winclient Set honours the expand flag on its post-write
# read-back (internal/winclient/registry_value.go:219,
# RegistryValueOptions::None), so the returned state carries the EXPANDED
# value (C:\WINDOWS\...) while the plan holds the raw config string
# (%SystemRoot%\...); applyRVState stores it -> state != plan -> core aborts.
# The write itself is correct (raw bytes stored, kind ExpandString).
variable "name_prefix" {
  type    = string
  default = "tfacc-f03"
}

resource "windows_registry_value" "exp" {
  hive                         = "HKCU"
  path                         = "SOFTWARE\\${var.name_prefix}-expand"
  name                         = "exp_val"
  type                         = "REG_EXPAND_SZ"
  value_string                 = "%SystemRoot%\\${var.name_prefix}"
  expand_environment_variables = true
}
