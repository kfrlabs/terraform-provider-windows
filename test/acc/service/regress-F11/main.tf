# regress-F11: multi-dependency sets must round-trip through sc.exe qc.
# Pre-fix (F11, run 2612030528 scenario 06 step2): apply exits 1 with
# "Provider produced inconsistent result after apply —
# .dependencies[1]: was cty.StringVal("EventLog"), but now
# cty.StringVal(": EventLog")".
# Post-fix: apply exit 0, follow-up plan empty, destroy exit 0.
variable "name_prefix" {
  type    = string
  default = "tfacc-f11"
}

resource "windows_service" "multi" {
  name         = "${var.name_prefix}-multi"
  binary_path  = "C:\\Windows\\System32\\cmd.exe"
  start_type   = "Manual"
  dependencies = ["RpcSs", "EventLog"]
}
