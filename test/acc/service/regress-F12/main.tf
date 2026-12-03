# regress-F12: whitespace-padded dependencies must FAIL CLOSED AT PLAN.
# F12 (run 2612030557 scenario 03 step2): dependencies = ["RpcSs",
# "  EventLog  ", "Winmgmt"] on an existing service failed apply with
# "Provider produced inconsistent result after apply — .dependencies[1]:
# was cty.StringVal("  EventLog  "), but now cty.StringVal("EventLog")",
# and every follow-up plan rediffed the same element forever.
# Attempt-2 fix (serviceDependenciesTrimModifier, trim at plan) REJECTED as
# buggy: create-with-padded-dep fails harder (apply+plan exit 1 "Provider
# produced invalid plan ... planned ListVal([EventLog]) does not match
# config ListVal(["  EventLog  "])" — core forbids plan/config divergence),
# and update-with-padded-dep applies exit 0 yet perpetually diffs
# current_status-only (run 2612030557 attempt 2, logs regress-F12-*-apply/plan
# and 03-rerun-3-apply/03-rerun-4-plan).
# Contract (EC-14 precedent, F06 binaryPathNoOuterQuotesValidator): a
# padded dependency entry is rejected at plan with an actionable
# "must not contain leading/trailing whitespace" diagnostic. Nothing is
# ever created on 203 (plan-only guard).
# Post-fix: plan exits 1 with the whitespace diagnostic; 203 shows 1060.
variable "name_prefix" {
  type    = string
  default = "tfacc-f12"
}

resource "windows_service" "deps" {
  name         = "${var.name_prefix}-deps"
  binary_path  = "C:\\Windows\\System32\\cmd.exe"
  display_name = "tfacc F12 regress"
  start_type   = "Manual"
  dependencies = ["  EventLog  "]
}
