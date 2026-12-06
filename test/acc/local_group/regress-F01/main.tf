# regress-F01: clearing description must converge.
# Step 1 (apply): create WITH a description.
# Step 2 (apply): set description = "" (clear), apply again.
# Post-fix: both applies exit 0 and the final plan is empty (detailed-exit 0).
variable "name_prefix" {
  type    = string
  default = "tfacc-f01"
}

resource "windows_local_group" "dt" {
  name = "${var.name_prefix}-desc"
  # Step 1: description = "0123456789abcdef0123456789abcdef0123456789abcdef"
  # Step 2: description = ""
  description = "0123456789abcdef0123456789abcdef0123456789abcdef"
}
