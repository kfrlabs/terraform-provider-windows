# regress-F02: removing description must not break Update.
# Step 1 (apply): create WITH a description.
# Step 2 (apply): comment out description / set display_name V2, apply again.
# Post-fix: both applies exit 0 and the final plan is empty.
variable "name_prefix" {
  type    = string
  default = "tfacc-f02"
}

resource "windows_service" "trns" {
  name         = "${var.name_prefix}-desc"
  display_name = "RF02 V2"
  # Step 1: description = "initial description". Step 2: remove this line.
  # description  = "initial description"
  binary_path = "C:\\Windows\\System32\\cmd.exe"
  start_type  = "Manual"
}
