# regress-F03: any Update on a description-less service must succeed.
# Step 1 (apply): create with NO description (account/block below commented).
# Step 2 (apply): uncomment service_account + dependencies, apply again.
# Post-fix: both applies exit 0.
variable "name_prefix" {
  type    = string
  default = "tfacc-f03"
}

resource "windows_service" "acct" {
  name         = "${var.name_prefix}-acct"
  display_name = "RF03 Account"
  binary_path  = "C:\\Windows\\System32\\cmd.exe"
  start_type   = "AutomaticDelayedStart"
  # Step 2: uncomment the two lines below.
  # service_account = "NT AUTHORITY\\NetworkService"
  # dependencies    = ["LanmanServer"]
}
