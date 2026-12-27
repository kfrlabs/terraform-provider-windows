# Step 2: move in place to OU=<prefix>or2 (created by the external step in README).
resource "windows_ad_user" "r2" {
  name                = "${var.prefix}r2"
  sam_account_name    = "${var.prefix}r2"
  description         = "F02 move regression"
  path                = "OU=${var.prefix}or2,DC=lab,DC=priv"
  enabled             = false
  password_wo         = var.user_password
  password_wo_version = 1
}
