# Step 2: account_expiration_date omitted -> must clear to "never expires".
resource "windows_ad_user" "r3" {
  name                = "${var.prefix}r3"
  sam_account_name    = "${var.prefix}r3"
  description         = "F03 expiration clear regression"
  enabled             = false
  password_wo         = var.user_password
  password_wo_version = 1
}
