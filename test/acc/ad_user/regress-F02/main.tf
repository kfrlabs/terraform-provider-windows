# Step 1: create in CN=Users. Step 2 (step2/main.tf) moves to the tfacc OU.
resource "windows_ad_user" "r2" {
  name                = "${var.prefix}r2"
  sam_account_name    = "${var.prefix}r2"
  description         = "F02 move regression"
  path                = "CN=Users,DC=lab,DC=priv"
  enabled             = false
  password_wo         = var.user_password
  password_wo_version = 1
}
