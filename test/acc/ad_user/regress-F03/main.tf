# Step 1: create WITH an expiration date. Step 2 omits it (clear to never).
resource "windows_ad_user" "r3" {
  name                    = "${var.prefix}r3"
  sam_account_name        = "${var.prefix}r3"
  description             = "F03 expiration clear regression"
  account_expiration_date = "2099-01-01T00:00:00Z"
  enabled                 = false
  password_wo             = var.user_password
  password_wo_version     = 1
}
