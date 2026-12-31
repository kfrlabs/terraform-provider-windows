# Step 2: clear managed_by with a TRUE empty string ("" in HCL is the
# empty string; "\"\"" would be the two-character string of two quote
# characters and must NOT be used here).
resource "windows_ad_user" "manager" {
  name                  = "${var.prefix}mgr1"
  sam_account_name      = "${var.prefix}mgr"
  enabled               = false
  password_not_required = true
}

resource "windows_ad_group" "test" {
  name             = "${var.prefix}mbf1"
  scope            = "Global"
  category         = "Security"
  sam_account_name = "${var.prefix}mbf"
  managed_by       = ""
}
