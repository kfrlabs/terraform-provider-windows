# Step 1: create the group with managed_by in DN form.
# Step 2 (step2/main.tf) clears it with a TRUE empty string.
# See README.md — note the campaign originally wrote the two-character
# literal "\"\"" there by mistake; that is NOT a clear.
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
  managed_by       = windows_ad_user.manager.distinguished_name
}
