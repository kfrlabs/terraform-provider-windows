# Step 2: same manager in GUID (objectGUID) form — same-object switch.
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
  managed_by       = windows_ad_user.manager.id
}
