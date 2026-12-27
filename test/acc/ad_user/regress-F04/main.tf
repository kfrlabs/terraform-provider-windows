# UPN/display_name/path omitted on purpose: AD stores empty UPN/display
# (no server-side generation); the plan must still converge empty.
resource "windows_ad_user" "r4" {
  name                  = "${var.prefix}r4"
  sam_account_name      = "${var.prefix}r4"
  given_name            = "Ada"
  surname               = "Lovelace"
  description           = "F04 UPN/display omitted regression"
  enabled               = false
  password_not_required = true
}
