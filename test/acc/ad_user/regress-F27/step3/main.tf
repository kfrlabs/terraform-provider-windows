variable "prefix" {
  type        = string
  default     = "tfacc-2612270400-"
  description = "Object-name prefix (tfacc-<run_id>-). sAMAccountNames built from it must stay <= 20 chars."
}

# F27 at-limit control: exactly 256-rune email_address
# (247 x 'a' + '@lab.priv') = mail rangeUpper. Must apply and plan empty.
resource "windows_ad_user" "r27" {
  name                  = "${var.prefix}r27"
  sam_account_name      = "${var.prefix}r27"
  email_address         = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@lab.priv"
  enabled               = false
  password_not_required = true
}
