variable "prefix" {
  type        = string
  default     = "tfacc-2612270400-"
  description = "Object-name prefix (tfacc-<run_id>-). sAMAccountNames built from it must stay <= 20 chars."
}

# F27 negative leg: 257-rune email_address (248 x 'a' + '@lab.priv').
# AD mail rangeUpper=256: expected AFTER the fix is validate/plan exit 1
# (UTF8LengthAtMost(256) diagnostic). Before the fix validate exits 0,
# plan exits 2 and apply exits 1 Kind=invalid_input acceptable range.
resource "windows_ad_user" "r27" {
  name                  = "${var.prefix}r27"
  sam_account_name      = "${var.prefix}r27"
  email_address         = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@lab.priv"
  enabled               = false
  password_not_required = true
}
