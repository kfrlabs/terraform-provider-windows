variable "prefix" {
  type        = string
  default     = "tfacc-2612270400-"
  description = "Object-name prefix (tfacc-<run_id>-). sAMAccountNames built from it must stay <= 20 chars."
}

# F27/F26 positive control (AD-true): short non-ASCII cafe email.
# mail is DirectoryString (2.5.5.12), NOT IA5String: AD accepts and stores
# this verbatim. The F27 fix must be length-only (256 runes) and must NOT
# add an ASCII/format validator that would reject this value.
resource "windows_ad_user" "r27" {
  name                  = "${var.prefix}r27"
  sam_account_name      = "${var.prefix}r27"
  email_address         = "${var.prefix}r27-café@lab.priv"
  enabled               = false
  password_not_required = true
}
