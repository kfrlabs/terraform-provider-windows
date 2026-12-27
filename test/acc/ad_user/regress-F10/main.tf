# Negative leg: title of 1024 chars exceeds the Active Directory
# maximum for the title attribute (128 chars, pinned live on
# LAB-AD-01: 128 stored verbatim, 129 rejected with "A value for the
# attribute was not in the acceptable range of values"). description
# at 512 chars is AD-legal (description maximum is 1024) and isolates
# title as the failing attribute.
resource "windows_ad_user" "r10bad" {
  name                     = "${var.prefix}r10"
  sam_account_name         = "${var.prefix}r10"
  description              = join("", [for i in range(512) : "x"])
  title                    = join("", [for i in range(1024) : "y"])
  enabled                  = false
  password_not_required    = true
}
