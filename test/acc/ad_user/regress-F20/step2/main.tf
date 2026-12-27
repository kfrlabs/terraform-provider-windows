# Positive control leg: the same nine attributes AT exactly the AD
# rangeUpper limits pinned live on LAB-AD-01 (given_name 64, surname 64,
# initials 6, department 64, company 64, office 128, employee_id 16,
# division 256, employee_number 512). Must create, converge with an
# empty plan, and destroy cleanly — before and after the fix.
resource "windows_ad_user" "r20" {
  name                     = "${var.prefix}r20"
  sam_account_name         = "${var.prefix}r20"
  given_name               = join("", [for i in range(64) : "g"])
  surname                  = join("", [for i in range(64) : "s"])
  initials                 = join("", [for i in range(6) : "i"])
  department               = join("", [for i in range(64) : "d"])
  company                  = join("", [for i in range(64) : "c"])
  office                   = join("", [for i in range(128) : "o"])
  employee_id              = join("", [for i in range(16) : "e"])
  division                 = join("", [for i in range(256) : "v"])
  employee_number          = join("", [for i in range(512) : "n"])
  enabled                  = false
  password_not_required    = true
}
