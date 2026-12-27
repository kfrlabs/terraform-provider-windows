# Negative leg: nine plain-string attributes each one rune OVER the
# Active Directory rangeUpper limit pinned live on LAB-AD-01 (AD schema
# attributeSchema.rangeUpper plus raw Set-ADUser boundary probes,
# run 2612270133 triage): given_name 65>64, surname 65>64, initials 7>6,
# department 65>64, company 65>64, office 129>128, employee_id 17>16,
# division 257>256, employee_number 513>512. (title 128, description
# 1024 and user_principal_name 1024 already carry validators post-F10;
# the campaign payloads that actually tripped over limits were
# department 67/70, employee_id 60/63 and initials 7.)
resource "windows_ad_user" "r20" {
  name                     = "${var.prefix}r20"
  sam_account_name         = "${var.prefix}r20"
  given_name               = join("", [for i in range(65) : "g"])
  surname                  = join("", [for i in range(65) : "s"])
  initials                 = join("", [for i in range(7) : "i"])
  department               = join("", [for i in range(65) : "d"])
  company                  = join("", [for i in range(65) : "c"])
  office                   = join("", [for i in range(129) : "o"])
  employee_id              = join("", [for i in range(17) : "e"])
  division                 = join("", [for i in range(257) : "v"])
  employee_number          = join("", [for i in range(513) : "n"])
  enabled                  = false
  password_not_required    = true
}
