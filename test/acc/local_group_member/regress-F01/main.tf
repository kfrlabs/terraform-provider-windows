# regress-F01: a well-formed but nonexistent SID member must be rejected (EC-3).
# Pre-fix: apply exits 0 and records a phantom membership; Windows clamps each
# 9999999999 subauthority to DWORD max 4294967295, so the provider Get
# (EqualFold against the input SID) never matches and the next refresh
# silently drops the member (destroy plans only 1 resource).
# Post-fix: apply exits 1 with EC-3/member-unresolvable and creates nothing.
variable "name_prefix" {
  type    = string
  default = "tfacc-f01"
}

resource "windows_local_group" "g" {
  name = "${var.name_prefix}-sidghost"
}

resource "windows_local_group_member" "m" {
  group  = windows_local_group.g.name
  member = "S-1-5-21-9999999999-9999999999-9999999999-9999"
}
