# Negative leg (pre-fix) / main leg (post-fix): DN-valued attributes in the
# AD-accepted UNESCAPED form. The OU fixture name contains " #B" and the
# manager fixture CN contains " #Hash"; both are written here with a bare
# "#" (and this user's own CN contains " #Hash"). Active Directory accepts
# these strings verbatim (raw Move-ADObject/Set-ADUser/New-ADUser probes on
# LAB-AD-01 accept the unescaped forms) but always returns the canonical
# escaped DNs (\#B, \#Hash) on read.
#
# Pre-fix provider behaviour (minimal repros in run 2612270133 triage):
# create fails with "Provider produced inconsistent result after apply"
# (.path was "...(A #B)..." but now "...(A \#B)..."; with only the manager
# unescaped, the same error on .manager), the resource is left tainted and
# every following plan/apply loops destroy+create. The escaped forms in
# step2/main.tf already converge pre-fix and must keep converging post-fix.
resource "windows_ad_user" "dn1" {
  name                     = "${var.prefix}dn1 #Hash"
  sam_account_name         = "${var.prefix}dn1"
  path                     = "OU=${var.prefix}OU (A #B),DC=lab,DC=priv"
  manager                  = "CN=${var.prefix}mgr #Hash,CN=Users,DC=lab,DC=priv"
  enabled                  = false
  password_not_required    = true
}
