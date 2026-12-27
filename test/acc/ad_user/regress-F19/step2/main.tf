# Positive control leg: the same user with AD-canonical ESCAPED DNs
# (\#B in the OU path, \#Hash in the manager DN). This form already
# converges on the pre-fix provider (apply exit 0, detailed plan exit 0,
# destroy exit 0) and must remain convergent and idempotent after a
# DN-normalisation fix (normalising an already-canonical DN is a no-op).
resource "windows_ad_user" "dn1" {
  name                     = "${var.prefix}dn1 #Hash"
  sam_account_name         = "${var.prefix}dn1"
  path                     = "OU=${var.prefix}OU (A \\#B),DC=lab,DC=priv"
  manager                  = "CN=${var.prefix}mgr \\#Hash,CN=Users,DC=lab,DC=priv"
  enabled                  = false
  password_not_required    = true
}
