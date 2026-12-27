# F23 (run 2612270233): twin textual spelling surface for path/manager.
# The resource is configured with UNESCAPED DN spellings (bare "#" in the
# OU and manager RDN values) and, per F19 mechanism B, its state preserves
# that configured spelling. The data source has no configured spelling for
# path/manager (both are Computed-only there) and always surfaces the
# AD-returned canonical escaped spelling. Textual resource == DS therefore
# does NOT hold for these two attributes; the DNs themselves are equal.
#
# Assertions below are mechanism-B aware (corrected expectations):
# - resource path/manager  == configured UNESCAPED spelling (F19 echo)
# - DS path/manager        == AD-canonical ESCAPED spelling
# - resource + DS distinguished_name == AD-canonical ESCAPED spelling
# - name stays raw (unescaped, it is not a DN)
# No precondition asserts textual resource == DS equality for path/manager,
# and none asserts data...by_dn_unesc.distinguished_name at plan time: that
# attribute's planned value is the literal lookup string, so such a
# precondition fails during planning before any read (see F22).
resource "windows_ad_user" "t23" {
  name                  = "${var.prefix}t23 #Hash"
  sam_account_name      = "${var.prefix}t23"
  path                  = "OU=${var.prefix}OU (A #B),DC=lab,DC=priv"
  manager               = "CN=${var.prefix}m23 #Hash,CN=Users,DC=lab,DC=priv"
  enabled               = false
  password_not_required = true
}

data "windows_ad_user" "by_sam" {
  sam_account_name = "${var.prefix}t23"
  depends_on       = [windows_ad_user.t23]
}

data "windows_ad_user" "by_dn_esc" {
  distinguished_name = "CN=${var.prefix}t23 \\#Hash,OU=${var.prefix}OU (A \\#B),DC=lab,DC=priv"
  depends_on         = [windows_ad_user.t23]
}

data "windows_ad_user" "by_dn_unesc" {
  distinguished_name = "CN=${var.prefix}t23 #Hash,OU=${var.prefix}OU (A #B),DC=lab,DC=priv"
  depends_on         = [windows_ad_user.t23]
}

output "twin_spellings" {
  value = {
    res_path    = windows_ad_user.t23.path
    res_manager = windows_ad_user.t23.manager
    res_dn      = windows_ad_user.t23.distinguished_name
    ds_path     = data.windows_ad_user.by_sam.path
    ds_manager  = data.windows_ad_user.by_sam.manager
    ds_dn       = data.windows_ad_user.by_sam.distinguished_name
    ds_unesc_path = data.windows_ad_user.by_dn_unesc.path
    ds_esc_dn     = data.windows_ad_user.by_dn_esc.distinguished_name
  }
  precondition {
    condition     = windows_ad_user.t23.path == "OU=${var.prefix}OU (A #B),DC=lab,DC=priv" && windows_ad_user.t23.manager == "CN=${var.prefix}m23 #Hash,CN=Users,DC=lab,DC=priv"
    error_message = "resource path/manager must preserve the configured unescaped spelling (F19 mechanism B)"
  }
  precondition {
    condition     = data.windows_ad_user.by_sam.path == "OU=${var.prefix}OU (A \\#B),DC=lab,DC=priv" && data.windows_ad_user.by_sam.manager == "CN=${var.prefix}m23 \\#Hash,CN=Users,DC=lab,DC=priv" && data.windows_ad_user.by_sam.distinguished_name == "CN=${var.prefix}t23 \\#Hash,OU=${var.prefix}OU (A \\#B),DC=lab,DC=priv"
    error_message = "DS by_sam path/manager/distinguished_name must be AD-canonical escaped"
  }
  precondition {
    condition     = windows_ad_user.t23.distinguished_name == "CN=${var.prefix}t23 \\#Hash,OU=${var.prefix}OU (A \\#B),DC=lab,DC=priv" && windows_ad_user.t23.name == "${var.prefix}t23 #Hash" && data.windows_ad_user.by_dn_esc.distinguished_name == windows_ad_user.t23.distinguished_name && data.windows_ad_user.by_dn_unesc.path == "OU=${var.prefix}OU (A \\#B),DC=lab,DC=priv" && data.windows_ad_user.by_dn_unesc.id == windows_ad_user.t23.id
    error_message = "resource DN and DS (escaped-DN lookup) DN are AD-canonical escaped; name stays raw; DS by unescaped DN still surfaces canonical path and the same id"
  }
}
