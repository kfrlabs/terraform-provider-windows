# Positive control leg: title at exactly the AD maximum (128 chars)
# and description at exactly its AD maximum (1024 chars) must create,
# converge with an empty plan, and destroy cleanly.
resource "windows_ad_user" "r10ok" {
  name                     = "${var.prefix}r10"
  sam_account_name         = "${var.prefix}r10"
  description              = join("", [for i in range(1024) : "x"])
  title                    = join("", [for i in range(128) : "y"])
  enabled                  = false
  password_not_required    = true
}
