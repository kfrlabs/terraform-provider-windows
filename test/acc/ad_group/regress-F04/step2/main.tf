# Step 2: Global -> Universal (empty, unnested group: allowed).
resource "windows_ad_group" "test" {
  name             = "${var.prefix}scp1"
  scope            = "Universal"
  category         = "Security"
  sam_account_name = "${var.prefix}scp"
}
