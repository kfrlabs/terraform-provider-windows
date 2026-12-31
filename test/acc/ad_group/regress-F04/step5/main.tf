# Step 5: Universal -> Global (allowed for this empty, unnested group).
resource "windows_ad_group" "test" {
  name             = "${var.prefix}scp1"
  scope            = "Global"
  category         = "Security"
  sam_account_name = "${var.prefix}scp"
}
