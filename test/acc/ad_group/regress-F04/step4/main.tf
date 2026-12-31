# Step 4: DomainLocal -> Universal (allowed).
resource "windows_ad_group" "test" {
  name             = "${var.prefix}scp1"
  scope            = "Universal"
  category         = "Security"
  sam_account_name = "${var.prefix}scp"
}
