# Step 1: Global. Steps 2-5 convert scope in place, always via
# Universal where AD requires it (direct Global<->DomainLocal is
# refused by AD with "The request is not supported"). See README.md.
resource "windows_ad_group" "test" {
  name             = "${var.prefix}scp1"
  scope            = "Global"
  category         = "Security"
  sam_account_name = "${var.prefix}scp"
}
