# Step 3: Universal -> DomainLocal (allowed; direct
# Global -> DomainLocal would be refused by AD).
resource "windows_ad_group" "test" {
  name             = "${var.prefix}scp1"
  scope            = "DomainLocal"
  category         = "Security"
  sam_account_name = "${var.prefix}scp"
}
