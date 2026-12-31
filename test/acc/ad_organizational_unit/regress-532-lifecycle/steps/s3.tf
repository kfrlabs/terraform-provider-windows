resource "windows_ad_organizational_unit" "pa" {
  name = "tfacc-2612310810-pa"
  protected_from_accidental_deletion = false
}
resource "windows_ad_organizational_unit" "pb" {
  name = "tfacc-2612310810-pb"
  protected_from_accidental_deletion = false
}
output "x" { value = windows_ad_organizational_unit.x }
resource "windows_ad_organizational_unit" "x" {
  name           = "tfacc-2612310810-x2"
  path           = windows_ad_organizational_unit.pb.distinguished_name
  description    = "c1 lifecycle updated"
  display_name   = "X Two"
  street_address = "2 avenue Foch"
  city           = "Lyon"
  state          = "ARA"
  postal_code    = "69001"
  country        = "BE"
}
