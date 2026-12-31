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
  name           = "tfacc-2612310810-x1"
  path           = windows_ad_organizational_unit.pa.distinguished_name
  description    = "c1 lifecycle"
  display_name   = "X One"
  street_address = "1 rue de la Paix"
  city           = "Paris"
  state          = "IDF"
  postal_code    = "75002"
  country        = "FR"
}
