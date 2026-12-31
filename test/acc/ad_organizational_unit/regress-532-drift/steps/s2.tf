resource "windows_ad_organizational_unit" "home" {
  name = "tfacc-2612310850-home"
  protected_from_accidental_deletion = false
}
resource "windows_ad_organizational_unit" "d" {
  name        = "tfacc-2612310850-drift"
  path        = windows_ad_organizational_unit.home.distinguished_name
  description = "managed"
  city        = "Rennes"
  protected_from_accidental_deletion = false
}
