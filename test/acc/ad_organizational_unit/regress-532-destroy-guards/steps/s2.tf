resource "windows_ad_organizational_unit" "g" {
  name = "tfacc-2612310810-guard"
  protected_from_accidental_deletion = false
}
output "dn" { value = windows_ad_organizational_unit.g.distinguished_name }
