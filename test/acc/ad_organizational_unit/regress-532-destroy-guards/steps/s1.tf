resource "windows_ad_organizational_unit" "g" {
  name = "tfacc-2612310810-guard"
}
output "dn" { value = windows_ad_organizational_unit.g.distinguished_name }
