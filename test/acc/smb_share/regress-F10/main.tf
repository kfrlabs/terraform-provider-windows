# regress-F10: the data source must read administrative (special) shares.
# C$ always exists on the target host; the lookup is read-only.
data "windows_smb_share" "special" {
  name = "C$"
}

output "special_flag" {
  value = data.windows_smb_share.special.special
}
