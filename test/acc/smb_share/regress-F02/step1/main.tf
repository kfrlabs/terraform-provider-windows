# Trailing backslash: documented as normalised away, must not fail apply.
resource "windows_directory" "fixture" {
  path = "C:\\${var.name_prefix}-trail"
}

resource "windows_smb_share" "test" {
  name        = "${var.name_prefix}-trail"
  path        = "C:\\${var.name_prefix}-trail\\"
  description = "regress F02 trailing backslash"
  full_access = ["BUILTIN\\Administrators"]
}
