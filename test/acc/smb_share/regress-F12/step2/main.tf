# regress-F12 step2: unmanaged window (all four sets omitted, host list
# untouched — analogue of scenario 34 step4).
resource "windows_directory" "fixture" {
  path = "C:\\${var.name_prefix}-deny"
}

resource "windows_smb_share" "test" {
  name        = "${var.name_prefix}-deny"
  path        = windows_directory.fixture.path
  description = "deny revoke"
}
