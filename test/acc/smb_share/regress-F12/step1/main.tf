# regress-F12 step1: managed share carrying a Deny entry (minimal analogue
# of scenario 34 step3: read Everyone + no Guests).
resource "windows_directory" "fixture" {
  path = "C:\\${var.name_prefix}-deny"
}

resource "windows_smb_share" "test" {
  name        = "${var.name_prefix}-deny"
  path        = windows_directory.fixture.path
  description = "deny revoke"
  read_access = ["Everyone"]
  no_access   = ["BUILTIN\\Guests"]
}
