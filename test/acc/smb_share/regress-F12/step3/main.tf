# regress-F12 step3: managed re-grant with SID spellings, no_access omitted
# (null). The authoritative contract promises the stale Guests deny is
# revoked. Pre-fix this apply fails exit 1 "inconsistent result after
# apply ... no_access: was null, but now [BUILTIN\Guests]"; post-fix it
# converges (apply exit 0, plan empty, destroy exit 0).
resource "windows_directory" "fixture" {
  path = "C:\\${var.name_prefix}-deny"
}

resource "windows_smb_share" "test" {
  name        = "${var.name_prefix}-deny"
  path        = windows_directory.fixture.path
  description = "deny revoke"
  full_access = ["S-1-5-32-544"]
  read_access = ["S-1-1-0"]
}
