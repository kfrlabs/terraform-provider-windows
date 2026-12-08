# regress-F13 step2: SID orpheline bien formee mais irresoluble.
# Le plan passe (format S-1- valide, Resolve-SmbShareSID ne throw pas),
# Resolve-SmbShareDisplayName retombe sur l'orthographe brute (fallback F04),
# et le Grant hote echoue. Attendu post-fix : apply exit 1 +
# "unknown trustee" (kind principal_not_found).
resource "windows_directory" "fixture" {
  path = "C:\\${var.name_prefix}-negapply"
}

resource "windows_smb_share" "test" {
  name                  = "${var.name_prefix}-negapply"
  path                  = windows_directory.fixture.path
  description           = "base regress-F13"
  concurrent_user_limit = 2
  full_access           = ["BUILTIN\\Administrators"]
  read_access           = ["Everyone", "S-1-5-21-1111111111-2222222222-3333333333-9999"]
}
