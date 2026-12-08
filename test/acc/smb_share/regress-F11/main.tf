# regress-F11: a host-side failure (missing Windows feature) must not be
# reported as an out-of-band share removal.
# Precondition: the target host has NO BranchCache feature installed
# (PeerDistSvc absent). On a host WITH BranchCache this scenario applies
# cleanly (exit 0) and the assertion below does not apply — destroy it.
resource "windows_directory" "fixture" {
  path = "C:\\${var.name_prefix}-bc"
}

resource "windows_smb_share" "test" {
  name                    = "${var.name_prefix}-bc"
  path                    = windows_directory.fixture.path
  description             = "f11 branchcache probe"
  folder_enumeration_mode = "Unrestricted"
  caching_mode            = "BranchCache"
  concurrent_user_limit   = 0
  encrypt_data            = false
  full_access             = ["BUILTIN\\Administrators"]
}
