# Tainted-recovery step2 (expected to SUCCEED post-fix): the same share
# with a resolvable trustee. The re-apply adopts the tainted state
# (replace: destroy the half-created share, recreate converged) instead
# of failing with `already exists`.
resource "windows_directory" "fixture" {
  path = "C:\\${var.name_prefix}-taint"
}

resource "windows_smb_share" "test" {
  name        = "${var.name_prefix}-taint"
  path        = windows_directory.fixture.path
  description = "tainted recovery fixed"
  full_access = ["BUILTIN\\Administrators"]
  read_access = ["Everyone"]
}
