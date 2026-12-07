# Tainted-recovery step1 (expected to FAIL): the trustee cannot be resolved
# on the host. New-SmbShare succeeds, then Sync-SmbShareAccess throws
# IdentityNotMapped -> principal_not_found. Post-fix, the provider persists
# the partial host state so the resource is tainted (ADR-0012) instead of
# dropping it and orphaning the share.
resource "windows_directory" "fixture" {
  path = "C:\\${var.name_prefix}-taint"
}

resource "windows_smb_share" "test" {
  name        = "${var.name_prefix}-taint"
  path        = windows_directory.fixture.path
  description = "tainted recovery broken"
  full_access = ["BUILTIN\\Administrators"]
  read_access = ["TFACC_NO_SUCH_USER_F09"]
}
