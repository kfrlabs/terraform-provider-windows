# Regression #614: Sync-SmbShareAccess must handle a trustee holding
# BOTH an Allow ACE and a Deny ACE at once. The observed model used to
# collapse per-trustee state to one level (last ACE enumerated won), so
# the hidden ACE survived every apply while the plan showed converged.
#
# Leg 1 (this file): fixture share pre-created host-side with
# BUILTIN\Users holding Read Allow + Deny (see README). Import it, then
# apply: the Deny must be removed (Unblock), the correct Read Allow
# kept, final ACL = Administrators:Full + Users:Read only, empty plan.
# Legs 2-4 (no_access, removal, level change) are config edits
# documented in README.

variable "share_prefix" {
  type        = string
  default     = "tfacc614"
  description = "Prefix for the fixture share and directory created by this scenario."
}

resource "windows_smb_share" "main" {
  name        = "${var.share_prefix}-main"
  path        = "C:\\tfacc614"
  full_access = ["S-1-5-32-544"] # BUILTIN\Administrators by SID
  read_access = ["BUILTIN\\Users"]
}
