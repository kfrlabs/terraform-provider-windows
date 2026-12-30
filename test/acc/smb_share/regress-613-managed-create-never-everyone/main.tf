# Regression #613: a managed windows_smb_share create must never pass
# through New-SmbShare's default Everyone:Read grant — trustees are
# resolved before creation, the share is born with the desired ACL,
# and a failed create leaves no share behind.
#
# Fixtures: share directories C:\tfacc613\{good,empty,unmanaged,bad}
# pre-created host-side (see README). The bad-trustee leg is a two-step
# sequence documented in README (same "bad" resource name/path with an
# unresolvable trustee first, then fixed).
#
# Expected: good applies clean (SID trustee converted to its display
# name for the born ACL), final ACL exactly Administrators:Full +
# Users:Read, plan empty; empty (all sets []) applies and converges
# with host ACL = the lone Everyone:Deny zero-access floor (never
# Everyone:Read) and empty plan; unmanaged keeps Everyone:Read.

variable "share_prefix" {
  type        = string
  default     = "tfacc613"
  description = "Prefix for share names and fixture directories created by this scenario."
}

resource "windows_smb_share" "good" {
  name        = "${var.share_prefix}-good"
  path        = "C:\\tfacc613\\good"
  full_access = ["S-1-5-32-544"] # BUILTIN\Administrators by SID (display-name conversion exercised)
  read_access = ["BUILTIN\\Users"]
}

resource "windows_smb_share" "empty" {
  name          = "${var.share_prefix}-empty"
  path          = "C:\\tfacc613\\empty"
  full_access   = []
  change_access = []
  read_access   = []
  no_access     = []
}

resource "windows_smb_share" "unmanaged" {
  name        = "${var.share_prefix}-unmanaged"
  path        = "C:\\tfacc613\\unmanaged"
  description = "unmanaged fixture"
}
