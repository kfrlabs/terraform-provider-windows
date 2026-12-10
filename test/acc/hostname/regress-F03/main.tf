# regress-F03: error-path probe config (valid rename, no forced failure).
# F03 (internal/winclient/hostname.go:249) only manifests when
# Rename-Computer actually fails on 203: the catch block's
# `(try { ... } catch { '' })` hashtable value raises
# `The term 'try' is not recognized...` on PS 5.1, masking the real
# rename message (provider reports Kind=unreachable).
#
# The lab proof already exists (run 2612100741, logs/03-r2-1-apply.log +
# retry, deterministic x2); do NOT force a rename failure on the lab just
# to re-trigger. The automated regression is a winclient unit test with a
# fake transport (see README). This config is only the wiring for an
# optional manual verification (valid rename, exit 0, then restore).
#
# No secret. Guarded scenario: renames 203 (pending only, no reboot);
# restore the origin pending name afterwards (see README).

variable "name_prefix" {
  type    = string
  default = "tfacc-f03"
}

resource "windows_hostname" "this" {
  name  = "${var.name_prefix}a" # 10 chars, within the 15-char NetBIOS limit
  force = true
}
