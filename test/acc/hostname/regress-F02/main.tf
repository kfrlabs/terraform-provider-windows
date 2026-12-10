# regress-F02: import round-trip convergence.
# Run 2612100741 scenario 04-import-roundtrip step 7 (plan post-import)
# returned exit 2 with `~ name = "TFACC-0741A" -> "tfacc-0741a"` plus
# `~ force = false -> true`, although the imported live state matches the
# config modulo case. Same plan-time root cause as F01; the `force` hunk is
# a one-time convergence (import seeds false, config requires true).
#
# No secret. Guarded scenario: renames 203 (pending only, no reboot);
# restore the origin pending name afterwards (see README).

variable "name_prefix" {
  type    = string
  default = "tfacc-f02"
}

resource "windows_hostname" "this" {
  name  = "${var.name_prefix}a" # 10 chars, within the 15-char NetBIOS limit
  force = true
}
