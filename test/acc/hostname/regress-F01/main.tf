# regress-F01: EC-2 case-insensitive idempotence at plan time.
# Run 2612100741 scenario 03-idempotence-reapply step 4 (plan on the
# UPPERCASE variant) returned exit 2 with
# `~ name = "tfacc-0741a" -> "TFACC-0741A"` although the schema promises
# case-insensitive comparison (EC-2). The winclient apply path already
# short-circuits with strings.EqualFold; only the plan path is affected.
#
# No secret. Guarded scenario: renames 203 (pending only, no reboot);
# restore the origin pending name afterwards (see README).

variable "name_prefix" {
  type    = string
  default = "tfacc-f01"
}

variable "use_upper" {
  type    = bool
  default = false
}

locals {
  base = "${var.name_prefix}a" # 10 chars, within the 15-char NetBIOS limit
}

resource "windows_hostname" "this" {
  name  = var.use_upper ? upper(local.base) : lower(local.base)
  force = true
}
