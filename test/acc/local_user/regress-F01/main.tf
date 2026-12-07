# regress-F01: multi-byte description within the 48-CHARACTER limit must validate.
# 39 characters / 49 bytes UTF-8 (was rejected: LengthBetween counts bytes).
# Post-fix: validate + plan exit 0, apply exit 0, final plan empty, destroy exit 0.
variable "name_prefix" {
  type    = string
  default = "tfacc-f01"
}

variable "password" {
  type        = string
  sensitive   = true
  description = "Password for the probe account (via TF_VAR_password, never in files)."
}

resource "windows_local_user" "uni" {
  name                = "${var.name_prefix}-i1"
  full_name           = "Tëst Üsér héllo — 日本語 プルーブ"
  description         = "déscription été çà ünïcodé ✓ 1234567890"
  password_wo         = var.password
  password_wo_version = 1
}
