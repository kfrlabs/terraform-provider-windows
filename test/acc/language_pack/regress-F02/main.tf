# Regression for F02: capability_name must use the real 3-tilde FoD
# spelling. Import-only (no apply payload, no destroy: en-US removal is
# refused by design). The assertion on capability_name is done via
# `terraform show -json` (see README).
variable "name_prefix" {
  description = "Prefix for test objects (unused: BCP-47 tags cannot carry the tfacc prefix)."
  type        = string
  default     = "tfacc"
}

resource "windows_language_pack" "regress" {
  language = "en-US"
}
