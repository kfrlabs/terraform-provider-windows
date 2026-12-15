# Regression for F01: Optional non-Computed attributes left null in config
# must stay null in state (no "inconsistent result after apply").
# en-US is pre-installed on 203, so apply is a remote no-op (no payload
# download) and the test is deterministic.
variable "name_prefix" {
  description = "Prefix for test objects (unused: BCP-47 tags cannot carry the tfacc prefix)."
  type        = string
  default     = "tfacc"
}

resource "windows_language_pack" "regress" {
  language = "en-US"
}
