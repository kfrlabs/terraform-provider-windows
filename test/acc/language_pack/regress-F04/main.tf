# Regression for F04: input_method length-extreme must violate a REAL cap
#
# Campaign 2612141455 scenario 13 step4 used a 512-char tag
# ("zh-CN-Pinyin-AAA...A", 499-char trailing segment) expecting plan exit 1,
# but languagePackInputRegex caps only the first two segments at 2-8 chars and
# leaves trailing (-[A-Za-z0-9]+)* segments unbounded BY CONSTRUCTION, so the
# value legitimately planned (exit 2). The scenario expectation was wrong, not
# the provider (F04, scenario_error, no provider change).
#
# This config pins the CORRECTED invalid value: the 2nd segment
# "TOOLONGSEGMENT" (15 chars) violates the (-[A-Za-z0-9]{2,8}) cap, so plan
# must exit 1 with "input_method must be an input method tag".
variable "name_prefix" {
  description = "Prefix for test objects (unused: BCP-47 tags cannot carry the tfacc prefix)."
  type        = string
  default     = "tfacc"
}

resource "windows_language_pack" "regress" {
  language         = "en-US"
  input_method     = "zh-TOOLONGSEGMENT-Pinyin"
  add_input_method = true
}
