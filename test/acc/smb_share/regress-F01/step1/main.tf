# 256-rune description (200 ASCII + 50 e-acute + 6 CJK = 318 UTF-8 bytes).
# All three scripts are BMP, so runes == UTF-16 code units: the host stores
# all 256 characters. The schema must count runes, not bytes.
locals {
  desc_ascii = join("", [for i in range(200) : "A"])
  desc_e     = join("", [for i in range(50) : "é"])
  desc_cjk   = "日本語日本語"
}

resource "windows_directory" "fixture" {
  path = "C:\\${var.name_prefix}-d256"
}

resource "windows_smb_share" "test" {
  name        = "${var.name_prefix}-d256"
  path        = windows_directory.fixture.path
  description = "${local.desc_ascii}${local.desc_e}${local.desc_cjk}"
  full_access = ["BUILTIN\\Administrators"]
}
