# Canonical SID spelling of Everyone (S-1-1-0): resolvable on the host,
# usable in access sets, no plan-time duplicate against anything else here.
resource "windows_directory" "fixture" {
  path = "C:\\${var.name_prefix}-sid"
}

resource "windows_smb_share" "test" {
  name        = "${var.name_prefix}-sid"
  path        = windows_directory.fixture.path
  full_access = ["S-1-5-32-544"]
  read_access = ["S-1-1-0"]
}
