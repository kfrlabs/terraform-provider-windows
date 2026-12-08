# Everyone (name) and S-1-1-0 (canonical SID) denote the SAME trustee:
# putting them in two access sets must be rejected at plan time.
resource "windows_directory" "fixture" {
  path = "C:\\${var.name_prefix}-sidd"
}

resource "windows_smb_share" "test" {
  name        = "${var.name_prefix}-sidd"
  path        = windows_directory.fixture.path
  full_access = ["Everyone"]
  read_access = ["S-1-1-0"]
}
