# Upper bound of concurrent_user_limit. The host maps 4294967295 to
# unlimited (0), so the provider normalises it to 0 at plan time: apply
# succeeds and the plan stays empty (no inconsistent-result, no diff).
resource "windows_directory" "fixture" {
  path = "C:\\${var.name_prefix}-lim"
}

resource "windows_smb_share" "test" {
  name                  = "${var.name_prefix}-lim"
  path                  = windows_directory.fixture.path
  concurrent_user_limit = 4294967295
  full_access           = ["BUILTIN\\Administrators"]
}
