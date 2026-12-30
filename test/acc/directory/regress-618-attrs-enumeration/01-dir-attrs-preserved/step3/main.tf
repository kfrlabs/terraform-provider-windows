# Scenario 01 step 3 (C2): in-place update attributes=["hidden"] -> [].
# Hidden must be cleared; Archive|NotContentIndexed must still survive
# ("removing hidden does not clear Archive either").
resource "windows_directory" "dir1" {
  path                      = "C:\\tfacc-2612290005-dir1"
  attributes                = []
  recursive_delete          = false
  create_parent_directories = true
}
