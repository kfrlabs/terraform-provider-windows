# Scenario 01 step 2 (C2): in-place update attributes=[] -> ["hidden"].
# Archive|NotContentIndexed must survive while Hidden appears.
resource "windows_directory" "dir1" {
  path                      = "C:\\tfacc-2612290005-dir1"
  attributes                = ["hidden"]
  recursive_delete          = false
  create_parent_directories = true
}
