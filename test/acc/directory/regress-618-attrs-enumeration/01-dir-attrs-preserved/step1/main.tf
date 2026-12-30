# Scenario 01 step 1 (C2): adopt the pre-created directory with attributes=[].
# The runner pre-created C:\tfacc-2612290005-dir1 on LAB 202 and set
# Archive|NotContentIndexed (helpers/precreate_dir_attrs.ps1). Applying this
# step must NOT clear those unmanaged bits (masked RMW in Set-DirAttrs).
resource "windows_directory" "dir1" {
  path                      = "C:\\tfacc-2612290005-dir1"
  attributes                = []
  recursive_delete          = false
  create_parent_directories = true
}
