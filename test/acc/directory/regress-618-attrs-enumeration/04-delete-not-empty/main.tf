# Scenario 04 (C3 second half): adopt the runner-pre-created non-empty
# directory (helpers/precreate_del_dir.ps1: a.txt, b.txt, c.txt) with
# recursive_delete=false. The first terraform destroy must FAIL fast with the
# not_empty diagnostic and leave dir+files intact; after the runner removes
# the 3 files over ssh, a second destroy must succeed.
resource "windows_directory" "del" {
  path                      = "C:\\tfacc-2612290005-del"
  attributes                = []
  recursive_delete          = false
  create_parent_directories = true
}
