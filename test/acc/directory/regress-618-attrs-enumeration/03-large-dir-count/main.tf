# Scenario 03 (C3): adopt the runner-pre-created directory holding exactly
# 100000 empty files (helpers/create_bigdir.ps1 on LAB 202). Read/refresh must
# return item_count=100000 and exists_children=true via the streaming
# EnumerateFileSystemInfos count (no full materialisation). Destroy uses
# recursive_delete=true; see the time-boxed fallback in scenarios.yaml.
resource "windows_directory" "big" {
  path                      = "C:\\tfacc-2612290005-big"
  attributes                = []
  recursive_delete          = true
  create_parent_directories = true

  timeouts = {
    create = "10m"
    read   = "10m"
    update = "10m"
    delete = "9m"
  }
}

output "big_path" {
  value = windows_directory.big.path
}

output "big_item_count" {
  value = windows_directory.big.item_count
}

output "big_exists_children" {
  value = windows_directory.big.exists_children
}
