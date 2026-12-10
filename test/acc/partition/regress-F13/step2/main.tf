# regress-F13/step2 : meme config SANS lettre -> plan vide persistant (post-fix F13).
# Null (omitted) leaves the observed letter unmanaged: no removal is applied.
# Removing a letter is not supported in v1; destroying the resource removes
# the partition and its letter.
data "windows_disk" "target" {
  number = 1 # secondary data disk; disk 0 (system, C:) is never referenced
}

resource "windows_partition" "t" {
  disk_unique_id = data.windows_disk.target.id
  size_bytes     = 33554432
  gpt_type       = "basic_data"
  is_hidden      = false
}
