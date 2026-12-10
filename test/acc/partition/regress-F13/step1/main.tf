# regress-F13/step1 : baseline SANS lettre (post-fix F13 : null = unmanaged).
# Disk 1 (data, 20 Go GPT) resolved by data source (no UniqueId in dur).
# Never references disk 0 or E:. Letter removal is NOT supported in v1:
# destroying the resource removes the partition and its letter.
data "windows_disk" "target" {
  number = 1 # secondary data disk; disk 0 (system, C:) is never referenced
}

resource "windows_partition" "t" {
  disk_unique_id = data.windows_disk.target.id
  size_bytes     = 33554432
  gpt_type       = "basic_data"
  is_hidden      = false
}
