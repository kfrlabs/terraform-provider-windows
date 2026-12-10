# regress-F12/step2 : cas sain is_hidden=false + drive_letter -> apply OK (post-fix F12).
# Same shape as step1 minus the conflict: converges, empty post-apply plan.
data "windows_disk" "target" {
  number = 1 # secondary data disk; disk 0 (system, C:) is never referenced
}

resource "windows_partition" "t" {
  disk_unique_id = data.windows_disk.target.id
  size_bytes     = 33554432
  drive_letter   = var.drive_letter
  gpt_type       = "basic_data"
  is_hidden      = false
}
