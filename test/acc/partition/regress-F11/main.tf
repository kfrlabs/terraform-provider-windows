# regress-F11 : size_bytes non multiple de 1 Mio -> refus AU PLAN (post-fix F11).
# Disk 1 (data, 20 Go GPT) resolved by data source (no UniqueId in dur).
# Never references disk 0 or E:. 1048575 must fail `terraform plan` (exit 1,
# "must be a multiple of 1048576") and never reach apply; the valid multiple
# case (e.g. 33554432) is step B in the README.
data "windows_disk" "target" {
  number = 1 # secondary data disk; disk 0 (system, C:) is never referenced
}

resource "windows_partition" "t" {
  disk_unique_id = data.windows_disk.target.id
  size_bytes     = 1048575 # 1 MiB - 1 byte: refused at plan (must be a multiple of 1048576)
  drive_letter   = var.drive_letter
  gpt_type       = "basic_data"
  is_hidden      = false
}
