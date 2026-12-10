# regress-F12/step1 : is_hidden=true + drive_letter -> refus AU PLAN (post-fix F12).
# Disk 1 (data, 20 Go GPT) resolved by data source (no UniqueId in dur).
# Never references disk 0 or E:. This config must fail `terraform plan`
# (exit 1, "never converges") and never reach apply.
data "windows_disk" "target" {
  number = 1 # secondary data disk; disk 0 (system, C:) is never referenced
}

resource "windows_partition" "t" {
  disk_unique_id = data.windows_disk.target.id
  size_bytes     = 33554432 # 32 MiB, inside the ~2 GiB freed by the shrink
  drive_letter   = var.drive_letter
  gpt_type       = "basic_data"
  is_hidden      = true
}
