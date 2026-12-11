# regress-F01 — windows_volume file_system "  nTfS  " : perpetual refresh drift
#
# Guarded: formats a 256 MiB scratch partition on disk 1 (secondary data
# disk, Xen PV backing). Disk 0, C:, D: (DVD), E: (TFDATA) are never
# referenced. Requires >= 512 MiB free on disk 1 (run the campaign's
# guarded E: shrink first if needed) and a free drive letter O.
# No secrets, no state versioned. Prefix paramétrable via name_prefix
# (default "tfacc-f01"; NTFS 32-rune bound applies — do NOT reuse an
# exFAT-length fixture here, cf. campaign scenario-error S1 where a
# 19-char run-marker label broke the exFAT 11-char bound).
data "windows_disk" "target" {
  number = 1 # secondary data disk; disk 0 (system, C:) is never referenced
}

resource "windows_partition" "p1" {
  disk_unique_id = data.windows_disk.target.id
  size_bytes     = 268435456 # 256 MiB, multiple of 1 MiB
  drive_letter   = "O"
  gpt_type       = "basic_data"
}

resource "windows_volume" "data" {
  partition_id      = windows_partition.p1.id
  file_system       = "  nTfS  " # mixed case + surrounding spaces (F01)
  file_system_label = "${var.name_prefix}-01"
  # allocation_unit_size omitted on purpose: null = host default
}

output "fs_canonical" {
  value = windows_volume.data.file_system
}

output "aus_host_default" {
  value = windows_volume.data.allocation_unit_size
}
