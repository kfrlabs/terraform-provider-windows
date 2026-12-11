# regress-F03 — windows_volume external relabel 05a -> 05b : invisible drift
#
# Guarded: formats a 256 MiB scratch partition on disk 1 (secondary data
# disk, Xen PV backing). Disk 0, C:, D: (DVD), E: (TFDATA) are never
# referenced. Requires >= 512 MiB free on disk 1 (run the campaign's
# guarded E: shrink first if needed) and a free drive letter Z.
# No secrets, no state versioned. Prefix paramétrable via name_prefix
# (default "tfacc-f03"; NTFS 32-rune bound applies — do NOT reuse an
# exFAT-length fixture here, cf. campaign scenario-error S1 where a
# 19-char run-marker label broke the exFAT 11-char bound).
data "windows_disk" "target" {
  number = 1 # secondary data disk; disk 1 holds only scratch partitions
}

resource "windows_partition" "p1" {
  disk_unique_id = data.windows_disk.target.id
  size_bytes     = 268435456 # 256 MiB, multiple of 1 MiB
  drive_letter   = "Z"
  gpt_type       = "basic_data"
}

resource "windows_volume" "data" {
  partition_id      = windows_partition.p1.id
  file_system       = "NTFS"
  file_system_label = "${var.name_prefix}-05a"
  # allocation_unit_size omitted on purpose: null = host default
}

output "label_observed" {
  value = windows_volume.data.file_system_label
}

output "aus_host_default" {
  value = windows_volume.data.allocation_unit_size
}
