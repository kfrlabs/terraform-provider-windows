# F02 regression: a Create/Update/Delete must only write or remove the
# 48 managed registry values under the WindowsUpdate policy keys.
# Unmanaged values under the same keys must survive every operation.
variable "prefix" {
  type        = string
  default     = "tfacc"
  description = "Packet-name prefix for lab bookkeeping (log/folder naming and the seeded unmanaged value names in README.md). The managed registry values themselves carry no prefix; pass -var prefix=tfacc-<run_id> under the acc harness and use the same prefix in the README seed script."
}

resource "windows_update_settings" "this" {
  au_options = 2
}

output "regression_prefix" {
  value = var.prefix
}
