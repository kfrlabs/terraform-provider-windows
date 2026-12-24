# F01 regression: the windows_update_settings data source timeouts
# argument must use the equals (SingleNestedAttribute) form.
#
# The schema is dstimeouts.Attributes (a SingleNestedAttribute), so the
# SDKv2-style block form `timeouts { read = "10m" }` that the shipped
# example used is rejected by `terraform validate` with
# "Unsupported block type ... Did you mean to define argument timeouts?".
# This file encodes the canonical form used by every resource example
# in this repo (`timeouts = { ... }`).
variable "prefix" {
  type        = string
  default     = "tfacc"
  description = "Packet-name prefix for lab bookkeeping (log/folder naming). The data source is read-only and creates no named Windows object, so the prefix is not applied to any host object; pass -var prefix=tfacc-<run_id> under the acc harness."
}

data "windows_update_settings" "current" {
  timeouts = {
    read = "10m"
  }
}

output "regression_prefix" {
  value = var.prefix
}

output "pending_update_count" {
  value = data.windows_update_settings.current.pending_update_count
}

output "pending_update_titles" {
  value = data.windows_update_settings.current.pending_update_titles
}
