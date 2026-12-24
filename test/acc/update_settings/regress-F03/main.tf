# F03 regression: two blocks of the windows_update_settings singleton
# in one config. The blocks deliberately disagree (au_options 2 vs 7,
# different WSUS URLs); Terraform applies them concurrently.
variable "prefix" {
  type        = string
  default     = "tfacc"
  description = "Packet-name prefix for lab bookkeeping and the WSUS URL markers below; pass -var prefix=tfacc-<run_id> under the acc harness."
}

resource "windows_update_settings" "a" {
  use_wsus_server        = true
  wsus_server_url        = "http://${var.prefix}-conca.example:8530"
  wsus_status_server_url = "http://${var.prefix}-conca.example:8530/status"
  au_options             = 2
}

resource "windows_update_settings" "b" {
  use_wsus_server        = true
  wsus_server_url        = "http://${var.prefix}-concb.example:8530"
  wsus_status_server_url = "http://${var.prefix}-concb.example:8530/status"
  au_options             = 7
}

output "regression_prefix" {
  value = var.prefix
}
