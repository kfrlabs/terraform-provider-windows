# F02 regression: server addresses must be spelled in canonical form (TEST only, never MGMT).
# Post-fix, the plan-time normalize modifier is gone: canonical input applies
# cleanly and non-canonical spellings are rejected at plan with a diagnostic
# naming the canonical form (never "Provider produced invalid plan").
resource "windows_dns_client" "test" {
  interface_alias                   = "TEST"
  ipv4_server_addresses             = ["192.0.2.91", "198.51.100.92"]
  ipv6_server_addresses             = ["2001:db8::91"]
  connection_specific_suffix        = "${var.suffix_prefix}.example.com"
  register_this_connection_address  = true
  use_suffix_when_registering       = false
  reset_on_destroy                  = true
}
