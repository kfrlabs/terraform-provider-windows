# F01 regression : dual-v4 + v6 in one apply must parse back (TEST only, never MGMT).
resource "windows_dns_client" "test" {
  interface_alias                   = "TEST"
  ipv4_server_addresses             = ["192.0.2.11", "198.51.100.11"]
  ipv6_server_addresses             = ["2001:db8::54"]
  connection_specific_suffix        = "${var.suffix_prefix}.example.com"
  register_this_connection_address  = true
  use_suffix_when_registering       = false
  reset_on_destroy                  = true
}
