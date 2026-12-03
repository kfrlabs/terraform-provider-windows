# regress-F01: symmetric outer quotes on binary_path are rejected fail-closed
# at plan/validate (EC-14). Apply must exit 1 with the EC-14 diagnostic and
# create nothing (no inconsistent-result-after-apply, no quoted orphan).
variable "name_prefix" {
  type    = string
  default = "tfacc-f01"
}

resource "windows_service" "ec14" {
  name         = "${var.name_prefix}-ec14"
  display_name = "RF01 Quoted Path"
  binary_path  = "\"C:\\Windows\\System32\\cmd.exe\""
  start_type   = "Manual"
}
