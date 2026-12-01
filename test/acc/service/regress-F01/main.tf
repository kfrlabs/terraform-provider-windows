# regress-F01: symmetric outer quotes on binary_path must be normalised
# at plan so that apply succeeds and the post-apply plan is empty.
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
