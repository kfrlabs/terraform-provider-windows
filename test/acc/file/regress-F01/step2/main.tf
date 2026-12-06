resource "windows_file" "attrs" {
  path       = "C:\\${var.name_prefix}-attrs.txt"
  content    = "attrs-transition-probe"
  attributes = ["hidden", "readonly"]
}
