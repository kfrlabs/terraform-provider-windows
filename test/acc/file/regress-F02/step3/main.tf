# Gate 3/4 (OneOf encoding) : encoding invalide.
# Attendu : rejet au plan, diagnostic "must be one of". Rien n'est cree.
resource "windows_file" "enc" {
  path     = "C:\\${var.name_prefix}-enc.txt"
  content  = "hello"
  encoding = "rot13"
}
