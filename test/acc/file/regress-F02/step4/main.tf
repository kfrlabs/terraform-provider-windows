# Gate 4/4 (CV-1 ExactlyOneOf, deux sources) : content + source ensemble.
# Attendu : rejet au plan, diagnostic "exactly one". Rien n'est cree.
resource "windows_file" "both" {
  path    = "C:\\${var.name_prefix}-both.txt"
  content = "hello"
  source  = "${path.module}/payload.txt"
}
