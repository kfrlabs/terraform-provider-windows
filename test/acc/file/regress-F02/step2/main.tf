# Gate 2/4 (CV-1 ExactlyOneOf, zero sources) : version seule, sans contenu.
# Attendu : rejet au plan, diagnostic "exactly one". Rien n'est cree.
resource "windows_file" "wo" {
  path               = "C:\\${var.name_prefix}-wo.txt"
  content_wo_version = "v1"
}
