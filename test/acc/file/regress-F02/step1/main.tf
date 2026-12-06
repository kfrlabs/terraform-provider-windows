# Gate 1/4 (CV-AlsoRequires) : content_wo SANS content_wo_version.
# Attendu : rejet au plan, diagnostic "content_wo_version ... must be
# specified when content_wo is specified". Rien n'est cree, aucun state.
resource "windows_file" "wo" {
  path       = "C:\\${var.name_prefix}-wo.txt"
  content_wo = var.wo_probe
}
