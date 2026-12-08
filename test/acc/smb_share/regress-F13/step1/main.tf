# regress-F13 step1: base saine, pre-existante pour le leg suivant (aucun
# orphelin par construction : l'echec step2 est un update, l'etat retombe
# au prior).
resource "windows_directory" "fixture" {
  path = "C:\\${var.name_prefix}-negapply"
}

resource "windows_smb_share" "test" {
  name                  = "${var.name_prefix}-negapply"
  path                  = windows_directory.fixture.path
  description           = "base regress-F13"
  concurrent_user_limit = 2
  full_access           = ["BUILTIN\\Administrators"]
  read_access           = ["Everyone"]
}
