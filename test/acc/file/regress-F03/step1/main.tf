# Etape unique : adoption d'un fichier OOB via content_base64 (memes octets),
# SANS attributs declares. Le premier plan reste non vide (limite framework :
# plan == config sur le choix de representation), mais il est borne a la
# bascule de representation avec content_sha256 inchange et attributes STABLE
# (UseStateForUnknown) ; le premier apply ne reecrit pas (refresh Read) et
# preserve le bit archive pose par Windows ainsi que last_write_time.
resource "windows_file" "adopted" {
  path           = "C:\\${var.name_prefix}-adopt.txt"
  content_base64 = "cmVncmVzcy1mMDMtYWRvcHQ="
}
