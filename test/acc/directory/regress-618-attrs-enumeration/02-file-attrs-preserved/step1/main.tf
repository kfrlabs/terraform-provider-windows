# Scenario 02 step A (C4 sibling): adopt the pre-created file (content "v1\n",
# NotContentIndexed set by helpers/precreate_file_attrs.ps1) with
# attributes=["archive"]. overwrite defaults to true, so Create over the
# existing file is the adoption path. Archive must appear and
# NotContentIndexed must still be present afterwards.
resource "windows_file" "payload" {
  path          = "C:\\tfacc-2612290005-file1\\payload.txt"
  content       = "v1\n"
  encoding      = "utf8"
  overwrite     = true
  create_parents = true
  attributes    = ["archive"]
}
