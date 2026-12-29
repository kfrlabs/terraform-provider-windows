# Scenario 02 step B (C4 sibling): attributes=["archive"] -> [] (empty set),
# content unchanged. Archive must be cleared; NotContentIndexed must survive.
resource "windows_file" "payload" {
  path          = "C:\\tfacc-2612290005-file1\\payload.txt"
  content       = "v1\n"
  encoding      = "utf8"
  overwrite     = true
  create_parents = true
  attributes    = []
}
