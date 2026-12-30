# Scenario 02 step C (C4 sibling, RECORD-ONLY probe for NotContentIndexed):
# content rewrite "v1\n" -> "v2-longer\n" goes through the temp-file
# [IO.File]::Replace path before Set-FileAttrs runs. The runner records the
# resulting NotContentIndexed bit verbatim (present or absent); the content
# bytes and the cleared Archive bit are strict assertions.
resource "windows_file" "payload" {
  path          = "C:\\tfacc-2612290005-file1\\payload.txt"
  content       = "v2-longer\n"
  encoding      = "utf8"
  overwrite     = true
  create_parents = true
  attributes    = []
}
