# regress-F01: non-ASCII ValueData must round-trip byte-exact through the
# one-shot powershell.exe 5.1 stdin transport (no OEM/cp850 mojibake).
# Covers 2-byte (è), 3-byte (日本語) and 4-byte (🎯) UTF-8 sequences.
variable "key_prefix" {
  type    = string
  default = "tfacc-f01"
}

resource "windows_dsc_resource" "t" {
  module_name   = "PSDesiredStateConfiguration"
  resource_name = "Registry"

  properties = {
    Ensure    = "Present"
    Key       = "HKEY_LOCAL_MACHINE\\SOFTWARE\\${var.key_prefix}"
    ValueName = "AccTest"
    ValueType = "String"
    ValueData = ["crème-été日本語🎯"]
  }

  destroy_properties = {
    Ensure    = "Absent"
    Key       = "HKEY_LOCAL_MACHINE\\SOFTWARE\\${var.key_prefix}"
    ValueName = "AccTest"
  }
}
