# Regression for F06 (windows_capability, run 2612182344 scenarios 05/14):
# applying a catalog-absent capability name must fail with Kind=not_found
# at the pre-check, before Add-WindowsCapability is attempted.
# Buggy behaviour: Kind=download_failed (phase=postcheck) with a
# misleading "Windows Update may be unreachable" hint.
variable "object_prefix" {
  description = "Prefix for the (nonexistent) capability name; must start alphanumeric to pass the name regex."
  type        = string
  default     = "tfacc"
}

resource "windows_capability" "main" {
  name = "${var.object_prefix}-NoSuchCapabilityApply~~~~0.0.1.0"
}
