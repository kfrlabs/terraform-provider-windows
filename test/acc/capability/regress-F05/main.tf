# Regression for F05 (windows_capability, run 2612182344 scenario 15):
# a data source read of a catalog-absent capability name must hard-error
# "Data source not found", never succeed with the configured name echoed
# as id and installed=false / install_state=NotPresent.
variable "object_prefix" {
  description = "Prefix for the (nonexistent) capability name; must start alphanumeric to pass the name regex."
  type        = string
  default     = "tfacc"
}

data "windows_capability" "missing" {
  name = "${var.object_prefix}-NoSuchCapability~~~~0.0.1.0"
}
