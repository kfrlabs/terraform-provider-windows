# regress-F02, phase A (setup): install the test package pinned at
# var.old_version. track_latest is OMITTED here and in phase B
# (pinclear-main.tf.example) — the pin-clear transition under test is
# version -> null with track_latest omitted (Update case 4,
# legacy false+null), NOT track_latest=true (that is regress-F01 life T)
# and NOT an explicit track_latest=false.
#
# tfacc naming exception: a winget package_id is a fixed catalog
# identifier and cannot carry a tfacc- prefix. Retarget the scenario by
# overriding var.package_id / var.old_version / var.new_version with
# another catalog package that has an old -> latest pair; cleanup must
# always target exactly that id with --exact.
variable "package_id" {
  type    = string
  default = "Notepad++.Notepad++"
}

# Named wp_source, not "source": Terraform reserves the variable name
# "source" (special meaning inside module blocks) and rejects it at init.
variable "wp_source" {
  type    = string
  default = "winget"
}

variable "old_version" {
  type        = string
  default     = "8.9.8.1"
  description = "Pinned version installed in phase A. Must be strictly older than the current catalog latest, otherwise the pin-clear upgrade is a no-op and this scenario cannot exercise F02."
}

variable "new_version" {
  type        = string
  default     = "8.9.9.1"
  description = "Catalog latest at design time (2026-12-24): expected pin-clear convergence target. Pin-clear itself never passes a version; repoint if the catalog latest moves."
}

resource "windows_winget_package" "test" {
  package_id = var.package_id
  source     = var.wp_source
  version    = var.old_version
}

output "installed_version" {
  value = windows_winget_package.test.installed_version
}

output "available_version" {
  value = windows_winget_package.test.available_version
}

output "is_update_available" {
  value = windows_winget_package.test.is_update_available
}

output "track_latest" {
  value = windows_winget_package.test.track_latest
}
