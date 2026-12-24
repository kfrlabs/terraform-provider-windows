# regress-F01, phase A (shared by both branches): install the test
# package pinned at var.old_version.
#
# tfacc naming exception: a winget package_id is a fixed catalog
# identifier and cannot carry a tfacc- prefix. Retarget the scenario by
# overriding var.package_id / var.old_version / var.new_version with
# another catalog package that has an old->latest pair; cleanup must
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
  type    = string
  default = "8.9.8.1"
  description = "Pinned version installed in phase A (must be the catalog version installed at baseline of the run)."
}

variable "new_version" {
  type    = string
  default = "8.9.9.1"
  description = "Catalog latest used by the pinned phase B (track-main.tf.example converges to it implicitly)."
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
