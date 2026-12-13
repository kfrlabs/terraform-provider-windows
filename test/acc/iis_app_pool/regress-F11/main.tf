# Regression for F01/F02 (run 2612130612, scenario 08-adv-injection-names).
# F01 fixed: brace names are rejected at plan time by
# ValidateIISAppPoolName + iisAppPoolNameValidator (WebAdministration
# throws FormatException on the IIS: provider path / Remove-WebAppPool
# for '{...}', leaving an orphan + already_exists). This scenario keeps
# only the single-quote pool (F02): it must be created and destroyed
# without hanging (destroy hung >600s, guard-killed with exit 137).
# Orphans, if any, are removable via
# 'appcmd delete apppool /apppool.name:<name>'.
resource "windows_iis_app_pool" "quote" {
  name         = "${var.prefix}-inj-'q"
  queue_length = 2000
}
