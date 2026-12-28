# regress-687-snmp-subfeature-drift (C2, tier B, issue #687): replacement
# proof for out-of-band sub-feature drift on a SMALL fresh-install tree.
#
# Why this replaces regress-687-web-subfeature-drift (run 2612281131):
# the Web-Server scenario was guarded at exit 4 by design - Apply1
# (28m53s, include_sub_features=true on the 52-node Web tree) left 34
# sub-features InstallPending under SuccessRestartRequired, so the runner
# stopped before the OOB/plan2 cycle and C2 stayed unproven (see
# work/fix-687/acc/feature/2612281131/findings.yaml F02).
#
# Tree evidence (read-only Get-WindowsFeature on LAB 203, designer walk in
# run 2612281131 and re-verified read-only at triage):
#   SNMP-Service     Available, SubFeatures = [SNMP-WMI-Provider]
#   SNMP-WMI-Provider Available, SubFeatures = []
#   RSAT-SNMP        Available (outside the SNMP-Service tree; untouched
#                    here because include_management_tools=false isolates
#                    the C2 sub-feature axis from the C1 RSAT limitation)
# SNMP-Service is the only Available feature on 203 with exactly one
# sub-feature, so the C2 cycle is minimal: fresh install -> plan 0 ->
# OOB uninstall of SNMP-WMI-Provider -> plan must be 2 ->
# repair apply -> plan 0 -> destroy restores both to Available.
#
# Safety gates (runner.ps1 enforces; never reboot 203):
#   - Precondition: SNMP-Service and SNMP-WMI-Provider both Available,
#     else abort before any install (exit 2).
#   - If Apply1/Apply2 leaves the parent InstallPending, or the sub-feature
#     InstallPending under SuccessRestartRequired, stop BEFORE the next
#     step (exit 4, guarded), PS-backstop uninstall sub+parent deepest
#     first, and record the outcome honestly - pending states that do not
#     resolve to Available without a reboot are leftovers, never hidden.
#   - restart=false everywhere; no step schedules or performs a reboot.
#
# Feature names are fixed by Windows (no tfacc-<run_id> prefix is possible
# for feature objects); isolation is by scenario directory plus the
# Available-baseline restore verified on 203 itself.
resource "windows_feature" "snmp" {
  name                     = "SNMP-Service"
  include_sub_features     = true
  include_management_tools = false
  restart                  = false

  timeouts = {
    create = "15m"
    read   = "5m"
    update = "15m"
    delete = "15m"
  }
}

# Folded twin check: the data source shares the same winclient Read walk,
# so its observed_subfeatures must mirror the resource after Apply1.
data "windows_feature" "snmp_ds" {
  name = "SNMP-Service"

  timeouts = {
    read = "5m"
  }

  depends_on = [windows_feature.snmp]
}
