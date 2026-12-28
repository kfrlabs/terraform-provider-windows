# regress-687-updateservices-rsat-mgmt-identity (C1, tier B, issue #687):
# lab proof of the Windows-resolved management-tools identity branch on an
# in-tree, non-pattern layout.
#
# Candidate justification (read-only probes on LAB 203, post-reboot baseline
# of run 2612281923: 0 pending nodes, CBS/WU/PFR clear):
#   - UpdateServices-RSAT = Available, SubFeatures =
#     [UpdateServices-API, UpdateServices-UI], both Available leaves.
#   - Install-WindowsFeature -Name UpdateServices-RSAT
#     -IncludeManagementTools -WhatIf resolves (FeatureResult[].Name,
#     lab-verified property) exactly [UpdateServices-RSAT (parent),
#     UpdateServices-API, UpdateServices-UI]: the intersected identity
#     set is therefore {UpdateServices-API, UpdateServices-UI} —
#     non-empty, reachable in the parent's SubFeatures tree (depth 1),
#     and NON-PATTERN (neither name matches *Mgmt*/*Management*), so the
#     depth-1 pattern fallback could never persist or drift-check them.
#   - No out-of-tree names in the resolved set: no RSAT-separate tool is
#     installed by this scenario, isolating the identity axis.
#
# Proof cycle (runner.ps1): fresh install include_management_tools=true,
# include_sub_features=false -> state management_tools =
# [UpdateServices-API, UpdateServices-UI] exactly and
# observed_subfeatures both Installed -> plan detailed-exitcode 0 ->
# OOB Uninstall-WindowsFeature UpdateServices-UI on 203 ->
# plan detailed-exitcode 2 (C1 drift assertion) -> repair apply ->
# UpdateServices-UI=Installed again -> plan 0 -> destroy + PS backstop
# restores parent and both sub-features to Available (full feature-state
# diff vs the step-0 baseline must be empty).
#
# Safety gates (runner.ps1 enforces; never reboot 203, restart=false):
#   - Precondition exit 2 before any install when the tree is not at the
#     Available baseline.
#   - Parent/sub InstallPending + SuccessRestartRequired after an apply
#     stops BEFORE the next step (exit 4 guarded) with PS-backstop
#     cleanup; pending survivors are recorded verbatim as leftovers.
#   - DNS/RSAT-separate fallback layout and Web-Server are deliberately
#     not reused here (#687 run 2612281131 findings F02/F03, traps in the
#     follow-up brief).
resource "windows_feature" "updrsat" {
  name                     = "UpdateServices-RSAT"
  include_sub_features     = false
  include_management_tools = true
  restart                  = false

  timeouts = {
    create = "20m"
    read   = "5m"
    update = "20m"
    delete = "15m"
  }
}

# Folded twin check: the data source shares the same winclient Read walk,
# so its observed_subfeatures must mirror the resource after apply1.
data "windows_feature" "updrsat_ds" {
  name = "UpdateServices-RSAT"

  timeouts = {
    read = "5m"
  }

  depends_on = [windows_feature.updrsat]
}
