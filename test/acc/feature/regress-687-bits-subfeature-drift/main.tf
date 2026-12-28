# regress-687-bits-subfeature-drift (C2, tier B, issue #687): lab proof
# that out-of-band sub-feature removal produces a non-empty plan.
#
# Candidate justification (read-only probes on LAB 203, post-reboot
# baseline of run 2612281923: 0 pending nodes, CBS/WU/PFR clear):
#   - BITS = Available, SubFeatures = [BITS-IIS-Ext, BITS-Compact-Server],
#     both Available leaves. BITS is the F02 designer fallback from run
#     2612281131 after the Web-Server scenario was guarded (33 new pending
#     nodes on a CBS-dirty host) and SNMP-Service was rejected by the
#     pre-existing #556/#556-class parent post-condition (finding F01).
#     Neither Web-Server nor SNMP-Service is reused here.
#   - Known install dependencies of BITS-IIS-Ext (from the -WhatIf
#     resolved set): Web-ISAPI-Ext, Web-App-Dev, Web-Metabase,
#     Web-Mgmt-Compat — all Available at baseline. The runner snapshots
#     every feature state at step 0 and backstop-restores the flipped
#     dependencies after destroy; the scenario passes only when the
#     final full-state diff vs baseline is empty.
#
# Proof cycle (runner.ps1): fresh install include_sub_features=true,
# include_management_tools=false -> observed_subfeatures exactly
# [BITS-Compact-Server=Installed, BITS-IIS-Ext=Installed],
# management_tools=[] -> plan detailed-exitcode 0 -> OOB
# Uninstall-WindowsFeature BITS-Compact-Server on 203 ->
# plan detailed-exitcode 2 (C2 assertion) -> repair apply ->
# BITS-Compact-Server=Installed again -> plan 0 -> destroy + PS backstop
# restores BITS, both sub-features and the Web dependencies to their
# Available baseline (full feature-state diff empty).
#
# Safety gates (runner.ps1 enforces; never reboot 203, restart=false):
#   - Precondition exit 2 before any install when BITS, its sub-features
#     or its known Web dependencies are not at the Available baseline.
#   - Parent/sub InstallPending + SuccessRestartRequired after an apply
#     stops BEFORE the next step (exit 4 guarded) with PS-backstop
#     cleanup; pending survivors are recorded verbatim as leftovers.
resource "windows_feature" "bits" {
  name                     = "BITS"
  include_sub_features     = true
  include_management_tools = false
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
data "windows_feature" "bits_ds" {
  name = "BITS"

  timeouts = {
    read = "5m"
  }

  depends_on = [windows_feature.bits]
}
