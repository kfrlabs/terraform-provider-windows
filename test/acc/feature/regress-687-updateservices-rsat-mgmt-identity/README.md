# regress-687-updateservices-rsat-mgmt-identity — C1 proof (identity branch)

Lab proof for criterion C1 of issue #687 (`windows_feature`): management
tools verified by the Windows-resolved identity set, persisted in state
and drift-detected, on an in-tree **non-pattern** layout.

## Why UpdateServices-RSAT

Read-only probes on LAB 203 (run 2612281923, post-reboot baseline: 0
pending, CBS/WU/PFR clear):

- `UpdateServices-RSAT` = `Available`, subs `[UpdateServices-API,
  UpdateServices-UI]`, both `Available` leaves.
- `Install-WindowsFeature -Name UpdateServices-RSAT
  -IncludeManagementTools -WhatIf` resolves (`FeatureResult[].Name` —
  lab-verified property; the provider probe originally read `.Feature`,
  empty under `-WhatIf`, corrected in this follow-up) exactly
  `[UpdateServices-RSAT, UpdateServices-API, UpdateServices-UI]`.
  Intersected with the reachable tree: `{UpdateServices-API,
  UpdateServices-UI}` — non-empty, in-tree (depth 1), and neither name
  matches `*Mgmt*`/`*Management*`, so the pattern fallback could never
  cover them. No out-of-tree RSAT name is resolved.

The DNS layout of run 2612281131 proved only the fallback/warning prong
(RSAT-separate tool outside the tree); this scenario asserts the core
identity branch. `MultiPoint-Connector` and BITS (mgmt-only) are the
documented fallbacks if this install is guarded.

## Steps

Run `runner.ps1` verbatim on LAB 201 with **pwsh 7.6** (not Windows
PowerShell 5.1 — finding F05 of run 2612281131). Exit codes: `0` full
C1 pass, `2` precondition fail, `3` fail, `4` guarded pending stop.

| Step | Action | Expected |
|---|---|---|
| 0 | Read-only precondition + full 262-feature baseline snapshot on 203 | tree `Available`; else exit 2 |
| 1 | `terraform apply` (`include_management_tools=true`, `include_sub_features=false`, `restart=false`) | exit 0; parent/sub pending under `SuccessRestartRequired` → exit 4 (F01 class) |
| 2 | State assertions (`terraform show -json`) | `management_tools` exactly `{UpdateServices-API, UpdateServices-UI}`; `observed_subfeatures` both `=Installed`; data source mirrors |
| 3 | `terraform plan -detailed-exitcode` | 0; plan-time outside-tree warning recorded |
| 4 | OOB `Uninstall-WindowsFeature UpdateServices-UI` on 203 | `UpdateServices-UI=Available`, parent/API untouched |
| 5 | `terraform plan -detailed-exitcode` | **2 — the C1 assertion** |
| 6 | `terraform apply` (repair) | exit 0; `UpdateServices-UI=Installed` observed (post-repair `management_tools` recorded verbatim) |
| 7 | `terraform plan -detailed-exitcode` | 0 |
| 8 | `terraform destroy` + PS backstop + full-state diff vs step 0 | parent/API/UI `Available`; diff empty |

No step reboots 203 (`restart=false` throughout). Cleanup contract and
gate semantics mirror `regress-687-snmp-subfeature-drift`.
