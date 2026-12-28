# regress-687-bits-subfeature-drift — C2 proof (sub-feature drift)

Lab proof for criterion C2 of issue #687 (`windows_feature`): out-of-band
sub-feature removal produces a non-empty plan, a repairing apply, then
an empty plan — on a converged parent.

## Why BITS

Read-only probes on LAB 203 (run 2612281923, post-reboot baseline: 0
pending, CBS/WU/PFR clear):

- `BITS` = `Available`, subs `[BITS-IIS-Ext, BITS-Compact-Server]`,
  both `Available` leaves. BITS is the F02 designer fallback from run
  2612281131: the Web-Server scenario was guarded before OOB (33 new
  pending nodes) and SNMP-Service hit the pre-existing #556 parent
  post-condition (finding F01). Neither is reused here.
- `BITS-IIS-Ext` dependencies from the `-WhatIf` resolved set:
  `Web-ISAPI-Ext`, `Web-App-Dev`, `Web-Metabase`, `Web-Mgmt-Compat` —
  all `Available` at baseline. The runner snapshots all feature states
  at step 0, backstop-restores the flipped dependencies, and passes
  only on an empty final diff.

## Steps

Run `runner.ps1` verbatim on LAB 201 with **pwsh 7.6** (not Windows
PowerShell 5.1 — finding F05 of run 2612281131). Exit codes: `0` full
C2 pass, `2` precondition fail, `3` fail, `4` guarded pending stop.

| Step | Action | Expected |
|---|---|---|
| 0 | Read-only precondition (BITS tree + Web watchlist) + full baseline snapshot | all `Available`; else exit 2 |
| 1 | `terraform apply` (`include_sub_features=true`, `include_management_tools=false`, `restart=false`) | exit 0; parent/sub pending under `SuccessRestartRequired` → exit 4 (F01 class) |
| 2 | State assertions | `observed_subfeatures` exactly `[BITS-Compact-Server=Installed, BITS-IIS-Ext=Installed]`; `management_tools=[]`; data source mirrors |
| 3 | `terraform plan -detailed-exitcode` | 0 |
| 4 | OOB `Uninstall-WindowsFeature BITS-Compact-Server` on 203 | `BITS-Compact-Server=Available`, parent/`BITS-IIS-Ext` untouched |
| 5 | `terraform plan -detailed-exitcode` | **2 — the C2 assertion** |
| 6 | `terraform apply` (repair) | exit 0; `BITS-Compact-Server=Installed` observed |
| 7 | `terraform plan -detailed-exitcode` | 0 |
| 8 | `terraform destroy` + PS backstop (tree + Web watchlist) + full-state diff vs step 0 | everything back to baseline; diff empty |

No step reboots 203 (`restart=false` throughout). Gate and cleanup
semantics mirror `regress-687-snmp-subfeature-drift`.
