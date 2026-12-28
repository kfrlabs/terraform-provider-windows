# regress-687-snmp-subfeature-drift — C2 proof on a small fresh-install tree

Replacement C2 scenario for issue #687 (`windows_feature`), proposed at
triage of run 2612281131 (finding F02 in
`work/fix-687/acc/feature/2612281131/findings.yaml`). The original Web
scenario (`regress-687-web-subfeature-drift`) was guarded before the
out-of-band step: `include_sub_features=true` on the 52-node Web-Server
tree left 34 sub-features `InstallPending` under
`SuccessRestartRequired`, and the designer gate correctly stopped rather
than reboot or churn a CBS-dirty host. No C2 drift cycle was exercised.
This scenario proves the same criterion on the smallest available tree.

## Target and why SNMP-Service

Read-only `Get-WindowsFeature` evidence (run 2612281131 designer walk,
re-verified read-only at triage):

- `SNMP-Service` = `Available`, `SubFeatures = [SNMP-WMI-Provider]`
- `SNMP-WMI-Provider` = `Available`, `SubFeatures = []`
- `RSAT-SNMP` = `Available`, outside the SNMP-Service tree (untouched:
  `include_management_tools = false` isolates the C2 axis)
- SNMP-Service is the only `Available` feature on LAB 203 with exactly
  one sub-feature (enumeration of `Available` features with 1–3
  sub-features at triage).

Restart risk is **not** settled by tree evidence. On the CBS-dirty LAB
203 of run 2612281131 both the DNS and Web installs returned
`SuccessRestartRequired` (CBS `RebootPending` was already `True` before
every scenario). The runner is therefore gate-first: any
`InstallPending` outcome stops the scenario before the next step
(exit 4) and cleans up by PowerShell uninstall backstop. **No step
reboots 203**, and `restart = false` throughout.

Next-best target if SNMP-Service is gated by a parent-pending result:
`BITS` = `Available`, `SubFeatures = [BITS-IIS-Ext, BITS-Compact-Server]`
(same gated design, two sub-features, IIS-adjacent). Do not substitute
Web-Server again.

## Steps

Run `runner.ps1` verbatim on LAB 201 with **pwsh 7.6** (not Windows
PowerShell 5.1 — see finding F05 in the triage findings file; under 5.1
the runner's `Start-Process` exit-code capture is broken):

| Step | Action | Expected |
|---|---|---|
| 0 | Read-only precondition on 203 | `SNMP-Service=Available subs=SNMP-WMI-Provider`, `SNMP-WMI-Provider=Available`; else exit 2 before any install. CBS line recorded (pre-existing CBS pending alone is not a gate — the gate is *new* pending states). |
| 1 | `terraform apply` (fresh install, `include_sub_features=true`, `include_management_tools=false`, `restart=false`) | exit 0. Gate: parent `InstallPending` + `SuccessRestartRequired` in log → exit 4 guarded (finding F01 semantics), PS backstop cleanup, no OOB step. |
| 2 | State assertions (`terraform show -json`) | `installed=true`, `install_state=Installed`, `observed_subfeatures = ["SNMP-WMI-Provider=Installed"]` exactly, `management_tools = []` exactly; data source `observed_subfeatures` mirrors. Sub `InstallPending` → exit 4 guarded. |
| 3 | `terraform plan -detailed-exitcode` | 0 (idempotence before OOB). Non-zero here is a perpetual-drift candidate: record verbatim, skip OOB, cleanup, exit 3. |
| 4 | OOB: `Uninstall-WindowsFeature SNMP-WMI-Provider` directly on 203 (600 s ceiling — CBS uninstalls on 203 are slow) | `SNMP-WMI-Provider=Available` on 203, parent untouched. Any pending survivor → exit 4 guarded (never repair against a pending node). |
| 5 | `terraform plan -detailed-exitcode` | **2 — the C2 assertion**: `Read` observed the removal and `ModifyPlan` forced a repairing update. 0 here fails C2. |
| 6 | `terraform apply` (repair) | exit 0; state `observed_subfeatures = ["SNMP-WMI-Provider=Installed"]`. Sub `InstallPending` → exit 4 guarded. |
| 7 | `terraform plan -detailed-exitcode` | 0. |
| 8 | `terraform destroy`, then verify on 203 | exit 0, then `SNMP-Service=Available` **and** `SNMP-WMI-Provider=Available`. Provider destroy uninstalls the parent only, so the runner PS-backstops the sub-feature if it survives `Installed`, and re-verifies both by direct `Get-WindowsFeature`. |

Exit codes: `0` = full C2 pass with Available baseline restored;
`2` = precondition fail (nothing installed); `3` = fail (see result
file — cleanup still attempted); `4` = guarded stop on a new pending
state (cleanup attempted; anything still pending afterwards is a
leftover the lab-runner must record verbatim — never reboot to chase
it inside this scenario).

## Cleanup contract

- Primary cleanup is `terraform destroy` (SNMP-Service was `Available`
  at baseline — unlike Web-Server it is not pre-installed).
- PS backstop (sub-feature first, then parent) runs only when a state
  contradicts the Available baseline; it verifies both features by
  direct `Get-WindowsFeature` afterwards.
- Feature names are fixed by Windows: no `tfacc-<run_id>` prefix is
  possible. Isolation is the scenario directory plus baseline restore.
- The scenario tfstate is discarded on 201 only after the Available
  baseline is verified on 203; otherwise the lab-runner records exact
  leftover states (feature + install state) in the run report.

## Prerequisites / environment notes

- LAB 201 → LAB 203 per `.opencode/docs/acc-lab.md`; provider binary
  built from the tested commit uploaded to the run's `bin\` folder with
  a `dev_overrides` `terraform.rc`.
- LAB 203 may carry pre-existing CBS pending state (in run 2612281131:
  `CBS_RebootPending=True` before every scenario, plus 33 Web-tree
  pending leftovers — finding F06). Snapshot CBS + both SNMP states at
  step 0 and gate only on **new** pending signals from this scenario.
  Do not reboot 203 to “prepare” for this scenario without an explicit
  host-owner decision recorded in the run report; the gate-first design
  tolerates a dirty-CBS host by stopping safely.
- Sequential lab: do not run concurrently with other campaigns.
