# regress-687-updateservices-rsat-mgmt-identity runner - execute verbatim
# on LAB 201 with pwsh 7.6 (never Windows PowerShell 5.1, see the SNMP
# runner header / run 2612281131 finding F05):
#   pwsh -NoProfile -File .\runner.ps1
# from C:\lab\terraform-windows-test\acc\feature\<run_id>\regress-687-updateservices-rsat-mgmt-identity
#
# C1 proof cycle: fresh UpdateServices-RSAT install
# (include_management_tools=true, include_sub_features=false) ->
# management_tools=[UpdateServices-API, UpdateServices-UI] exactly ->
# plan1=0 -> OOB Uninstall-WindowsFeature UpdateServices-UI on 203 ->
# plan2 detailed-exitcode must be 2 (the C1 drift assertion) -> repair
# apply -> plan3=0 -> destroy -> baseline restored (full feature-state
# diff vs step 0 empty).
# Exit codes: 0 = full C1 pass; 2 = precondition fail (nothing installed);
# 3 = fail (cleanup attempted); 4 = guarded stop on a new pending state
# (cleanup attempted, pending survivors recorded as leftovers).
# restart=false everywhere; NO step reboots 203.
$ErrorActionPreference = 'Continue'
$env:TF_IN_AUTOMATION = '1'
$Id = 'regress-687-updateservices-rsat-mgmt-identity'
$ScenarioDir = $PSScriptRoot
$LabDir = Split-Path $ScenarioDir -Parent
$LogDir = Join-Path $LabDir 'logs'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$env:TF_CLI_CONFIG_FILE = Join-Path $LabDir 'terraform.rc'
$Results = New-Object System.Collections.ArrayList
$BaselineStates = @()

function Record([string]$Step, [string]$Status, [string]$Detail) {
  $line = ($Step + "`t" + $Status + "`t" + $Detail)
  [void]$Results.Add($line)
  Write-Host $line
}

function Invoke-203Once([string]$Label, [string]$PsScript, [int]$TimeoutSec) {
  $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($PsScript))
  $tmpOut = Join-Path $env:TEMP ('tfacc203-' + $Id + '-out.txt')
  $tmpErr = Join-Path $env:TEMP ('tfacc203-' + $Id + '-err.txt')
  $proc = Start-Process -FilePath 'ssh.exe' -PassThru `
    -ArgumentList @('-i', 'C:\Users\adminlocalecritel\.ssh\id_lab203_rsa',
      '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15',
      '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=3',
      'adminlocalecritel@172.18.122.203',
      ('powershell -NoProfile -EncodedCommand ' + $enc)) `
    -RedirectStandardOutput $tmpOut -RedirectStandardError $tmpErr
  $finished = $proc.WaitForExit($TimeoutSec * 1000)
  if (-not $finished) {
    try { $proc.Kill() } catch {}
    Record $Label 'TIMEOUT' ('ssh to 203 exceeded ' + $TimeoutSec + 's; process killed (remote CBS operation may still complete - verify on 203 before any retry)')
    return @{ Text = ''; Code = 124 }
  }
  $text = ''
  if (Test-Path $tmpOut) { $text = (@(Get-Content $tmpOut) -join "`n") }
  return @{ Text = $text; Code = $proc.ExitCode }
}

function Invoke-203([string]$Label, [string]$PsScript, [int]$TimeoutSec) {
  $r = Invoke-203Once $Label $PsScript $TimeoutSec
  if ($r.Code -ne 0 -and [string]::IsNullOrWhiteSpace($r.Text)) {
    Record $Label 'RETRY' 'first ssh to 203 returned no output; retrying once identically (uninstall scripts are idempotent on an already-Available feature)'
    Start-Sleep -Seconds 5
    $r2 = Invoke-203Once $Label $PsScript $TimeoutSec
    if ($r2.Code -eq 0 -or -not [string]::IsNullOrWhiteSpace($r2.Text)) { return $r2 }
  }
  return $r
}

function Run-Tf([string]$Name, [string[]]$TfArgs) {
  $log = Join-Path $LogDir ($Id + '-' + $Name + '.log')
  Write-Host ('== terraform ' + ($TfArgs -join ' ') + ' -> ' + $log)
  & terraform ("-chdir=" + $ScenarioDir) @TfArgs *> $log
  $code = $LASTEXITCODE
  Record ('tf-' + $Name) ('exit=' + $code) $log
  return @{ Code = $code; Log = $log }
}

function Get-StateValues([string]$Mode, [string]$ResName) {
  $jsonFile = Join-Path $LogDir ($Id + '-state-' + $ResName + '.json')
  $raw = & terraform ("-chdir=" + $ScenarioDir) show -json 2>$null
  if ($LASTEXITCODE -ne 0) { return $null }
  ($raw -join "`n") | Out-File -Encoding ascii $jsonFile
  $show = (($raw -join "`n") | ConvertFrom-Json)
  $root = $show.values.root_module
  if (-not $root -or -not $root.resources) { return $null }
  foreach ($r in @($root.resources)) {
    if ($r.mode -eq $Mode -and $r.type -eq 'windows_feature' -and $r.name -eq $ResName) { return $r.values }
  }
  return $null
}

function Get-AllStates203([string]$Label) {
  $all = Invoke-203 $Label @'
Get-WindowsFeature | ForEach-Object { Write-Host ($_.Name + '|' + $_.InstallState) }
'@ 300
  $lines = @()
  foreach ($ln in ($all.Text -split "`n")) {
    $t = $ln.Trim()
    if ($t -match '^([A-Za-z0-9][A-Za-z0-9._-]*\|(Installed|Available|Removed|InstallPending|UninstallPending|RemovePending))$') { $lines += $t }
  }
  return @{ Lines = $lines; Code = $all.Code }
}

function Finish([int]$Code) {
  $resultFile = Join-Path $LogDir ($Id + '-result.txt')
  ($Results -join "`n") | Out-File -Encoding ascii $resultFile
  Write-Host ('RESULT_FILE=' + $resultFile + ' exit=' + $Code)
  exit $Code
}

function Discard-State {
  foreach ($st in @('terraform.tfstate', 'terraform.tfstate.backup')) {
    $p = Join-Path $ScenarioDir $st
    if (Test-Path $p) { Remove-Item $p -Force }
  }
  Record 'cleanup-tfstate' 'DONE' 'scenario tfstate discarded on 201'
}

# PS backstop: uninstall sub-features then parent when Installed or
# InstallPending, then verify the tree by direct Get-WindowsFeature.
function Invoke-203Backstop {
  $bk = Invoke-203 'cleanup-backstop' @'
foreach ($n in @('UpdateServices-UI','UpdateServices-API','UpdateServices-RSAT')) {
  $f = Get-WindowsFeature -Name $n -ErrorAction Stop
  Write-Host ('BEFORE ' + $n + '|' + $f.InstallState)
  if ($f.InstallState -eq 'Installed' -or $f.InstallState -eq 'InstallPending') {
    try {
      $r = Uninstall-WindowsFeature -Name $n -ErrorAction Stop
      Write-Host ('UNINSTALL ' + $n + ' Success=' + $r.Success + ' RestartNeeded=' + $r.RestartNeeded + ' ExitCode=' + $r.ExitCode)
    } catch { Write-Host ('UNINSTALL_FAILED ' + $n + ' ' + $_.Exception.Message) }
  }
}
foreach ($n in @('UpdateServices-RSAT','UpdateServices-API','UpdateServices-UI')) {
  Write-Host ('AFTER ' + $n + '|' + (Get-WindowsFeature -Name $n -ErrorAction Stop).InstallState)
}
'@ 600
  Write-Host $bk.Text
  $ok = ($bk.Code -eq 0 -and $bk.Text -match '(?m)^AFTER UpdateServices-RSAT\|Available' -and $bk.Text -match '(?m)^AFTER UpdateServices-API\|Available' -and $bk.Text -match '(?m)^AFTER UpdateServices-UI\|Available')
  Record 'cleanup-backstop' ($(if ($ok) { 'PASS' } else { 'FAIL' })) 'UpdateServices-RSAT/API/UI Available after backstop (pending survivors are leftovers - record, do not reboot)'
  return $ok
}

function Cleanup-And-Finish([int]$Code, [string]$Why) {
  Record 'cleanup' 'START' $Why
  $null = Run-Tf 'destroy-cleanup' @('destroy', '-auto-approve', '-input=false', '-no-color')
  $restored = Invoke-203Backstop
  $all = Get-AllStates203 'cleanup-finaldiff'
  $diff = @()
  foreach ($ln in $all.Lines) { if ($BaselineStates -notcontains $ln) { $diff += $ln } }
  foreach ($ln in $BaselineStates) { if ($all.Lines -notcontains $ln) { $diff += ('missing:' + $ln) } }
  Record 'cleanup-finaldiff' ($(if ($diff.Count -eq 0) { 'PASS' } else { 'FAIL' })) ('feature-state diff vs step0 baseline: [' + ($diff -join '; ') + ']')
  if ($restored -and $diff.Count -eq 0) { Discard-State }
  else { Record 'cleanup' 'LEFTOVER' '203 not restored to baseline; lab-runner must record exact states as leftovers and discard tfstate manually (never reboot)' }
  Finish $Code
}

# ---- Step 0: baseline precondition on 203 (read-only) ----
$pre = Invoke-203 'step0-precheck' @'
foreach ($n in @('UpdateServices-RSAT','UpdateServices-API','UpdateServices-UI')) {
  $f = Get-WindowsFeature -Name $n -ErrorAction Stop
  Write-Host ($n + '|' + $f.InstallState + '|subs=' + (@($f.SubFeatures) -join ','))
}
Write-Host ('CBS_REBOOT_PENDING=' + (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'))
'@ 120
Write-Host $pre.Text
if ($pre.Code -ne 0 -or $pre.Text -notmatch '(?m)^UpdateServices-RSAT\|Available\|subs=UpdateServices-API,UpdateServices-UI' -or $pre.Text -notmatch '(?m)^UpdateServices-API\|Available\|' -or $pre.Text -notmatch '(?m)^UpdateServices-UI\|Available\|') {
  Record 'step0-precheck' 'FAIL' 'UpdateServices-RSAT tree not at Available baseline (exact tree above); aborting before any install'
  Finish 2
}
Record 'step0-precheck' 'PASS' 'UpdateServices-RSAT=Available subs=[UpdateServices-API, UpdateServices-UI], both Available (CBS line recorded above)'
$base = Get-AllStates203 'step0-baseline-all'
$BaselineStates = $base.Lines
Record 'step0-baseline-all' ($(if ($base.Code -eq 0 -and $BaselineStates.Count -ge 200) { 'PASS' } else { 'FAIL' })) ('captured ' + $BaselineStates.Count + ' feature states')
if ($base.Code -ne 0 -or $BaselineStates.Count -lt 200) {
  Record 'step0-baseline-all' 'FAIL' 'full baseline snapshot incomplete; aborting before any install'
  Finish 2
}

# ---- Step 1: init + fresh install (management tools only) ----
$init = Run-Tf 'init' @('init', '-input=false', '-no-color')
if ($init.Code -ne 0) { Record 'apply1' 'FAIL' 'terraform init failed'; Finish 3 }
$apply1 = Run-Tf 'apply1' @('apply', '-auto-approve', '-input=false', '-no-color')
$apply1Pending = (Select-String -Path $apply1.Log -SimpleMatch 'InstallPending' -Quiet) -and (Select-String -Path $apply1.Log -SimpleMatch 'SuccessRestartRequired' -Quiet)
if ($apply1.Code -ne 0) {
  if ($apply1Pending) {
    Record 'apply1' 'BLOCKED' 'parent InstallPending under SuccessRestartRequired (pre-existing #556 parent post-condition, finding F01 class); guarded stop before any OOB step - C1 not exercised this run'
    Cleanup-And-Finish 4 'guarded cleanup after parent-pending apply1'
  }
  Record 'apply1' 'FAIL' 'fresh install failed for another reason (see log)'; Cleanup-And-Finish 3 'cleanup after failed apply1'
}
Record 'apply1' 'PASS' 'fresh install exit=0'

# ---- Step 2: state assertions (the C1 core) + pending gate ----
$state = Get-StateValues 'managed' 'updrsat'
if ($null -eq $state) { Record 'state' 'FAIL' 'windows_feature.updrsat missing in show -json'; Cleanup-And-Finish 3 'cleanup after missing state' }
$obs = @()
if ($null -ne $state.observed_subfeatures) { $obs = @($state.observed_subfeatures) }
$mgmt = @()
if ($null -ne $state.management_tools) { $mgmt = @($state.management_tools) }
Record 'state' ($(if ($state.installed -eq $true -and $state.install_state -eq 'Installed' -and $state.id -eq 'UpdateServices-RSAT') { 'PASS' } else { 'FAIL' })) ('installed=' + $state.installed + ' install_state=' + $state.install_state + ' id=' + $state.id + ' restart_pending=' + $state.restart_pending)
Record 'state-lists' 'INFO' ('observed_subfeatures count=' + $obs.Count + ' [' + ($obs -join ',') + '] management_tools count=' + $mgmt.Count + ' [' + ($mgmt -join ',') + ']')
if ($obs -contains 'UpdateServices-API=InstallPending' -or $obs -contains 'UpdateServices-UI=InstallPending') {
  Record 'state-gate' 'BLOCKED' 'a management tool is InstallPending after apply1 (restart_pending=' + $state.restart_pending + '); guarded stop before OOB - C1 not exercised this run'
  Cleanup-And-Finish 4 'guarded cleanup after tool-pending apply1'
}
$mgmtOk = ($mgmt.Count -eq 2 -and $mgmt -contains 'UpdateServices-API' -and $mgmt -contains 'UpdateServices-UI')
if (-not $mgmtOk) {
  Record 'state-mgmt-identity' 'FAIL' 'C1 CORE FAILED: expected persisted management_tools exactly {UpdateServices-API, UpdateServices-UI} (Windows-resolved, intersected, non-pattern), got [' + ($mgmt -join ',') + ']'
  Cleanup-And-Finish 3 'cleanup after identity-set assertion failure'
}
Record 'state-mgmt-identity' 'PASS-C1' 'persisted management_tools exactly {UpdateServices-API, UpdateServices-UI} (non-empty, in-tree, non-pattern)'
if ($state.installed -ne $true -or $obs.Count -ne 2 -or -not ($obs -contains 'UpdateServices-API=Installed') -or -not ($obs -contains 'UpdateServices-UI=Installed')) {
  Record 'state-observed' 'FAIL' 'expected observed exactly [UpdateServices-API=Installed, UpdateServices-UI=Installed]'
  Cleanup-And-Finish 3 'cleanup after unexpected observed state'
}
Record 'state-observed' 'PASS' 'observed_subfeatures exactly both tools Installed'
$ds = Get-StateValues 'data' 'updrsat_ds'
$dsObs = @()
if ($null -ne $ds -and $null -ne $ds.observed_subfeatures) { $dsObs = @($ds.observed_subfeatures) }
Record 'state-datasource-mirror' ($(if ($dsObs.Count -eq 2 -and ($dsObs -contains 'UpdateServices-API=Installed') -and ($dsObs -contains 'UpdateServices-UI=Installed')) { 'PASS' } else { 'FAIL' })) ('data source observed=[' + ($dsObs -join ',') + '] must mirror resource')

# ---- Step 3: idempotence before OOB (+ plan-time warning record) ----
$plan1 = Run-Tf 'plan1-idem' @('plan', '-detailed-exitcode', '-input=false', '-no-color')
$warn = Select-String -Path $plan1.Log -SimpleMatch 'Management tools outside the feature tree are not verified' -Quiet
Record 'plan1-warning' ($(if ($warn) { 'PASS' } else { 'FAIL' })) 'plan-time RSAT-separate warning present (informational for C1 identity core)'
if ($plan1.Code -ne 0) {
  Record 'plan1-idem' 'FAIL' ('expected detailed-exitcode 0 before OOB, got ' + $plan1.Code + ' (perpetual-drift candidate - record verbatim, skip OOB)')
  Cleanup-And-Finish 3 'cleanup after plan1 drift'
}
Record 'plan1-idem' 'PASS' 'detailed-exitcode=0'

# ---- Step 4: out-of-band removal of one identity tool on 203 ----
$oob = Invoke-203 'step4-oob-uninstall' @'
$r = Uninstall-WindowsFeature -Name UpdateServices-UI -ErrorAction Stop
Write-Host ('OOB_UNINSTALL Success=' + $r.Success + ' RestartNeeded=' + $r.RestartNeeded + ' ExitCode=' + $r.ExitCode)
Write-Host ('UpdateServices-UI|' + (Get-WindowsFeature -Name UpdateServices-UI -ErrorAction Stop).InstallState)
Write-Host ('UpdateServices-API|' + (Get-WindowsFeature -Name UpdateServices-API -ErrorAction Stop).InstallState)
Write-Host ('UpdateServices-RSAT|' + (Get-WindowsFeature -Name UpdateServices-RSAT -ErrorAction Stop).InstallState)
'@ 600
Write-Host $oob.Text
if ($oob.Code -ne 0 -or $oob.Text -notmatch '(?m)^UpdateServices-UI\|Available') {
  Record 'step4-oob' 'BLOCKED' 'identity tool not Available after OOB uninstall (pending survivor or ssh timeout - verify on 203; remote CBS may still complete); guarded stop, no repair attempt against a pending node'
  Cleanup-And-Finish 4 'guarded cleanup after non-Available OOB result'
}
Record 'step4-oob' 'PASS' 'UpdateServices-UI=Available on 203 after direct uninstall (parent and API untouched)'

# ---- Step 5: C1 assertion - plan must now be non-empty (exit 2) ----
$plan2 = Run-Tf 'plan2-after-oob' @('plan', '-detailed-exitcode', '-input=false', '-no-color')
if ($plan2.Code -ne 2) {
  Record 'plan2-after-oob' 'FAIL' ('C1 PROOF FAILED: expected detailed-exitcode 2 after OOB removal of a persisted identity tool, got ' + $plan2.Code)
  Cleanup-And-Finish 3 'cleanup after C1 plan2 failure'
}
Record 'plan2-after-oob' 'PASS-C1' 'detailed-exitcode=2 after OOB removal (Read observed drift against the persisted identity set; ModifyPlan forced a repairing update)'

# ---- Step 6: repair apply ----
$apply2 = Run-Tf 'apply2-repair' @('apply', '-auto-approve', '-input=false', '-no-color')
if ($apply2.Code -ne 0) {
  Record 'apply2-repair' 'FAIL' 'repair apply failed (see log)'
  Cleanup-And-Finish 3 'cleanup after failed repair'
}
$state2 = Get-StateValues 'managed' 'updrsat'
$obs2 = @(); $mgmt2 = @()
if ($null -ne $state2 -and $null -ne $state2.observed_subfeatures) { $obs2 = @($state2.observed_subfeatures) }
if ($null -ne $state2 -and $null -ne $state2.management_tools) { $mgmt2 = @($state2.management_tools) }
Record 'state2' 'INFO' ('observed=[' + ($obs2 -join ',') + '] management_tools=[' + ($mgmt2 -join ',') + '] restart_pending=' + $(if ($null -ne $state2) { $state2.restart_pending } else { '?' }))
if ($obs2 -contains 'UpdateServices-UI=InstallPending' -or $obs2 -contains 'UpdateServices-API=InstallPending') {
  Record 'state2-gate' 'BLOCKED' 'a tool is InstallPending after repair; guarded stop before final plan/destroy - record pending leftovers via cleanup, never reboot'
  Cleanup-And-Finish 4 'guarded cleanup after tool-pending repair'
}
if ($obs2.Count -ne 2 -or -not ($obs2 -contains 'UpdateServices-UI=Installed') -or -not ($obs2 -contains 'UpdateServices-API=Installed')) {
  Record 'state2' 'FAIL' 'expected observed both tools Installed after repair'
  Cleanup-And-Finish 3 'cleanup after unexpected repaired state'
}
Record 'apply2-repair' 'PASS' 'repair restored UpdateServices-UI=Installed in state'

# ---- Step 7: final idempotence ----
$plan3 = Run-Tf 'plan3-idem' @('plan', '-detailed-exitcode', '-input=false', '-no-color')
if ($plan3.Code -ne 0) {
  Record 'plan3-idem' 'FAIL' ('expected detailed-exitcode 0 after repair, got ' + $plan3.Code)
  Cleanup-And-Finish 3 'cleanup after plan3 drift'
}
Record 'plan3-idem' 'PASS' 'detailed-exitcode=0 after repair'

# ---- Step 8: destroy + verify Available baseline on 203 ----
$destroy = Run-Tf 'destroy' @('destroy', '-auto-approve', '-input=false', '-no-color')
if ($destroy.Code -ne 0) {
  Record 'destroy' 'FAIL' ('terraform destroy exit=' + $destroy.Code)
  Cleanup-And-Finish 3 'cleanup after failed destroy'
}
Record 'destroy' 'PASS' 'terraform destroy exit=0'
$restored = Invoke-203Backstop
if (-not $restored) {
  Cleanup-And-Finish 3 'backstop cleanup after destroy left tree residue'
}
$allFinal = Get-AllStates203 'step8-finaldiff'
$diff = @()
foreach ($ln in $allFinal.Lines) { if ($BaselineStates -notcontains $ln) { $diff += $ln } }
foreach ($ln in $BaselineStates) { if ($allFinal.Lines -notcontains $ln) { $diff += ('missing:' + $ln) } }
Record 'step8-finaldiff' ($(if ($diff.Count -eq 0) { 'PASS' } else { 'FAIL' })) ('feature-state diff vs step0 baseline: [' + ($diff -join '; ') + ']')
if ($diff.Count -ne 0) {
  Record 'step8-finaldiff' 'FAIL' 'residual feature-state changes remain (exact diff above) - leftovers to record verbatim, never reboot to chase them'
  Finish 3
}
Discard-State
Record 'scenario' 'PASS-C1' 'C1 cycle complete: install -> identity persisted -> plan0 -> OOB -> plan2 -> repair -> plan0 -> destroy -> baseline diff empty'
Finish 0
