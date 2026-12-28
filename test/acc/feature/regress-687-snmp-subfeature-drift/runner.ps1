# regress-687-snmp-subfeature-drift runner - execute verbatim on LAB 201:
#   pwsh -NoProfile -File .\runner.ps1
# from C:\lab\terraform-windows-test\acc\feature\2612281131\regress-687-snmp-subfeature-drift
# (adapt the campaign folder for the run that executes this scenario).
#
# Interpreter: pwsh 7.6 on LAB 201 (run 2612281131 attempt 2 evidence).
# Do NOT use Windows PowerShell 5.1 for this runner: under PS 5.1 on 201,
# Start-Process + WaitForExit(ms) leaves $proc.ExitCode empty, so every
# Invoke-203 check spuriously fails (run 2612281131 finding F05; same
# snippet returned ExitCode=7 under pwsh 7.6.10.0, empty under 5.1).
# Every Invoke-203 script below is compact (<2k chars, well under the
# ~8191-char EncodedCommand command-line limit that broke the Web
# scenario's internal cleanup in run 2612281131).
#
# C2 proof cycle: fresh SNMP-Service install (include_sub_features=true)
# -> state observed=[SNMP-WMI-Provider=Installed] -> plan1=0 ->
# OOB Uninstall-WindowsFeature SNMP-WMI-Provider on 203 ->
# plan2 detailed-exitcode must be 2 (the C2 assertion) -> repair apply ->
# plan3=0 -> destroy -> both Available on 203.
# Bounds: lab-runner enforces the 30 min scenario deadline from outside;
# provider timeouts in main.tf bound each Terraform operation; every
# Invoke-203 call carries an explicit local timeout (CBS uninstalls on
# 203 are slow: the DNS OOB uninstall outlived a 300s runner timeout in
# run 2612281131, so uninstalls here use 600s).
# All steps are non-interactive (-input=false, TF_IN_AUTOMATION=1).
# restart=false everywhere; NO step reboots 203.
$ErrorActionPreference = 'Continue'
$env:TF_IN_AUTOMATION = '1'
$Id = 'regress-687-snmp-subfeature-drift'
$ScenarioDir = $PSScriptRoot
$LabDir = Split-Path $ScenarioDir -Parent
$LogDir = Join-Path $LabDir 'logs'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$env:TF_CLI_CONFIG_FILE = Join-Path $LabDir 'terraform.rc'
$Results = New-Object System.Collections.ArrayList

function Record([string]$Step, [string]$Status, [string]$Detail) {
  $line = ($Step + "`t" + $Status + "`t" + $Detail)
  [void]$Results.Add($line)
  Write-Host $line
}

function Invoke-203([string]$Label, [string]$PsScript, [int]$TimeoutSec) {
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

# PS backstop: uninstall sub-feature then parent when Installed or
# InstallPending, then verify both states by direct Get-WindowsFeature.
# Returns $true only when BOTH are Available afterwards; pending states
# that survive are recorded as leftovers by the caller (never reboot).
function Invoke-203Backstop {
  $bk = Invoke-203 'cleanup-backstop' @'
foreach ($n in @('SNMP-WMI-Provider','SNMP-Service')) {
  $f = Get-WindowsFeature -Name $n -ErrorAction Stop
  Write-Host ('BEFORE ' + $n + '|' + $f.InstallState)
  if ($f.InstallState -eq 'Installed' -or $f.InstallState -eq 'InstallPending') {
    try {
      $r = Uninstall-WindowsFeature -Name $n -ErrorAction Stop
      Write-Host ('UNINSTALL ' + $n + ' Success=' + $r.Success + ' RestartNeeded=' + $r.RestartNeeded + ' ExitCode=' + $r.ExitCode)
    } catch { Write-Host ('UNINSTALL_FAILED ' + $n + ' ' + $_.Exception.Message) }
  }
}
foreach ($n in @('SNMP-Service','SNMP-WMI-Provider')) {
  Write-Host ('AFTER ' + $n + '|' + (Get-WindowsFeature -Name $n -ErrorAction Stop).InstallState)
}
'@ 600
  Write-Host $bk.Text
  $ok = ($bk.Code -eq 0 -and $bk.Text -match '(?m)^AFTER SNMP-Service\|Available' -and $bk.Text -match '(?m)^AFTER SNMP-WMI-Provider\|Available')
  Record 'cleanup-backstop' ($(if ($ok) { 'PASS' } else { 'FAIL' })) 'both SNMP-Service and SNMP-WMI-Provider Available after backstop (pending survivors are leftovers - record, do not reboot)'
  return $ok
}

function Cleanup-And-Finish([int]$Code, [string]$Why) {
  Record 'cleanup' 'START' $Why
  $null = Run-Tf 'destroy-cleanup' @('destroy', '-auto-approve', '-input=false', '-no-color')
  $restored = Invoke-203Backstop
  if ($restored) { Discard-State }
  else { Record 'cleanup' 'LEFTOVER' '203 not restored to Available baseline; lab-runner must record exact pending states as leftovers and discard tfstate manually (never reboot)' }
  Finish $Code
}

# ---- Step 0: baseline precondition on 203 (read-only) ----
$pre = Invoke-203 'step0-precheck' @'
foreach ($n in @('SNMP-Service','SNMP-WMI-Provider','RSAT-SNMP')) {
  $f = Get-WindowsFeature -Name $n -ErrorAction Stop
  Write-Host ($n + '|' + $f.InstallState + '|subs=' + (@($f.SubFeatures) -join ','))
}
Write-Host ('CBS_REBOOT_PENDING=' + (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'))
'@ 120
Write-Host $pre.Text
if ($pre.Code -ne 0 -or $pre.Text -notmatch '(?m)^SNMP-Service\|Available\|subs=SNMP-WMI-Provider' -or $pre.Text -notmatch '(?m)^SNMP-WMI-Provider\|Available\|') {
  Record 'step0-precheck' 'FAIL' 'SNMP-Service/SNMP-WMI-Provider not at Available baseline (exact tree above); aborting before any install'
  Finish 2
}
Record 'step0-precheck' 'PASS' 'SNMP-Service=Available subs=[SNMP-WMI-Provider], sub=Available (CBS line recorded above; pre-existing CBS pending alone is not a gate)'

# ---- Step 1: init + fresh install ----
$init = Run-Tf 'init' @('init', '-input=false', '-no-color')
if ($init.Code -ne 0) { Record 'apply1' 'FAIL' 'terraform init failed'; Finish 3 }
$apply1 = Run-Tf 'apply1' @('apply', '-auto-approve', '-input=false', '-no-color')
$apply1Pending = (Select-String -Path $apply1.Log -SimpleMatch 'InstallPending' -Quiet) -and (Select-String -Path $apply1.Log -SimpleMatch 'SuccessRestartRequired' -Quiet)
if ($apply1.Code -ne 0) {
  if ($apply1Pending) {
    Record 'apply1' 'BLOCKED' 'parent InstallPending under SuccessRestartRequired (pre-existing #556 semantics, finding F01); guarded stop before any OOB step - C2 not exercised this run'
    Cleanup-And-Finish 4 'guarded cleanup after parent-pending apply1'
  }
  Record 'apply1' 'FAIL' 'fresh install failed for another reason (see log)'; Cleanup-And-Finish 3 'cleanup after failed apply1'
}
Record 'apply1' 'PASS' 'fresh install exit=0'

# ---- Step 2: state assertions + pending gate ----
$state = Get-StateValues 'managed' 'snmp'
if ($null -eq $state) { Record 'state' 'FAIL' 'windows_feature.snmp missing in show -json'; Cleanup-And-Finish 3 'cleanup after missing state' }
$obs = @()
if ($null -ne $state.observed_subfeatures) { $obs = @($state.observed_subfeatures) }
$mgmt = @()
if ($null -ne $state.management_tools) { $mgmt = @($state.management_tools) }
Record 'state' ($(if ($state.installed -eq $true -and $state.install_state -eq 'Installed' -and $state.id -eq 'SNMP-Service') { 'PASS' } else { 'FAIL' })) ('installed=' + $state.installed + ' install_state=' + $state.install_state + ' id=' + $state.id + ' restart_pending=' + $state.restart_pending)
Record 'state-lists' 'INFO' ('observed_subfeatures count=' + $obs.Count + ' [' + ($obs -join ',') + '] management_tools count=' + $mgmt.Count + ' [' + ($mgmt -join ',') + ']')
if ($obs -contains 'SNMP-WMI-Provider=InstallPending') {
  Record 'state-gate' 'BLOCKED' 'sub-feature InstallPending after apply1 (restart_pending=' + $state.restart_pending + '); guarded stop before OOB - C2 not exercised this run'
  Cleanup-And-Finish 4 'guarded cleanup after sub-pending apply1'
}
if ($state.installed -ne $true -or $obs.Count -ne 1 -or $obs[0] -ne 'SNMP-WMI-Provider=Installed' -or $mgmt.Count -ne 0) {
  Record 'state' 'FAIL' 'expected installed=true, observed exactly [SNMP-WMI-Provider=Installed], management_tools=[] exactly'
  Cleanup-And-Finish 3 'cleanup after unexpected state'
}
$ds = Get-StateValues 'data' 'snmp_ds'
$dsObs = @()
if ($null -ne $ds -and $null -ne $ds.observed_subfeatures) { $dsObs = @($ds.observed_subfeatures) }
Record 'state-datasource-mirror' ($(if ($dsObs.Count -eq 1 -and $dsObs[0] -eq 'SNMP-WMI-Provider=Installed') { 'PASS' } else { 'FAIL' })) ('data source observed=[' + ($dsObs -join ',') + '] must mirror resource')

# ---- Step 3: idempotence before OOB ----
$plan1 = Run-Tf 'plan1-idem' @('plan', '-detailed-exitcode', '-input=false', '-no-color')
if ($plan1.Code -ne 0) {
  Record 'plan1-idem' 'FAIL' ('expected detailed-exitcode 0 before OOB, got ' + $plan1.Code + ' (perpetual-drift candidate - record verbatim, skip OOB)')
  Cleanup-And-Finish 3 'cleanup after plan1 drift'
}
Record 'plan1-idem' 'PASS' 'detailed-exitcode=0'

# ---- Step 4: out-of-band sub-feature removal on 203 ----
$oob = Invoke-203 'step4-oob-uninstall' @'
$r = Uninstall-WindowsFeature -Name SNMP-WMI-Provider -ErrorAction Stop
Write-Host ('OOB_UNINSTALL Success=' + $r.Success + ' RestartNeeded=' + $r.RestartNeeded + ' ExitCode=' + $r.ExitCode)
Write-Host ('SNMP-WMI-Provider|' + (Get-WindowsFeature -Name SNMP-WMI-Provider -ErrorAction Stop).InstallState)
Write-Host ('SNMP-Service|' + (Get-WindowsFeature -Name SNMP-Service -ErrorAction Stop).InstallState)
'@ 600
Write-Host $oob.Text
if ($oob.Code -ne 0 -or $oob.Text -notmatch '(?m)^SNMP-WMI-Provider\|Available') {
  Record 'step4-oob' 'BLOCKED' 'sub-feature not Available after OOB uninstall (pending survivor or ssh timeout - verify on 203; remote CBS may still complete); guarded stop, no repair attempt against a pending node'
  Cleanup-And-Finish 4 'guarded cleanup after non-Available OOB result'
}
Record 'step4-oob' 'PASS' 'SNMP-WMI-Provider=Available on 203 after direct uninstall (parent untouched)'

# ---- Step 5: C2 assertion - plan must now be non-empty (exit 2) ----
$plan2 = Run-Tf 'plan2-after-oob' @('plan', '-detailed-exitcode', '-input=false', '-no-color')
if ($plan2.Code -ne 2) {
  Record 'plan2-after-oob' 'FAIL' ('C2 PROOF FAILED: expected detailed-exitcode 2 after OOB sub-feature removal, got ' + $plan2.Code)
  Cleanup-And-Finish 3 'cleanup after C2 plan2 failure'
}
Record 'plan2-after-oob' 'PASS-C2' 'detailed-exitcode=2 after OOB removal (Read observed the drift; ModifyPlan forced a repairing update)'

# ---- Step 6: repair apply ----
$apply2 = Run-Tf 'apply2-repair' @('apply', '-auto-approve', '-input=false', '-no-color')
if ($apply2.Code -ne 0) {
  Record 'apply2-repair' 'FAIL' 'repair apply failed (see log)'
  Cleanup-And-Finish 3 'cleanup after failed repair'
}
$state2 = Get-StateValues 'managed' 'snmp'
$obs2 = @()
if ($null -ne $state2 -and $null -ne $state2.observed_subfeatures) { $obs2 = @($state2.observed_subfeatures) }
Record 'state2' 'INFO' ('observed=[' + ($obs2 -join ',') + '] restart_pending=' + $(if ($null -ne $state2) { $state2.restart_pending } else { '?' }))
if ($obs2 -contains 'SNMP-WMI-Provider=InstallPending') {
  Record 'state2-gate' 'BLOCKED' 'sub-feature InstallPending after repair; guarded stop before final plan/destroy - record pending leftovers via cleanup, never reboot'
  Cleanup-And-Finish 4 'guarded cleanup after sub-pending repair'
}
if ($obs2.Count -ne 1 -or $obs2[0] -ne 'SNMP-WMI-Provider=Installed') {
  Record 'state2' 'FAIL' 'expected observed exactly [SNMP-WMI-Provider=Installed] after repair'
  Cleanup-And-Finish 3 'cleanup after unexpected repaired state'
}
Record 'apply2-repair' 'PASS' 'repair restored SNMP-WMI-Provider=Installed in state'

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
$post = Invoke-203 'step8-verify203' @'
foreach ($n in @('SNMP-Service','SNMP-WMI-Provider')) {
  Write-Host ($n + '|' + (Get-WindowsFeature -Name $n -ErrorAction Stop).InstallState)
}
'@ 120
Write-Host $post.Text
$restored = ($post.Code -eq 0 -and $post.Text -match '(?m)^SNMP-Service\|Available' -and $post.Text -match '(?m)^SNMP-WMI-Provider\|Available')
if (-not $restored) {
  Record 'step8-verify203' 'FAIL' 'post-destroy state not fully Available (provider destroy uninstalls the parent only; sub-feature may survive Installed)'
  Cleanup-And-Finish 3 'backstop cleanup after destroy left residue'
}
Record 'step8-verify203' 'PASS' 'SNMP-Service=Available and SNMP-WMI-Provider=Available on 203 after destroy'
Discard-State
Record 'scenario' 'PASS-C2' 'C2 cycle complete: install -> plan0 -> OOB -> plan2 -> repair -> plan0 -> destroy -> Available baseline restored'
Finish 0
