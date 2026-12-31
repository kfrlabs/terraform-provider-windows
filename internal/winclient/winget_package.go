// Package winclient — WingetPackageClientImpl
//
// Implements WingetPackageClient by executing winget.exe directly (no
// PowerShell module required) from PowerShell scripts run over SSH. Every
// script is emitted through the standard JSON envelope (Emit-OK / Emit-Err)
// so output is machine-parseable.
//
// Locale independence: winget's human-readable output is localized, so
// results are never classified from message text. Outcomes are derived from
// winget's process exit codes (HRESULTs), which are stable across languages.
// The only text parsing left is the "winget list" table and the availability
// probe's "winget upgrade" listing table (position-based, spike (a)), both
// located by their dashed separator line and read by column order, not by
// header names.
//
// winget.exe is resolved by its real path under %ProgramFiles%\WindowsApps
// (highest version wins), because the "winget" App Execution Alias only
// exists in interactive user profiles and is missing for SYSTEM.
//
// Edge cases handled:
//
//	EC-1  winget.exe not found → module_missing error (kind name kept for
//	      compatibility with the resource layer).
//	EC-2  Package already installed at Create → already_installed error (pre-flight).
//	EC-3  Drift: Read returns (nil, nil) when "winget list" reports no match
//	      (exit code NO_APPLICATIONS_FOUND); Uninstall treats the same exit
//	      code as success.
//	EC-4  Pinned version not in catalog → version_not_available error.
//	EC-5  msstore / Group Policy block → blocked_by_policy error.
//	EC-6  Reboot exit codes → WingetPackageState.RebootRequired = true, no error.
//	EC-7  Elevation required → permission_denied error.
//	EC-8  Network failure → retry once (5 s) before returning source_unreachable.
//	EC-9  Package renamed/removed from catalog, or Install/Update resolving an
//	      unknown id (NO_APPLICATIONS_FOUND) → catalog_error error.
//	EC-10 winget transaction in progress → retry 3x (5 s / 15 s / 30 s) before
//	      returning resource_in_use.
//	EC-11 Malformed import ID → validated at resource layer, not here.
//	EC-12 override quoting → psQuote at substitution time, then a Windows
//	      command-line quoting pass (ConvertTo-WinArg) when starting winget.exe.
package winclient

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Compile-time assertion: WingetPackageClientImpl satisfies WingetPackageClient.
var _ WingetPackageClient = (*WingetPackageClientImpl)(nil)

// WingetPackageClientImpl is the PowerShell/SSH-backed WingetPackageClient.
type WingetPackageClientImpl struct {
	c *Client
}

// NewWingetPackageClient constructs a WingetPackageClientImpl wrapping the
// given SSH Client.
func NewWingetPackageClient(c *Client) *WingetPackageClientImpl {
	return &WingetPackageClientImpl{c: c}
}

// ---------------------------------------------------------------------------
// PowerShell header — shared across all winget package scripts
// ---------------------------------------------------------------------------

// wpHeader is prepended to every winget script. It composes the shared
// envelope prelude (Emit-OK / Emit-Err) and defines:
//   - $WG_* constants      : winget exit codes (signed 32-bit HRESULTs).
//   - Classify-WG          : maps an exit code to a WingetPackageErrorKind string.
//   - Resolve-WingetPath   : finds the real winget.exe (works for SYSTEM).
//   - Assert-Winget        : pre-flight; emits 'module_missing' + returns $false (EC-1).
//   - Invoke-Winget        : runs winget.exe, captures stdout/stderr/exit code.
//   - Get-WPState          : reads the installed state of one package.
const wpHeader = psEnvelopePrelude + psWinclientFreeDiskGuard + wpHeaderRemainder

// wpHeaderRemainder holds the winget exit-code table, Classify-WG and helpers; envelope emitters come from the prelude ($Msg renamed to the canonical $Message; all call sites are positional). Gains WarningPreference + InvariantCulture (suppression/locale-stability only).
const wpHeaderRemainder = `
# winget exit codes as signed 32-bit integers.
# Reference: https://github.com/microsoft/winget-cli/blob/master/doc/windows/package-manager/winget/returnCodes.md
$WG_NO_APPS       = -1978335212            # 0x8A150014 NO_APPLICATIONS_FOUND
$WG_NO_MANIFEST   = -1978335209            # 0x8A150017 NO_MANIFEST_FOUND
$WG_NO_INSTALLER  = -1978335216            # 0x8A150010 NO_APPLICABLE_INSTALLER
$WG_POLICY        = @(-1978335205, -1978335204, -1978335174, -1978334961, -1978335114)  # MSSTORE(_APP)_BLOCKED, BLOCKED_BY_POLICY, INSTALL_BLOCKED_BY_POLICY, AUTH_INTERACTIVE_REQUIRED
$WG_ADMIN         = @(-1978335207)         # 0x8A150019 COMMAND_REQUIRES_ADMIN
$WG_NETWORK       = @(-1978335224, -1978335163, -1978335157, -1978335123, -1978334969)  # DOWNLOAD_FAILED, SOURCE_OPEN_FAILED, FAILED_TO_OPEN_ALL_SOURCES, SERVICE_UNAVAILABLE, INSTALL_NO_NETWORK
$WG_BUSY          = @(-1978334975, -1978334974, -1978334973)  # INSTALL_PACKAGE_IN_USE, INSTALL_IN_PROGRESS, INSTALL_FILE_IN_USE
$WG_ALREADY       = @(-1978335135, -1978334963)  # PACKAGE_ALREADY_INSTALLED, INSTALL_ALREADY_INSTALLED
$WG_REBOOT_OK     = @(-1978334967, -1978334965)  # REBOOT_REQUIRED_TO_FINISH, REBOOT_INITIATED (operation succeeded)
$WG_NO_UPDATE     = @(-1978335189, -1978335153)  # UPDATE_NOT_APPLICABLE, UPGRADE_VERSION_NOT_NEWER

function Classify-WG([int]$Code, [bool]$HasVersion) {
  if ($Code -eq $WG_NO_INSTALLER)  { return 'version_not_available' }
  if ($Code -eq $WG_NO_MANIFEST)   { if ($HasVersion) { return 'version_not_available' } else { return 'catalog_error' } }
  if ($Code -in $WG_POLICY)        { return 'blocked_by_policy' }
  if ($Code -in $WG_ADMIN)         { return 'permission_denied' }
  if ($Code -in $WG_NETWORK)       { return 'source_unreachable' }
  if ($Code -eq $WG_NO_APPS)       { return 'catalog_error' }
  if ($Code -in $WG_BUSY)          { return 'resource_in_use' }
  if ($Code -in $WG_ALREADY)       { return 'already_installed' }
  return 'unknown'
}

function Get-WGTail($R) {
  $text  = [string]$R.Output + [Environment]::NewLine + [string]$R.Error
  $lines = @($text -split '\r?\n' | Where-Object { $_ -and $_.Trim() })
  return (($lines | Select-Object -Last 3) -join ' | ')
}

# Emits an error envelope classified from a winget exit code.
function Emit-WGErr([int]$Code, [string]$What, [string]$Tail, [bool]$HasVersion, [hashtable]$Ctx) {
  if (-not $Ctx) { $Ctx = @{} }
  $hex = '0x{0:X8}' -f $Code
  $Ctx['exit_code'] = $hex
  $Ctx['output']    = $Tail
  Emit-Err (Classify-WG $Code $HasVersion) ($What + ' (winget exit code ' + $hex + ')') $Ctx
}

# Throws an exception that carries the winget exit code and output tail.
function Throw-WGFailure($R, [string]$What) {
  $ex = New-Object System.Exception($What)
  $ex.Data['ExitCode'] = [int]$R.ExitCode
  $ex.Data['Tail']     = Get-WGTail $R
  throw $ex
}

# Bounded winget output snippet for parse-failure diagnostics: the first five
# non-empty lines of stdout+stderr, capped at 500 characters. "winget list"
# output is package metadata (no secrets), but the snippet must never grow
# unbounded into a diagnostic.
function Get-WGSnippet($R) {
  $text  = [string]$R.Output + [Environment]::NewLine + [string]$R.Error
  $lines = @($text -split '\r?\n' | Where-Object { $_ -and $_.Trim() })
  $snippet = (($lines | Select-Object -First 5) -join ' | ')
  if ($snippet.Length -gt 500) { $snippet = $snippet.Substring(0, 500) + '...' }
  if ($snippet -eq '') { $snippet = '(empty winget output)' }
  return $snippet
}

# Throws a parse-failure exception: winget exited 0 but its output could not
# be parsed into a state. Carries the (zero) exit code and the bounded snippet
# like Throw-WGFailure, so Emit-FromCatch classifies exit code 0 as 'unknown'
# via Classify-WG — never as a not-installed/catalog signal.
function Throw-WGParseFailure($R, [string]$What) {
  $ex = New-Object System.Exception($What)
  $ex.Data['ExitCode'] = [int]$R.ExitCode
  $ex.Data['Tail']     = Get-WGSnippet $R
  throw $ex
}

# Emits an error envelope from a caught error record (winget failure or not).
function Emit-FromCatch($Err, [hashtable]$Ctx, [bool]$HasVersion) {
  $ex = $Err.Exception
  if ($ex.Data.Contains('ExitCode')) {
    Emit-WGErr ([int]$ex.Data['ExitCode']) $ex.Message ([string]$ex.Data['Tail']) $HasVersion $Ctx
  } else {
    Emit-Err 'unknown' $ex.Message $Ctx
  }
}

function Resolve-WingetPath {
  if ($script:WingetPath -and (Test-Path -LiteralPath $script:WingetPath)) { return $script:WingetPath }

  # The "winget" alias is per-user and absent for SYSTEM: use the real executable
  # and sort the version folders numerically (1.10 > 1.9), not alphabetically.
  $pf = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
  $patterns = @(
    ($pf + '\WindowsApps\Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe\winget.exe'),
    ($pf + '\WindowsApps\Microsoft.DesktopAppInstaller_*_arm64__8wekyb3d8bbwe\winget.exe')
  )
  $found = Get-ChildItem -Path $patterns -ErrorAction SilentlyContinue |
    Sort-Object { try { [version](($_.Directory.Name -split '_')[1]) } catch { [version]'0.0' } } |
    Select-Object -Last 1
  if ($found) { $script:WingetPath = $found.FullName; return $script:WingetPath }

  # Fallback for interactive user sessions where only the alias exists
  $cmd = Get-Command 'winget.exe' -ErrorAction SilentlyContinue
  if ($cmd) { $script:WingetPath = $cmd.Source; return $script:WingetPath }
  return $null
}

function Assert-Winget {
  # Returns $true on success, $false (after Emit-Err) on failure. Since #81
  # this script runs inside a long-lived, reused PowerShell session, where
  # "exit" would kill the session instead of just this call; callers must
  # check the return value and stop rather than fall through.
  if (-not (Resolve-WingetPath)) {
    Emit-Err 'module_missing' 'winget.exe was not found on this host. Install the Microsoft App Installer (Microsoft.DesktopAppInstaller) package.' @{}
    return $false
  }
  return $true
}

# Quotes one argument following the Windows command-line rules
# (CommandLineToArgvW), so values with spaces or embedded quotes survive.
function ConvertTo-WinArg([string]$Arg) {
  if ($Arg -eq '') { return '""' }
  if ($Arg -notmatch '[\s"]') { return $Arg }
  $sb = New-Object System.Text.StringBuilder
  [void]$sb.Append('"')
  $bs = 0
  foreach ($ch in $Arg.ToCharArray()) {
    if ($ch -eq [char]92) { $bs++; continue }
    if ($ch -eq [char]34) {
      [void]$sb.Append([char]92, ($bs * 2 + 1))
      [void]$sb.Append([char]34)
      $bs = 0
      continue
    }
    if ($bs -gt 0) { [void]$sb.Append([char]92, $bs); $bs = 0 }
    [void]$sb.Append($ch)
  }
  if ($bs -gt 0) { [void]$sb.Append([char]92, ($bs * 2)) }
  [void]$sb.Append('"')
  return $sb.ToString()
}

function Invoke-Winget([string[]]$WgArgs, [int]$TimeoutSec = 120) {
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName               = $script:WingetPath
  $psi.Arguments              = (($WgArgs | ForEach-Object { ConvertTo-WinArg $_ }) -join ' ')
  $psi.UseShellExecute        = $false
  $psi.CreateNoWindow         = $true
  $psi.RedirectStandardInput  = $true
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError  = $true
  $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
  $psi.StandardErrorEncoding  = [System.Text.Encoding]::UTF8

  $p = [System.Diagnostics.Process]::Start($psi)
  try {
    $p.StandardInput.Close()  # winget must never wait for input
    # Read both streams asynchronously to avoid pipe-buffer deadlocks
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutSec * 1000)) {
      try { $p.Kill() } catch { }
      throw ('winget timed out after ' + $TimeoutSec + ' seconds: ' + $psi.Arguments)
    }
    $p.WaitForExit()  # flush the async readers
    return [pscustomobject]@{
      ExitCode = [int]$p.ExitCode
      Output   = [string]$outTask.Result
      Error    = [string]$errTask.Result
    }
  } finally {
    $p.Dispose()
  }
}

# Parses the fixed-width table printed by "winget list" (and, with a wider
# column count, the "winget upgrade" availability listing — see spike.md, the
# LAB 203 spike evidence in work/winget_package/spike.md). The header is located
# through the dashed separator line and columns are taken by order
# (Name, Id, Version, ...), so the parser does not depend on the OS language:
# header labels are never matched, only their token offsets. $ColumnCount is
# parameterised (default 3, the historical list shape); the availability probe
# passes 4 and reads Available from cell index 3, its Source cell (index 4)
# being present only in the no---source 5-column shape captured in spike.md.
function ConvertFrom-WGTable([string]$Text, [int]$ColumnCount = 3) {
  # Progress spinners rewrite a line with carriage returns: keep the last part
  $lines = @($Text -split '\r?\n' | ForEach-Object { ($_ -split '\r')[-1] })
  $sep = -1
  for ($i = 1; $i -lt $lines.Count; $i++) {
    if ($lines[$i] -match '^-{5,}\s*$' -and $lines[$i - 1].Trim() -ne '') { $sep = $i; break }
  }
  if ($sep -lt 0) { return @() }
  $starts = @([regex]::Matches($lines[$sep - 1], '\S+') | ForEach-Object { $_.Index })
  if ($starts.Count -lt $ColumnCount) { return @() }
  # Probe mode (ColumnCount >= 4) also captures a Source cell when the actual
  # header carries more columns than requested (the 5-column no---source
  # shape in spike.md (a1)); the list call site (3) is unaffected.
  $cellCount = $ColumnCount
  if (($ColumnCount -ge 4) -and ($starts.Count -gt $ColumnCount)) { $cellCount = $starts.Count }

  $rows = @()
  for ($i = $sep + 1; $i -lt $lines.Count; $i++) {
    $line = $lines[$i]
    if ($line.Trim() -eq '') { break }
    $cells = @()
    for ($c = 0; $c -lt $cellCount; $c++) {
      $s = $starts[$c]
      $e = if ($c -lt $starts.Count - 1) { $starts[$c + 1] } else { $line.Length }
      if ($s -ge $line.Length) {
        $cells += ''
      } else {
        $cells += $line.Substring($s, [Math]::Min($e - $s, $line.Length - $s)).Trim()
      }
    }
    $row = [pscustomobject]@{
      Name    = $cells[0]
      Id      = $cells[1]
      Version = ($cells[2] -replace '^[<>~]\s*', '')
    }
    if ($ColumnCount -ge 4) {
      $row | Add-Member -NotePropertyName Available -NotePropertyValue ($cells[3] -replace '^[<>~]\s*', '')
    }
    if ($cellCount -ge 5) {
      $row | Add-Member -NotePropertyName Source -NotePropertyValue $cells[4]
    }
    $rows += $row
  }
  return $rows
}

# Fallback used when the table version is empty or truncated: "winget export"
# produces JSON, which is neither localized nor truncated.
function Get-VersionFromExport([string]$Id, [string]$Src) {
  $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('winget-export-' + [guid]::NewGuid().ToString('N') + '.json')
  try {
    $null = Invoke-Winget @('export', '--output', $tmp, '--source', $Src, '--include-versions', '--accept-source-agreements', '--disable-interactivity') 300
    if (-not (Test-Path -LiteralPath $tmp)) { return '' }
    $json = Get-Content -LiteralPath $tmp -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($s in @($json.Sources)) {
      foreach ($pkg in @($s.Packages)) {
        if ([string]$pkg.PackageIdentifier -ieq $Id) { return [string]$pkg.Version }
      }
    }
    return ''
  } finally {
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
  }
}

# Availability probe (candidate (a) of spike.md, work/winget_package/spike.md):
# "winget upgrade --source <Src> --accept-source-agreements --disable-interactivity"
# lists every upgradable package of that source (no --id: with an id, winget
# would perform the upgrade instead of listing). Captured on LAB 203 (fr-FR,
# winget 1.30.320.0): exit 0, 4-column table (Name, Id, Version, Available —
# header token starts 0/26/47/58, 68-dash separator), Available is cell index
# 3; already-latest and ARP-only packages are absent rows. Position-based
# parsing only (ConvertFrom-WGTable 4); header labels are never matched.
# RETURNS the available version string, or '' when unknown. NEVER throws:
# probe failures degrade per Q3 — Classify-WG source_unreachable sleeps 5s
# and retries once, resource_in_use sleeps 5/15/30s (three retries), every
# other non-zero kind (including the $WG_NO_UPDATE benign family and
# $WG_NO_APPS) degrades immediately, and any caught error (incl. the 120s
# Invoke-Winget timeout) degrades to ''. Main-operation failures are NOT
# handled here and keep their existing propagation.
function Get-WPAvailableVersion([string]$Id, [string]$Src) {
  try {
    $netRetried = $false
    $busyDelays = @(5, 15, 30)
    $busyIdx = 0
    while ($true) {
      $r = Invoke-Winget @('upgrade', '--source', $Src, '--accept-source-agreements', '--disable-interactivity') 120
      if ($r.ExitCode -eq 0) {
        foreach ($row in @(ConvertFrom-WGTable $r.Output 4)) {
          if ([string]$row.Id -ieq $Id) {
            # With --source, winget omits the Source column (spike.md (a2));
            # when a Source cell is carried (the 5-column shape, spike.md
            # (a1)), the row must match the requested source exactly.
            if (($row.PSObject.Properties.Name -contains 'Source') -and ([string]$row.Source -ne '') -and ([string]$row.Source -ine $Src)) { continue }
            $avail = [string]$row.Available
            if ($avail.Contains([string][char]0x2026)) { return '' }
            return $avail
          }
        }
        return ''
      }
      if ($r.ExitCode -in $WG_NO_UPDATE) { return '' }
      $kind = Classify-WG $r.ExitCode $false
      if (($kind -eq 'source_unreachable') -and (-not $netRetried)) {
        $netRetried = $true
        Start-Sleep -Seconds 5
        continue
      }
      if (($kind -eq 'resource_in_use') -and ($busyIdx -lt $busyDelays.Count)) {
        Start-Sleep -Seconds $busyDelays[$busyIdx]
        $busyIdx++
        continue
      }
      return ''
    }
  } catch {
    return ''
  }
}

# Returns the installed state of one package, or $null when it is not installed.
# $WG_NO_APPS is the ONLY not-installed signal: a zero exit code whose output
# parses to no row, or to a row still carrying an empty version after the
# export fallback, is a parse failure and throws (via Throw-WGParseFailure)
# instead of returning a phantom empty-version state (#644). Both cases must
# fail closed at every caller (Read, install/update re-reads, uninstall
# verify-absence) rather than be mistaken for "not installed". Throws (via
# Throw-WGFailure) on any other winget failure.
function Get-WPState([string]$Id, [string]$Src) {
  $r = Invoke-Winget @('list', '--id', $Id, '--exact', '--source', $Src, '--accept-source-agreements', '--disable-interactivity') 120
  if ($r.ExitCode -eq $WG_NO_APPS) { return $null }
  if ($r.ExitCode -ne 0) { Throw-WGFailure $r ('winget list failed for ' + $Id + ' from ' + $Src) }

  $row = ConvertFrom-WGTable $r.Output | Select-Object -First 1
  if ($null -eq $row) {
    Throw-WGParseFailure $r ('winget list exited 0 but no row was parsed for ' + $Id + ' from ' + $Src + ': the output could not be parsed as a winget list table (only NO_APPLICATIONS_FOUND signals an absent package)')
  }
  $name = [string]$row.Name
  $ver  = [string]$row.Version
  # winget truncates long cells with an ellipsis when its output is redirected
  if ($ver -eq '' -or $ver.Contains([string][char]0x2026)) { $ver = Get-VersionFromExport $Id $Src }
  if ($ver -eq '' -or $ver.Contains([string][char]0x2026)) {
    Throw-WGParseFailure $r ('winget list exited 0 and a row was parsed for ' + $Id + ' from ' + $Src + ' but its installed version is empty or ellipsis-truncated after the winget export fallback: refusing to record an empty or truncated installed_version')
  }

  # Availability probe (Q1 always-probe): degrades to '' inside
  # Get-WPAvailableVersion and never fails this read (spike.md).
  $avail = Get-WPAvailableVersion $Id $Src

  return [ordered]@{
    package_id        = $Id
    source            = $Src
    installed_version = $ver
    available_version = $avail
    name              = $name
    reboot_required   = $false
  }
}
`

// ---------------------------------------------------------------------------
// PowerShell script templates
// ---------------------------------------------------------------------------
// Placeholders (replaced by wpReplace before execution):
//
//	@@ID@@       - psQuote(packageID)
//	@@SRC@@      - psQuote(source)
//	@@VER@@      - psQuote(version)   (empty string when not pinned)
//	@@OVERRIDE@@ - psQuote(override)  (empty string when not set)

const wpReadBody = `
$wpId  = @@ID@@
$wpSrc = @@SRC@@
if (-not (Assert-Winget)) { return }
try {
  # $null (not installed) is emitted as "data": null → drift (EC-3)
  Emit-OK (Get-WPState $wpId $wpSrc)
} catch {
  Emit-FromCatch $_ @{ package_id = $wpId; source = $wpSrc } $false
}
`

const wpInstallBody = `
$wpId  = @@ID@@
$wpSrc = @@SRC@@
$wpVer = @@VER@@
$wpOvr = @@OVERRIDE@@
if (-not (Assert-Winget)) { return }
$ctx = @{ package_id = $wpId; source = $wpSrc }
try {
  # EC-2: pre-flight existence check before install
  $existing = Get-WPState $wpId $wpSrc
  if ($null -ne $existing) {
    $existVer = [string]$existing['installed_version']
    $importId = $wpSrc + ':' + $wpId
    Emit-Err 'already_installed' ('Package ' + $wpId + ' is already installed (version ' + $existVer + ') from source ' + $wpSrc + '. Import with: terraform import windows_winget_package.<name> ' + $importId) @{ installed_version = $existVer }
    return
  }
  if (-not (Assert-WCFreeDiskSpace)) { return }

  $wgArgs = @('install', '--id', $wpId, '--exact', '--source', $wpSrc, '--silent', '--scope', 'machine',
              '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity')
  if ($wpVer -ne '') { $wgArgs += @('--version', $wpVer) }
  if ($wpOvr -ne '') { $wgArgs += @('--override', $wpOvr) }

  $r = Invoke-Winget $wgArgs 1800
  $reboot = $false
  if ($r.ExitCode -in $WG_REBOOT_OK) {
    $reboot = $true
  } elseif ($r.ExitCode -in $WG_NO_UPDATE) {
    # Race: the package appeared (or reached the requested version) between
    # the EC-2 pre-flight and the install — e.g. winget auto-upgraded an
    # existing install and reports UPDATE_NOT_APPLICABLE. Re-read below.
  } elseif ($r.ExitCode -ne 0) {
    Emit-WGErr $r.ExitCode ('winget install failed for ' + $wpId + ' from ' + $wpSrc) (Get-WGTail $r) ($wpVer -ne '') $ctx
    return
  }

  $state = Get-WPState $wpId $wpSrc
  if ($null -eq $state) {
    $state = [ordered]@{ package_id = $wpId; source = $wpSrc; installed_version = ''; available_version = ''; name = ''; reboot_required = $false }
  }
  $state['reboot_required'] = $reboot
  Emit-OK $state
} catch {
  Emit-FromCatch $_ $ctx ($wpVer -ne '')
}
`

const wpUpdateBody = `
$wpId  = @@ID@@
$wpSrc = @@SRC@@
$wpVer = @@VER@@
if (-not (Assert-Winget)) { return }
$ctx = @{ package_id = $wpId; source = $wpSrc }
try {
  $current = Get-WPState $wpId $wpSrc
  if ($null -eq $current) {
    Emit-Err 'unknown' ('Cannot update ' + $wpId + ': package is not currently installed.') $ctx
    return
  }
  if (-not (Assert-WCFreeDiskSpace)) { return }

  $wgArgs = @('upgrade', '--id', $wpId, '--exact', '--source', $wpSrc, '--silent', '--include-unknown',
              '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity')
  if ($wpVer -ne '') { $wgArgs += @('--version', $wpVer) }

  $r = Invoke-Winget $wgArgs 1800
  $reboot = $false
  if ($r.ExitCode -in $WG_REBOOT_OK) {
    $reboot = $true
  } elseif ($r.ExitCode -in $WG_NO_UPDATE) {
    # Already at the latest / requested version: nothing to do
  } elseif ($r.ExitCode -ne 0) {
    Emit-WGErr $r.ExitCode ('winget upgrade failed for ' + $wpId + ' from ' + $wpSrc) (Get-WGTail $r) ($wpVer -ne '') $ctx
    return
  }

  $state = Get-WPState $wpId $wpSrc
  if ($null -eq $state) {
    $state = [ordered]@{ package_id = $wpId; source = $wpSrc; installed_version = ''; available_version = ''; name = ''; reboot_required = $false }
  }
  $state['reboot_required'] = $reboot
  Emit-OK $state
} catch {
  Emit-FromCatch $_ $ctx ($wpVer -ne '')
}
`

const wpUninstallBody = `
$wpId  = @@ID@@
$wpSrc = @@SRC@@
if (-not (Assert-Winget)) { return }
$ctx = @{ package_id = $wpId; source = $wpSrc }
try {
  $r = Invoke-Winget @('uninstall', '--id', $wpId, '--exact', '--source', $wpSrc, '--silent',
                       '--accept-source-agreements', '--disable-interactivity') 1800
  $reboot = $false
  if ($r.ExitCode -eq $WG_NO_APPS) {
    # Nothing matched: the package is not installed. Absent is the desired
    # state for Delete, so report success for idempotency (EC-3) -- but
    # only once the re-read below confirms the package is really absent.
  } elseif ($r.ExitCode -in $WG_REBOOT_OK) {
    $reboot = $true
  } elseif ($r.ExitCode -ne 0) {
    Emit-WGErr $r.ExitCode ('winget uninstall failed for ' + $wpId + ' from ' + $wpSrc) (Get-WGTail $r) $false $ctx
    return
  }
  # #652 post-condition: an exit code of 0 (or NO_APPLICATIONS_FOUND) is
  # not proof the package is gone -- winget can report success while the
  # uninstaller leaves the package registered. Re-read and fail closed
  # on any detection (non-null state), retaining the resource in state
  # for a retry. Reboot-required exit codes skip the check: the package
  # may legitimately still be listed until the reboot completes, and
  # the reboot_required flag already tells the operator about it. The
  # failure path polls a few times (up to five retries, 2s apart, ~10s)
  # before failing: an uninstaller can still be finishing its cleanup
  # when the first re-read runs, and a transient detection right after
  # exit 0 must not fail a destroy that is about to converge. The happy
  # path (first re-read already absent) pays no settle delay.
  if (-not $reboot) {
    $state = Get-WPState $wpId $wpSrc
    $settleAttempt = 0
    while (($null -ne $state) -and ($settleAttempt -lt 5)) {
      Start-Sleep -Seconds 2
      $settleAttempt++
      $state = Get-WPState $wpId $wpSrc
    }
    if ($null -ne $state) {
      Emit-Err 'uninstall_not_converged' ('winget uninstall of ' + $wpId + ' from ' + $wpSrc + ' did not converge: the package is still installed (version ' + [string]$state['installed_version'] + ') after uninstall; the resource was left in state so a retry can converge it') @{ package_id = $wpId; source = $wpSrc; installed_version = [string]$state['installed_version'] }
      return
    }
  }
  Emit-OK ([ordered]@{ package_id = $wpId; source = $wpSrc; installed_version = ''; available_version = ''; name = ''; reboot_required = $reboot })
} catch {
  Emit-FromCatch $_ $ctx $false
}
`

// ---------------------------------------------------------------------------
// Internal JSON state model
// ---------------------------------------------------------------------------

// wpJSONState mirrors the PowerShell ordered hashtable emitted by every
// Emit-OK call in the winget package scripts.
type wpJSONState struct {
	PackageID        string `json:"package_id"`
	Source           string `json:"source"`
	InstalledVersion string `json:"installed_version"`
	AvailableVersion string `json:"available_version"`
	Name             string `json:"name"`
	RebootRequired   bool   `json:"reboot_required"`
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// wpMapKind translates the PS-side "kind" string into a WingetPackageErrorKind.
func wpMapKind(k string) WingetPackageErrorKind {
	switch WingetPackageErrorKind(k) {
	case WingetPackageErrorModuleMissing,
		WingetPackageErrorAlreadyInstalled,
		WingetPackageErrorVersionNotAvailable,
		WingetPackageErrorBlockedByPolicy,
		WingetPackageErrorPermission,
		WingetPackageErrorSourceUnreachable,
		WingetPackageErrorCatalogError,
		WingetPackageErrorResourceInUse,
		WingetPackageErrorUpgradeNotConverged,
		WingetPackageErrorInstallNotConverged,
		WingetPackageErrorUninstallNotConverged,
		WingetPackageErrorInsufficientDiskSpace:
		return WingetPackageErrorKind(k)
	default:
		return WingetPackageErrorUnknown
	}
}

// wpReplace substitutes @@PLACEHOLDER@@ tokens in tmpl with psQuote-escaped
// values. All user-controlled input is routed through psQuote to prevent
// PowerShell injection (EC-12).
func wpReplace(tmpl, id, src, ver, override string) string {
	return strings.NewReplacer(
		"@@ID@@", psQuote(id),
		"@@SRC@@", psQuote(src),
		"@@VER@@", psQuote(ver),
		"@@OVERRIDE@@", psQuote(override),
	).Replace(tmpl)
}

// parseWPState unmarshals the Data field of a psResponse into a
// *WingetPackageState. Returns (nil, nil) when resp.Data is JSON null,
// signalling that the package is not installed (EC-3 drift).
func parseWPState(resp *psResponse) (*WingetPackageState, error) {
	if resp.Data == nil || string(resp.Data) == "null" {
		return nil, nil
	}
	var js wpJSONState
	if err := json.Unmarshal(resp.Data, &js); err != nil {
		return nil, NewWingetPackageError(WingetPackageErrorUnknown,
			"failed to parse winget package state JSON", err, nil)
	}
	return &WingetPackageState{
		PackageID:        js.PackageID,
		Source:           js.Source,
		InstalledVersion: js.InstalledVersion,
		AvailableVersion: js.AvailableVersion,
		Name:             js.Name,
		RebootRequired:   js.RebootRequired,
	}, nil
}

// ---------------------------------------------------------------------------
// Core execution methods
// ---------------------------------------------------------------------------

// runWPEnvelope executes a winget script (prefixed with wpHeader) over SSH
// and parses the JSON envelope through the shared runEnvelope helper (#198).
// Transport errors that bypass Emit-Err (non-zero exit, context cancellation)
// are wrapped as WingetPackageErrorUnknown.
func (w *WingetPackageClientImpl) runWPEnvelope(ctx context.Context, op, pkgID, script string) (*psResponse, error) {
	baseContext := map[string]string{
		"package_id": pkgID,
		"host":       w.c.cfg.Host,
	}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runPowerShell(ctx, w.c, full)
		},
		op, wpHeader+"\n"+script, "", baseContext)
	if eerr == nil {
		return resp, nil
	}
	// Preserve the historical winget timeout message.
	if eerr.Stage == EnvelopeStageTimeout {
		eerr.Message = fmt.Sprintf("operation %q cancelled or timed out", op)
	}
	if eerr.Stage != EnvelopeStageRemote {
		return nil, NewWingetPackageError(WingetPackageErrorUnknown, eerr.Message, eerr.Cause, eerr.Context)
	}
	kind := wpMapKind(eerr.RemoteKind)
	return resp, NewWingetPackageError(kind, eerr.Message, nil, eerr.Context)
}

// runRetryable executes a winget script with automatic retry for:
//   - EC-10 (resource_in_use): up to 3 retries with 5 s / 15 s / 30 s back-off.
//   - EC-8  (source_unreachable): 1 retry after 5 s.
//
// All other errors are returned immediately.
func (w *WingetPackageClientImpl) runRetryable(ctx context.Context, op, pkgID, script string) (*psResponse, error) {
	riuDelays := []time.Duration{5 * time.Second, 15 * time.Second, 30 * time.Second}
	riuAttempts := 0
	netRetried := false

	for {
		resp, err := w.runWPEnvelope(ctx, op, pkgID, script)
		if err == nil {
			return resp, nil
		}

		// EC-10: winget transaction in progress — retry with exponential back-off
		if IsWingetPackageError(err, WingetPackageErrorResourceInUse) && riuAttempts < len(riuDelays) {
			delay := riuDelays[riuAttempts]
			riuAttempts++
			select {
			case <-ctx.Done():
				return nil, NewWingetPackageError(WingetPackageErrorUnknown,
					"context cancelled while waiting to retry (resource_in_use)",
					ctx.Err(),
					map[string]string{"operation": op, "package_id": pkgID})
			case <-time.After(delay):
				continue
			}
		}

		// EC-8: network/source failure — retry once after 5 s
		if IsWingetPackageError(err, WingetPackageErrorSourceUnreachable) && !netRetried {
			netRetried = true
			select {
			case <-ctx.Done():
				return nil, NewWingetPackageError(WingetPackageErrorUnknown,
					"context cancelled while waiting to retry (source_unreachable)",
					ctx.Err(),
					map[string]string{"operation": op, "package_id": pkgID})
			case <-time.After(5 * time.Second):
				continue
			}
		}

		return nil, err
	}
}

// ---------------------------------------------------------------------------
// WingetPackageClient interface implementation
// ---------------------------------------------------------------------------

// wpEmptyVersionError builds the #556 empty-version post-condition error
// for Install/Update (same kind per operation, distinct message/context).
// The install/upgrade scripts fabricate an empty state (Name == "") when
// their re-read misses the package entirely ("not detected" — retrying
// the apply may converge). A present row whose version winget cannot
// report (Name != "" but InstalledVersion == "", even after the export
// fallback) is "detected but undetectable": retrying will keep failing
// until the version becomes detectable, so the remediation differs. The
// distinction rides on the parsed state's Name (the fabricated empty
// state carries ""); the context records it as detected=true/false.
func wpEmptyVersionError(op, pkgID, desired string, state *WingetPackageState, kind WingetPackageErrorKind) error {
	detected := state != nil && state.Name != ""
	ectx := map[string]string{
		"package_id":        pkgID,
		"installed_version": "",
		"desired_version":   desired,
		"detected":          fmt.Sprintf("%t", detected),
	}
	if detected {
		return NewWingetPackageError(kind,
			fmt.Sprintf("winget %s of %q did not converge: the package is detected but its installed version could not be determined (winget reported no version; this will fail every %s until the version is detectable — inspect \"winget list\" output on the host)", op, pkgID, op),
			nil, ectx)
	}
	return NewWingetPackageError(kind,
		fmt.Sprintf("winget %s of %q did not converge: the package is not detected after %s (installed version is empty; re-run terraform apply to retry, and if it persists check the winget output on the host)", op, pkgID, op),
		nil, ectx)
}

// Install adds a new package via "winget install". The PowerShell script
// includes EC-1 (winget pre-flight) and EC-2 (existence pre-flight). Always
// uses --silent, --scope machine, and auto-accepts agreements.
//
// Returns (*WingetPackageState, nil) on success. RebootRequired = true signals
// that the host must be rebooted (EC-6); the caller emits a warning diagnostic.
func (w *WingetPackageClientImpl) Install(ctx context.Context, input WingetPackageInput) (*WingetPackageState, error) {
	script := wpReplace(wpInstallBody,
		input.PackageID, input.Source, input.Version, input.Override)
	resp, err := w.runRetryable(ctx, "Install", input.PackageID, script)
	if err != nil {
		return nil, err
	}
	state, err := parseWPState(resp)
	if err != nil {
		return nil, err
	}
	// #556 post-condition (mirrors Update): winget can exit 0 (or a benign
	// no-op code) yet leave the package undetected — the install script
	// fabricates an empty installed_version when its re-read misses — or
	// at a version other than the pin. Recording either as converged
	// would leave a state lie followed by perpetual No changes plans, so
	// both fail loudly as install_not_converged instead. TrackLatest
	// stays informational on Install (never a post-condition here).
	if state == nil || state.InstalledVersion == "" {
		return nil, wpEmptyVersionError("install", input.PackageID, input.Version, state, WingetPackageErrorInstallNotConverged)
	}
	if input.Version != "" && !WingetVersionsEqual(input.Version, state.InstalledVersion) {
		return nil, NewWingetPackageError(WingetPackageErrorInstallNotConverged,
			fmt.Sprintf("winget install of %q did not converge: version %q requested but %q is installed (re-run terraform apply to retry; if it persists, uninstall the package and install the requested version)", input.PackageID, input.Version, state.InstalledVersion),
			nil,
			map[string]string{"package_id": input.PackageID, "installed_version": state.InstalledVersion, "desired_version": input.Version})
	}
	return state, nil
}

// Read retrieves the current installed state via "winget list --exact".
// Returns (nil, nil) when the package is not installed (EC-3 drift handling —
// caller must call resp.State.RemoveResource).
func (w *WingetPackageClientImpl) Read(ctx context.Context, packageID, source string) (*WingetPackageState, error) {
	script := wpReplace(wpReadBody, packageID, source, "", "")
	resp, err := w.runWPEnvelope(ctx, "Read", packageID, script)
	if err != nil {
		return nil, err
	}
	return parseWPState(resp)
}

// WingetVersionCompare orders two winget version strings, returning
// -1, 0 or +1. Numeric head components are compared left-to-right with
// missing components counting as 0 ("7.7" == "7.7.0"); the first differing
// component decides regardless of remainders. When the numeric heads are
// equal, the remainders decide by ordinary Go string order (equal
// remainders compare 0). Invariant: WingetVersionCompare(a, b) == 0 iff
// WingetVersionsEqual(a, b), including the trailing-dot quirk where
// splitVersionHead("1.2.") yields remainder "." (so "1.2." > "1.2").
// Empty strings inherit the padded arithmetic: Compare("", "") == 0,
// Compare("", "1.0") == -1, Compare("", "0.0") == 0 — callers needing a
// conservative "clearly newer" test must use WingetVersionIsNewer.
func WingetVersionCompare(a, b string) int {
	if a == b {
		return 0
	}
	aNums, aRest := splitVersionHead(a)
	bNums, bRest := splitVersionHead(b)
	n := len(aNums)
	if len(bNums) > n {
		n = len(bNums)
	}
	for i := 0; i < n; i++ {
		var av, bv int
		if i < len(aNums) {
			av = aNums[i]
		}
		if i < len(bNums) {
			bv = bNums[i]
		}
		if av != bv {
			if av < bv {
				return -1
			}
			return 1
		}
	}
	switch {
	case aRest == bRest:
		return 0
	case aRest < bRest:
		return -1
	default:
		return 1
	}
}

// WingetVersionIsNewer reports whether available is strictly newer than
// installed under the conservative clearly-newer rule used for
// is_update_available, ModifyPlan's track branch and the tracked
// post-condition. It is deliberately stricter than
// WingetVersionCompare(available, installed) > 0: it returns true iff
// both strings are non-empty, their non-numeric remainders are equal,
// and the numeric head of available is strictly greater at the first
// differing (zero-padded) component. Equal-normalised versions
// ("7.7" vs "7.7.0"), older available versions, empty/unknown sides and
// differing remainders ("1.2-beta" vs "1.2", trailing-dot pairs) are all
// false — a conservative miss, never a spurious trigger or downgrade.
func WingetVersionIsNewer(available, installed string) bool {
	if available == "" || installed == "" {
		return false
	}
	aNums, aRest := splitVersionHead(available)
	iNums, iRest := splitVersionHead(installed)
	if aRest != iRest {
		return false
	}
	n := len(aNums)
	if len(iNums) > n {
		n = len(iNums)
	}
	for i := 0; i < n; i++ {
		var av, iv int
		if i < len(aNums) {
			av = aNums[i]
		}
		if i < len(iNums) {
			iv = iNums[i]
		}
		if av != iv {
			return av > iv
		}
	}
	return false
}

// WingetVersionsEqual reports whether a pinned winget version and an
// installed version denote the same release. Comparison is numeric per
// dot-separated component (missing components count as 0, so "7.7"
// matches "7.7.0"), and any non-numeric remainder must match exactly.
// A conservative false (unknown shapes) lets the caller attempt the
// upgrade and fail loudly rather than record a state lie.
func WingetVersionsEqual(pin, installed string) bool {
	if pin == installed {
		return true
	}
	pNums, pRest := splitVersionHead(pin)
	iNums, iRest := splitVersionHead(installed)
	if pRest != iRest {
		return false
	}
	n := len(pNums)
	if len(iNums) > n {
		n = len(iNums)
	}
	for i := 0; i < n; i++ {
		var p, iv int
		if i < len(pNums) {
			p = pNums[i]
		}
		if i < len(iNums) {
			iv = iNums[i]
		}
		if p != iv {
			return false
		}
	}
	return true
}

// splitVersionHead splits s into leading numeric dot-separated components
// and the remainder (including any separator that stopped the parse).
func splitVersionHead(s string) ([]int, string) {
	var nums []int
	rest := s
	for rest != "" {
		i := 0
		for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
			i++
		}
		if i == 0 {
			break
		}
		var v int
		for _, c := range rest[:i] {
			v = v*10 + int(c-'0')
		}
		nums = append(nums, v)
		rest = rest[i:]
		if rest == "" {
			break
		}
		if rest[0] != '.' {
			break
		}
		rest = rest[1:]
		if rest == "" {
			// Trailing dot: keep it in the remainder so "1.2." differs
			// from "1.2" rather than silently equating.
			rest = "."
			break
		}
	}
	return nums, rest
}

// Update applies a version change via "winget upgrade". When input.Version
// is "" (cleared to null in config), the command is run without --version to
// advance to the latest release.
//
// If the installed version already matches the desired version (race or
// external upgrade), the method is a no-op and returns the current state.
func (w *WingetPackageClientImpl) Update(ctx context.Context, input WingetPackageInput) (*WingetPackageState, error) {
	// EC-race: skip Update when the pinned version is already installed.
	if input.Version != "" {
		current, err := w.Read(ctx, input.PackageID, input.Source)
		if err != nil {
			return nil, err
		}
		if current != nil && WingetVersionsEqual(input.Version, current.InstalledVersion) {
			return current, nil
		}
	}

	script := wpReplace(wpUpdateBody, input.PackageID, input.Source, input.Version, "")
	resp, err := w.runRetryable(ctx, "Update", input.PackageID, script)
	if err != nil {
		return nil, err
	}
	state, err := parseWPState(resp)
	if err != nil {
		return nil, err
	}
	// #556: a fabricated-empty re-read (installed version empty or state
	// missing) after upgrade means the upgrade did nothing detectable —
	// pinned, tracked or legacy — so it fails loudly as
	// upgrade_not_converged instead of slipping past the guarded checks
	// below (which kept requiring InstalledVersion != ""). Previously an
	// unpinned empty-after-upgrade result was recorded as converged.
	if state == nil || state.InstalledVersion == "" {
		desired := input.Version
		if desired == "" {
			desired = "latest"
		}
		return nil, wpEmptyVersionError("upgrade", input.PackageID, desired, state, WingetPackageErrorUpgradeNotConverged)
	}
	// Post-condition: winget reports benign no-op codes when it cannot
	// move (e.g. installer-technology change requiring uninstall +
	// reinstall). Recording the pin as satisfied would leave a state lie
	// followed by perpetual No changes plans (aggressive CLI campaign,
	// 2026-11-17), so a pin that is still unmet is a loud error instead.
	if input.Version != "" &&
		!WingetVersionsEqual(input.Version, state.InstalledVersion) {
		return nil, NewWingetPackageError(WingetPackageErrorUpgradeNotConverged,
			fmt.Sprintf("winget upgrade of %q did not converge: version %q requested but %q is installed (winget cannot upgrade across installer technologies — uninstall the package and install the requested version)", input.PackageID, input.Version, state.InstalledVersion),
			nil,
			map[string]string{"package_id": input.PackageID, "installed_version": state.InstalledVersion, "desired_version": input.Version})
	}
	// Tracked post-condition (Q4): evaluated only for an unpinned tracked
	// upgrade (Version == "" && TrackLatest). The pinned branch above wins
	// whenever Version != "" (TrackLatest is ignored there), and a legacy
	// Version == "" && !TrackLatest call keeps today's upgrade-to-latest
	// behaviour with no post-condition except the missing/empty-version
	// detection above (#556). An empty AvailableVersion (probe
	// degraded / ARP-only) accepts: non-convergence cannot be proven.
	if input.Version == "" && input.TrackLatest && state != nil && state.InstalledVersion != "" &&
		state.AvailableVersion != "" && WingetVersionIsNewer(state.AvailableVersion, state.InstalledVersion) {
		return nil, NewWingetPackageError(WingetPackageErrorUpgradeNotConverged,
			fmt.Sprintf("winget upgrade of %q did not converge to the latest known version: still at version %q but catalog latest %q is available (re-run terraform apply to retry; if it persists, uninstall the package and install the latest version)", input.PackageID, state.InstalledVersion, state.AvailableVersion),
			nil,
			map[string]string{"package_id": input.PackageID, "installed_version": state.InstalledVersion, "available_version": state.AvailableVersion, "desired_version": "latest"})
	}
	return state, nil
}

// Uninstall removes the package via "winget uninstall". The NO_APPLICATIONS_FOUND
// exit code (nothing installed under the given id) is treated as success for
// idempotency (EC-3) only when the script's re-read confirms the package is
// absent (#652). Reboot exit codes are propagated via
// WingetPackageState.RebootRequired = true with nil error (EC-6) and skip the
// re-read post-condition.
func (w *WingetPackageClientImpl) Uninstall(ctx context.Context, packageID, source string) (*WingetPackageState, error) {
	script := wpReplace(wpUninstallBody, packageID, source, "", "")
	resp, err := w.runRetryable(ctx, "Uninstall", packageID, script)
	if err != nil {
		return nil, err
	}
	state, err := parseWPState(resp)
	if err != nil {
		return nil, err
	}
	// #652 Go-side post-condition (defence in depth behind the script's
	// non-null re-read check): a success payload that still describes an
	// installed package must fail as uninstall_not_converged instead of
	// being recorded as a converged destroy. The script's fabricated
	// empty success state carries InstalledVersion == "" and Name == "",
	// so "detected" here is InstalledVersion != "" or Name != "" (the
	// same detected signal wpEmptyVersionError uses for a real row whose
	// version winget could not report). RebootRequired exempts the check,
	// mirroring the script.
	if state != nil && !state.RebootRequired && (state.InstalledVersion != "" || state.Name != "") {
		return nil, NewWingetPackageError(WingetPackageErrorUninstallNotConverged,
			fmt.Sprintf("winget uninstall of %q did not converge: the package is still detected (installed version %q) after uninstall (re-run terraform apply to retry; if it persists, check \"winget list\" output on the host)", packageID, state.InstalledVersion),
			nil,
			map[string]string{"package_id": packageID, "installed_version": state.InstalledVersion})
	}
	return state, nil
}
