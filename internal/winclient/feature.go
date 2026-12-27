// Package winclient: Windows feature CRUD over SSH.
//
// This file provides FeatureClient, the concrete WindowsFeatureClient used by
// the windows_feature Terraform resource. All operations execute PowerShell
// scripts wrapped in a JSON envelope (Emit-OK/Emit-Err) so stdout is
// machine-parseable regardless of Windows locale.
//
// Security invariants:
//   - feature name and source path are interpolated only through psQuote
//     (single-quoted PS literal) so $var / backtick / subexpression injection
//     is impossible.
//   - All scripts are sent via -EncodedCommand by Client.RunPowerShell.
package winclient

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// Compile-time assertion: FeatureClient satisfies WindowsFeatureClient.
var _ WindowsFeatureClient = (*FeatureClient)(nil)

// FeatureClient is the PowerShell/SSH-backed WindowsFeatureClient.
type FeatureClient struct {
	c *Client
}

// NewFeatureClient constructs a FeatureClient wrapping the given SSH Client.
func NewFeatureClient(c *Client) *FeatureClient { return &FeatureClient{c: c} }

// psFeatureHeader prepends Emit-OK/Emit-Err and Classify-Feature.
//
// Classify-Feature maps common Install-WindowsFeature/Get-WindowsFeature error
// substrings to FeatureErrorKind values. Detection is best-effort and
// substring-based because Windows error messages are localised; callers should
// fall back to FeatureErrorUnknown when the kind is empty.
const psFeatureHeader = psEnvelopePrelude + psClassifyPrelude + psWinclientFreeDiskGuard + psFeatureRemainder

// psFeatureRemainder Classifier and feature bodies stay here; envelope emitters come from the prelude.
const psFeatureRemainder = `function Classify-Feature([string]$Msg) {
  return (Classify-ByPatterns $Msg @(
    @('Access is denied|AccessDenied|not authorized', 'permission_denied'),
    @('source files could not be found|specify an alternate source|Source could not be found', 'source_missing'),
    @('depends on|parent feature|required feature', 'dependency_missing'),
    @('is not recognized|CommandNotFoundException|ServerManager', 'unsupported_sku'),
    @('No match was found|is not valid on this system|No feature', 'not_found'),
    @(@('parameter', 'invalid'), 'invalid_parameter')
  ))
}

function Test-PendingReboot {
  $paths = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired',
    'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
  )
  if (Test-Path $paths[0]) { return $true }
  if (Test-Path $paths[1]) { return $true }
  try {
    $sm = Get-ItemProperty -Path $paths[2] -ErrorAction Stop
    if ($sm.PSObject.Properties['PendingFileRenameOperations']) { return $true }
  } catch {}
  return $false
}

function Ensure-FeatureCmdlets {
  # Returns $false (after Emit-Err) instead of exiting the process: since
  # #81 this script may run inside a long-lived, reused PowerShell session,
  # where "exit" would kill that session instead of just this call. Callers
  # must check the return value and stop rather than fall through to
  # Get-WindowsFeature et al., which would otherwise overwrite the JSON
  # envelope already emitted here with a second, less specific error.
  if (-not (Get-Command Install-WindowsFeature -ErrorAction SilentlyContinue)) {
    Emit-Err 'unsupported_sku' 'Install-WindowsFeature is not available on this host. The ServerManager module ships with Windows Server only; on client SKUs use Enable-WindowsOptionalFeature instead.' @{}
    return $false
  }
  return $true
}
`

// featurePSResponse is the parsed JSON envelope for feature operations. It
// aliases the shared Envelope type so every resource parses the same shape
// through runEnvelope (#198).
type featurePSResponse = Envelope

// runFeaturePowerShell is the indirection used by FeatureClient. Tests can
// override it; production code must not.
var runFeaturePowerShell = func(ctx context.Context, c *Client, script string) (string, string, error) {
	return c.RunPowerShell(ctx, script)
}

// runFeatureEnvelope executes script (prepended with psFeatureHeader) and
// parses the JSON envelope through the shared runEnvelope helper (#198).
func (f *FeatureClient) runFeatureEnvelope(ctx context.Context, op, name, script string) (*featurePSResponse, error) {
	baseContext := map[string]string{"name": name, "host": f.c.cfg.Host}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runFeaturePowerShell(ctx, f.c, full)
		},
		op, psFeatureHeader+"\n"+script, "", baseContext)
	if eerr == nil {
		return resp, nil
	}

	// Context cancellation keeps the historical FeatureErrorTimeout kind and
	// message, which names the operation and points at long installs.
	// #568: the advice names the resource timeouts block, not the
	// provider timeout (which only bounds connection establishment).
	if eerr.Stage == EnvelopeStageTimeout {
		eerr.Message = fmt.Sprintf("operation %q on feature %q timed out or was cancelled (feature installs such as Web-Server can take many minutes; consider increasing the resource timeouts block, e.g. timeouts.create)", op, name)
		return nil, NewFeatureError(FeatureErrorTimeout, eerr.Message, eerr.Cause, eerr.Context)
	}
	if eerr.Stage != EnvelopeStageRemote {
		return nil, NewFeatureError(FeatureErrorUnknown, eerr.Message, eerr.Cause, eerr.Context)
	}
	kind := mapFeatureKind(eerr.RemoteKind)
	msg := eerr.Message
	if kind == FeatureErrorPermission {
		msg += " (Local Administrator on the target host is required.)"
	}
	return resp, NewFeatureError(kind, msg, nil, eerr.Context)
}

// mapFeatureKind translates the PS-side "kind" string to a typed FeatureErrorKind.
func mapFeatureKind(k string) FeatureErrorKind {
	switch k {
	case string(FeatureErrorNotFound),
		string(FeatureErrorPermission),
		string(FeatureErrorSourceMissing),
		string(FeatureErrorDependencyMissing),
		string(FeatureErrorUnsupportedSKU),
		string(FeatureErrorTimeout),
		string(FeatureErrorInvalidParameter),
		string(FeatureErrorInstallFailed),
		string(FeatureErrorUninstallFailed),
		string(FeatureErrorInsufficientDiskSpace):
		return FeatureErrorKind(k)
	default:
		return FeatureErrorUnknown
	}
}

// featureDataPayload mirrors the JSON object returned by the read script.
type featureDataPayload struct {
	Name           string `json:"name"`
	DisplayName    string `json:"display_name"`
	Description    string `json:"description"`
	Installed      bool   `json:"installed"`
	InstallState   string `json:"install_state"`
	RestartPending bool   `json:"restart_pending"`
}

// installDataPayload mirrors the JSON returned by Install/Uninstall scripts.
type installDataPayload struct {
	Feature         *featureDataPayload `json:"feature"`
	RestartNeeded   bool                `json:"restart_needed"`
	Success         bool                `json:"success"`
	ExitCode        string              `json:"exit_code"`
	RebootScheduled bool                `json:"reboot_scheduled"`
	// MissingSubfeatures is present only on the install payload (#652):
	// the requested sub-features/management tools the script post-check
	// still found not converged (empty when converged). The uninstall
	// payload never carries it. flexibleStringList absorbs the bare
	// string PowerShell's ConvertTo-Json can collapse a one-element
	// array to, so a legacy/stubbed payload can never fail to parse.
	MissingSubfeatures flexibleStringList `json:"missing_subfeatures"`
}

func toFeatureInfo(d *featureDataPayload) *FeatureInfo {
	if d == nil {
		return nil
	}
	return &FeatureInfo{
		Name:           d.Name,
		DisplayName:    d.DisplayName,
		Description:    d.Description,
		Installed:      d.Installed,
		InstallState:   d.InstallState,
		RestartPending: d.RestartPending,
	}
}

// psFeatureReadBody emits the feature data (or null when not found).
const psFeatureReadBody = `
function Read-Feature([string]$Name) {
  try {
    $f = Get-WindowsFeature -Name $Name -ErrorAction Stop
  } catch {
    $msg = $_.Exception.Message
    Emit-Err (Classify-Feature $msg) $msg @{ name = $Name }
    return
  }
  if (-not $f) { Emit-OK $null; return }
  $pending = Test-PendingReboot
  Emit-OK ([ordered]@{
    name           = [string]$f.Name
    display_name   = [string]$f.DisplayName
    description    = [string]$f.Description
    installed      = ($f.InstallState -eq 'Installed')
    install_state  = [string]$f.InstallState
    restart_pending = [bool]$pending
  })
}
`

// Read implements WindowsFeatureClient.Read.
func (f *FeatureClient) Read(ctx context.Context, name string) (*FeatureInfo, error) {
	if strings.TrimSpace(name) == "" {
		return nil, NewFeatureError(FeatureErrorInvalidParameter, "feature name is empty", nil, nil)
	}
	script := psFeatureReadBody + "\nif (Ensure-FeatureCmdlets) { Read-Feature -Name " + psQuote(name) + " }\n"
	resp, err := f.runFeatureEnvelope(ctx, "read", name, script)
	if err != nil {
		if IsFeatureError(err, FeatureErrorNotFound) {
			return nil, nil
		}
		return nil, err
	}
	if len(resp.Data) == 0 || string(resp.Data) == "null" {
		return nil, nil
	}
	var payload featureDataPayload
	if jerr := json.Unmarshal(resp.Data, &payload); jerr != nil {
		return nil, NewFeatureError(FeatureErrorUnknown, "failed to parse feature payload", jerr, map[string]string{"name": name})
	}
	return toFeatureInfo(&payload), nil
}

// psFeatureInstallBody installs a feature and emits the post-state plus the
// install result. Pre-checks for InstallState=Removed without -Source. The
// #662 free-disk preflight runs only when pending install work is detected
// (see the $needsWork gate in Run-Install).
const psFeatureInstallBody = `
function Run-Install([string]$Name, [bool]$IncludeSub, [bool]$IncludeMgmt, [string]$Source, [bool]$Restart) {
  try {
    $cur = Get-WindowsFeature -Name $Name -ErrorAction Stop
  } catch {
    $msg = $_.Exception.Message
    Emit-Err (Classify-Feature $msg) $msg @{ name = $Name; phase = 'precheck' }
    return
  }
  if (-not $cur) {
    Emit-Err 'not_found' ("Feature '" + $Name + "' was not found on this host.") @{ name = $Name }
    return
  }
  if ($cur.InstallState -eq 'Removed' -and [string]::IsNullOrEmpty($Source)) {
    Emit-Err 'source_missing' ("Feature '" + $Name + "' has install_state=Removed; an SxS/WIM 'source' path is required to install it.") @{ name = $Name; install_state = 'Removed' }
    return
  }
  # Pending-work gate for the free-disk preflight (#662): adopting an
  # already-installed feature (or an idempotent Update refresh) must not
  # fail insufficient_disk_space on a low-disk host when
  # Install-WindowsFeature would no-op. SubFeatures are a string[] of NAMES
  # (verified on LAB 203, Server 2025), not feature objects, so each name is
  # resolved with Get-WindowsFeature and its own SubFeatures are enqueued
  # (grandchildren covered); the seen set dedupes and prevents cycles.
  # Management tools are not reliably distinguishable from $cur alone (the
  # Get-WindowsFeature shape used here carries no separate marker for them),
  # so a requested $IncludeMgmt with an Installed parent is conservatively
  # treated as pending work.
  $needsWork = ($cur.InstallState -ne 'Installed')
  if ($IncludeSub -and $cur.SubFeatures) {
    $pendingNames = @($cur.SubFeatures)
    $seenNames = @{}
    while ($pendingNames.Count -gt 0) {
      $sfName = [string]$pendingNames[0]
      $pendingNames = @($pendingNames | Select-Object -Skip 1)
      if ($seenNames.Contains($sfName)) { continue }
      $seenNames[$sfName] = $true
      $sf = Get-WindowsFeature -Name $sfName -ErrorAction Stop
      if ([string]$sf.InstallState -ne 'Installed') { $needsWork = $true }
      if ($sf.SubFeatures) { $pendingNames += @($sf.SubFeatures) }
    }
  }
  if ($IncludeMgmt -and ($cur.InstallState -eq 'Installed')) { $needsWork = $true }
  if ($needsWork -and -not (Assert-WCFreeDiskSpace)) { return }
  $params = @{ Name = $Name; ErrorAction = 'Stop' }
  if ($IncludeSub)  { $params['IncludeAllSubFeature'] = $true }
  if ($IncludeMgmt) { $params['IncludeManagementTools'] = $true }
  # NOTE (#200): never pass -Restart to the cmdlet. A synchronous reboot would
  # land mid-call, killing the SSH session before the envelope is emitted and
  # Terraform records state. The reboot is deferred below instead.
  if (-not [string]::IsNullOrEmpty($Source)) { $params['Source'] = $Source }
  try {
    $r = Install-WindowsFeature @params
  } catch {
    $msg = $_.Exception.Message
    Emit-Err (Classify-Feature $msg) $msg @{ name = $Name; phase = 'install' }
    return
  }
  $restartNeeded = $false
  $rebootScheduled = $false
  $exitCode = ''
  $success = $true
  if ($r) {
    if ($r.PSObject.Properties['RestartNeeded']) { $restartNeeded = ($r.RestartNeeded -eq 'Yes' -or $r.RestartNeeded -eq $true -or $r.RestartNeeded -eq 1) }
    if ($r.PSObject.Properties['ExitCode'])      { $exitCode = [string]$r.ExitCode }
    if ($r.PSObject.Properties['Success'])       { $success = [bool]$r.Success }
  }
  $f = Get-WindowsFeature -Name $Name -ErrorAction Stop
  $pending = Test-PendingReboot -or $restartNeeded
  # Post-install sub-feature post-condition (#652): an Installed parent
  # can still carry not-installed sub-features (verified on LAB 203,
  # Server 2025: Web-Server Installed with Web-Ftp-Server Available),
  # so trusting the parent re-read alone records requested work as
  # converged and no later plan retries it. Re-resolve the recursive
  # SubFeatures tree with the same worklist idiom as the #662
  # pending-work predicate above (a string[] of names, not objects;
  # seen-set dedupe; nested names enqueued) and collect every in-scope
  # node that has not converged. Scope: $IncludeSub requires ALL
  # recursive sub-features; $IncludeMgmt alone requires only DIRECT
  # children of the parent (depth 1) whose names match
  # *Mgmt*/*Management* (-like is case-insensitive) — NOT every
  # *Mgmt*-named descendant. LAB 203 evidence: with Web-Server
  # installed, Install-WindowsFeature -Name Web-Server
  # -IncludeManagementTools -WhatIf reports Success/NoChangeNeeded
  # (nothing pending) while Web-Mgmt-Compat and Web-Mgmt-Service
  # (depth-2 descendants of Web-Mgmt-Tools) remain Available:
  # -IncludeManagementTools installs only the manifest-applicable
  # (direct) management tools, so a recursive *Mgmt* check would fail
  # every mgmt-only apply forever naming Compat/Service. Depth is
  # tracked in the parallel $postDepths queue (the parent's direct
  # children seed at depth 1, enqueued children at depth+1);
  # traversal still enqueues nested names in both modes and the scope
  # predicate alone decides what must converge. Neither flag skips
  # the check entirely (parent-only, as before); mgmt-only descendants
  # and management tools not reachable via this SubFeatures tree
  # (e.g. separate RSAT-style features) are not covered by the
  # post-check — a documented limitation; -IncludeManagementTools
  # still installs them. Converged means
  # InstallState=Installed, or InstallPending when the install result
  # itself reports a pending restart ($restartNeeded from
  # RestartNeeded, or a SuccessRestartRequired-family ExitCode): only
  # then will the pending reboot finish the install. Every other state
  # (Available, Removed, RemovePending, UninstallPending, empty) is
  # missing. Returning here, before the deferred-reboot block below,
  # means a post-check failure never schedules a reboot.
  $missing = @()
  if ($IncludeSub -or $IncludeMgmt) {
    $restartPending = ($restartNeeded -or ($exitCode -like '*RestartRequired*'))
    $postNames = @()
    $postDepths = @()
    if ($f -and $f.SubFeatures) {
      $postNames = @($f.SubFeatures)
      foreach ($seedName in $postNames) { $postDepths += 1 }
    }
    $postSeen = @{}
    while ($postNames.Count -gt 0) {
      $postName = [string]$postNames[0]
      $postDepth = [int]$postDepths[0]
      $postNames = @($postNames | Select-Object -Skip 1)
      $postDepths = @($postDepths | Select-Object -Skip 1)
      if ($postSeen.Contains($postName)) { continue }
      $postSeen[$postName] = $true
      $sf = Get-WindowsFeature -Name $postName -ErrorAction Stop
      if ($sf.SubFeatures) {
        $postNames += @($sf.SubFeatures)
        foreach ($childName in @($sf.SubFeatures)) { $postDepths += ($postDepth + 1) }
      }
      $inScope = $IncludeSub -or ($postDepth -eq 1 -and (($postName -like '*Mgmt*') -or ($postName -like '*Management*')))
      if (-not $inScope) { continue }
      $sfState = [string]$sf.InstallState
      $converged = ($sfState -eq 'Installed') -or ($sfState -eq 'InstallPending' -and $restartPending)
      if (-not $converged) { $missing += $postName }
    }
    if ($missing.Count -gt 0) {
      $missingJoined = ($missing -join ',')
      Emit-Err 'install_failed' ("Feature '" + $Name + "' did not converge: requested sub-features/management tools are not installed after install (post-check): " + $missingJoined + ". Retry the apply; if it persists, check the ServerManager/DISM logs on the host.") @{ name = $Name; phase = 'postcheck'; missing_subfeatures = $missingJoined }
      return
    }
  }
  # Deferred reboot (#200): when the caller opted in ($Restart), the cmdlet
  # result above reports RestartNeeded, and the operation succeeded ($success),
  # schedule a detached reboot 60s out so it lands after this resource's
  # session teardown and state write. The window is per-resource: enabling
  # restart=true on more than one resource in the same apply can still drop a
  # later in-flight SSH session on the same host, so opt in on at most one
  # resource per apply (or apply reboot-requiring features last/separately).
  # Best-effort: native shutdown.exe exit codes do not throw, so $LASTEXITCODE
  # is checked explicitly and a scheduling failure must not fail the
  # already-successful operation (restart_pending in state still lets the
  # operator reboot manually). Shutdown output is swallowed so the Emit-OK
  # envelope stays the last stdout line.
  if ($Restart -and $restartNeeded -and $success) {
    try { & shutdown.exe /r /t 60 /c "Terraform windows_feature: reboot after install ($Name)" /d p:4:1 2>&1 | Out-Null; if ($LASTEXITCODE -eq 0) { $rebootScheduled = $true } } catch { $rebootScheduled = $false }
  }
  Emit-OK ([ordered]@{
    feature = [ordered]@{
      name = [string]$f.Name; display_name = [string]$f.DisplayName; description = [string]$f.Description
      installed = ($f.InstallState -eq 'Installed'); install_state = [string]$f.InstallState
      restart_pending = [bool]$pending
    }
    restart_needed = [bool]$restartNeeded
    success = [bool]$success
    exit_code = [string]$exitCode
    reboot_scheduled = [bool]$rebootScheduled
    missing_subfeatures = @($missing)
  })
}
`

// Install implements WindowsFeatureClient.Install.
//
// The Restart flag is forwarded to the Run-Install script only as the gate
// for the deferred reboot (#200): the script never passes -Restart to
// Install-WindowsFeature itself.
func (f *FeatureClient) Install(ctx context.Context, in FeatureInput) (*FeatureInfo, *InstallResult, error) {
	if strings.TrimSpace(in.Name) == "" {
		return nil, nil, NewFeatureError(FeatureErrorInvalidParameter, "feature name is empty", nil, nil)
	}
	call := fmt.Sprintf("if (Ensure-FeatureCmdlets) { Run-Install -Name %s -IncludeSub:$%s -IncludeMgmt:$%s -Source %s -Restart:$%s }",
		psQuote(in.Name),
		psBool(in.IncludeSubFeatures),
		psBool(in.IncludeManagementTools),
		psQuote(in.Source),
		psBool(in.Restart),
	)
	script := psFeatureInstallBody + "\n" + call + "\n"
	resp, err := f.runFeatureEnvelope(ctx, "install", in.Name, script)
	if err != nil {
		return nil, nil, err
	}
	var payload installDataPayload
	if jerr := json.Unmarshal(resp.Data, &payload); jerr != nil {
		return nil, nil, NewFeatureError(FeatureErrorUnknown, "failed to parse install payload", jerr, map[string]string{"name": in.Name})
	}
	info := toFeatureInfo(payload.Feature)
	// #556 post-condition: the script always Emit-OKs with the cmdlet Result
	// (Success/ExitCode) plus a post-install re-read, so Go must fail loudly
	// when the cmdlet reported failure or the feature is not Installed.
	// Recording a not-installed feature as applied would leave a state lie
	// with an empty next plan that never retries the install.
	if !payload.Success || info == nil || !info.Installed {
		ectx := map[string]string{"name": in.Name, "exit_code": payload.ExitCode, "install_state": "<missing>"}
		if info != nil {
			ectx["install_state"] = info.InstallState
		}
		return nil, nil, NewFeatureError(FeatureErrorInstallFailed,
			fmt.Sprintf("install of feature %q did not converge: Success=%v, ExitCode=%q, observed install_state=%q (retry the apply; if it persists, check the ServerManager/DISM logs on the host)", in.Name, payload.Success, payload.ExitCode, ectx["install_state"]),
			nil, ectx)
	}
	// #652 post-condition (defence in depth): the script normally
	// Emit-Errs install_failed/phase=postcheck itself when requested
	// sub-features/management tools have not converged, but a stubbed
	// or legacy payload still Emit-OKing with a non-empty
	// missing_subfeatures list must fail the same way here instead of
	// recording the request as applied. Parent semantics above are
	// unchanged; with neither flag set the payload list is ignored.
	if (in.IncludeSubFeatures || in.IncludeManagementTools) && len(payload.MissingSubfeatures) > 0 {
		missingJoined := strings.Join(payload.MissingSubfeatures, ",")
		ectx := map[string]string{
			"name":                in.Name,
			"exit_code":           payload.ExitCode,
			"install_state":       info.InstallState,
			"phase":               "postcheck",
			"missing_subfeatures": missingJoined,
		}
		return nil, nil, NewFeatureError(FeatureErrorInstallFailed,
			fmt.Sprintf("install of feature %q did not converge: requested sub-features/management tools are not installed after install (post-check): %s (retry the apply; if it persists, check the ServerManager/DISM logs on the host)", in.Name, missingJoined),
			nil, ectx)
	}
	return info, &InstallResult{
		RestartNeeded:   payload.RestartNeeded,
		Success:         payload.Success,
		ExitCode:        payload.ExitCode,
		RebootScheduled: payload.RebootScheduled,
	}, nil
}

// psFeatureUninstallBody uninstalls a feature and reports post-state.
const psFeatureUninstallBody = `
function Run-Uninstall([string]$Name, [bool]$IncludeMgmt, [bool]$Restart) {
  try {
    $cur = Get-WindowsFeature -Name $Name -ErrorAction Stop
  } catch {
    $msg = $_.Exception.Message
    Emit-Err (Classify-Feature $msg) $msg @{ name = $Name; phase = 'precheck' }
    return
  }
  if (-not $cur) {
    Emit-OK ([ordered]@{
      feature = $null
      restart_needed = $false
      success = $true
      exit_code = 'NoChangeNeeded'
      reboot_scheduled = $false
    })
    return
  }
  $params = @{ Name = $Name; ErrorAction = 'Stop' }
  if ($IncludeMgmt) { $params['IncludeManagementTools'] = $true }
  # NOTE (#200): never pass -Restart to the cmdlet. A synchronous reboot would
  # land mid-call, killing the SSH session before the envelope is emitted and
  # Terraform records state. The reboot is deferred below instead.
  try {
    $r = Uninstall-WindowsFeature @params
  } catch {
    $msg = $_.Exception.Message
    Emit-Err (Classify-Feature $msg) $msg @{ name = $Name; phase = 'uninstall' }
    return
  }
  $restartNeeded = $false
  $rebootScheduled = $false
  $exitCode = ''
  $success = $true
  if ($r) {
    if ($r.PSObject.Properties['RestartNeeded']) { $restartNeeded = ($r.RestartNeeded -eq 'Yes' -or $r.RestartNeeded -eq $true -or $r.RestartNeeded -eq 1) }
    if ($r.PSObject.Properties['ExitCode'])      { $exitCode = [string]$r.ExitCode }
    if ($r.PSObject.Properties['Success'])       { $success = [bool]$r.Success }
  }
  $f = Get-WindowsFeature -Name $Name -ErrorAction Stop
  $pending = Test-PendingReboot -or $restartNeeded
  $payload = $null
  if ($f) {
    $payload = [ordered]@{
      name = [string]$f.Name; display_name = [string]$f.DisplayName; description = [string]$f.Description
      installed = ($f.InstallState -eq 'Installed'); install_state = [string]$f.InstallState
      restart_pending = [bool]$pending
    }
  }
  # Deferred reboot (#200): when the caller opted in ($Restart), the cmdlet
  # result above reports RestartNeeded, and the operation succeeded ($success),
  # schedule a detached reboot 60s out so it lands after this resource's
  # session teardown and state removal. The window is per-resource: enabling
  # restart=true on more than one resource in the same apply can still drop a
  # later in-flight SSH session on the same host, so opt in on at most one
  # resource per apply (or apply reboot-requiring features last/separately).
  # Best-effort: native shutdown.exe exit codes do not throw, so $LASTEXITCODE
  # is checked explicitly and a scheduling failure must not fail the
  # already-successful operation (restart_pending in state still lets the
  # operator reboot manually). Shutdown output is swallowed so the Emit-OK
  # envelope stays the last stdout line.
  if ($Restart -and $restartNeeded -and $success) {
    try { & shutdown.exe /r /t 60 /c "Terraform windows_feature: reboot after uninstall ($Name)" /d p:4:1 2>&1 | Out-Null; if ($LASTEXITCODE -eq 0) { $rebootScheduled = $true } } catch { $rebootScheduled = $false }
  }
  Emit-OK ([ordered]@{
    feature = $payload
    restart_needed = [bool]$restartNeeded
    success = [bool]$success
    exit_code = [string]$exitCode
    reboot_scheduled = [bool]$rebootScheduled
  })
}
`

// Uninstall implements WindowsFeatureClient.Uninstall.
//
// The Restart flag is forwarded to the Run-Uninstall script only as the gate
// for the deferred reboot (#200): the script never passes -Restart to
// Uninstall-WindowsFeature itself.
func (f *FeatureClient) Uninstall(ctx context.Context, in FeatureInput) (*FeatureInfo, *InstallResult, error) {
	if strings.TrimSpace(in.Name) == "" {
		return nil, nil, NewFeatureError(FeatureErrorInvalidParameter, "feature name is empty", nil, nil)
	}
	call := fmt.Sprintf("if (Ensure-FeatureCmdlets) { Run-Uninstall -Name %s -IncludeMgmt:$%s -Restart:$%s }",
		psQuote(in.Name),
		psBool(in.IncludeManagementTools),
		psBool(in.Restart),
	)
	script := psFeatureUninstallBody + "\n" + call + "\n"
	resp, err := f.runFeatureEnvelope(ctx, "uninstall", in.Name, script)
	if err != nil {
		return nil, nil, err
	}
	var payload installDataPayload
	if jerr := json.Unmarshal(resp.Data, &payload); jerr != nil {
		return nil, nil, NewFeatureError(FeatureErrorUnknown, "failed to parse uninstall payload", jerr, map[string]string{"name": in.Name})
	}
	info := toFeatureInfo(payload.Feature)
	// #556 post-condition: fail loudly when the cmdlet reported failure or
	// the post-uninstall re-read still shows the feature Installed. A nil
	// info with Success=true is the already-absent no-op path and stays a
	// success (idempotent Delete).
	if !payload.Success || (info != nil && info.Installed) {
		ectx := map[string]string{"name": in.Name, "exit_code": payload.ExitCode, "install_state": "<missing>"}
		if info != nil {
			ectx["install_state"] = info.InstallState
		}
		return nil, nil, NewFeatureError(FeatureErrorUninstallFailed,
			fmt.Sprintf("uninstall of feature %q did not converge: Success=%v, ExitCode=%q, observed install_state=%q (retry the apply; if it persists, check the ServerManager/DISM logs on the host)", in.Name, payload.Success, payload.ExitCode, ectx["install_state"]),
			nil, ectx)
	}
	return info, &InstallResult{
		RestartNeeded:   payload.RestartNeeded,
		Success:         payload.Success,
		ExitCode:        payload.ExitCode,
		RebootScheduled: payload.RebootScheduled,
	}, nil
}

// psBool returns "true" / "false" — used to render PowerShell switch values.
func psBool(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
