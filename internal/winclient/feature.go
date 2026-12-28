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
	"sort"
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

// featureSubfeaturePayload mirrors one observed sub-feature entry in a
// feature payload (#687).
type featureSubfeaturePayload struct {
	Name         string `json:"name"`
	InstallState string `json:"install_state"`
}

// flexibleSubfeatureList unmarshals a JSON array of sub-feature objects,
// a single bare object, or null. PowerShell's ConvertTo-Json collapses a
// one-element array to a bare object on some hosts, so a one-sub-feature
// tree must never fail to parse (mirrors flexibleStringList below for
// string lists).
type flexibleSubfeatureList []featureSubfeaturePayload

// UnmarshalJSON implements json.Unmarshaler for flexibleSubfeatureList.
func (f *flexibleSubfeatureList) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*f = nil
		return nil
	}
	var arr []featureSubfeaturePayload
	if err := json.Unmarshal(data, &arr); err == nil {
		*f = arr
		return nil
	}
	var single featureSubfeaturePayload
	if err := json.Unmarshal(data, &single); err != nil {
		return err
	}
	if single.Name == "" && single.InstallState == "" {
		*f = nil
		return nil
	}
	*f = []featureSubfeaturePayload{single}
	return nil
}

// featureDataPayload mirrors the JSON object returned by the read script.
type featureDataPayload struct {
	Name           string `json:"name"`
	DisplayName    string `json:"display_name"`
	Description    string `json:"description"`
	Installed      bool   `json:"installed"`
	InstallState   string `json:"install_state"`
	RestartPending bool   `json:"restart_pending"`
	// SubFeatures is present on Read and Install payloads (#687): the
	// observed recursive SubFeatures tree. Absent (nil) on legacy
	// payloads and on the Uninstall payload.
	SubFeatures flexibleSubfeatureList `json:"sub_features"`
	// ManagementTools is present only on the Install payload (#687):
	// the verified management-tools identity set. Absent/null (nil) on
	// Read payloads signals "not computed here" so the provider
	// preserves the persisted set; the Install script likewise emits
	// null when its host-side post-check scope came from the depth-1
	// pattern fallback (or management tools were not requested), so a
	// fallback install never overwrites a persisted Windows-resolved
	// identity set. A non-nil list is the identity-probe result and
	// stays authoritative, including an explicit empty list from a
	// legacy/stub payload (the current script cannot emit an
	// identity-path empty: probe-empty/intersection-empty is fallback).
	ManagementTools flexibleStringList `json:"management_tools"`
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
	info := &FeatureInfo{
		Name:           d.Name,
		DisplayName:    d.DisplayName,
		Description:    d.Description,
		Installed:      d.Installed,
		InstallState:   d.InstallState,
		RestartPending: d.RestartPending,
	}
	// #687 normalization: dedupe case-insensitively (first spelling wins)
	// and sort by name (case-insensitive, then exact) so persisted state
	// is deterministic regardless of host traversal order. A nil
	// ManagementTools slice stays nil (Read: not computed; Install
	// fallback scope: non-authoritative, see featureDataPayload); a
	// non-nil but empty slice stays empty-but-non-nil (identity Install:
	// authoritative).
	seenSub := map[string]bool{}
	for _, sf := range d.SubFeatures {
		name := strings.TrimSpace(sf.Name)
		if name == "" || seenSub[strings.ToLower(name)] {
			continue
		}
		seenSub[strings.ToLower(name)] = true
		info.SubFeatures = append(info.SubFeatures, FeatureSubfeatureState{Name: name, InstallState: sf.InstallState})
	}
	sort.Slice(info.SubFeatures, func(i, j int) bool {
		li, lj := strings.ToLower(info.SubFeatures[i].Name), strings.ToLower(info.SubFeatures[j].Name)
		if li != lj {
			return li < lj
		}
		return info.SubFeatures[i].Name < info.SubFeatures[j].Name
	})
	if d.ManagementTools != nil {
		info.ManagementTools = []string{}
		seenMgmt := map[string]bool{}
		for _, name := range d.ManagementTools {
			name = strings.TrimSpace(name)
			if name == "" || seenMgmt[strings.ToLower(name)] {
				continue
			}
			seenMgmt[strings.ToLower(name)] = true
			info.ManagementTools = append(info.ManagementTools, name)
		}
		sort.Slice(info.ManagementTools, func(i, j int) bool {
			li, lj := strings.ToLower(info.ManagementTools[i]), strings.ToLower(info.ManagementTools[j])
			if li != lj {
				return li < lj
			}
			return info.ManagementTools[i] < info.ManagementTools[j]
		})
	}
	return info
}

// psFeatureReadBody emits the feature data (or null when not found).
// #687: Read also walks the recursive SubFeatures tree (worklist over
// string[] names + seen-set dedupe, the same idiom as the install
// post-check) resolving each node's InstallState, so out-of-band
// sub-feature removal is observable at plan time instead of trusted
// from the parent alone. Order emitted here is host traversal order;
// Go normalizes to a deterministic name-sorted list (toFeatureInfo).
// No management-tools identity is computed on Read (the probe is
// install-time only); management_tools stays absent so the provider
// preserves the persisted verified set.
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
  $observedSubfeatures = @()
  $readNames = @()
  if ($f.SubFeatures) { $readNames = @($f.SubFeatures) }
  $readSeen = @{}
  while ($readNames.Count -gt 0) {
    $readName = [string]$readNames[0]
    $readNames = @($readNames | Select-Object -Skip 1)
    if ([string]::IsNullOrEmpty($readName)) { continue }
    if ($readSeen.Contains($readName)) { continue }
    $readSeen[$readName] = $true
    try {
      $sf = Get-WindowsFeature -Name $readName -ErrorAction Stop
    } catch {
      $msg = $_.Exception.Message
      Emit-Err (Classify-Feature $msg) $msg @{ name = $Name }
      return
    }
    if (-not $sf) {
      # Null-resolving node stays visible in the observed set with an
      # empty install_state instead of silently vanishing: the
      # provider drift loop treats anything != Installed as drift.
      $observedSubfeatures += ([ordered]@{ name = $readName; install_state = '' })
      continue
    }
    $observedName = $readName
    if ($sf.PSObject.Properties['Name'] -and -not [string]::IsNullOrEmpty([string]$sf.Name)) { $observedName = [string]$sf.Name }
    $observedSubfeatures += ([ordered]@{ name = $observedName; install_state = [string]$sf.InstallState })
    if ($sf.SubFeatures) { $readNames += @($sf.SubFeatures) }
  }
  Emit-OK ([ordered]@{
    name           = [string]$f.Name
    display_name   = [string]$f.DisplayName
    description    = [string]$f.Description
    installed      = ($f.InstallState -eq 'Installed')
    install_state  = [string]$f.InstallState
    restart_pending = [bool]$pending
    sub_features   = @($observedSubfeatures)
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
  # Management-tools identity probe (#687 C1), captured PRE-install:
  # Install-WindowsFeature -IncludeManagementTools -WhatIf reports the
  # Windows-resolved set the real install would apply (result
  # FeatureResult names, minus the parent itself; verified on LAB 203:
  # FeatureOperationResult carries FeatureResult[], and the legacy
  # .Feature property is absent/empty under -WhatIf. Under pwsh 7 (the
  # persistent-REPL host) FeatureResult items stringify to DisplayName
  # strings instead of Name objects, so the intersect below also
  # resolves probe strings through the tree walk's DisplayName map;
  # under powershell.exe 5.1 the items are objects whose Name is the
  # technical name). Verifying exactly that resolved
  # set — intersected below with the reachable SubFeatures tree —
  # replaces the old name-pattern scope, which could never cover
  # management tools whose names do not match *Mgmt*/*Management* and
  # (in its rejected recursive form) failed forever on depth-2 names
  # -IncludeManagementTools does not install (Web-Mgmt-Compat/Service).
  # The probe is strictly best-effort: any failure (exception, no
  # Feature list, empty/NoChangeNeeded on an already-converged install)
  # leaves $mgmtProbeNames empty and the post-check falls back to the
  # depth-1 pattern scope only (see fallback below) — an install must
  # never fail solely because this probe is empty or unreliable. The
  # -WhatIf payload shape is lab-verified (#687 tier B); the capture
  # tolerates feature objects (Name property), bare strings, and falls
  # back to the legacy Feature property when FeatureResult is absent.
  $mgmtProbeNames = @()
  if ($IncludeMgmt) {
    try {
      $probeParams = @{ Name = $Name; ErrorAction = 'Stop'; IncludeManagementTools = $true; WhatIf = $true }
      if (-not [string]::IsNullOrEmpty($Source)) { $probeParams['Source'] = $Source }
      $probe = Install-WindowsFeature @probeParams
      $probeItems = @()
      if ($probe -and $probe.PSObject.Properties['FeatureResult'] -and $probe.FeatureResult) {
        $probeItems = @($probe.FeatureResult)
      } elseif ($probe -and $probe.PSObject.Properties['Feature'] -and $probe.Feature) {
        $probeItems = @($probe.Feature)
      }
      if ($probeItems.Count -gt 0) {
        foreach ($pf in $probeItems) {
          $pn = ''
          if ($pf -is [string]) { $pn = [string]$pf }
          elseif ($pf.PSObject.Properties['Name']) { $pn = [string]$pf.Name }
          else { $pn = [string]$pf }
          if (-not [string]::IsNullOrEmpty($pn) -and $pn -ne $Name) { $mgmtProbeNames += $pn }
        }
      }
    } catch { $mgmtProbeNames = @() }
  }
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
  # Post-install sub-feature post-condition (#652, identity scope #687):
  # an Installed parent can still carry not-installed sub-features
  # (verified on LAB 203, Server 2025: Web-Server Installed with
  # Web-Ftp-Server Available), so trusting the parent re-read alone
  # records requested work as converged and no later plan retries it.
  # Re-resolve the recursive SubFeatures tree unconditionally (worklist
  # idiom from #662: string[] names, seen-set dedupe, nested names
  # enqueued, depth in the parallel $postDepths queue) so the observed
  # tree is persisted on every Create/Update even for parent-only
  # installs; the scope check below decides what must converge:
  #   - $IncludeSub: ALL recursive sub-features must converge.
  #   - $IncludeMgmt alone: exactly the verified identity set —
  #     $mgmtProbeNames captured pre-install, intersected with tree
  #     nodes reachable here (canonical tree spelling wins). NEVER a
  #     recursive *Mgmt* pattern check (#652/#687 lab evidence:
  #     Web-Mgmt-Compat/Service are depth-2 descendants that remain
  #     Available after a successful -IncludeManagementTools, so a
  #     recursive check fails forever).
  #   - Explicit FALLBACK (only when the identity set is empty: probe
  #     threw, returned no Feature list, reported NoChangeNeeded on an
  #     already-converged install, or no probed tool was reachable in
  #     the tree): today's depth-1 scope — DIRECT children matching
  #     *Mgmt*/*Management* — verified host-side for the post-check
  #     ONLY and NOT persisted as management_tools (the payload emits
  #     null for fallback installs, so a persisted Windows-resolved
  #     identity set survives a converged-host fallback install; the
  #     provider preserves prior state on Update and yields empty on
  #     Create). Probe-empty is fallback by design, so a genuinely
  #     resolved-but-empty identity set never occurs here. This keeps
  #     already-converged installs converging without an install ever
  #     failing solely because the probe is empty/unreliable.
  # RSAT-separate tools (capabilities/features outside this SubFeatures
  # tree, even when -IncludeManagementTools installs them for the
  # parent) are outside the intersected identity set and NOT covered here — a
  # documented limitation surfaced as a plan-time warning in the
  # provider (#687 C1); -IncludeManagementTools still installs what
  # Windows resolves for the parent. Converged means
  # InstallState=Installed, or InstallPending when the install result
  # itself reports a pending restart ($restartNeeded, or a
  # SuccessRestartRequired-family ExitCode): only then will the pending
  # reboot finish the install. Every other state is missing. Returning
  # here, before the deferred-reboot block below, means a post-check
  # failure never schedules a reboot.
  $missing = @()
  $observedSubfeatures = @()
  $observedStates = @{}
  $observedCanon = @{}
  $observedDisplayCanon = @{}
  $mgmtVerified = @()
  $mgmtFallback = @()
  $mgmtIdentityVerified = @()
  $mgmtScopeIsIdentity = $false
  $resolutionFailures = @()
  $mgmtProbeKeys = @{}
  foreach ($probeName in $mgmtProbeNames) { $mgmtProbeKeys[([string]$probeName).ToLowerInvariant()] = $true }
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
    if ([string]::IsNullOrEmpty($postName)) { continue }
    if ($postSeen.Contains($postName)) { continue }
    $postSeen[$postName] = $true
    # Per-node try/catch mirroring Read-Feature: a resolution failure
    # must not abort the whole install walk with no Emit-Err after the
    # host-side install already applied. Failures are recorded here
    # and scoped after the walk (see below): fatal (install_failed/
    # postcheck via $missing) only when the node is in the requested
    # scope; out-of-scope failures (parent-only observed walk) are
    # skipped from the observed payload by design.
    $isProbeNode = $mgmtProbeKeys.Contains($postName.ToLowerInvariant())
    $sf = $null
    $resolveErr = ''
    try {
      $sf = Get-WindowsFeature -Name $postName -ErrorAction Stop
    } catch {
      $resolveErr = $_.Exception.Message
    }
    if (-not $sf) {
      $fallbackMatch = ($postDepth -eq 1 -and (($postName -like '*Mgmt*') -or ($postName -like '*Management*')))
      $resolutionFailures += ([ordered]@{ name = $postName; depth = $postDepth; probe_match = [bool]$isProbeNode; fallback_match = [bool]$fallbackMatch; message = $resolveErr })
      continue
    }
    if ($sf.SubFeatures) {
      $postNames += @($sf.SubFeatures)
      foreach ($childName in @($sf.SubFeatures)) { $postDepths += ($postDepth + 1) }
    }
    $observedName = $postName
    if ($sf.PSObject.Properties['Name'] -and -not [string]::IsNullOrEmpty([string]$sf.Name)) { $observedName = [string]$sf.Name }
    $sfState = [string]$sf.InstallState
    $observedSubfeatures += ([ordered]@{ name = $observedName; install_state = $sfState })
    $observedStates[$observedName.ToLowerInvariant()] = $sfState
    $observedCanon[$observedName.ToLowerInvariant()] = $observedName
    if ($sf.PSObject.Properties['DisplayName'] -and -not [string]::IsNullOrEmpty([string]$sf.DisplayName)) { $observedDisplayCanon[([string]$sf.DisplayName).ToLowerInvariant()] = $observedName }
    if ($postDepth -eq 1 -and (($observedName -like '*Mgmt*') -or ($observedName -like '*Management*'))) { $mgmtFallback += $observedName }
  }
  if ($IncludeMgmt) {
    if ($mgmtProbeNames.Count -gt 0) {
      foreach ($pn in $mgmtProbeNames) {
        $pkey = ([string]$pn).ToLowerInvariant()
        if ($observedCanon.Contains($pkey)) { $mgmtVerified += $observedCanon[$pkey] }
        elseif ($observedDisplayCanon.Contains($pkey)) { $mgmtVerified += $observedDisplayCanon[$pkey] }
      }
    }
    if ($mgmtVerified.Count -gt 0) {
      $mgmtScopeIsIdentity = $true
      $mgmtIdentityVerified = @($mgmtVerified)
    } else {
      # Fallback scope gates the post-check below exactly as before,
      # but is not identity: $mgmtScopeIsIdentity stays $false so the
      # payload emits management_tools as null (non-authoritative).
      $mgmtVerified = @($mgmtFallback)
    }
  }
  if ($IncludeSub) {
    foreach ($obs in $observedSubfeatures) {
      $obsState = [string]$obs['install_state']
      $converged = ($obsState -eq 'Installed') -or ($obsState -eq 'InstallPending' -and $restartPending)
      if (-not $converged) { $missing += [string]$obs['name'] }
    }
  } elseif ($IncludeMgmt) {
    foreach ($verifiedName in $mgmtVerified) {
      $vState = [string]$observedStates[$verifiedName.ToLowerInvariant()]
      $converged = ($vState -eq 'Installed') -or ($vState -eq 'InstallPending' -and $restartPending)
      if (-not $converged) { $missing += $verifiedName }
    }
  }
  # Resolution failures collected during the walk: fatal only when the
  # node is in scope as computed above — every node under
  # $IncludeSub, a probe-matched identity node, or a depth-1 pattern
  # node when the fallback scope is the operative one. In-scope
  # failures join $missing so the Emit-Err below names them with
  # install_failed/phase=postcheck (before the deferred reboot).
  # Out-of-scope failures (parent-only observed walk) are skipped
  # consistently: not observed, not missing, never fatal.
  $mgmtResolvedKeys = @{}
  foreach ($verifiedName in $mgmtIdentityVerified) { $mgmtResolvedKeys[([string]$verifiedName).ToLowerInvariant()] = $true }
  foreach ($failure in $resolutionFailures) {
    $failureInScope = $false
    if ($IncludeSub) { $failureInScope = $true }
    elseif ($IncludeMgmt -and ($mgmtResolvedKeys.Contains(([string]$failure['name']).ToLowerInvariant()) -or $failure['probe_match'] -or ((-not $mgmtScopeIsIdentity) -and $failure['fallback_match']))) { $failureInScope = $true }
    if ($failureInScope) { $missing += [string]$failure['name'] }
  }
  if ($missing.Count -gt 0) {
    $missingJoined = ($missing -join ',')
    Emit-Err 'install_failed' ("Feature '" + $Name + "' did not converge: requested sub-features/management tools are not installed after install (post-check): " + $missingJoined + ". Retry the apply; if it persists, check the ServerManager/DISM logs on the host.") @{ name = $Name; phase = 'postcheck'; missing_subfeatures = $missingJoined }
    return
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
  # Persisted identity only: emit the verified set solely for the
  # identity path; fallback scope (or no mgmt request) emits null so
  # the provider preserves prior state on Update / empties on Create.
  $mgmtToolsPayload = $null
  if ($mgmtScopeIsIdentity) { $mgmtToolsPayload = @($mgmtIdentityVerified) }
  Emit-OK ([ordered]@{
    feature = [ordered]@{
      name = [string]$f.Name; display_name = [string]$f.DisplayName; description = [string]$f.Description
      installed = ($f.InstallState -eq 'Installed'); install_state = [string]$f.InstallState
      restart_pending = [bool]$pending
      sub_features = @($observedSubfeatures)
      management_tools = $mgmtToolsPayload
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
