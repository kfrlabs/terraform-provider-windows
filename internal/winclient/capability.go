// Package winclient: Windows capability (Feature on Demand) CRUD over SSH.
//
// This file provides CapabilityClient, the concrete client used by the
// windows_capability Terraform resource and its twin data source (the twin
// data source lands in Phase 5.5 of this delivery, in the same PR, and
// reuses this client's Read contract as-is). Operations
// execute PowerShell scripts wrapped in a JSON envelope (Emit-OK/Emit-Err)
// so stdout is machine-parseable regardless of Windows locale, backed by the
// DISM cmdlets Get/Add/Remove-WindowsCapability.
//
// Security invariants:
//   - Every user-supplied value (name, source) is interpolated only through
//     psQuote (single-quoted PS literal) so $var / backtick / subexpression
//     injection is impossible.
//   - All scripts are sent via -EncodedCommand by Client.RunPowerShell.
//   - Scripts must never exit the shared persistent PowerShell session; the
//     cmdlets guard returns instead so a missing DISM module surfaces as a
//     typed error rather than a dead session.
//   - Add-/Remove-WindowsCapability have no -Restart parameter and it is
//     never passed; a restart requirement is reported via restart_pending
//     and the provider never reboots automatically.
package winclient

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// CapabilityClient is the interface for creating, reading, updating, and
// deleting Windows capabilities (Features on Demand) over SSH.
//
// Error conventions:
//   - Read returns (nil, nil) only when the host catalog enumerates no
//     object for the name (CapabilityErrorNotFound); every catalog-known
//     capability is returned whatever its State (including NotPresent and
//     the pending states), so the twin data source (Phase 5.5 of this
//     delivery, same PR) can gate on InstallState. The resource Read
//     handler removes the resource when Read returns (nil, nil) or
//     InstallState is NotPresent. A catalog-known NotPresent capability
//     returns its real (non-empty) host Name, whereas a name absent from
//     the catalog comes back with an empty/null Name (Windows Server
//     2025 Get-WindowsCapability quirk) — that empty Name is the
//     catalog-absent signal and is mapped to the same (nil, nil)
//     not-found result, never to a state carrying an empty Name.
//   - Create/Update are idempotent installs: an already Installed
//     capability skips Add-WindowsCapability entirely. A post-install
//     InstallPending/UninstallPending is a retryable transitional_state
//     error, never a silent success; a post-install Staged is accepted
//     only when a restart is pending (see the apply script).
//   - Delete is idempotent: a NotPresent or unenumerated capability is a
//     silent no-op success. Removal is verified: a post-remove Installed
//     state is a remove_failed error (in the PowerShell script, in this
//     client's Delete, and guarded again in the provider handler), never
//     a silent success that orphans the capability. A post-remove
//     UninstallPending state is instead a successful removal: the Remove
//     cmdlet succeeded and CBS is settling the uninstall asynchronously,
//     so failing the destroy would leave a dangling resource (mirrors
//     windows_feature Uninstall and windows_language_pack Delete, which
//     do not fail a pending-removal post-state); a pre-check
//     UninstallPending on a destroy retry is likewise an idempotent
//     success. Both pending-removal acceptances force RestartPending
//     (see below), while InstallPending remains a transitional_state
//     error. Delete returns the observed state (when non-nil) as the
//     restart side-channel: after a remove that reports RestartNeeded
//     or leaves a pending-reboot flag, RestartPending is true so the
//     provider can emit its reboot-required warning even though the
//     resource leaves state.
type CapabilityClient interface {
	// Create installs the capability if not already present and returns
	// the post-install observed state.
	Create(ctx context.Context, input CapabilityInput) (*CapabilityState, error)

	// Read retrieves the observed state of the named capability.
	//
	// Returns (nil, nil) when the host enumerates no object for the name
	// (drift signal for the resource; a hard not_found error for the twin
	// data source landing in Phase 5.5 of this delivery, same PR).
	Read(ctx context.Context, name string) (*CapabilityState, error)

	// Update converges the capability in place (name is ForceNew, so
	// source/limit_access changes reach Update — as does the provider's
	// ModifyPlan-forced convergence for a persisted non-Installed state
	// with no restart pending, #622) and returns the observed state.
	Update(ctx context.Context, input CapabilityInput) (*CapabilityState, error)

	// Delete removes the capability if present and verifies the removal.
	// Idempotent: a missing capability is a silent no-op success; a
	// post-remove Installed state is a remove_failed error; a
	// post-remove or pre-check UninstallPending state is a successful
	// removal (settling CBS uninstall) with RestartPending set.
	Delete(ctx context.Context, name string) (*CapabilityState, error)
}

// Compile-time assertion: CapabilityClientImpl satisfies CapabilityClient.
var _ CapabilityClient = (*CapabilityClientImpl)(nil)

// CapabilityClientImpl is the PowerShell/SSH-backed CapabilityClient.
type CapabilityClientImpl struct {
	c *Client
}

// NewCapabilityClient constructs a CapabilityClientImpl wrapping the given
// SSH Client.
func NewCapabilityClient(c *Client) *CapabilityClientImpl {
	return &CapabilityClientImpl{c: c}
}

// runCapabilityPowerShell is the indirection used by CapabilityClientImpl.
// Tests can override it; production code must not.
var runCapabilityPowerShell = func(ctx context.Context, c *Client, script string) (string, string, error) {
	return c.RunPowerShell(ctx, script)
}

// capabilityPSResponse is the parsed JSON envelope for capability
// operations. It aliases the shared Envelope type so every resource parses
// the same shape through runEnvelope (#198).
type capabilityPSResponse = Envelope

// psCapabilityHeader prepends Emit-OK/Emit-Err and Classify-Capability.
//
// Classify-Capability maps common DISM cmdlet error substrings to
// CapabilityErrorKind values. Detection is best-effort and substring-based
// because Windows error messages are localised; callers fall back to a
// phase-specific kind (install_failed / remove_failed) when the classifier
// returns "unknown".
const psCapabilityHeader = psEnvelopePrelude + psClassifyPrelude + psWinclientFreeDiskGuard + psCapabilityRemainder

// psCapabilityRemainder holds the classifier, the pending-reboot probe, the
// cmdlets guard and the payload converter. Envelope emitters come from the
// prelude.
const psCapabilityRemainder = `function Classify-Capability([string]$Msg) {
  return (Classify-ByPatterns $Msg @(
    @('Access is denied|AccessDenied|not authorized|requires elevation|run as administrator|0x80070005', 'permission_denied'),
    @('CommandNotFoundException|is not recognized as the name of a cmdlet', 'module_missing'),
    @('InstallPending|UninstallPending|operation is in progress|already in progress|servicing.*in progress', 'transitional_state'),
    @('0x800f081f|source files could not be found|specify an alternate source|source.*(not found|could not be found|cannot find|does not exist)', 'source_missing'),
    @('0x800f0906|0x800f0950|0x800f0806|download.*(fail|failed|error)|Windows Update.*(fail|unreachable|cannot connect|could not connect)', 'download_failed'),
    @('No match was found|No capability.*found|capability.*(not found|could not be found)|cannot be found.*capability|is not a valid capability|unknown capability', 'not_found'),
    @('invalid.*(parameter|argument)|parameter.*invalid', 'invalid_parameter'),
    @('remove.*(fail|failed|error|cannot|unable)|uninstall.*(fail|failed|error|cannot|unable)', 'remove_failed'),
    @('install.*(fail|failed|error|cannot|unable)|add.*(fail|failed|error|cannot|unable)|0x800f', 'install_failed')
  ))
}

function Test-CapabilityRebootPending {
  if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { return $true }
  if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { return $true }
  try {
    $sm = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop
    if ($sm.PSObject.Properties['PendingFileRenameOperations']) { return $true }
  } catch {}
  return $false
}

function Ensure-CapabilityCmdlets {
  # Returns $false (after Emit-Err) instead of exiting the process: since
  # #81 this script may run inside a long-lived, reused PowerShell session,
  # where "exit" would kill that session instead of just this call. Callers
  # must check the return value and stop rather than fall through to
  # Get-WindowsCapability et al., which would otherwise overwrite the JSON
  # envelope already emitted here with a second, less specific error.
  if (-not (Get-Command Add-WindowsCapability -ErrorAction SilentlyContinue)) {
    Emit-Err 'module_missing' 'The DISM PowerShell cmdlets (Add/Get/Remove-WindowsCapability) are not available on this host. windows_capability requires a full Windows 10 / Windows Server 2016 or later installation with the DISM module; Nano/minimal images and WinPE are not supported.' @{}
    return $false
  }
  return $true
}

function ConvertTo-CapabilityData($Cap, [bool]$Pending) {
  if (-not $Cap) { return $null }
  return [ordered]@{
    name            = [string]$Cap.Name
    display_name    = [string]$Cap.DisplayName
    installed       = ([string]$Cap.State -eq 'Installed')
    install_state   = [string]$Cap.State
    restart_pending = [bool]$Pending
  }
}
`

// runCapabilityEnvelope executes script (prepended with psCapabilityHeader)
// and parses the JSON envelope through the shared runEnvelope helper (#198).
func (c *CapabilityClientImpl) runCapabilityEnvelope(ctx context.Context, op, name, script string) (*capabilityPSResponse, error) {
	baseContext := map[string]string{"name": name, "host": c.c.cfg.Host}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runCapabilityPowerShell(ctx, c.c, full)
		},
		op, psCapabilityHeader+"\n"+script, "", baseContext)
	if eerr == nil {
		return resp, nil
	}

	// Context cancellation keeps the CapabilityErrorTimeout kind and a
	// message explaining that capability installs can take many minutes.
	if eerr.Stage == EnvelopeStageTimeout {
		eerr.Message = fmt.Sprintf("operation %q on capability %q timed out or was cancelled (capability installs can take many minutes; consider increasing the resource timeouts block, e.g. timeouts.create — the provider timeout only bounds connection establishment)", op, name)
		return nil, NewCapabilityError(CapabilityErrorTimeout, eerr.Message, eerr.Cause, eerr.Context)
	}
	if eerr.Stage != EnvelopeStageRemote {
		return nil, NewCapabilityError(CapabilityErrorUnknown, eerr.Message, eerr.Cause, eerr.Context)
	}
	kind := mapCapabilityKind(eerr.RemoteKind)
	msg := eerr.Message
	switch kind {
	case CapabilityErrorPermissionDenied:
		msg += " (Local Administrator on the target host is required.)"
	case CapabilityErrorSourceMissing:
		msg += ` (Check the -Source payload location on the target host; see C:\Windows\Logs\DISM\dism.log.)`
	case CapabilityErrorDownloadFailed:
		msg += ` (DISM could not reach a payload source; see C:\Windows\Logs\DISM\dism.log and C:\Windows\Logs\CBS\CBS.log.)`
	}
	return resp, NewCapabilityError(kind, msg, nil, eerr.Context)
}

// mapCapabilityKind translates the PS-side "kind" string to a typed
// CapabilityErrorKind.
func mapCapabilityKind(k string) CapabilityErrorKind {
	switch k {
	case string(CapabilityErrorNotFound),
		string(CapabilityErrorPermissionDenied),
		string(CapabilityErrorSourceMissing),
		string(CapabilityErrorInvalidParameter),
		string(CapabilityErrorInstallFailed),
		string(CapabilityErrorDownloadFailed),
		string(CapabilityErrorRemoveFailed),
		string(CapabilityErrorModuleMissing),
		string(CapabilityErrorTransitionalState),
		string(CapabilityErrorTimeout),
		string(CapabilityErrorInsufficientDiskSpace):
		return CapabilityErrorKind(k)
	default:
		return CapabilityErrorUnknown
	}
}

// capabilityDataPayload mirrors the JSON object returned for one capability.
type capabilityDataPayload struct {
	Name           string `json:"name"`
	DisplayName    string `json:"display_name"`
	Installed      bool   `json:"installed"`
	InstallState   string `json:"install_state"`
	RestartPending bool   `json:"restart_pending"`
}

// capabilityApplyPayload mirrors the JSON returned by the apply/remove
// scripts: the post-operation capability (or null), plus the restart and
// online side-channels probed from the cmdlet result.
type capabilityApplyPayload struct {
	Capability     *capabilityDataPayload `json:"capability"`
	RestartNeeded  bool                   `json:"restart_needed"`
	RestartPending bool                   `json:"restart_pending"`
	Online         *bool                  `json:"online"`
	Removed        bool                   `json:"removed"`
}

// toCapabilityState projects a capabilityDataPayload onto a CapabilityState.
// Installed is derived from InstallState so the invariant "installed is
// true exactly when install_state is Installed" holds even if a payload
// disagrees with itself.
func toCapabilityState(d *capabilityDataPayload) *CapabilityState {
	if d == nil {
		return nil
	}
	st := &CapabilityState{
		Name:           d.Name,
		DisplayName:    d.DisplayName,
		Installed:      d.Installed,
		InstallState:   CapabilityInstallState(d.InstallState),
		RestartPending: d.RestartPending,
	}
	if d.InstallState != "" {
		st.Installed = d.InstallState == string(CapabilityInstallStateInstalled)
	}
	return st
}

// stateFromCapabilityPayload folds an apply/remove payload into a
// CapabilityState, OR-ing the restart side-channels together and mirroring
// the configured source/limit_access from the input. Returns nil when the
// payload carries no capability object.
func stateFromCapabilityPayload(p *capabilityApplyPayload, in CapabilityInput) *CapabilityState {
	if p == nil || p.Capability == nil {
		return nil
	}
	st := toCapabilityState(p.Capability)
	st.RestartPending = st.RestartPending || p.RestartPending || p.RestartNeeded
	st.Source = in.Source
	st.LimitAccess = in.LimitAccess
	return st
}

// psCapabilityReadBody emits the capability data (or null when the host
// catalog enumerates no object for the name). On Windows Server 2025 a
// catalog-absent name does not return $null or an error: Get returns a
// non-null object with Name=$null/State=NotPresent, while a catalog-known
// NotPresent capability (e.g. WMIC~~~~) returns its real Name. An
// empty/whitespace host Name is therefore the catalog-absent signal and
// maps to the same Emit-OK $null not-found result as a $null Get.
const psCapabilityReadBody = `
function Read-Capability([string]$Name) {
  try {
    $cap = Get-WindowsCapability -Online -Name $Name -ErrorAction Stop
  } catch {
    $msg = $_.Exception.Message
    Emit-Err (Classify-Capability $msg) $msg @{ name = $Name; phase = 'read' }
    return
  }
  if (-not $cap) { Emit-OK $null; return }
  if ([string]::IsNullOrWhiteSpace([string]$cap.Name)) { Emit-OK $null; return }
  $pending = Test-CapabilityRebootPending
  Emit-OK (ConvertTo-CapabilityData $cap $pending)
}
`

// Read implements CapabilityClient.Read.
//
// Returns (nil, nil) only when the host enumerates no object for the name
// (a $null Get result, a typed not_found error, or a non-null payload
// whose host Name is empty/whitespace — the catalog-absent representation
// on Windows Server 2025); every catalog-known capability is returned
// whatever its State, including a real-Name NotPresent.
func (c *CapabilityClientImpl) Read(ctx context.Context, name string) (*CapabilityState, error) {
	if strings.TrimSpace(name) == "" {
		return nil, NewCapabilityError(CapabilityErrorInvalidParameter, "capability name is empty", nil, nil)
	}
	script := psCapabilityReadBody + "\nif (Ensure-CapabilityCmdlets) { Read-Capability -Name " + psQuote(name) + " }\n"
	resp, err := c.runCapabilityEnvelope(ctx, "read", name, script)
	if err != nil {
		if IsCapabilityError(err, CapabilityErrorNotFound) {
			return nil, nil
		}
		return nil, err
	}
	if len(resp.Data) == 0 || string(resp.Data) == "null" {
		return nil, nil
	}
	var payload capabilityDataPayload
	if jerr := json.Unmarshal(resp.Data, &payload); jerr != nil {
		return nil, NewCapabilityError(CapabilityErrorUnknown, "failed to parse capability payload", jerr, map[string]string{"name": name})
	}
	// Defense in depth behind the host-side check in
	// psCapabilityReadBody (and the only line of defence when a payload
	// reaches Go directly): an empty/whitespace host Name means the name
	// is absent from the host catalog, even when State says NotPresent.
	// Returning a CapabilityState here would let callers fabricate a
	// catalog-known NotPresent capability (installed=false under the
	// configured name) for a name that exists in no catalog. A
	// catalog-known NotPresent capability carries its real Name and is
	// returned below unchanged.
	if strings.TrimSpace(payload.Name) == "" {
		return nil, nil
	}
	return toCapabilityState(&payload), nil
}

// psCapabilityApplyBody installs a capability idempotently and emits the
// post-check state plus the restart side-channel. It pre-checks the current
// State (a $null or empty-Name Get result is a catalog-absent not_found
// before any Add attempt; the post-check carries the same guard), skips
// Add when already Installed, refuses to race a transitional
// CBS operation, guards limit_access/source before Add, and treats an
// Online=$false result or a NotPresent post-check as an install/download
// failure (DISM can fail silently). A post-check InstallPending (like
// UninstallPending) is a retryable transitional_state error: accepting it
// would persist installed=false/InstallPending with an empty next plan
// that never converges. A post-check Staged is accepted only when a
// restart is pending (RestartNeeded or the pending-reboot probe), so the
// provider persists it paired with the reboot-required warning; a Staged
// result with no restart requirement means the install did not converge
// and is an install_failed error. Never passes -Restart: the cmdlets
// have no such parameter, and the provider never reboots automatically.
const psCapabilityApplyBody = `
function Invoke-CapabilityApply([string]$Name, [string]$Source, [bool]$LimitAccess) {
  $cur = $null
  try {
    $cur = Get-WindowsCapability -Online -Name $Name -ErrorAction Stop
  } catch {
    $msg = $_.Exception.Message
    Emit-Err (Classify-Capability $msg) $msg @{ name = $Name; phase = 'precheck' }
    return
  }
  if (-not $cur -or [string]::IsNullOrWhiteSpace([string]$cur.Name)) {
    # Catalog-absent: a $null Get, or the empty-Name NotPresent object
    # Get returns on Server 2025 for a name in no catalog. Checking only
    # $null let a bogus name reach Add (which silently no-ops) and then
    # misclassify as download_failed at the post-check. WMIC~~~~ and
    # other catalog-known NotPresent capabilities carry a real Name and
    # pass this gate, so their source_missing/download_failed handling
    # below is unchanged.
    Emit-Err 'not_found' ("Capability '" + $Name + "' was not found in the host capability catalog. Run 'Get-WindowsCapability -Online' on the target to list valid names.") @{ name = $Name; phase = 'precheck' }
    return
  }
  $state = [string]$cur.State
  if ($state -eq 'InstallPending' -or $state -eq 'UninstallPending') {
    Emit-Err 'transitional_state' ("Capability '" + $Name + "' is in transitional state '" + $state + "' (CBS servicing is busy). Wait for the operation to settle or reboot the host out-of-band, then retry.") @{ name = $Name; install_state = $state }
    return
  }
  $restartNeeded = $false
  $online = $true
  if ($cur.PSObject.Properties['Online']) { $online = [bool]$cur.Online }
  if ($state -ne 'Installed') {
    # Guards before Add (also enforced at plan time and in Go): DISM with
    # -LimitAccess and no -Source has no payload location at all.
    if ($LimitAccess -and [string]::IsNullOrWhiteSpace($Source)) {
      Emit-Err 'invalid_parameter' 'limit_access=true requires a non-empty source: with -LimitAccess DISM does not contact Windows Update, so source must name the Features on Demand payload location on the target host.' @{ name = $Name }
      return
    }
    if (-not [string]::IsNullOrWhiteSpace($Source) -and -not (Test-Path -LiteralPath $Source)) {
      Emit-Err 'source_missing' ("Source path '" + $Source + "' does not exist on the target host.") @{ name = $Name; source = $Source }
      return
    }
    if (-not (Assert-WCFreeDiskSpace)) { return }
    $params = @{ Name = $Name; Online = $true; ErrorAction = 'Stop' }
    if (-not [string]::IsNullOrWhiteSpace($Source)) { $params['Source'] = $Source }
    if ($LimitAccess) { $params['LimitAccess'] = $true }
    # NOTE: never pass -Restart to the cmdlet. Add-WindowsCapability has no
    # -Restart parameter, and the provider never reboots automatically; a
    # restart requirement is reported via restart_pending instead.
    $r = $null
    try {
      $r = Add-WindowsCapability @params
    } catch {
      $msg = $_.Exception.Message
      $k = Classify-Capability $msg
      if ($k -eq 'unknown') { $k = 'install_failed' }
      Emit-Err $k $msg @{ name = $Name; phase = 'add' }
      return
    }
    if ($r) {
      if ($r.PSObject.Properties['RestartNeeded']) { $restartNeeded = ($r.RestartNeeded -eq $true -or $r.RestartNeeded -eq 'Yes' -or $r.RestartNeeded -eq 1) }
      if ($r.PSObject.Properties['Online']) { $online = [bool]$r.Online }
    }
    if ($r -and $r.PSObject.Properties['Online'] -and ($r.Online -eq $false)) {
      Emit-Err 'download_failed' ("Add-WindowsCapability reported Online=false for '" + $Name + "': DISM could not reach a payload source. Check network access to Windows Update (or set source/limit_access) and see C:\Windows\Logs\DISM\dism.log and C:\Windows\Logs\CBS\CBS.log.") @{ name = $Name; phase = 'add' }
      return
    }
  }
  $post = $null
  try {
    $post = Get-WindowsCapability -Online -Name $Name -ErrorAction Stop
  } catch {
    $msg = $_.Exception.Message
    Emit-Err (Classify-Capability $msg) $msg @{ name = $Name; phase = 'postcheck' }
    return
  }
  if (-not $post -or [string]::IsNullOrWhiteSpace([string]$post.Name)) {
    # Defense in depth (same empty-Name catalog-absent signal as the
    # pre-check): must fire before the NotPresent post-check below maps
    # to download_failed/install_failed, which is reserved for
    # catalog-known (real-Name) capabilities whose payload did not land.
    Emit-Err 'not_found' ("Capability '" + $Name + "' was not found in the host capability catalog after install.") @{ name = $Name; phase = 'postcheck' }
    return
  }
  $postState = [string]$post.State
  if ($state -ne 'Installed') {
    if ($postState -eq 'NotPresent') {
      $k = 'install_failed'
      $hint = 'Check that the source holds the Features on Demand payload for this capability.'
      if ([string]::IsNullOrWhiteSpace($Source) -and -not $LimitAccess) {
        $k = 'download_failed'
        $hint = 'Windows Update may be unreachable from the target host; a source can be supplied via the source attribute.'
      }
      Emit-Err $k ("Add-WindowsCapability did not install '" + $Name + "' (post-check State=NotPresent). " + $hint + " See C:\Windows\Logs\DISM\dism.log and C:\Windows\Logs\CBS\CBS.log.") @{ name = $Name; install_state = $postState; phase = 'postcheck' }
      return
    }
    if ($postState -eq 'InstallPending' -or $postState -eq 'UninstallPending') {
      # Transitional post-check states are a retryable error, exactly like
      # the pre-check refusal above: persisting InstallPending with
      # installed=false would succeed silently and leave an empty next
      # plan that never converges, because nothing would re-run the Add.
      Emit-Err 'transitional_state' ("Capability '" + $Name + "' is in transitional state '" + $postState + "' after Add-WindowsCapability (CBS servicing is busy). Wait for the operation to settle or reboot the host out-of-band, then retry.") @{ name = $Name; install_state = $postState; phase = 'postcheck' }
      return
    }
    if ($postState -eq 'Staged') {
      # Deliberate Staged handling: DISM can leave the payload staged
      # awaiting a reboot to finish the install. Accept Staged only when
      # a restart requirement is already pending (RestartNeeded from the
      # Add result or the pending-reboot probe), so the accepted state is
      # persisted with restart_pending=true and the provider emits its
      # reboot-required warning instead of succeeding silently. Without a
      # pending restart, Staged means the install did not converge:
      # fail retryably as install_failed rather than persisting a
      # non-installed state that the next (empty) plan would never fix.
      if (-not $restartNeeded -and -not (Test-CapabilityRebootPending)) {
        Emit-Err 'install_failed' ("Add-WindowsCapability left '" + $Name + "' in State=Staged without reporting a restart requirement: the capability did not finish installing. Retry the apply; see C:\Windows\Logs\DISM\dism.log and C:\Windows\Logs\CBS\CBS.log.") @{ name = $Name; install_state = $postState; phase = 'postcheck' }
        return
      }
    }
    # Installed is accepted. Any other unexpected spelling is passed
    # through for the provider layer to report.
  }
  $pending = (Test-CapabilityRebootPending) -or $restartNeeded
  Emit-OK ([ordered]@{
    capability      = (ConvertTo-CapabilityData $post $pending)
    restart_needed  = [bool]$restartNeeded
    restart_pending = [bool]$pending
    online          = [bool]$online
  })
}
`

// Create implements CapabilityClient.Create.
func (c *CapabilityClientImpl) Create(ctx context.Context, input CapabilityInput) (*CapabilityState, error) {
	return c.apply(ctx, input, "create")
}

// Update implements CapabilityClient.Update. Name is ForceNew, so
// source/limit_access changes reach Update — as does the provider's
// ModifyPlan-forced convergence (#622), which arrives here with an
// unchanged config on a still-Staged capability; the shared apply path
// re-runs Add for that state (it refuses only the pending states), so
// convergence is the same idempotent install as Create.
func (c *CapabilityClientImpl) Update(ctx context.Context, input CapabilityInput) (*CapabilityState, error) {
	return c.apply(ctx, input, "update")
}

// apply is the shared idempotent-install path behind Create and Update.
func (c *CapabilityClientImpl) apply(ctx context.Context, input CapabilityInput, op string) (*CapabilityState, error) {
	if strings.TrimSpace(input.Name) == "" {
		return nil, NewCapabilityError(CapabilityErrorInvalidParameter, "capability name is empty", nil, nil)
	}
	// Apply-time guard (also enforced at plan time and host-side before
	// Add): -LimitAccess without a -Source leaves DISM no payload location.
	if input.LimitAccess && strings.TrimSpace(input.Source) == "" {
		return nil, NewCapabilityError(CapabilityErrorInvalidParameter,
			"limit_access=true requires a non-empty source: with limit_access DISM does not contact Windows Update, so source must name the Features on Demand payload location on the target host.",
			nil, map[string]string{"name": input.Name})
	}
	call := fmt.Sprintf("if (Ensure-CapabilityCmdlets) { Invoke-CapabilityApply -Name %s -Source %s -LimitAccess:$%s }",
		psQuote(input.Name),
		psQuote(input.Source),
		psBool(input.LimitAccess),
	)
	script := psCapabilityApplyBody + "\n" + call + "\n"
	resp, err := c.runCapabilityEnvelope(ctx, op, input.Name, script)
	if err != nil {
		return nil, fmt.Errorf("capability %s: %w", op, err)
	}
	var payload capabilityApplyPayload
	if jerr := json.Unmarshal(resp.Data, &payload); jerr != nil {
		return nil, NewCapabilityError(CapabilityErrorUnknown, "failed to parse capability payload", jerr, map[string]string{"name": input.Name})
	}
	st := stateFromCapabilityPayload(&payload, input)
	if st == nil {
		return nil, NewCapabilityError(CapabilityErrorUnknown,
			"capability apply returned no capability object", nil, map[string]string{"name": input.Name})
	}
	// Defense in depth behind the host-side pre/post-check empty-Name
	// guards: an apply payload whose capability Name is empty is the
	// catalog-absent representation, so it is a typed not_found — never
	// the download_failed classification reserved for catalog-known
	// (real-Name) capabilities whose post-check stays NotPresent, and
	// never a silent success under the configured name.
	if strings.TrimSpace(st.Name) == "" {
		return nil, fmt.Errorf("capability %s: %w", op, NewCapabilityError(CapabilityErrorNotFound,
			fmt.Sprintf("Capability %q was not found in the host capability catalog. Run 'Get-WindowsCapability -Online' on the target to list valid names.", input.Name),
			nil, map[string]string{"name": input.Name, "phase": "postcheck"}))
	}
	// Defense in depth mirroring the host-side post-check: a transitional
	// post-install state must fail retryably instead of persisting
	// installed=false with an empty next plan, and a Staged result is
	// accepted only when a restart is pending (the provider then pairs it
	// with the reboot-required warning), never as a silent success.
	switch st.InstallState {
	case CapabilityInstallStateInstallPending, CapabilityInstallStateUninstallPending:
		return nil, fmt.Errorf("capability %s: %w", op, NewCapabilityError(CapabilityErrorTransitionalState,
			fmt.Sprintf("capability %q is in transitional state %q after install (CBS servicing is busy); wait for the operation to settle or reboot the host out-of-band, then retry.", input.Name, st.InstallState),
			nil, map[string]string{"name": input.Name, "install_state": string(st.InstallState), "phase": "postcheck"}))
	case CapabilityInstallStateStaged:
		if !st.RestartPending {
			return nil, fmt.Errorf("capability %s: %w", op, NewCapabilityError(CapabilityErrorInstallFailed,
				fmt.Sprintf("capability %q is in state Staged after install without a pending restart requirement: the capability did not finish installing; retry the apply and see C:\\Windows\\Logs\\DISM\\dism.log and C:\\Windows\\Logs\\CBS\\CBS.log.", input.Name),
				nil, map[string]string{"name": input.Name, "install_state": string(st.InstallState), "phase": "postcheck"}))
		}
	}
	return st, nil
}

// psCapabilityDeleteBody removes a capability idempotently, verifies the
// removal with a post-remove Get, and emits the post-remove state plus the
// restart side-channel. A missing or NotPresent capability is a silent
// no-op. InstallPending refuses to race CBS (pre- and post-remove alike).
// UninstallPending is the exception: a pre-check UninstallPending means a
// previous Remove already initiated the uninstall (destroy retry), and a
// post-remove UninstallPending means this call's Remove succeeded and CBS
// is settling asynchronously — both are accepted as a successful removal
// with restart_pending=$true instead of a transitional_state error
// (mirrors windows_feature Uninstall and windows_language_pack Delete,
// which do not fail a pending-removal state). Removal is otherwise
// verified: a post-remove Installed (or otherwise unexpected) state, or a
// post-check that cannot be performed, is a remove_failed error rather
// than an unconditional removed=$true, so a destroy can never succeed
// while the capability is still installed. Never passes -Source,
// -LimitAccess or -Restart: Remove-WindowsCapability accepts none of them.
const psCapabilityDeleteBody = `
function Invoke-CapabilityRemove([string]$Name) {
  $cur = $null
  try {
    $cur = Get-WindowsCapability -Online -Name $Name -ErrorAction Stop
  } catch {
    $msg = $_.Exception.Message
    $k = Classify-Capability $msg
    if ($k -eq 'not_found') {
      Emit-OK ([ordered]@{ capability = $null; restart_needed = $false; restart_pending = [bool](Test-CapabilityRebootPending); online = $true; removed = $false })
      return
    }
    Emit-Err $k $msg @{ name = $Name; phase = 'precheck' }
    return
  }
  $pending0 = Test-CapabilityRebootPending
  if (-not $cur) {
    Emit-OK ([ordered]@{ capability = $null; restart_needed = $false; restart_pending = [bool]$pending0; online = $true; removed = $false })
    return
  }
  $state = [string]$cur.State
  if ($state -eq 'NotPresent') {
    Emit-OK ([ordered]@{ capability = (ConvertTo-CapabilityData $cur $pending0); restart_needed = $false; restart_pending = [bool]$pending0; online = $true; removed = $false })
    return
  }
  if ($state -eq 'UninstallPending') {
    # Removal already in flight: a previous Remove-WindowsCapability (an
    # earlier destroy attempt) initiated the uninstall and CBS has not
    # settled yet. Accept idempotently instead of racing CBS with a
    # second Remove or failing the destroy retryably forever —
    # windows_language_pack Delete likewise treats a capability that
    # is no longer Installed (including one whose removal is already
    # in flight) as a successful no-op removal. Report
    # restart_pending=$true so the provider emits its reboot-required
    # warning even though the resource leaves state; removed=$false
    # because this call did not initiate the removal. Create/Update
    # still refuse to install into this state (see the apply script).
    Emit-OK ([ordered]@{ capability = (ConvertTo-CapabilityData $cur $true); restart_needed = $false; restart_pending = $true; online = $true; removed = $false })
    return
  }
  if ($state -eq 'InstallPending') {
    Emit-Err 'transitional_state' ("Capability '" + $Name + "' is in transitional state '" + $state + "' (CBS servicing is busy). Wait for the operation to settle or reboot the host out-of-band, then retry.") @{ name = $Name; install_state = $state }
    return
  }
  if ($state -ne 'Installed' -and $state -ne 'Staged') {
    # Unexpected spelling: never report a silent no-op success for a
    # capability whose state the provider cannot interpret; fail so the
    # destroy is retried/visible instead of silently orphaning it.
    Emit-Err 'remove_failed' ("Capability '" + $Name + "' is in unexpected state '" + $state + "' and cannot be removed safely. Wait for the host to settle or reboot the host out-of-band, then retry; see C:\Windows\Logs\DISM\dism.log and C:\Windows\Logs\CBS\CBS.log.") @{ name = $Name; install_state = $state; phase = 'precheck' }
    return
  }
  $r = $null
  $restartNeeded = $false
  $online = $true
  if ($cur.PSObject.Properties['Online']) { $online = [bool]$cur.Online }
  try {
    $r = Remove-WindowsCapability -Online -Name $Name -ErrorAction Stop
  } catch {
    $msg = $_.Exception.Message
    $k = Classify-Capability $msg
    if ($k -eq 'unknown') { $k = 'remove_failed' }
    Emit-Err $k $msg @{ name = $Name; phase = 'remove' }
    return
  }
  if ($r) {
    if ($r.PSObject.Properties['RestartNeeded']) { $restartNeeded = ($r.RestartNeeded -eq $true -or $r.RestartNeeded -eq 'Yes' -or $r.RestartNeeded -eq 1) }
    if ($r.PSObject.Properties['Online']) { $online = [bool]$r.Online }
  }
  $post = $null
  $postErr = $null
  try {
    $post = Get-WindowsCapability -Online -Name $Name -ErrorAction Stop
  } catch {
    $postErr = $_.Exception.Message
  }
  $pending = $pending0 -or $restartNeeded
  if ($postErr) {
    $k = Classify-Capability $postErr
    if ($k -eq 'not_found') {
      # The catalog no longer enumerates the capability: it is gone, so
      # the removal is verified even without a post-remove object.
      Emit-OK ([ordered]@{ capability = $null; restart_needed = [bool]$restartNeeded; restart_pending = [bool]$pending; online = [bool]$online; removed = $true })
      return
    }
    # A post-check that cannot be performed must not be swallowed as a
    # successful removal: fail retryably instead of reporting removed.
    Emit-Err 'remove_failed' ("Remove-WindowsCapability ran for '" + $Name + "' but the post-remove state could not be verified (" + $postErr + "). Check the host state and retry the destroy; see C:\Windows\Logs\DISM\dism.log and C:\Windows\Logs\CBS\CBS.log.") @{ name = $Name; phase = 'postcheck' }
    return
  }
  if ($post) {
    $postState = [string]$post.State
    if ($postState -eq 'Installed') {
      Emit-Err 'remove_failed' ("Remove-WindowsCapability did not remove '" + $Name + "' (post-check State=Installed). Retry the destroy; see C:\Windows\Logs\DISM\dism.log and C:\Windows\Logs\CBS\CBS.log.") @{ name = $Name; install_state = $postState; phase = 'postcheck' }
      return
    }
    if ($postState -eq 'InstallPending') {
      Emit-Err 'transitional_state' ("Capability '" + $Name + "' is in transitional state '" + $postState + "' after Remove-WindowsCapability (CBS servicing is busy). Wait for the operation to settle or reboot the host out-of-band, then retry.") @{ name = $Name; install_state = $postState; phase = 'postcheck' }
      return
    }
    if ($postState -eq 'UninstallPending') {
      # Removal initiated: Remove-WindowsCapability succeeded above and
      # CBS is settling the uninstall asynchronously, which Get can
      # legitimately report as UninstallPending immediately after. That
      # is a successful removal in flight, not a failure — windows_feature
      # Uninstall and windows_language_pack Delete likewise do not fail
      # a pending-removal post-state. Force restart_pending so the
      # provider emits its reboot-required warning via the side-channel,
      # then fall through to the removed=$true emit below.
      $pending = $true
    }
    if ($postState -ne 'NotPresent' -and $postState -ne 'Staged' -and $postState -ne 'UninstallPending') {
      Emit-Err 'remove_failed' ("Remove-WindowsCapability left '" + $Name + "' in unexpected post-remove state '" + $postState + "'. Check the host state and retry the destroy; see C:\Windows\Logs\DISM\dism.log and C:\Windows\Logs\CBS\CBS.log.") @{ name = $Name; install_state = $postState; phase = 'postcheck' }
      return
    }
    # NotPresent (fully removed), Staged (payload left staged but no
    # longer installed), or UninstallPending (removal initiated by the
    # successful Remove above and still settling) all mean the
    # capability is no longer installed.
  }
  Emit-OK ([ordered]@{
    capability      = (ConvertTo-CapabilityData $post $pending)
    restart_needed  = [bool]$restartNeeded
    restart_pending = [bool]$pending
    online          = [bool]$online
    removed         = $true
  })
}
`

// Delete implements CapabilityClient.Delete.
//
// Idempotent: a NotPresent or unenumerated capability is a silent no-op
// success. Removal is verified against the returned payload: a
// post-remove Installed state (payload.Removed set, or still installed on
// a no-op path) is a remove_failed error, a post-remove InstallPending
// state is a retryable transitional_state error, and an unexpected state
// is a remove_failed error — a destroy must never succeed while the
// capability remains installed. An UninstallPending state is accepted
// as a successful removal instead: after a successful Remove it means
// CBS is settling the uninstall asynchronously (mirrors
// windows_feature Uninstall and windows_language_pack Delete, which do
// not fail a pending-removal post-state), and on the pre-check retry
// path (payload.Removed=false) it means a previous Remove already
// initiated the uninstall, so accepting it is idempotent. Either way
// RestartPending is forced true on the returned state so the provider
// emits its reboot-required warning even though the resource leaves
// state.
func (c *CapabilityClientImpl) Delete(ctx context.Context, name string) (*CapabilityState, error) {
	if strings.TrimSpace(name) == "" {
		return nil, NewCapabilityError(CapabilityErrorInvalidParameter, "capability name is empty", nil, nil)
	}
	script := psCapabilityDeleteBody + "\nif (Ensure-CapabilityCmdlets) { Invoke-CapabilityRemove -Name " + psQuote(name) + " }\n"
	resp, err := c.runCapabilityEnvelope(ctx, "delete", name, script)
	if err != nil {
		if IsCapabilityError(err, CapabilityErrorNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("capability delete: %w", err)
	}
	var payload capabilityApplyPayload
	if len(resp.Data) > 0 && string(resp.Data) != "null" {
		if jerr := json.Unmarshal(resp.Data, &payload); jerr != nil {
			return nil, NewCapabilityError(CapabilityErrorUnknown, "failed to parse capability payload", jerr, map[string]string{"name": name})
		}
	}
	st := stateFromCapabilityPayload(&payload, CapabilityInput{Name: name})
	// Verify the removal (defense in depth behind the host-side
	// post-check): the Removed side-channel and the observed state must
	// agree that the capability is no longer installed. A still-Installed
	// capability after Delete is a remove_failed error whether the
	// payload claims Removed or not, so a destroy cannot silently orphan
	// it; a leftover Staged with Removed=false likewise means nothing
	// was removed, while Staged with Removed=true only leaves the
	// payload staged and not installed. UninstallPending is the one
	// exception to the Removed-agreement rule: it is accepted with
	// Removed=true (post-remove, CBS settling) and with Removed=false
	// (pre-check retry, removal already initiated by an earlier
	// destroy), with RestartPending forced in the switch below.
	if st != nil {
		switch {
		case st.Installed || st.InstallState == CapabilityInstallStateInstalled:
			return nil, fmt.Errorf("capability delete: %w", NewCapabilityError(CapabilityErrorRemoveFailed,
				fmt.Sprintf("Remove-WindowsCapability did not remove capability %q (post-remove state is still Installed); retry the destroy and see C:\\Windows\\Logs\\DISM\\dism.log and C:\\Windows\\Logs\\CBS\\CBS.log.", name),
				nil, map[string]string{"name": name, "install_state": string(st.InstallState), "phase": "postcheck"}))
		case st.InstallState == CapabilityInstallStateInstallPending:
			return nil, fmt.Errorf("capability delete: %w", NewCapabilityError(CapabilityErrorTransitionalState,
				fmt.Sprintf("capability %q is in transitional state %q after removal (CBS servicing is busy); wait for the operation to settle or reboot the host out-of-band, then retry.", name, st.InstallState),
				nil, map[string]string{"name": name, "install_state": string(st.InstallState), "phase": "postcheck"}))
		case st.InstallState == CapabilityInstallStateUninstallPending:
			// Accepted removal (defense in depth behind the host-side
			// post-check and pre-check, which emit this state only after
			// a successful Remove initiated the uninstall): CBS settles
			// asynchronously, so the destroy succeeds here instead of
			// failing retryably and dangling the resource. Force the
			// restart side-channel so the provider warns even when the
			// payload's own restart flags are false.
			st.RestartPending = true
		case st.InstallState == CapabilityInstallStateStaged && !payload.Removed:
			return nil, fmt.Errorf("capability delete: %w", NewCapabilityError(CapabilityErrorRemoveFailed,
				fmt.Sprintf("capability %q is still Staged after Delete without a removal being reported; retry the destroy and see C:\\Windows\\Logs\\DISM\\dism.log and C:\\Windows\\Logs\\CBS\\CBS.log.", name),
				nil, map[string]string{"name": name, "install_state": string(st.InstallState), "phase": "postcheck"}))
		case st.InstallState != CapabilityInstallStateNotPresent && st.InstallState != CapabilityInstallStateStaged && st.InstallState != CapabilityInstallStateUninstallPending && st.InstallState != "":
			return nil, fmt.Errorf("capability delete: %w", NewCapabilityError(CapabilityErrorRemoveFailed,
				fmt.Sprintf("capability %q is in unexpected state %q after Delete and cannot be confirmed removed; check the host state and retry the destroy.", name, st.InstallState),
				nil, map[string]string{"name": name, "install_state": string(st.InstallState), "phase": "postcheck"}))
		}
	}
	if st == nil {
		// No-op success (capability not enumerable): synthesise the
		// observed NotPresent state so a pending reboot probe still
		// reaches the provider's warning diagnostic.
		return &CapabilityState{
			Name:           name,
			InstallState:   CapabilityInstallStateNotPresent,
			RestartPending: payload.RestartPending || payload.RestartNeeded,
		}, nil
	}
	return st, nil
}
