// Package winclient: Windows Update settings (WindowsUpdate.admx policy
// registry keys) implementation over SSH.
//
// Approach (issue #489, ADR-0010): PowerShell reads/writes the ROOT
// (HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate) and AU keys via
// Get-ItemProperty / New-ItemProperty / Remove-ItemProperty, output wrapped
// in the JSON envelope (Emit-OK/Emit-Err via runEnvelope, with
// $ErrorActionPreference='Stop' and $ProgressPreference silenced by the
// shared prelude; the persistent session is never terminated by a script).
// Every interpolated value goes through psQuote only; DWORD values are
// rendered from Go integers, never from raw user strings.
//
// Tri-state contract: a nil field in UpdateSettingsInput deletes the
// registry value (Not Configured); a non-nil false/0 writes DWORD 0
// (Disabled). GetConfig maps an absent key/value to nil — a missing key is
// a valid all-null state, never not_found.
//
// Spec alignment: windows_update_settings spec (issue #489).
package winclient

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Compile-time assertion: UpdateSettingsClientImpl satisfies UpdateSettingsClient.
var _ UpdateSettingsClient = (*UpdateSettingsClientImpl)(nil)

// updateSettingsRootPath is the WindowsUpdate.admx client-side policy ROOT
// key in PowerShell provider form.
const updateSettingsRootPath = `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate`

// UpdateSettingsClient is the interface for managing the client-side Windows
// Update settings over SSH, plus the twin data source's COM pending-update
// enumeration (the one DS-only method lives in this same shared client —
// ADR-0009, no second winclient file).
//
// Error conventions: all methods return *UpdateSettingsError (wrapped in
// error). GetConfig never returns not_found: absent ROOT/AU keys or values
// are a valid all-null (Not Configured) state. SetConfig with an all-nil
// input is Delete (removes every managed value, idempotent).
type UpdateSettingsClient interface {
	// GetConfig reads both policy keys in one script plus the
	// pending-reboot probe; it never calls the COM pending enumeration.
	// The returned state's OSBuild (winclient-internal, not a Terraform
	// attribute) gates the Server 2019 scan-source warning.
	GetConfig(ctx context.Context) (*UpdateSettingsState, error)

	// SetConfig converges the full desired set: every managed attribute
	// is written (true=1, false=0, strings REG_SZ, scan sources 1/0,
	// allow_optional_content also sets SetAllowOptionalContent=1) or its
	// registry value is removed when nil. Sequential per-value writes
	// with no rollback; a mid-write failure returns the typed error.
	// Returns the post-write observed state.
	SetConfig(ctx context.Context, input UpdateSettingsInput) (*UpdateSettingsState, error)

	// GetPendingUpdates enumerates pending updates via Windows Update
	// Agent COM (data source only; slow). Fails with
	// UpdateSettingsErrorServiceNotRunning / UpdateSettingsErrorScanFailed
	// when wuauserv is stopped or the search fails — the only path where
	// those kinds surface.
	GetPendingUpdates(ctx context.Context) (*UpdateSettingsPendingUpdates, error)
}

// UpdateSettingsClientImpl is the PowerShell/SSH-backed UpdateSettingsClient.
type UpdateSettingsClientImpl struct {
	c *Client
}

// NewUpdateSettingsClient constructs an UpdateSettingsClientImpl wrapping
// the given SSH Client.
func NewUpdateSettingsClient(c *Client) *UpdateSettingsClientImpl {
	return &UpdateSettingsClientImpl{c: c}
}

// NewWindowsUpdateSettingsClient is the Windows-prefixed alias of
// NewUpdateSettingsClient, following the NewWindows<R>Client naming used by
// the resource constructor.
func NewWindowsUpdateSettingsClient(c *Client) *UpdateSettingsClientImpl {
	return NewUpdateSettingsClient(c)
}

// updateSettingsSetLocks serialises SetConfig per target host (F03). The
// lock is package-level (normalised host -> *sync.Mutex, the
// dscInvokeLocks / iisGlobalWriteLocks precedent) because the provider
// wraps the one shared *Client in a NEW UpdateSettingsClientImpl on every
// resource Configure, so a mutex on the impl instance would NOT serialise
// two windows_update_settings blocks in one configuration: their Set
// scripts could interleave on the session pool, and each block's state is
// built from its script's trailing read-back, so a sibling's writes
// landing between them made Terraform abort with "Provider produced
// inconsistent result after apply" (or cryptic registry-key errors). The
// provider process is single-host, so the map collapses to one entry in
// production; host keying only avoids head-of-line blocking in
// multi-client processes (tests). The lock is held across the WHOLE
// SetConfig script (writes plus trailing read-back in one PowerShell
// invocation), making each block's write+read-back atomic: concurrent
// singleton blocks then apply coherently (last writer wins on the host,
// the loser shows a plan diff next run) instead of racing. Delete funnels
// through SetConfig (all-nil input), so the same lock covers it. Reads
// (GetConfig / GetPendingUpdates) deliberately stay unlocked: they never
// mutate, and a read racing a Set at worst observes a transient torn view
// that the next refresh/apply re-converges.
var updateSettingsSetLocks sync.Map // normalised host -> *sync.Mutex

// updateSettingsSetMutex returns the canonical SetConfig mutex for host
// (case-insensitive: host names compare case-insensitively).
func updateSettingsSetMutex(host string) *sync.Mutex {
	key := strings.ToLower(strings.TrimSpace(host))
	m := &sync.Mutex{}
	actual, _ := updateSettingsSetLocks.LoadOrStore(key, m)
	if mu, ok := actual.(*sync.Mutex); ok {
		return mu
	}
	return m
}

// updateSettingsLockSet acquires the host's SetConfig mutex for host with
// bounded, ctx-aware waiting: TryLock polling so a cancelled Terraform
// operation never blocks past its deadline. The caller must call the
// returned unlock func (defer unlock()). It never nests: SetConfig is the
// only holder, and Delete reaches it exactly once.
func updateSettingsLockSet(ctx context.Context, host string) (func(), error) {
	mu := updateSettingsSetMutex(host)
	for {
		if mu.TryLock() {
			return mu.Unlock, nil
		}
		select {
		case <-ctx.Done():
			return nil, NewUpdateSettingsError(UpdateSettingsErrorUnknown,
				`operation timed out or was cancelled while waiting for the windows_update_settings write lock`,
				ctx.Err(), map[string]string{"host": host})
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// ---------------------------------------------------------------------------
// PowerShell header: classifier, reboot probe (shared with windows_feature),
// registry reader and OS-build probe.
// ---------------------------------------------------------------------------

// psUpdateSettingsHeader prepends the shared envelope emitters, the shared
// pattern classifier and the update-settings helpers/read block.
const psUpdateSettingsHeader = psEnvelopePrelude + psClassifyPrelude + psUpdateSettingsHeaderRemainder

// psUpdateSettingsHeaderRemainder holds Classify-UpdateSettings and the
// read helpers; envelope emitters come from the prelude.
const psUpdateSettingsHeaderRemainder = `function Classify-UpdateSettings([string]$Msg) {
  return (Classify-ByPatterns $Msg @(
    @('Access is denied|UnauthorizedAccessException|Requested registry access is not allowed|not authorized', 'registry_access_denied'),
    @('wuauserv.*(stopped|not running|disabled)|Windows Update.*service.*(stopped|not running|disabled)|service is not running', 'service_not_running'),
    @('Microsoft\.Update|Class not registered|0x8024[0-9A-Fa-f]{4}|0x8007[0-9A-Fa-f]{4}', 'com_error'),
    @('invalid.*(configuration|parameter)|parameter.*invalid|is not valid', 'invalid_configuration')
  ))
}

function Test-UpdateSettingsPendingReboot {
  if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { return $true }
  if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { return $true }
  try {
    $sm = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop
    if ($sm.PSObject.Properties['PendingFileRenameOperations']) { return $true }
  } catch {}
  return $false
}

function Get-UpdateSettingsRegistryData([string]$Path) {
  $data = @{}
  if (Test-Path -Path $Path) {
    $props = Get-ItemProperty -Path $Path -ErrorAction Stop
    foreach ($prop in $props.PSObject.Properties) {
      if ($prop.Name -like 'PS*') { continue }
      $data[$prop.Name] = $prop.Value
    }
  }
  return $data
}

function Get-UpdateSettingsOSBuild {
  try {
    $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
    if ($null -ne $cv.PSObject.Properties['CurrentBuildNumber']) {
      return [int]$cv.CurrentBuildNumber
    }
  } catch {}
  return 0
}
`

// psUpdateSettingsReadSnippet reads both policy keys and emits the state
// envelope. It assumes $usRootPath / $usAuPath are already assigned and is
// reused verbatim by the Get and Set scripts, so post-write state always
// has the same shape as a fresh read (tri-state fidelity is preserved by
// construction: absent values are simply absent from the emitted maps).
const psUpdateSettingsReadSnippet = `    $usRootData = Get-UpdateSettingsRegistryData $usRootPath
    $usAuData = Get-UpdateSettingsRegistryData $usAuPath
    Emit-OK @{ root = $usRootData; au = $usAuData; os_build = [int](Get-UpdateSettingsOSBuild); reboot_required = [bool](Test-UpdateSettingsPendingReboot) }
`

// psUpdateSettingsPathPrelude assigns the two constant registry paths.
// The ROOT path reaches the script only through psQuote; the AU path is
// the ROOT variable plus a constant suffix.
func psUpdateSettingsPathPrelude() string {
	return "    $usRootPath = " + psQuote(updateSettingsRootPath) + "\n" +
		"    $usAuPath = $usRootPath + " + psQuote(`\AU`) + "\n"
}

// buildUpdateSettingsGetScript renders the registry-only read script: one
// Get-ItemProperty pass over each key plus the pending-reboot probe. It
// never touches Windows Update Agent COM.
func buildUpdateSettingsGetScript() string {
	return psUpdateSettingsHeader + "\n& {\n" +
		psUpdateSettingsPathPrelude() +
		"    try {\n" +
		psUpdateSettingsReadSnippet +
		"    } catch {\n" +
		"      Emit-Err (Classify-UpdateSettings $_.Exception.Message) $_.Exception.Message @{ root_path = $usRootPath; au_path = $usAuPath }\n" +
		"    }\n" +
		"}\n"
}

// ---------------------------------------------------------------------------
// SetConfig script construction (psQuote only for interpolated values)
// ---------------------------------------------------------------------------

// updateSettingsPathVar returns the PowerShell variable holding the ROOT or
// AU policy key path for a field.
func updateSettingsPathVar(au bool) string {
	if au {
		return "$usAuPath"
	}
	return "$usRootPath"
}

// appendUpdateSettingsRemove appends a Not-Configured operation: the
// managed registry value is deleted (idempotently).
func appendUpdateSettingsRemove(ops *strings.Builder, au bool, regName string) {
	fmt.Fprintf(ops, "    $usCurrentValue = %s; Remove-ItemProperty -Path %s -Name %s -ErrorAction SilentlyContinue | Out-Null\n",
		psQuote(regName), updateSettingsPathVar(au), psQuote(regName))
}

// appendUpdateSettingsWrite appends a value-write operation. valueExpr is
// already rendered safely by the caller (a psQuote'd literal for strings,
// a Go-formatted integer for DWORDs).
func appendUpdateSettingsWrite(ops *strings.Builder, au bool, regName, valueExpr, propertyType string) {
	fmt.Fprintf(ops, "    $usCurrentValue = %s; New-ItemProperty -Path %s -Name %s -Value %s -PropertyType %s -Force | Out-Null\n",
		psQuote(regName), updateSettingsPathVar(au), psQuote(regName), valueExpr, propertyType)
}

// appendUpdateSettingsBool renders the tri-state DWORD for a bool field:
// nil removes the value, false writes 0, true writes 1.
func appendUpdateSettingsBool(ops *strings.Builder, au bool, regName string, v *bool) {
	if v == nil {
		appendUpdateSettingsRemove(ops, au, regName)
		return
	}
	dword := "0"
	if *v {
		dword = "1"
	}
	appendUpdateSettingsWrite(ops, au, regName, dword, "DWord")
}

// appendUpdateSettingsInt renders the tri-state DWORD for an integer field.
func appendUpdateSettingsInt(ops *strings.Builder, au bool, regName string, v *int64) {
	if v == nil {
		appendUpdateSettingsRemove(ops, au, regName)
		return
	}
	appendUpdateSettingsWrite(ops, au, regName, strconv.FormatInt(*v, 10), "DWord")
}

// appendUpdateSettingsString renders the tri-state REG_SZ for a string
// field (all REG_SZ values live under the ROOT key); the value reaches
// the script only through psQuote.
func appendUpdateSettingsString(ops *strings.Builder, regName string, v *string) {
	if v == nil {
		appendUpdateSettingsRemove(ops, false, regName)
		return
	}
	appendUpdateSettingsWrite(ops, false, regName, psQuote(*v), "String")
}

// updateSettingsScanDWORD validates a scan-source pointer and returns its
// registry DWORD (wsus=1, windows_update=0). ok is false when v is nil;
// err is non-nil when v holds an unrecognised enum value.
func updateSettingsScanDWORD(v *UpdateSettingsScanSource) (dword string, ok bool, err error) {
	if v == nil {
		return "", false, nil
	}
	switch *v {
	case UpdateSettingsScanSourceWSUS:
		return "1", true, nil
	case UpdateSettingsScanSourceWindowsUpdate:
		return "0", true, nil
	default:
		return "", false, NewUpdateSettingsError(UpdateSettingsErrorInvalidConfiguration,
			fmt.Sprintf("invalid scan source %q: must be %q or %q", string(*v), UpdateSettingsScanSourceWSUS, UpdateSettingsScanSourceWindowsUpdate),
			nil, nil)
	}
}

// appendUpdateSettingsScan renders one per-class scan-source DWORD.
func appendUpdateSettingsScan(ops *strings.Builder, regName string, v *UpdateSettingsScanSource) error {
	dword, ok, err := updateSettingsScanDWORD(v)
	if err != nil {
		return err
	}
	if !ok {
		appendUpdateSettingsRemove(ops, true, regName)
		return nil
	}
	appendUpdateSettingsWrite(ops, true, regName, dword, "DWord")
	return nil
}

// buildUpdateSettingsSetScript renders the convergence script for the full
// desired set. Both policy keys are created only when absent (guarded by
// Test-Path, never `New-Item -Force` on an existing key: on Windows
// PowerShell 5.1 -Force deletes and recreates the key, wiping every
// unmanaged value and subkey under ROOT/AU — F02), then every managed
// value is written or removed in sequence (no rollback: a failure aborts
// at the failing value, whose name is in $usCurrentValue, and the next
// apply re-converges the full set). The script finishes with the shared
// read snippet so the caller receives the post-write observed state in
// one round trip.
func buildUpdateSettingsSetScript(input UpdateSettingsInput) (string, error) {
	var ops strings.Builder

	// --- Intranet update service (ROOT key) ---
	appendUpdateSettingsBool(&ops, false, "UseWUServer", input.UseWSUSServer)
	appendUpdateSettingsString(&ops, "WUServer", input.WSUSServerURL)
	appendUpdateSettingsString(&ops, "WUStatusServer", input.WSUSStatusServerURL)
	appendUpdateSettingsString(&ops, "UpdateServiceUrlAlternate", input.AlternateDownloadServerURL)
	appendUpdateSettingsBool(&ops, false, "TargetGroupEnabled", input.TargetGroupEnabled)
	appendUpdateSettingsString(&ops, "TargetGroup", input.TargetGroup)
	appendUpdateSettingsBool(&ops, false, "AcceptTrustedPublisherCerts", input.AllowSignedUpdatesFromIntranet)
	appendUpdateSettingsBool(&ops, false, "DoNotConnectToWindowsUpdateInternetLocations", input.DoNotConnectToWindowsUpdateInternetLocations)

	// --- Scan source per update class (AU key) ---
	appendUpdateSettingsBool(&ops, true, "UseUpdateClassPolicySource", input.UseUpdateClassPolicySource)
	if err := appendUpdateSettingsScan(&ops, "SetPolicyDrivenUpdateSourceForFeatureUpdates", input.ScanSourceForFeatureUpdates); err != nil {
		return "", err
	}
	if err := appendUpdateSettingsScan(&ops, "SetPolicyDrivenUpdateSourceForQualityUpdates", input.ScanSourceForQualityUpdates); err != nil {
		return "", err
	}
	if err := appendUpdateSettingsScan(&ops, "SetPolicyDrivenUpdateSourceForDriverUpdates", input.ScanSourceForDriverUpdates); err != nil {
		return "", err
	}
	if err := appendUpdateSettingsScan(&ops, "SetPolicyDrivenUpdateSourceForOtherUpdates", input.ScanSourceForOtherUpdates); err != nil {
		return "", err
	}

	// --- Automatic Updates (AU key) ---
	appendUpdateSettingsBool(&ops, true, "NoAutoUpdate", input.NoAutoUpdate)
	appendUpdateSettingsInt(&ops, true, "AUOptions", input.AUOptions)
	appendUpdateSettingsInt(&ops, true, "ScheduledInstallDay", input.ScheduledInstallDay)
	appendUpdateSettingsInt(&ops, true, "ScheduledInstallTime", input.ScheduledInstallTime)
	appendUpdateSettingsBool(&ops, true, "ScheduledInstallEveryWeek", input.ScheduledInstallEveryWeek)
	appendUpdateSettingsBool(&ops, true, "DetectionFrequencyEnabled", input.DetectionFrequencyEnabled)
	appendUpdateSettingsInt(&ops, true, "DetectionFrequency", input.DetectionFrequencyHours)
	appendUpdateSettingsBool(&ops, true, "RescheduleWaitTimeEnabled", input.RescheduleWaitTimeEnabled)
	appendUpdateSettingsInt(&ops, true, "RescheduleWaitTime", input.RescheduleWaitTimeMinutes)
	appendUpdateSettingsBool(&ops, true, "AutoInstallMinorUpdates", input.AutoInstallMinorUpdates)

	// --- Restart behavior (AU key) ---
	appendUpdateSettingsBool(&ops, true, "NoAutoRebootWithLoggedOnUsers", input.NoAutoRebootWithLoggedOnUsers)
	appendUpdateSettingsBool(&ops, true, "AlwaysAutoRebootAtScheduledTime", input.AlwaysAutoRebootAtScheduledTime)
	appendUpdateSettingsInt(&ops, true, "AlwaysAutoRebootAtScheduledTimeMinutes", input.AlwaysAutoRebootAtScheduledTimeMinutes)
	appendUpdateSettingsBool(&ops, true, "RebootRelaunchTimeoutEnabled", input.RebootRelaunchTimeoutEnabled)
	appendUpdateSettingsInt(&ops, true, "RebootRelaunchTimeout", input.RebootRelaunchTimeoutMinutes)
	appendUpdateSettingsBool(&ops, true, "RebootWarningTimeoutEnabled", input.RebootWarningTimeoutEnabled)
	appendUpdateSettingsInt(&ops, true, "RebootWarningTimeout", input.RebootWarningTimeoutMinutes)

	// --- Active hours (ROOT key) ---
	appendUpdateSettingsBool(&ops, false, "SetActiveHours", input.SetActiveHours)
	appendUpdateSettingsInt(&ops, false, "ActiveHoursStart", input.ActiveHoursStart)
	appendUpdateSettingsInt(&ops, false, "ActiveHoursEnd", input.ActiveHoursEnd)
	appendUpdateSettingsBool(&ops, false, "SetActiveHoursMaxRange", input.SetActiveHoursMaxRange)
	appendUpdateSettingsInt(&ops, false, "ActiveHoursMaxRange", input.ActiveHoursMaxRange)

	// --- Quality updates (ROOT key) ---
	appendUpdateSettingsBool(&ops, false, "DeferQualityUpdates", input.DeferQualityUpdatesEnabled)
	appendUpdateSettingsInt(&ops, false, "DeferQualityUpdatesPeriodInDays", input.DeferQualityUpdatesPeriodInDays)
	appendUpdateSettingsString(&ops, "PauseQualityUpdatesStartTime", input.PauseQualityUpdatesStartTime)
	appendUpdateSettingsBool(&ops, false, "ExcludeWUDriversInQualityUpdate", input.ExcludeDriversFromQualityUpdates)
	// AllowOptionalContent is written together with its master switch
	// SetAllowOptionalContent=1; both are removed when null.
	if input.AllowOptionalContent == nil {
		appendUpdateSettingsRemove(&ops, false, "AllowOptionalContent")
		appendUpdateSettingsRemove(&ops, false, "SetAllowOptionalContent")
	} else {
		appendUpdateSettingsWrite(&ops, false, "AllowOptionalContent", strconv.FormatInt(*input.AllowOptionalContent, 10), "DWord")
		appendUpdateSettingsWrite(&ops, false, "SetAllowOptionalContent", "1", "DWord")
	}
	appendUpdateSettingsBool(&ops, false, "AllowMUUpdateService", input.AllowMUUpdateService)
	appendUpdateSettingsBool(&ops, false, "DisableDualScan", input.DisableDualScan)

	// --- Compliance deadline for quality updates (ROOT key) ---
	appendUpdateSettingsBool(&ops, false, "SetComplianceDeadlineForQU", input.SetComplianceDeadlineForQualityUpdates)
	appendUpdateSettingsInt(&ops, false, "ConfigureDeadlineForQualityUpdates", input.DeadlineForQualityUpdatesDays)
	appendUpdateSettingsInt(&ops, false, "ConfigureDeadlineGracePeriod", input.DeadlineGracePeriodDays)
	appendUpdateSettingsBool(&ops, false, "ConfigureDeadlineNoAutoRebootForQualityUpdates", input.DeadlineNoAutoRebootForQualityUpdates)

	// --- End-user access (ROOT key) ---
	appendUpdateSettingsBool(&ops, false, "SetDisableUXWUAccess", input.DisableWindowsUpdateAccess)

	script := psUpdateSettingsHeader + "\n& {\n" +
		psUpdateSettingsPathPrelude() +
		"    $usCurrentValue = ''\n" +
		"    try {\n" +
		"      if (-not (Test-Path -LiteralPath $usRootPath)) { New-Item -Path $usRootPath | Out-Null }\n" +
		"      if (-not (Test-Path -LiteralPath $usAuPath)) { New-Item -Path $usAuPath | Out-Null }\n" +
		ops.String() +
		psUpdateSettingsReadSnippet +
		"    } catch {\n" +
		"      Emit-Err (Classify-UpdateSettings $_.Exception.Message) $_.Exception.Message @{ root_path = $usRootPath; au_path = $usAuPath; current_value = $usCurrentValue }\n" +
		"    }\n" +
		"}\n"
	return script, nil
}

// buildUpdateSettingsPendingScript renders the Windows Update Agent COM
// pending-update enumeration (data source only). The search criteria is a
// constant passed through psQuote; no user value reaches this script.
func buildUpdateSettingsPendingScript() string {
	return psUpdateSettingsHeader + "\n& {\n" +
		"    try {\n" +
		"      $usSvc = Get-Service -Name " + psQuote("wuauserv") + " -ErrorAction SilentlyContinue\n" +
		"      if ($null -eq $usSvc) { Emit-Err 'service_not_running' 'Windows Update service (wuauserv) was not found on the target host.' @{}; return }\n" +
		"      if ($usSvc.Status -ne 'Running') { Emit-Err 'service_not_running' ('Windows Update service (wuauserv) is not running (status: ' + $usSvc.Status.ToString() + ').') @{}; return }\n" +
		"      $usSession = New-Object -ComObject " + psQuote("Microsoft.Update.Session") + "\n" +
		"      $usSearcher = $usSession.CreateUpdateSearcher()\n" +
		"      $usResult = $null\n" +
		"      try { $usResult = $usSearcher.Search(" + psQuote("IsInstalled=0 and IsHidden=0") + ") } catch { Emit-Err 'scan_failed' $_.Exception.Message @{}; return }\n" +
		"      $usTitles = @()\n" +
		"      try {\n" +
		"        for ($usI = 0; $usI -lt $usResult.Updates.Count; $usI++) { $usTitles += [string]$usResult.Updates.Item($usI).Title }\n" +
		"      } catch { Emit-Err 'com_error' $_.Exception.Message @{}; return }\n" +
		"      $usLastScan = ''\n" +
		"      $usLastInstall = ''\n" +
		"      try {\n" +
		"        $usTotal = [int]$usSearcher.GetTotalHistoryCount()\n" +
		"        if ($usTotal -gt 0) {\n" +
		"          $usHist = $usSearcher.QueryHistory(0, [Math]::Min(25, $usTotal))\n" +
		"          foreach ($usEntry in @($usHist)) {\n" +
		"            if ($usLastScan -eq '' -and $null -ne $usEntry.Date) { $usLastScan = $usEntry.Date.ToString('o') }\n" +
		"            if ($usLastInstall -eq '' -and $usEntry.ResultCode -eq 2 -and $null -ne $usEntry.Date) { $usLastInstall = $usEntry.Date.ToString('o') }\n" +
		"          }\n" +
		"        }\n" +
		"      } catch {}\n" +
		"      Emit-OK @{ count = [int]$usResult.Updates.Count; titles = $usTitles; last_scan_time = $usLastScan; last_installation_time = $usLastInstall }\n" +
		"    } catch {\n" +
		"      Emit-Err (Classify-UpdateSettings $_.Exception.Message) $_.Exception.Message @{}\n" +
		"    }\n" +
		"}\n"
}

// ---------------------------------------------------------------------------
// Envelope plumbing
// ---------------------------------------------------------------------------

// runUpdateSettingsPowerShell is the package-level hook for test substitution.
var runUpdateSettingsPowerShell = func(ctx context.Context, c *Client, script string) (string, string, error) {
	return c.RunPowerShell(ctx, script)
}

// usPSResponse aliases the shared Envelope type so this client parses the
// same shape as every other winclient pipeline (#198).
type usPSResponse = Envelope

// mapUpdateSettingsErrorKind translates the PS-side kind string emitted by
// Classify-UpdateSettings (or hardcoded by the pending-updates script) to
// a typed UpdateSettingsErrorKind.
func mapUpdateSettingsErrorKind(k string) UpdateSettingsErrorKind {
	switch UpdateSettingsErrorKind(k) {
	case UpdateSettingsErrorRegistryAccessDenied,
		UpdateSettingsErrorInvalidConfiguration,
		UpdateSettingsErrorServiceNotRunning,
		UpdateSettingsErrorCOMError,
		UpdateSettingsErrorScanFailed:
		return UpdateSettingsErrorKind(k)
	default:
		return UpdateSettingsErrorUnknown
	}
}

// runScript executes a PS script and parses the JSON envelope through the
// shared runEnvelope helper, mapping every failure onto the typed
// UpdateSettingsError kinds.
func (u *UpdateSettingsClientImpl) runScript(ctx context.Context, op, script string) (*usPSResponse, error) {
	baseContext := map[string]string{"host": u.c.cfg.Host}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runUpdateSettingsPowerShell(ctx, u.c, full)
		},
		op, script, "", baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage != EnvelopeStageRemote {
		return nil, NewUpdateSettingsError(UpdateSettingsErrorUnknown, eerr.Message, eerr.Cause, eerr.Context)
	}
	return resp, NewUpdateSettingsError(mapUpdateSettingsErrorKind(eerr.RemoteKind), eerr.Message, nil, eerr.Context)
}

// ---------------------------------------------------------------------------
// State parsing (tri-state: absent -> nil, present 0 -> false/0)
// ---------------------------------------------------------------------------

// updateSettingsRawInt decodes a registry DWORD rendered by the read
// script. JSON numbers are the normal shape; numeric strings and bools
// are tolerated so externally-written values never fail the read.
func updateSettingsRawInt(raw json.RawMessage) (int64, bool) {
	var i int64
	if err := json.Unmarshal(raw, &i); err == nil {
		return i, true
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err == nil {
		return int64(f), true
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
			return n, true
		}
		if fv, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil {
			return int64(fv), true
		}
		return 0, false
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		if b {
			return 1, true
		}
		return 0, true
	}
	return 0, false
}

// updateSettingsLookup returns the raw JSON value for regName when the
// registry value is present (absent and JSON null both mean Not
// Configured). Windows registry value names are case-insensitive
// (case-preserving), so a pre-existing value written with different
// casing (e.g. "auoptions" for AUOptions) must still match: the exact
// canonical key wins first, then the folded (lower-cased) key emitted
// by parseUpdateSettingsRegistryMap, then any EqualFold key in a map
// built by other callers.
func updateSettingsLookup(m map[string]json.RawMessage, regName string) (json.RawMessage, bool) {
	raw, ok := m[regName]
	if !ok {
		raw, ok = m[strings.ToLower(regName)]
	}
	if !ok {
		for k, v := range m {
			if strings.EqualFold(k, regName) {
				raw, ok = v, true
				break
			}
		}
	}
	if !ok || len(raw) == 0 || string(raw) == "null" {
		return nil, false
	}
	return raw, true
}

// updateSettingsBoolField maps a DWORD registry value to a tri-state bool:
// absent -> nil, any nonzero -> true, 0 -> false.
func updateSettingsBoolField(m map[string]json.RawMessage, regName string) *bool {
	raw, ok := updateSettingsLookup(m, regName)
	if !ok {
		return nil
	}
	n, decodable := updateSettingsRawInt(raw)
	b := decodable && n != 0
	return &b
}

// updateSettingsIntField maps a DWORD registry value to a tri-state int,
// read back verbatim (non-canonical values surface as drift, never
// normalised).
func updateSettingsIntField(m map[string]json.RawMessage, regName string) *int64 {
	raw, ok := updateSettingsLookup(m, regName)
	if !ok {
		return nil
	}
	n, decodable := updateSettingsRawInt(raw)
	if !decodable {
		return nil
	}
	return &n
}

// updateSettingsStringField maps a REG_SZ registry value to a tri-state
// string, verbatim. Numeric/bool payloads are rendered so an unexpectedly
// typed value still round-trips instead of failing the read.
func updateSettingsStringField(m map[string]json.RawMessage, regName string) *string {
	raw, ok := updateSettingsLookup(m, regName)
	if !ok {
		return nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return &s
	}
	if n, decodable := updateSettingsRawInt(raw); decodable {
		s = strconv.FormatInt(n, 10)
		return &s
	}
	s = string(raw)
	return &s
}

// updateSettingsScanField maps a scan-source DWORD to its enum: absent ->
// nil, any nonzero -> wsus, 0 -> windows_update.
func updateSettingsScanField(m map[string]json.RawMessage, regName string) *UpdateSettingsScanSource {
	raw, ok := updateSettingsLookup(m, regName)
	if !ok {
		return nil
	}
	n, decodable := updateSettingsRawInt(raw)
	source := UpdateSettingsScanSourceWindowsUpdate
	if decodable && n != 0 {
		source = UpdateSettingsScanSourceWSUS
	}
	return &source
}

// parseUpdateSettingsRegistryMap decodes one emitted registry map. An
// absent/null payload (or PowerShell's empty-collection quirk) yields an
// empty map: a missing key is a valid all-null state. Registry value
// names are case-insensitive (case-preserving) on Windows, so keys are
// folded to lower case here; updateSettingsLookup folds its canonical
// registry name the same way. The JSON object is streamed in document
// order so that, if duplicate case variants of one value ever appear
// in a payload, the last one wins deterministically (a real registry
// key cannot hold two case variants of one name). Any malformed or
// non-object payload yields an empty map, preserving the all-null
// fallback.
func parseUpdateSettingsRegistryMap(raw json.RawMessage) map[string]json.RawMessage {
	empty := map[string]json.RawMessage{}
	if len(raw) == 0 || string(raw) == "null" {
		return empty
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	tok, err := dec.Token()
	if err != nil {
		return empty
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return empty
	}
	folded := map[string]json.RawMessage{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return empty
		}
		key, ok := keyTok.(string)
		if !ok {
			return empty
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return empty
		}
		folded[strings.ToLower(key)] = value
	}
	if _, err := dec.Token(); err != nil {
		return empty
	}
	return folded
}

// updateSettingsDataPayload mirrors the JSON object emitted by the read
// snippet. Root/AU stay raw so an empty registry serialises either as {}
// or as an empty collection without breaking the parse.
type updateSettingsDataPayload struct {
	Root           json.RawMessage `json:"root"`
	AU             json.RawMessage `json:"au"`
	OSBuild        int             `json:"os_build"`
	RebootRequired bool            `json:"reboot_required"`
}

// parseUpdateSettingsState converts the read-snippet payload into the
// tri-state UpdateSettingsState. Registry value names are matched
// case-insensitively (see parseUpdateSettingsRegistryMap and
// updateSettingsLookup) against their canonical ADMX names; unknown
// extra values (e.g. SetAllowOptionalContent) are ignored on read.
func parseUpdateSettingsState(raw json.RawMessage) (*UpdateSettingsState, error) {
	state := &UpdateSettingsState{}
	if len(raw) == 0 || string(raw) == "null" {
		return state, nil
	}
	var data updateSettingsDataPayload
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, NewUpdateSettingsError(UpdateSettingsErrorUnknown, "failed to parse update settings response data", err, nil)
	}
	root := parseUpdateSettingsRegistryMap(data.Root)
	au := parseUpdateSettingsRegistryMap(data.AU)

	// --- Intranet update service (ROOT key) ---
	state.UseWSUSServer = updateSettingsBoolField(root, "UseWUServer")
	state.WSUSServerURL = updateSettingsStringField(root, "WUServer")
	state.WSUSStatusServerURL = updateSettingsStringField(root, "WUStatusServer")
	state.AlternateDownloadServerURL = updateSettingsStringField(root, "UpdateServiceUrlAlternate")
	state.TargetGroupEnabled = updateSettingsBoolField(root, "TargetGroupEnabled")
	state.TargetGroup = updateSettingsStringField(root, "TargetGroup")
	state.AllowSignedUpdatesFromIntranet = updateSettingsBoolField(root, "AcceptTrustedPublisherCerts")
	state.DoNotConnectToWindowsUpdateInternetLocations = updateSettingsBoolField(root, "DoNotConnectToWindowsUpdateInternetLocations")

	// --- Scan source per update class (AU key) ---
	state.UseUpdateClassPolicySource = updateSettingsBoolField(au, "UseUpdateClassPolicySource")
	state.ScanSourceForFeatureUpdates = updateSettingsScanField(au, "SetPolicyDrivenUpdateSourceForFeatureUpdates")
	state.ScanSourceForQualityUpdates = updateSettingsScanField(au, "SetPolicyDrivenUpdateSourceForQualityUpdates")
	state.ScanSourceForDriverUpdates = updateSettingsScanField(au, "SetPolicyDrivenUpdateSourceForDriverUpdates")
	state.ScanSourceForOtherUpdates = updateSettingsScanField(au, "SetPolicyDrivenUpdateSourceForOtherUpdates")

	// --- Automatic Updates (AU key) ---
	state.NoAutoUpdate = updateSettingsBoolField(au, "NoAutoUpdate")
	state.AUOptions = updateSettingsIntField(au, "AUOptions")
	state.ScheduledInstallDay = updateSettingsIntField(au, "ScheduledInstallDay")
	state.ScheduledInstallTime = updateSettingsIntField(au, "ScheduledInstallTime")
	state.ScheduledInstallEveryWeek = updateSettingsBoolField(au, "ScheduledInstallEveryWeek")
	state.DetectionFrequencyEnabled = updateSettingsBoolField(au, "DetectionFrequencyEnabled")
	state.DetectionFrequencyHours = updateSettingsIntField(au, "DetectionFrequency")
	state.RescheduleWaitTimeEnabled = updateSettingsBoolField(au, "RescheduleWaitTimeEnabled")
	state.RescheduleWaitTimeMinutes = updateSettingsIntField(au, "RescheduleWaitTime")
	state.AutoInstallMinorUpdates = updateSettingsBoolField(au, "AutoInstallMinorUpdates")

	// --- Restart behavior (AU key) ---
	state.NoAutoRebootWithLoggedOnUsers = updateSettingsBoolField(au, "NoAutoRebootWithLoggedOnUsers")
	state.AlwaysAutoRebootAtScheduledTime = updateSettingsBoolField(au, "AlwaysAutoRebootAtScheduledTime")
	state.AlwaysAutoRebootAtScheduledTimeMinutes = updateSettingsIntField(au, "AlwaysAutoRebootAtScheduledTimeMinutes")
	state.RebootRelaunchTimeoutEnabled = updateSettingsBoolField(au, "RebootRelaunchTimeoutEnabled")
	state.RebootRelaunchTimeoutMinutes = updateSettingsIntField(au, "RebootRelaunchTimeout")
	state.RebootWarningTimeoutEnabled = updateSettingsBoolField(au, "RebootWarningTimeoutEnabled")
	state.RebootWarningTimeoutMinutes = updateSettingsIntField(au, "RebootWarningTimeout")

	// --- Active hours (ROOT key) ---
	state.SetActiveHours = updateSettingsBoolField(root, "SetActiveHours")
	state.ActiveHoursStart = updateSettingsIntField(root, "ActiveHoursStart")
	state.ActiveHoursEnd = updateSettingsIntField(root, "ActiveHoursEnd")
	state.SetActiveHoursMaxRange = updateSettingsBoolField(root, "SetActiveHoursMaxRange")
	state.ActiveHoursMaxRange = updateSettingsIntField(root, "ActiveHoursMaxRange")

	// --- Quality updates (ROOT key) ---
	state.DeferQualityUpdatesEnabled = updateSettingsBoolField(root, "DeferQualityUpdates")
	state.DeferQualityUpdatesPeriodInDays = updateSettingsIntField(root, "DeferQualityUpdatesPeriodInDays")
	state.PauseQualityUpdatesStartTime = updateSettingsStringField(root, "PauseQualityUpdatesStartTime")
	state.ExcludeDriversFromQualityUpdates = updateSettingsBoolField(root, "ExcludeWUDriversInQualityUpdate")
	state.AllowOptionalContent = updateSettingsIntField(root, "AllowOptionalContent")
	state.AllowMUUpdateService = updateSettingsBoolField(root, "AllowMUUpdateService")
	state.DisableDualScan = updateSettingsBoolField(root, "DisableDualScan")

	// --- Compliance deadline for quality updates (ROOT key) ---
	state.SetComplianceDeadlineForQualityUpdates = updateSettingsBoolField(root, "SetComplianceDeadlineForQU")
	state.DeadlineForQualityUpdatesDays = updateSettingsIntField(root, "ConfigureDeadlineForQualityUpdates")
	state.DeadlineGracePeriodDays = updateSettingsIntField(root, "ConfigureDeadlineGracePeriod")
	state.DeadlineNoAutoRebootForQualityUpdates = updateSettingsBoolField(root, "ConfigureDeadlineNoAutoRebootForQualityUpdates")

	// --- End-user access (ROOT key) ---
	state.DisableWindowsUpdateAccess = updateSettingsBoolField(root, "SetDisableUXWUAccess")

	state.RebootRequired = data.RebootRequired
	state.OSBuild = data.OSBuild
	return state, nil
}

// updateSettingsPendingPayload mirrors the JSON object emitted by the COM
// pending-updates script.
type updateSettingsPendingPayload struct {
	Count            int      `json:"count"`
	Titles           []string `json:"titles"`
	LastScanTime     string   `json:"last_scan_time"`
	LastInstallation string   `json:"last_installation_time"`
}

// ---------------------------------------------------------------------------
// Client operations
// ---------------------------------------------------------------------------

// GetConfig implements UpdateSettingsClient.GetConfig. It reads both
// policy keys in one registry-only script plus the pending-reboot probe;
// absent keys/values map to nil (Not Configured), never to not_found, and
// the COM enumeration is never called here.
func (u *UpdateSettingsClientImpl) GetConfig(ctx context.Context) (*UpdateSettingsState, error) {
	resp, err := u.runScript(ctx, "get", buildUpdateSettingsGetScript())
	if err != nil {
		return nil, err
	}
	return parseUpdateSettingsState(resp.Data)
}

// SetConfig implements UpdateSettingsClient.SetConfig. It converges the
// full desired set in a single script (every nil deletes its registry
// value, every non-nil writes it, false/0 included) and returns the
// post-write observed state read back by the same script. An all-nil
// input is Delete: every managed value (including SetAllowOptionalContent)
// is removed, idempotently, without writing zeros. The whole operation
// (write script plus trailing read-back) is serialised per target host
// via the package-level updateSettingsSetLocks (F03) — held across the
// runScript call below, released on return — so concurrent singleton
// blocks cannot interleave their writes and read-backs.
func (u *UpdateSettingsClientImpl) SetConfig(ctx context.Context, input UpdateSettingsInput) (*UpdateSettingsState, error) {
	script, err := buildUpdateSettingsSetScript(input)
	if err != nil {
		return nil, err
	}
	unlock, err := updateSettingsLockSet(ctx, u.c.cfg.Host)
	if err != nil {
		return nil, err
	}
	defer unlock()
	resp, err := u.runScript(ctx, "set", script)
	if err != nil {
		return nil, err
	}
	return parseUpdateSettingsState(resp.Data)
}

// GetPendingUpdates implements UpdateSettingsClient.GetPendingUpdates. It
// enumerates pending updates through Windows Update Agent COM; a stopped
// wuauserv surfaces as UpdateSettingsErrorServiceNotRunning and a failed
// search as UpdateSettingsErrorScanFailed. This is the only operation
// allowed to fail that way — registry reads/writes never do.
func (u *UpdateSettingsClientImpl) GetPendingUpdates(ctx context.Context) (*UpdateSettingsPendingUpdates, error) {
	resp, err := u.runScript(ctx, "get_pending_updates", buildUpdateSettingsPendingScript())
	if err != nil {
		return nil, err
	}
	var data updateSettingsPendingPayload
	if len(resp.Data) > 0 && string(resp.Data) != "null" {
		if jerr := json.Unmarshal(resp.Data, &data); jerr != nil {
			return nil, NewUpdateSettingsError(UpdateSettingsErrorUnknown, "failed to parse pending updates response data", jerr, nil)
		}
	}
	titles := data.Titles
	if titles == nil {
		titles = []string{}
	}
	return &UpdateSettingsPendingUpdates{
		Count:                data.Count,
		Titles:               titles,
		LastScanTime:         data.LastScanTime,
		LastInstallationTime: data.LastInstallation,
	}, nil
}
