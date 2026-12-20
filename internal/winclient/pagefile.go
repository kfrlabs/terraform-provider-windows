// Package winclient: Windows pagefile (virtual memory) management over SSH.
//
// PagefileClientImpl is the concrete PagefileClient backing the
// windows_pagefile Terraform resource and its twin data source. All
// operations execute PowerShell scripts wrapped in a JSON envelope
// (Emit-OK/Emit-Err) so stdout is machine-parseable regardless of the
// Windows locale.
//
// Security invariants:
//   - User-supplied values are interpolated only via psQuote
//     (single-quoted PS literal) so $var / backtick / subexpression
//     injection is impossible.
//   - All scripts are sent via -EncodedCommand by Client.RunPowerShell.
//   - The provider never reboots the host; a pending reboot is reported
//     via PagefileState.RebootRequired plus a provider warning diagnostic.
//
// Spec alignment: windows_pagefile spec (issue #498).
package winclient

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// PagefileClient defines the contract for managing the pending pagefile
// configuration of a remote Windows host over SSH.
//
// All methods accept a context.Context for cancellation/timeout
// propagation. All methods return *PagefileError (wrapped in error).
//
//	Notable invariants:
//	  - Singleton: the host has exactly one pending pagefile
//	    configuration. Create and Update on the resource layer both
//	    funnel into Set (idempotent when the live pending configuration
//	    already matches the input).
//	  - Drift compares the pending configuration only (registry
//	    PagingFiles + automatic flag); active runtime state is
//	    informational, so a pending reboot never causes an apply loop.
//	  - Reboot pending is never an error: it surfaces as
//	    PagefileState.RebootRequired, and the host is never rebooted.
type PagefileClient interface {
	// Read returns the currently observed pagefile state of the host:
	// MachineGuid, the AutomaticManagedPagefile flag, the parsed
	// PagingFiles pending entries, the Win32_PageFileUsage active
	// volumes, and the computed totals and reboot_required.
	//
	// Returns ErrPagefileTimeout when the operation timed out or was
	// cancelled, ErrPagefileAccessDenied when the HKLM/CIM reads are
	// refused, and ErrPagefileWMI when a CIM class is unavailable.
	Read(ctx context.Context) (*PagefileState, error)

	// Set applies the desired pending configuration (idempotent) and
	// returns the freshly observed state. It is the single mutation
	// funnel for Create, Update and restore-on-destroy: it pre-flights
	// the volumes, writes the CIM flag before the registry value,
	// verifies by re-reading, and reports the transient Changed and
	// Warnings fields on the returned state.
	//
	// Returns ErrPagefileVolumeNotFound when a configured volume does
	// not exist, ErrPagefileSizeExceedsVolume when a maximum exceeds
	// the volume total, ErrPagefileInvalidSize /
	// ErrPagefileDriveLetterInvalid / ErrPagefileDuplicateDriveLetter /
	// ErrPagefileAutomaticManagedConflict on invalid input,
	// ErrPagefileAccessDenied when privileges are lacking, and
	// ErrPagefileTimeout when the operation timed out or was cancelled.
	Set(ctx context.Context, input PagefileInput) (*PagefileState, error)
}

// Compile-time assertion: PagefileClientImpl satisfies PagefileClient.
var _ PagefileClient = (*PagefileClientImpl)(nil)

// PagefileClientImpl is the PowerShell/SSH-backed PagefileClient.
type PagefileClientImpl struct {
	c *Client
}

// NewPagefileClient wraps the given SSH Client.
func NewPagefileClient(c *Client) *PagefileClientImpl { return &PagefileClientImpl{c: c} }

// NewWindowsPagefileClient wraps the given SSH Client (provider-style
// constructor name, retained alongside NewPagefileClient).
func NewWindowsPagefileClient(c *Client) *PagefileClientImpl { return NewPagefileClient(c) }

// runPagefilePowerShell is the package-level indirection used by
// PagefileClientImpl. Tests may override it; production code must not.
var runPagefilePowerShell = func(ctx context.Context, c *Client, script string) (string, string, error) {
	return c.RunPowerShell(ctx, script)
}

// pagefilePSResponse is the JSON envelope produced by Emit-OK/Emit-Err. It
// aliases the shared Envelope type so every resource parses the same shape
// through runEnvelope (#198).
type pagefilePSResponse = Envelope

// pagefileActivePayload is one Win32_PageFileUsage entry in the Read
// payload. DriveLetter is parsed host-side as a convenience; the Go
// projection primarily parses the drive from Name and only falls back to
// DriveLetter, so either shape is accepted.
type pagefileActivePayload struct {
	Name              string `json:"name"`
	DriveLetter       string `json:"drive_letter"`
	AllocatedBaseSize int64  `json:"allocated_base_size"`
	CurrentUsage      int64  `json:"current_usage"`
	PeakUsage         int64  `json:"peak_usage"`
	TempPageFile      bool   `json:"temp_pagefile"`
}

// pagefileSettingPayload is one Win32_PageFileSetting entry in the Read
// payload. It is a cross-check only: the registry plus the automatic flag
// are authoritative and a WMI setting mismatch never overrides the
// pending projection.
type pagefileSettingPayload struct {
	Name        string `json:"name"`
	InitialSize int64  `json:"initial_size"`
	MaximumSize int64  `json:"maximum_size"`
}

// pagefileStatePayload is the data shape emitted by Read-PagefileState
// (and, with an extra warnings field, by the Set script).
type pagefileStatePayload struct {
	MachineID            string                   `json:"machine_id"`
	AutomaticManaged     bool                     `json:"automatic_managed"`
	PagingFiles          []string                 `json:"paging_files"`
	SystemDrive          string                   `json:"system_drive"`
	TotalVisibleMemoryMB int64                    `json:"total_visible_memory_mb"`
	ActiveVolumes        []pagefileActivePayload  `json:"active_volumes"`
	PagefileSettings     []pagefileSettingPayload `json:"pagefile_settings"`
	Warnings             []string                 `json:"warnings"`
}

// psPagefileHeader composes the shared envelope prelude (Emit-OK/Emit-Err),
// the shared string-classifier matcher, and the pagefile remainder
// (classifier + Read-PagefileState projection).
const psPagefileHeader = psEnvelopePrelude + psClassifyPrelude + psPagefileRemainder

// psPagefileRemainder holds the pagefile-specific half of the header: the
// classifier pattern table and the state reader.
//
// Read-PagefileState reflects the PENDING configuration: the registry
// PagingFiles value plus the Win32_ComputerSystem AutomaticManagedPagefile
// flag. A missing PagingFiles value reads as an empty pending list (never
// not-found); Win32_PageFileUsage supplies the active runtime state and
// Win32_PageFileSetting is read best-effort as a cross-check only.
const psPagefileRemainder = `function Classify-Pagefile([string]$Msg) {
  return (Classify-ByPatterns $Msg @(
    @('Access is denied|AccessDenied|UnauthorizedAccess|SeCreatePagefilePrivilege|privileg|not authorized', 'access_denied'),
    @('volume_not_found', 'volume_not_found'),
    @('size_exceeds_volume', 'size_exceeds_volume'),
    @('invalid_size', 'invalid_size'),
    @('wmi_error|Win32_ComputerSystem|Win32_PageFileUsage|Invalid class|CIM|WMI', 'wmi_error')
  ))
}

function Read-PagefileState {
  $guid = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid -ErrorAction Stop).MachineGuid
  $mmPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
  $raw = @()
  $mmItem = Get-Item -Path $mmPath -ErrorAction Stop
  $propNames = @($mmItem.Property)
  if ($propNames -contains 'PagingFiles') {
    $pfValue = (Get-ItemProperty -Path $mmPath -Name PagingFiles -ErrorAction Stop).PagingFiles
    if ($null -ne $pfValue) { $raw = @($pfValue | ForEach-Object { [string]$_ }) }
  }
  $cs = Get-CimInstance -ClassName Win32_ComputerSystem -Property AutomaticManagedPagefile -ErrorAction Stop
  $os = Get-CimInstance -ClassName Win32_OperatingSystem -Property TotalVisibleMemorySize,SystemDrive -ErrorAction Stop
  $totalMb = [int64]0
  if ($null -ne $os.TotalVisibleMemorySize) { $totalMb = [int64]([int64]$os.TotalVisibleMemorySize / 1024) }
  $actives = @()
  $usage = @(Get-CimInstance -ClassName Win32_PageFileUsage -Property Name,AllocatedBaseSize,CurrentUsage,PeakUsage,TempPageFile -ErrorAction Stop)
  foreach ($u in $usage) {
    $actives += [ordered]@{ name = [string]$u.Name; allocated_base_size = [int64]$u.AllocatedBaseSize; current_usage = [int64]$u.CurrentUsage; peak_usage = [int64]$u.PeakUsage; temp_pagefile = [bool]$u.TempPageFile }
  }
  $settings = @()
  try {
    $foundSettings = @(Get-CimInstance -ClassName Win32_PageFileSetting -Property Name,InitialSize,MaximumSize -ErrorAction Stop)
    foreach ($s in $foundSettings) {
      $settings += [ordered]@{ name = [string]$s.Name; initial_size = [int64]$s.InitialSize; maximum_size = [int64]$s.MaximumSize }
    }
  } catch { $settings = @() }
  return [ordered]@{
    machine_id = [string]$guid
    automatic_managed = [bool]$cs.AutomaticManagedPagefile
    paging_files = @($raw)
    system_drive = [string]$os.SystemDrive
    total_visible_memory_mb = [int64]$totalMb
    active_volumes = @($actives)
    pagefile_settings = @($settings)
  }
}
`

// psPagefileSetBody is the Set script body. Placeholders (substituted in
// Go, user values only via psQuote/psQuoteList): @@DESIRED_AUTO@@ ($true /
// $false), @@DESIRED_ENTRIES@@ (psQuoteList of formatted entries),
// @@PREFLIGHT@@ (hashtable literal of sized volumes).
//
// Write order is mandatory: pre-flight first, then the CIM flag, then the
// registry value (flipping the flag can reset PagingFiles). Any failure
// after the flag flip best-effort rolls back to the captured before-state
// (flag and value) before the classified error is emitted. The script
// verifies by re-reading and comparing the flag plus the parsed entries.
const psPagefileSetBody = `
& {
  $warnings = @()
  try {
    $DesiredAuto = @@DESIRED_AUTO@@
    $DesiredEntries = @@DESIRED_ENTRIES@@
    $Preflight = @@PREFLIGHT@@
    $before = Read-PagefileState
    $beforeAuto = [bool]$before.automatic_managed
    $beforeEntries = @()
    if ($null -ne $before.paging_files) { $beforeEntries = @($before.paging_files | ForEach-Object { [string]$_ }) }
    $sysCanonical = ''
    $sd = [string]$before.system_drive
    if ($sd.Length -ge 1) { $sysCanonical = ($sd.Substring(0, 1).ToUpperInvariant() + ':') }
    $totalRamMb = [int64]$before.total_visible_memory_mb
    foreach ($vol in $Preflight) {
      $volObj = $null
      try { $volObj = Get-Volume -DriveLetter $vol.letter -ErrorAction Stop } catch {
        Emit-Err 'volume_not_found' ('No formatted volume with drive letter {0} exists on the host (volume_not_found).' -f $vol.canonical) @{ drive_letter = $vol.canonical }
        return
      }
      if ($null -eq $volObj -or [string]::IsNullOrEmpty([string]$volObj.FileSystem)) {
        Emit-Err 'volume_not_found' ('No formatted volume with drive letter {0} exists on the host (volume_not_found).' -f $vol.canonical) @{ drive_letter = $vol.canonical }
        return
      }
      $totalMb = [int64]0
      if ($null -ne $volObj.Size) { $totalMb = [int64]([int64]$volObj.Size / 1048576) }
      if ([int64]$vol.maximum -gt $totalMb) {
        Emit-Err 'size_exceeds_volume' ('maximum_size_mb {0} for drive {1} exceeds the total size of the volume ({2} MB) (size_exceeds_volume).' -f $vol.maximum, $vol.canonical, $totalMb) @{ drive_letter = $vol.canonical }
        return
      }
      $freeMb = [int64]0
      if ($null -ne $volObj.SizeRemaining) { $freeMb = [int64]([int64]$volObj.SizeRemaining / 1048576) }
      if ([int64]$vol.maximum -gt $freeMb) {
        $warnings += ('maximum_size_mb {0} for drive {1} exceeds the currently free space on the volume ({2} MB); the pagefile grows on demand so this is a warning only' -f $vol.maximum, $vol.canonical, $freeMb)
      }
      if ($vol.canonical -eq $sysCanonical -and $totalRamMb -gt 0 -and [int64]$vol.maximum -gt 0 -and [int64]$vol.maximum -lt $totalRamMb) {
        $warnings += ('crash-dump warning: the maximum pagefile size for the boot volume {0} ({1} MB) is smaller than the installed RAM ({2} MB); complete memory dumps need roughly RAM + 1 MB on the boot volume' -f $vol.canonical, $vol.maximum, $totalRamMb)
      }
    }
    if (-not $DesiredAuto -and $DesiredEntries.Count -eq 0) {
      $warnings += 'no permanent pagefile: every configured volume has no_pagefile=true, so the host will have no permanent pagefile (crash dumps and growth beyond a temporary pagefile are at risk)'
    }
    $flipped = $false
    try {
      $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
      $cs.AutomaticManagedPagefile = $DesiredAuto
      Set-CimInstance -InputObject $cs -ErrorAction Stop
      $flipped = $true
      if (-not $DesiredAuto) {
        Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' -Name 'PagingFiles' -Type MultiString -Value ([string[]]$DesiredEntries) -ErrorAction Stop
      }
      $after = Read-PagefileState
      $verifyOk = ([bool]$after.automatic_managed -eq $DesiredAuto)
      if ($verifyOk -and -not $DesiredAuto) {
        $afterEntries = @()
        if ($null -ne $after.paging_files) { $afterEntries = @($after.paging_files | ForEach-Object { [string]$_ }) }
        $verifyOk = ($afterEntries.Count -eq $DesiredEntries.Count)
        if ($verifyOk) {
          for ($i = 0; $i -lt $DesiredEntries.Count; $i++) {
            if ($afterEntries[$i] -cne $DesiredEntries[$i]) { $verifyOk = $false; break }
          }
        }
      }
      if (-not $verifyOk) {
        throw ('wmi_error: pagefile change did not take effect: desired automatic_managed={0}, observed automatic_managed={1}' -f $DesiredAuto, $after.automatic_managed)
      }
      $result = [ordered]@{ machine_id = [string]$after.machine_id; automatic_managed = [bool]$after.automatic_managed; paging_files = @($after.paging_files); system_drive = [string]$after.system_drive; total_visible_memory_mb = [int64]$after.total_visible_memory_mb; active_volumes = @($after.active_volumes); pagefile_settings = @($after.pagefile_settings); warnings = @($warnings) }
      Emit-OK $result
    } catch {
      if ($flipped) {
        try {
          $csRb = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
          $csRb.AutomaticManagedPagefile = $beforeAuto
          Set-CimInstance -InputObject $csRb -ErrorAction Stop
          Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' -Name 'PagingFiles' -Type MultiString -Value ([string[]]$beforeEntries) -ErrorAction Stop
        } catch { }
      }
      throw
    }
  } catch {
    $msg = [string]$_.Exception.Message
    Emit-Err (Classify-Pagefile $msg) $msg @{}
  }
}
`

// psPagefilePreflightBody is the read-only pre-flight script body run on
// the idempotent Set path. Placeholder (substituted in Go, user values
// only via psQuote): @@PREFLIGHT@@ (hashtable literal of sized volumes).
// It mirrors the pre-flight loop of psPagefileSetBody — Get-Volume
// existence/size checks plus free-space and crash-dump warnings — but
// performs NO writes: it only reads the current state (for the system
// drive and installed RAM) and the volumes, then emits the collected
// warnings. Running it on the idempotent path means a volume that was
// removed (or shrank) after the pending configuration was written still
// surfaces volume_not_found / size_exceeds_volume instead of being
// silently accepted, while writes stay at zero.
const psPagefilePreflightBody = `
& {
  $warnings = @()
  try {
    $Preflight = @@PREFLIGHT@@
    $before = Read-PagefileState
    $sysCanonical = ''
    $sd = [string]$before.system_drive
    if ($sd.Length -ge 1) { $sysCanonical = ($sd.Substring(0, 1).ToUpperInvariant() + ':') }
    $totalRamMb = [int64]$before.total_visible_memory_mb
    foreach ($vol in $Preflight) {
      $volObj = $null
      try { $volObj = Get-Volume -DriveLetter $vol.letter -ErrorAction Stop } catch {
        Emit-Err 'volume_not_found' ('No formatted volume with drive letter {0} exists on the host (volume_not_found).' -f $vol.canonical) @{ drive_letter = $vol.canonical }
        return
      }
      if ($null -eq $volObj -or [string]::IsNullOrEmpty([string]$volObj.FileSystem)) {
        Emit-Err 'volume_not_found' ('No formatted volume with drive letter {0} exists on the host (volume_not_found).' -f $vol.canonical) @{ drive_letter = $vol.canonical }
        return
      }
      $totalMb = [int64]0
      if ($null -ne $volObj.Size) { $totalMb = [int64]([int64]$volObj.Size / 1048576) }
      if ([int64]$vol.maximum -gt $totalMb) {
        Emit-Err 'size_exceeds_volume' ('maximum_size_mb {0} for drive {1} exceeds the total size of the volume ({2} MB) (size_exceeds_volume).' -f $vol.maximum, $vol.canonical, $totalMb) @{ drive_letter = $vol.canonical }
        return
      }
      $freeMb = [int64]0
      if ($null -ne $volObj.SizeRemaining) { $freeMb = [int64]([int64]$volObj.SizeRemaining / 1048576) }
      if ([int64]$vol.maximum -gt $freeMb) {
        $warnings += ('maximum_size_mb {0} for drive {1} exceeds the currently free space on the volume ({2} MB); the pagefile grows on demand so this is a warning only' -f $vol.maximum, $vol.canonical, $freeMb)
      }
      if ($vol.canonical -eq $sysCanonical -and $totalRamMb -gt 0 -and [int64]$vol.maximum -gt 0 -and [int64]$vol.maximum -lt $totalRamMb) {
        $warnings += ('crash-dump warning: the maximum pagefile size for the boot volume {0} ({1} MB) is smaller than the installed RAM ({2} MB); complete memory dumps need roughly RAM + 1 MB on the boot volume' -f $vol.canonical, $vol.maximum, $totalRamMb)
      }
    }
    $result = [ordered]@{ warnings = @($warnings) }
    Emit-OK $result
  } catch {
    $msg = [string]$_.Exception.Message
    Emit-Err (Classify-Pagefile $msg) $msg @{}
  }
}
`

// pagefilePreflightPayload is the data shape emitted by the read-only
// pre-flight script.
type pagefilePreflightPayload struct {
	Warnings []string `json:"warnings"`
}

// mergePagefileWarnings appends extra warnings to existing, skipping
// blanks and duplicates while preserving order.
func mergePagefileWarnings(existing, extra []string) []string {
	seen := make(map[string]bool, len(existing))
	for _, w := range existing {
		seen[w] = true
	}
	out := existing
	for _, w := range extra {
		if strings.TrimSpace(w) == "" || seen[w] {
			continue
		}
		seen[w] = true
		out = append(out, w)
	}
	return out
}

// preflightPagefileVolumes runs the read-only host-side pre-flight for the
// sized volumes of input (volume existence and total-size fit, plus
// free-space and crash-dump warnings) and returns the collected warnings.
// It performs no writes and is used on the idempotent Set path, where the
// write script (which pre-flights inline) is skipped.
func (p *PagefileClientImpl) preflightPagefileVolumes(ctx context.Context, input PagefileInput) ([]string, error) {
	script := strings.NewReplacer(
		"@@PREFLIGHT@@", pagefilePreflightLiteral(input.Volumes),
	).Replace(psPagefilePreflightBody)
	resp, err := p.runPagefileEnvelope(ctx, "preflight", script,
		map[string]string{"automatic_managed": strconv.FormatBool(input.AutomaticManaged)})
	if err != nil {
		return nil, err
	}
	var payload pagefilePreflightPayload
	if jerr := json.Unmarshal(resp.Data, &payload); jerr != nil {
		return nil, NewPagefileError(PagefileErrorUnknown,
			"failed to parse pagefile preflight result", jerr,
			map[string]string{"host": p.c.cfg.Host})
	}
	return payload.Warnings, nil
}

// runPagefileEnvelope executes script (prepended with psPagefileHeader)
// and parses the JSON envelope through the shared runEnvelope helper
// (#198). Transport / cancellation errors that bypass Emit-Err are mapped
// to PagefileErrorTimeout / PagefileErrorUnknown.
func (p *PagefileClientImpl) runPagefileEnvelope(ctx context.Context, op, script string, baseCtx map[string]string) (*pagefilePSResponse, error) {
	baseContext := map[string]string{
		"host":      p.c.cfg.Host,
		"port":      fmt.Sprintf("%d", p.c.cfg.Port),
		"transport": "ssh",
	}
	for k, v := range baseCtx {
		baseContext[k] = v
	}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runPagefilePowerShell(ctx, p.c, full)
		},
		op, psPagefileHeader+"\n"+script, "", baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage != EnvelopeStageRemote {
		kind := PagefileErrorKind(PagefileErrorUnknown)
		if eerr.Stage == EnvelopeStageTimeout {
			kind = PagefileErrorTimeout
		}
		return nil, NewPagefileError(kind, eerr.Message, eerr.Cause, eerr.Context)
	}
	return resp, NewPagefileError(mapPagefileKind(eerr.RemoteKind), eerr.Message, nil, eerr.Context)
}

// mapPagefileKind translates a PS-side "kind" string to a typed
// PagefileErrorKind. Unknown values fall through to PagefileErrorUnknown.
func mapPagefileKind(k string) PagefileErrorKind {
	switch PagefileErrorKind(k) {
	case PagefileErrorDriveLetterInvalid,
		PagefileErrorDuplicateDriveLetter,
		PagefileErrorVolumeNotFound,
		PagefileErrorInvalidSize,
		PagefileErrorSizeExceedsVolume,
		PagefileErrorAutomaticManagedConflict,
		PagefileErrorAccessDenied,
		PagefileErrorWMI,
		PagefileErrorTimeout,
		PagefileErrorUnknown:
		return PagefileErrorKind(k)
	default:
		return PagefileErrorUnknown
	}
}

// ---------------------------------------------------------------------------
// Pure-Go helpers (unit-tested without a host)
// ---------------------------------------------------------------------------

func isPagefileDriveLetterByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

// NormalizePagefileDriveLetter canonicalises a drive-letter spelling (a
// single letter A-Z with an optional colon, case-insensitive: C, c:, C:) to
// the canonical upper-case letter plus colon spelling (C:). Any other
// spelling is rejected with ErrPagefileDriveLetterInvalid.
func NormalizePagefileDriveLetter(s string) (string, error) {
	if len(s) == 1 && isPagefileDriveLetterByte(s[0]) {
		return strings.ToUpper(s) + ":", nil
	}
	if len(s) == 2 && s[1] == ':' && isPagefileDriveLetterByte(s[0]) {
		return strings.ToUpper(s[:1]) + ":", nil
	}
	return "", NewPagefileError(PagefileErrorDriveLetterInvalid,
		fmt.Sprintf("drive letter %q is invalid: must be a single drive letter A-Z with an optional colon (e.g. C, c: or C:)", s), nil,
		map[string]string{"drive_letter": s})
}

// ValidatePagefileInput checks the mode/list matrix and every volume entry
// client-side (defence in depth behind the plan validators):
//
//   - automatic-managed mode forbids volumes; custom mode requires a
//     non-empty volumes list (ErrPagefileAutomaticManagedConflict);
//   - drive letters must canonicalise and must not repeat after
//     canonicalisation (ErrPagefileDriveLetterInvalid /
//     ErrPagefileDuplicateDriveLetter);
//   - no_pagefile volumes must not carry sizes, sized volumes must carry a
//     0/0 system-managed pair or a custom pair >= 2 MB with
//     maximum >= initial (ErrPagefileInvalidSize).
func ValidatePagefileInput(input PagefileInput) error {
	if input.AutomaticManaged {
		if len(input.Volumes) > 0 {
			return NewPagefileError(PagefileErrorAutomaticManagedConflict,
				"automatic_managed is true: volumes must be unset or empty (Windows manages the pagefile size for all drives)", nil,
				map[string]string{"automatic_managed": "true", "volumes_count": strconv.Itoa(len(input.Volumes))})
		}
		return nil
	}
	if len(input.Volumes) == 0 {
		return NewPagefileError(PagefileErrorAutomaticManagedConflict,
			"automatic_managed is false: at least one volume must be configured (or set automatic_managed to true)", nil,
			map[string]string{"automatic_managed": "false"})
	}
	seen := make(map[string]bool, len(input.Volumes))
	for _, v := range input.Volumes {
		canonical, err := NormalizePagefileDriveLetter(v.DriveLetter)
		if err != nil {
			return err
		}
		if seen[canonical] {
			return NewPagefileError(PagefileErrorDuplicateDriveLetter,
				fmt.Sprintf("duplicate drive letter %q after canonicalisation: each drive letter may appear only once in volumes", v.DriveLetter), nil,
				map[string]string{"drive_letter": v.DriveLetter, "canonical": canonical})
		}
		seen[canonical] = true
		if v.NoPagefile {
			if v.InitialSizeMB != 0 || v.MaximumSizeMB != 0 {
				return NewPagefileError(PagefileErrorInvalidSize,
					fmt.Sprintf("volume %s sets no_pagefile=true but also carries sizes (initial_size_mb=%d, maximum_size_mb=%d): sizes must be unset when no_pagefile is true", canonical, v.InitialSizeMB, v.MaximumSizeMB), nil,
					map[string]string{"drive_letter": canonical})
			}
			continue
		}
		if err := validatePagefileSizePair(canonical, v.InitialSizeMB, v.MaximumSizeMB); err != nil {
			return err
		}
	}
	return nil
}

func validatePagefileSizePair(canonical string, initial, maximum int64) error {
	invalid := func(msg string) error {
		return NewPagefileError(PagefileErrorInvalidSize, msg, nil,
			map[string]string{"drive_letter": canonical, "initial_size_mb": strconv.FormatInt(initial, 10), "maximum_size_mb": strconv.FormatInt(maximum, 10)})
	}
	if initial == 0 && maximum == 0 {
		return nil // Windows system-managed-size sentinel.
	}
	if initial == 0 || maximum == 0 {
		return invalid(fmt.Sprintf("volume %s mixes a 0 size with a non-zero size (initial_size_mb=%d, maximum_size_mb=%d): 0 is valid only as the 0/0 system-managed pair", canonical, initial, maximum))
	}
	if initial < 0 || maximum < 0 {
		return invalid(fmt.Sprintf("volume %s has a negative size (initial_size_mb=%d, maximum_size_mb=%d)", canonical, initial, maximum))
	}
	if initial > PagefileMaxSizeMB || maximum > PagefileMaxSizeMB {
		return invalid(fmt.Sprintf("volume %s exceeds the maximum pagefile size of %d MB (initial_size_mb=%d, maximum_size_mb=%d)", canonical, PagefileMaxSizeMB, initial, maximum))
	}
	if initial < PagefileMinCustomSizeMB || maximum < PagefileMinCustomSizeMB {
		return invalid(fmt.Sprintf("volume %s has a custom size below %d MB (initial_size_mb=%d, maximum_size_mb=%d): custom sizes must be at least %d MB, or use the 0/0 system-managed pair", canonical, PagefileMinCustomSizeMB, initial, maximum, PagefileMinCustomSizeMB))
	}
	if maximum < initial {
		return invalid(fmt.Sprintf("volume %s has maximum_size_mb (%d) smaller than initial_size_mb (%d)", canonical, maximum, initial))
	}
	return nil
}

// normalizePagefileInput validates input and returns a copy with canonical
// drive letters sorted by letter.
func normalizePagefileInput(input PagefileInput) (PagefileInput, error) {
	if err := ValidatePagefileInput(input); err != nil {
		return PagefileInput{}, err
	}
	out := PagefileInput{AutomaticManaged: input.AutomaticManaged}
	if input.AutomaticManaged {
		return out, nil
	}
	for _, v := range input.Volumes {
		canonical, err := NormalizePagefileDriveLetter(v.DriveLetter)
		if err != nil {
			return PagefileInput{}, err
		}
		v.DriveLetter = canonical
		out.Volumes = append(out.Volumes, v)
	}
	sort.Slice(out.Volumes, func(i, j int) bool { return out.Volumes[i].DriveLetter < out.Volumes[j].DriveLetter })
	return out, nil
}

// FormatPagingFilesValue renders sized volumes as PagingFiles registry
// entries ("<L>:\pagefile.sys <initial> <maximum>"), sorted canonically by
// drive letter. no_pagefile volumes are omitted, so an all-no_pagefile
// configuration formats to an empty value. Volumes are assumed validated
// (see ValidatePagefileInput); unparseable letters are skipped.
func FormatPagingFilesValue(volumes []PagefileVolumeInput) []string {
	type entry struct {
		canonical string
		text      string
	}
	entries := make([]entry, 0, len(volumes))
	for _, v := range volumes {
		if v.NoPagefile {
			continue
		}
		canonical, err := NormalizePagefileDriveLetter(v.DriveLetter)
		if err != nil {
			continue
		}
		entries = append(entries, entry{
			canonical: canonical,
			text:      fmt.Sprintf("%s\\pagefile.sys %d %d", canonical, v.InitialSizeMB, v.MaximumSizeMB),
		})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].canonical < entries[j].canonical })
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.text)
	}
	return out
}

// driveLetterFromPath extracts the canonical drive letter from a pagefile
// path such as "C:\pagefile.sys" (lenient about case and surrounding
// whitespace). A "?" wildcard drive resolves to systemDrive.
func driveLetterFromPath(path, systemDrive string) (string, bool) {
	s := strings.TrimSpace(path)
	if len(s) >= 2 && s[1] == ':' {
		if s[0] == '?' {
			sd := strings.TrimSpace(systemDrive)
			if len(sd) >= 1 && isPagefileDriveLetterByte(sd[0]) {
				return strings.ToUpper(sd[:1]) + ":", true
			}
			return "", false
		}
		if isPagefileDriveLetterByte(s[0]) {
			return strings.ToUpper(s[:1]) + ":", true
		}
		return "", false
	}
	if len(s) == 1 && isPagefileDriveLetterByte(s[0]) {
		return strings.ToUpper(s) + ":", true
	}
	return "", false
}

// isPagefileAutomaticSentinel reports whether a single PagingFiles field
// is the unsized wildcard entry Windows writes for automatic-managed
// pagefiles ("?:\pagefile.sys", the "?" meaning the system drive). The
// comparison is case-insensitive: Windows stores the canonical lower-case
// spelling, but the registry value is case-preserving text and a
// hand-edited copy must not become a spurious parse failure.
func isPagefileAutomaticSentinel(field string) bool {
	return strings.EqualFold(field, `?:\pagefile.sys`)
}

// ParsePagingFilesValue parses raw PagingFiles registry entries
// ("<L>:\pagefile.sys <initial> <maximum>") into pending volumes sorted
// canonically by drive letter. Parsing is lenient about letter case,
// extra whitespace, 0/0 system-managed pairs and a "?" wildcard drive
// (resolved via systemDrive). The single unsized wildcard entry Windows
// writes in automatic-managed mode ("?:\pagefile.sys") parses as the 0/0
// system-managed volume on the system drive - the same projection as its
// sized "?:\pagefile.sys 0 0" spelling - so a stock automatic-managed
// host is readable before any mutation (pagefilePayloadToState then
// projects it away in automatic mode). A single-field entry with a
// concrete drive, and every other malformed shape, remains an error.
// Empty entries are ignored, so a missing or empty registry value parses
// to an empty list.
func ParsePagingFilesValue(values []string, systemDrive string) ([]PagefileVolume, error) {
	byLetter := make(map[string]PagefileVolume)
	for _, raw := range values {
		fields := strings.Fields(strings.TrimSpace(raw))
		if len(fields) == 0 {
			continue
		}
		if len(fields) == 1 && isPagefileAutomaticSentinel(fields[0]) {
			letter, ok := driveLetterFromPath(fields[0], systemDrive)
			if !ok {
				return nil, NewPagefileError(PagefileErrorUnknown,
					fmt.Sprintf("cannot resolve the system drive for the automatic-managed PagingFiles entry %q", raw), nil,
					map[string]string{"entry": raw, "system_drive": systemDrive})
			}
			byLetter[letter] = PagefileVolume{DriveLetter: letter, InitialSizeMB: 0, MaximumSizeMB: 0}
			continue
		}
		if len(fields) != 3 {
			return nil, NewPagefileError(PagefileErrorUnknown,
				fmt.Sprintf("cannot parse PagingFiles entry %q: expected '<drive>:\\pagefile.sys <initial> <maximum>'", raw), nil,
				map[string]string{"entry": raw})
		}
		letter, ok := driveLetterFromPath(fields[0], systemDrive)
		if !ok {
			return nil, NewPagefileError(PagefileErrorUnknown,
				fmt.Sprintf("cannot parse drive letter from PagingFiles entry %q", raw), nil,
				map[string]string{"entry": raw, "system_drive": systemDrive})
		}
		initial, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			return nil, NewPagefileError(PagefileErrorUnknown,
				fmt.Sprintf("cannot parse initial size in PagingFiles entry %q", raw), err,
				map[string]string{"entry": raw})
		}
		maximum, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil {
			return nil, NewPagefileError(PagefileErrorUnknown,
				fmt.Sprintf("cannot parse maximum size in PagingFiles entry %q", raw), err,
				map[string]string{"entry": raw})
		}
		byLetter[letter] = PagefileVolume{DriveLetter: letter, InitialSizeMB: initial, MaximumSizeMB: maximum}
	}
	out := make([]PagefileVolume, 0, len(byLetter))
	for _, v := range byLetter {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DriveLetter < out[j].DriveLetter })
	return out, nil
}

// ComputePagefileTotals sums the pending sizes over all sized volumes.
// System-managed 0/0 entries contribute 0 (their true boot-time size is
// unknown to the pending configuration) and no_pagefile volumes contribute
// 0.
func ComputePagefileTotals(volumes []PagefileVolume) (initial, maximum int64) {
	for _, v := range volumes {
		if v.NoPagefile {
			continue
		}
		initial += v.InitialSizeMB
		maximum += v.MaximumSizeMB
	}
	return initial, maximum
}

// computePagefileRebootRequired implements the spec reboot rule for the
// Read path. Automatic pending: false when any non-temp active pagefile
// exists (automatic sizes are chosen by Windows at boot and cannot be
// compared numerically). Custom pending: true when the pending letter set
// differs from the active (non-temp) letter set, or an active allocation
// falls outside its pending [initial, maximum] range (0/0 entries accept
// any allocation; their letter must exist). TempPageFile entries are
// excluded from the letter match and from the automatic check alike.
func computePagefileRebootRequired(automatic bool, pending []PagefileVolume, active []PagefileActiveVolume) bool {
	if automatic {
		for _, a := range active {
			if !a.TempPageFile {
				return false
			}
		}
		return true
	}
	pendingByLetter := make(map[string]PagefileVolume, len(pending))
	for _, v := range pending {
		if v.NoPagefile {
			continue
		}
		pendingByLetter[v.DriveLetter] = v
	}
	activeByLetter := make(map[string]PagefileActiveVolume, len(active))
	for _, a := range active {
		if a.TempPageFile {
			continue
		}
		activeByLetter[a.DriveLetter] = a
	}
	if len(pendingByLetter) != len(activeByLetter) {
		return true
	}
	for letter, pv := range pendingByLetter {
		av, ok := activeByLetter[letter]
		if !ok {
			return true
		}
		if pv.InitialSizeMB == 0 && pv.MaximumSizeMB == 0 {
			continue
		}
		if av.AllocatedSizeMB < pv.InitialSizeMB || av.AllocatedSizeMB > pv.MaximumSizeMB {
			return true
		}
	}
	return false
}

// pendingMatchesInput reports whether an observed state already equals the
// desired pending configuration (flag plus canonically sorted sized
// entries, no_pagefile drives requiring absence). In automatic mode only
// the flag is compared: vestigial registry entries are left to Windows.
func pendingMatchesInput(state *PagefileState, input PagefileInput) bool {
	if state == nil {
		return false
	}
	if state.AutomaticManaged != input.AutomaticManaged {
		return false
	}
	if input.AutomaticManaged {
		return true
	}
	desired := make(map[string]PagefileVolumeInput, len(input.Volumes))
	for _, v := range input.Volumes {
		if v.NoPagefile {
			continue
		}
		canonical, err := NormalizePagefileDriveLetter(v.DriveLetter)
		if err != nil {
			return false
		}
		desired[canonical] = v
	}
	sized := 0
	for _, sv := range state.Volumes {
		if !sv.NoPagefile {
			sized++
		}
	}
	if len(desired) != sized {
		return false
	}
	for _, sv := range state.Volumes {
		if sv.NoPagefile {
			continue
		}
		canonical, err := NormalizePagefileDriveLetter(sv.DriveLetter)
		if err != nil {
			canonical = sv.DriveLetter
		}
		dv, ok := desired[canonical]
		if !ok || dv.InitialSizeMB != sv.InitialSizeMB || dv.MaximumSizeMB != sv.MaximumSizeMB {
			return false
		}
	}
	return true
}

// pendingConfigsEqual reports whether two observed states carry the same
// pending configuration (flag plus sized entries; registry vestiges are
// ignored while automatic).
func pendingConfigsEqual(a, b *PagefileState) bool {
	if a == nil || b == nil {
		return false
	}
	if a.AutomaticManaged != b.AutomaticManaged {
		return false
	}
	if a.AutomaticManaged {
		return true
	}
	return pendingMatchesInput(b, PagefileInput{
		AutomaticManaged: false,
		Volumes:          pagefileStateToInputVolumes(a),
	})
}

func pagefileStateToInputVolumes(state *PagefileState) []PagefileVolumeInput {
	out := make([]PagefileVolumeInput, 0, len(state.Volumes))
	for _, v := range state.Volumes {
		out = append(out, PagefileVolumeInput(v))
	}
	return out
}

// pagefilePayloadToState projects a PS payload onto the public
// PagefileState: pending entries are parsed from the raw registry strings,
// automatic mode projects no volumes and zero totals regardless of
// vestigial entries, active volumes carry the parsed drive letters, and
// reboot_required is computed by the Read rule. A missing MachineGuid is a
// hard error (never a placeholder ID).
func pagefilePayloadToState(p pagefileStatePayload, host string) (*PagefileState, error) {
	if strings.TrimSpace(p.MachineID) == "" {
		return nil, NewPagefileError(PagefileErrorUnknown,
			"host did not report a MachineGuid (HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid), so the stable singleton ID cannot be determined", nil,
			map[string]string{"host": host})
	}
	pending, err := ParsePagingFilesValue(p.PagingFiles, p.SystemDrive)
	if err != nil {
		return nil, err
	}
	actives := make([]PagefileActiveVolume, 0, len(p.ActiveVolumes))
	for _, a := range p.ActiveVolumes {
		letter, ok := driveLetterFromPath(a.Name, p.SystemDrive)
		if !ok {
			letter, ok = driveLetterFromPath(a.DriveLetter, p.SystemDrive)
		}
		if !ok {
			continue
		}
		actives = append(actives, PagefileActiveVolume{
			DriveLetter:     letter,
			AllocatedSizeMB: a.AllocatedBaseSize,
			CurrentUsageMB:  a.CurrentUsage,
			PeakUsageMB:     a.PeakUsage,
			TempPageFile:    a.TempPageFile,
		})
	}
	sort.SliceStable(actives, func(i, j int) bool { return actives[i].DriveLetter < actives[j].DriveLetter })

	state := &PagefileState{
		MachineID:        strings.TrimSpace(p.MachineID),
		AutomaticManaged: p.AutomaticManaged,
		ActiveVolumes:    actives,
		Warnings:         append([]string(nil), p.Warnings...),
	}
	if p.AutomaticManaged {
		state.Volumes = []PagefileVolume{}
	} else {
		state.Volumes = pending
		state.TotalInitialSizeMB, state.TotalMaximumSizeMB = ComputePagefileTotals(pending)
	}
	state.RebootRequired = computePagefileRebootRequired(state.AutomaticManaged, pending, actives)
	return state, nil
}

// readState runs Read-PagefileState and parses the response.
func (p *PagefileClientImpl) readState(ctx context.Context, op string) (*PagefileState, error) {
	script := "try { $s = Read-PagefileState; Emit-OK $s } catch { Emit-Err (Classify-Pagefile $_.Exception.Message) $_.Exception.Message @{} }"
	resp, err := p.runPagefileEnvelope(ctx, op, script, nil)
	if err != nil {
		return nil, err
	}
	var payload pagefileStatePayload
	if jerr := json.Unmarshal(resp.Data, &payload); jerr != nil {
		return nil, NewPagefileError(PagefileErrorUnknown,
			fmt.Sprintf("failed to parse pagefile state from %q", op), jerr,
			map[string]string{"host": p.c.cfg.Host})
	}
	return pagefilePayloadToState(payload, p.c.cfg.Host)
}

// Read returns the currently observed pagefile state of the host.
func (p *PagefileClientImpl) Read(ctx context.Context) (*PagefileState, error) {
	return p.readState(ctx, "read")
}

// pagefilePreflightLiteral renders the sized volumes as a PowerShell
// hashtable-array literal for the Set script pre-flight. Drive letters go
// through psQuote; sizes are validated int64 values rendered as decimal
// literals.
func pagefilePreflightLiteral(volumes []PagefileVolumeInput) string {
	parts := make([]string, 0, len(volumes))
	for _, v := range volumes {
		if v.NoPagefile {
			continue
		}
		canonical, err := NormalizePagefileDriveLetter(v.DriveLetter)
		if err != nil {
			continue
		}
		parts = append(parts, fmt.Sprintf("@{ letter = %s; canonical = %s; initial = %d; maximum = %d }",
			psQuote(canonical[:1]), psQuote(canonical), v.InitialSizeMB, v.MaximumSizeMB))
	}
	return "@(" + strings.Join(parts, ", ") + ")"
}

const pagefileNoPermanentWarning = "no permanent pagefile: every configured volume has no_pagefile=true, so the host will have no permanent pagefile (crash dumps and growth beyond a temporary pagefile are at risk)"

// Set applies the desired pending configuration (idempotent when the live
// pending configuration already matches) and returns the freshly observed
// state. When a write is needed, a single PowerShell script pre-flights
// the sized volumes (existence, volume-total fit; free-space and
// crash-dump shortfalls become warnings), flips the CIM flag before
// writing the registry value, verifies by re-reading, and best-effort
// rolls back to the before-state on failure after the flip. The host is
// never rebooted.
//
// The idempotent path performs zero writes but still runs the host-side
// volume pre-flight (and the Go-side no-permanent-pagefile check), so a
// volume that disappeared or shrank after the pending configuration was
// written surfaces volume_not_found / size_exceeds_volume instead of
// being silently accepted.
func (p *PagefileClientImpl) Set(ctx context.Context, input PagefileInput) (*PagefileState, error) {
	normalized, err := normalizePagefileInput(input)
	if err != nil {
		return nil, err
	}

	cur, err := p.readState(ctx, "pre-set-read")
	if err != nil {
		return nil, err
	}
	entries := FormatPagingFilesValue(normalized.Volumes)
	if pendingMatchesInput(cur, normalized) {
		cur.Changed = false
		if !normalized.AutomaticManaged && len(entries) == 0 {
			cur.Warnings = mergePagefileWarnings(cur.Warnings, []string{pagefileNoPermanentWarning})
		}
		if len(entries) > 0 {
			warnings, err := p.preflightPagefileVolumes(ctx, normalized)
			if err != nil {
				return nil, err
			}
			cur.Warnings = mergePagefileWarnings(cur.Warnings, warnings)
		}
		return cur, nil
	}
	script := strings.NewReplacer(
		"@@DESIRED_AUTO@@", "$"+psBool(normalized.AutomaticManaged),
		"@@DESIRED_ENTRIES@@", psQuoteList(entries),
		"@@PREFLIGHT@@", pagefilePreflightLiteral(normalized.Volumes),
	).Replace(psPagefileSetBody)

	resp, err := p.runPagefileEnvelope(ctx, "set", script,
		map[string]string{"automatic_managed": strconv.FormatBool(normalized.AutomaticManaged)})
	if err != nil {
		return nil, err
	}
	var payload pagefileStatePayload
	if jerr := json.Unmarshal(resp.Data, &payload); jerr != nil {
		return nil, NewPagefileError(PagefileErrorUnknown,
			"failed to parse pagefile state after Set", jerr,
			map[string]string{"host": p.c.cfg.Host})
	}
	after, err := pagefilePayloadToState(payload, p.c.cfg.Host)
	if err != nil {
		return nil, err
	}
	if !pendingMatchesInput(after, normalized) {
		return nil, NewPagefileError(PagefileErrorWMI,
			fmt.Sprintf("pagefile change did not take effect: desired automatic_managed=%v with %d sized pending entries, observed automatic_managed=%v with %d pending entries",
				normalized.AutomaticManaged, len(entries), after.AutomaticManaged, len(after.Volumes)), nil,
			map[string]string{"host": p.c.cfg.Host, "desired_automatic_managed": strconv.FormatBool(normalized.AutomaticManaged), "observed_automatic_managed": strconv.FormatBool(after.AutomaticManaged)})
	}

	after.Changed = !pendingConfigsEqual(cur, after)
	if after.Changed {
		after.RebootRequired = true
	}
	if !normalized.AutomaticManaged && len(entries) == 0 {
		found := false
		for _, w := range after.Warnings {
			if strings.Contains(w, "no permanent pagefile") {
				found = true
				break
			}
		}
		if !found {
			after.Warnings = append(after.Warnings, pagefileNoPermanentWarning)
		}
	}
	return after, nil
}
