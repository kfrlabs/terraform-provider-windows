// Package winclient: Windows language pack CRUD implementation over SSH.
//
// Manages a single BCP-47 language pack via Features on Demand capability
// (Add/Remove-WindowsCapability) or DISM .cab (Add/Remove-WindowsPackage),
// plus system/user UI language, input method and regional format settings.
//
// Security invariants:
//   - All user-supplied strings are interpolated via psQuote
//     (single-quoted PS literal) — no raw concatenation of user input.
//   - Scripts are sent via -EncodedCommand (UTF-16LE base64) by Client.RunPowerShell.
//   - Scripts must NEVER invoke `exit`: the client keeps one persistent
//     PowerShell session and `exit` would kill it for every other resource.
//   - Scripts emit a JSON envelope (Emit-OK/Emit-Err) for locale-independent,
//     machine-parseable output, parsed via the shared runEnvelope helper.
package winclient

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// Compile-time assertion: LanguagePackClientImpl satisfies LanguagePackClient.
var _ LanguagePackClient = (*LanguagePackClientImpl)(nil)

// LanguagePackClientImpl is the PowerShell/SSH-backed LanguagePackClient.
type LanguagePackClientImpl struct {
	c *Client
}

// NewLanguagePackClient constructs a LanguagePackClientImpl wrapping the given SSH Client.
func NewLanguagePackClient(c *Client) *LanguagePackClientImpl {
	return &LanguagePackClientImpl{c: c}
}

// NewWindowsLanguagePackClient is an alias of NewLanguagePackClient kept for
// the windows_<resource> constructor naming convention.
func NewWindowsLanguagePackClient(c *Client) *LanguagePackClientImpl {
	return NewLanguagePackClient(c)
}

// languagePackCapabilityName synthesises the FoD capability name for a tag:
// Language.Basic~~~<tag>~0.0.1.0 (3 tildes: Basic~~~<tag>).
func languagePackCapabilityName(tag string) string {
	return "Language.Basic~~~" + tag + "~0.0.1.0"
}

// runLanguagePackPowerShell is the indirection used by LanguagePackClientImpl.
// Tests can override it; production code must not.
var runLanguagePackPowerShell = func(ctx context.Context, c *Client, script string) (string, string, error) {
	return c.RunPowerShell(ctx, script)
}

// languagePackPSResponse is the parsed JSON envelope for language pack
// operations. It aliases the shared Envelope type so every resource parses
// the same shape through runEnvelope.
type languagePackPSResponse = Envelope

// psLanguagePackHeader prepends Emit-OK/Emit-Err, the shared
// Classify-ByPatterns matcher, Classify-LanguagePack and the live-state
// reader Get-LanguagePackLive.
const psLanguagePackHeader = psEnvelopePrelude + psClassifyPrelude + psWinclientFreeDiskGuard + psLanguagePackRemainder

// psLanguagePackRemainder holds the classifier, the reboot probe and the
// live-state reader. Envelope emitters come from the prelude.
const psLanguagePackRemainder = `function Classify-LanguagePack([string]$Msg) {
  return (Classify-ByPatterns $Msg @(
    @('Access is denied|AccessDenied|not authorized|requires elevation|run as administrator', 'insufficient_privileges'),
    @(@('language', 'not.*(found|available|recognized|supported)'), 'invalid_language_tag'),
    @('is not a valid language|BCP-47|not a valid language tag|culture name .* is not supported|not valid', 'invalid_language_tag'),
    @('No match was found|cannot be found|could not be found|not installed|not present', 'not_found'),
    @('already installed|already present', 'already_installed'),
    @(@('source', @('not found|could not be found|cannot find|does not exist')), 'source_not_found'),
    @('0x800f081f|source files could not be found|specify an alternate source|payload .* not found|FoD .* not available|capability .* not available', 'capability_not_available'),
    @('0x80070002|0x800f0806|0x800f0906|0x800f0950', 'capability_not_available'),
    @(@('package|cab', @('corrupt|invalid|damaged|cannot be opened|failed to open|0x8007000d|0x800f0821')), 'source_invalid'),
    @(@('user', @('not found|could not be found|does not exist|no such')), 'user_not_found'),
    @(@('input method|keyboard layout|InputMethodTips', @('not|invalid|unknown|unavailable|failed')), 'invalid_input_method'),
    @(@('system locale|Set-WinSystemLocale', @('fail|error|cannot|unable')), 'system_locale_change_failed'),
    @(@('user language list|Set-WinUserLanguageList|Set-WinUILanguageOverride', @('fail|error|cannot|unable')), 'user_language_list_change_failed'),
    @(@('remove|uninstall', @('fail|error|cannot|unable|in use|active')), 'remove_failed'),
    @(@('install|add', @('fail|error|cannot|unable|0x')), 'install_failed')
  ))
}

function Test-LanguagePackRebootPending {
  try {
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { return $true }
  } catch {}
  try {
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { return $true }
  } catch {}
  try {
    $sm = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop
    if ($sm.PSObject.Properties['PendingFileRenameOperations']) { return $true }
  } catch {}
  return $false
}

function Get-LanguagePackLive([string]$Tag) {
  $capName = ('Language.Basic~~~' + $Tag + '~0.0.1.0')
  $installed = $false
  $speech = $false; $hw = $false; $ocr = $false
  try {
    $caps = Get-WindowsCapability -Online -ErrorAction Stop | Where-Object { $_.Name -like ('Language.*~~~' + $Tag + '*') }
    foreach ($cp in $caps) {
      if ($cp.State -eq 'Installed') {
        if ($cp.Name -like 'Language.Basic~~~*') { $installed = $true }
        if ($cp.Name -like 'Language.Speech~~~*') { $speech = $true }
        if ($cp.Name -like 'Language.Handwriting~~~*') { $hw = $true }
        if ($cp.Name -like 'Language.OCR~~~*') { $ocr = $true }
      }
    }
  } catch {}
  if (-not $installed) {
    try {
      # #556: narrowed from a bare tag substring (could hit unrelated
      # packages whose name merely contains the tag): require BOTH the tag
      # substring AND a Language*Pack token in PackageName (the * between
      # the words allows LanguagePack, Language-Pack and Language Pack
      # spellings). No real Get-WindowsPackage PackageName samples exist
      # in this repo to pin an exact ~-delimited form — lab verification
      # of the exact formats is a follow-up.
      $pkgs = Get-WindowsPackage -Online -ErrorAction Stop | Where-Object { ($_.PackageName -like ('*' + $Tag + '*')) -and ($_.PackageName -like '*Language*Pack*') }
      if ($pkgs) { $installed = $true }
    } catch {}
  }
  $sysUI = ''
  try { $s = Get-WinSystemLocale -ErrorAction Stop; if ($s -and $s.Name) { $sysUI = [string]$s.Name } } catch {}
  $userTags = @()
  $imTips = @()
  try {
    $list = Get-WinUserLanguageList -ErrorAction Stop
    foreach ($e in $list) {
      if ($e -and $e.LanguageTag) { $userTags += [string]$e.LanguageTag }
      if ($e -and $e.InputMethodTips) { foreach ($t in $e.InputMethodTips) { $imTips += [string]$t } }
    }
  } catch {}
  try {
    $ov = Get-WinUILanguageOverride -ErrorAction Stop
    if ($ov) {
      $ovTag = ''
      if ($ov -is [string]) { $ovTag = $ov } elseif ($ov.LanguageTag) { $ovTag = [string]$ov.LanguageTag } else { $ovTag = [string]$ov }
      if ($ovTag -ne '' -and -not ($userTags -contains $ovTag)) { $userTags = @($ovTag) + $userTags }
    }
  } catch {}
  $culture = ''
  # NOTE (F05): must NOT use Get-Culture here. psEnvelopePrelude pins the
  # thread culture to InvariantCulture for locale-stable envelopes, so
  # Get-Culture always yields '' inside provider sessions. Read the
  # configured user locale from the same store Set-Culture writes
  # (HKCU:\Control Panel\International\LocaleName) instead.
  try { $culture = [string](Get-ItemProperty -Path 'HKCU:\Control Panel\International' -Name LocaleName -ErrorAction Stop).LocaleName } catch { $culture = '' }
  $pending = Test-LanguagePackRebootPending
  return [ordered]@{
    installed = [bool]$installed
    capability_name = [string]$capName
    system_ui_language = [string]$sysUI
    user_ui_languages = $userTags
    input_methods = $imTips
    speech_installed = [bool]$speech
    handwriting_installed = [bool]$hw
    ocr_installed = [bool]$ocr
    regional_format = [string]$culture
    reboot_required = [bool]$pending
  }
}
`

// languagePackLivePayload mirrors the JSON object returned by
// Get-LanguagePackLive.
type languagePackLivePayload struct {
	Installed            bool     `json:"installed"`
	CapabilityName       string   `json:"capability_name"`
	SystemUILanguage     string   `json:"system_ui_language"`
	UserUILanguages      []string `json:"user_ui_languages"`
	InputMethods         []string `json:"input_methods"`
	SpeechInstalled      bool     `json:"speech_installed"`
	HandwritingInstalled bool     `json:"handwriting_installed"`
	OCRInstalled         bool     `json:"ocr_installed"`
	RegionalFormat       string   `json:"regional_format"`
	RebootRequired       bool     `json:"reboot_required"`
}

// runLanguagePackEnvelope executes script (prepended with psLanguagePackHeader)
// and parses the JSON envelope through the shared runEnvelope helper.
func (l *LanguagePackClientImpl) runLanguagePackEnvelope(ctx context.Context, op, language, script string) (*languagePackPSResponse, error) {
	baseContext := map[string]string{"language": language, "host": l.c.cfg.Host}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runLanguagePackPowerShell(ctx, l.c, full)
		},
		op, psLanguagePackHeader+"\n"+script, "", baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage == EnvelopeStageTimeout {
		eerr.Message = fmt.Sprintf("operation %q on language pack %q timed out or was cancelled (language installs can take 10+ minutes; consider increasing the resource timeouts block, e.g. timeouts.create — the provider timeout only bounds connection establishment)", op, language)
		return nil, NewLanguagePackError(LanguagePackErrorUnknown, eerr.Message, eerr.Cause, eerr.Context)
	}
	if eerr.Stage != EnvelopeStageRemote {
		return nil, NewLanguagePackError(LanguagePackErrorUnknown, eerr.Message, eerr.Cause, eerr.Context)
	}
	kind := mapLanguagePackKind(eerr.RemoteKind)
	return resp, NewLanguagePackError(kind, eerr.Message, nil, eerr.Context)
}

// mapLanguagePackKind translates the PS-side "kind" string to a typed LanguagePackErrorKind.
func mapLanguagePackKind(k string) LanguagePackErrorKind {
	switch k {
	case string(LanguagePackErrorNotFound),
		string(LanguagePackErrorAlreadyInstalled),
		string(LanguagePackErrorNotInstalled),
		string(LanguagePackErrorSourceNotFound),
		string(LanguagePackErrorSourceInvalid),
		string(LanguagePackErrorInstallFailed),
		string(LanguagePackErrorRemoveFailed),
		string(LanguagePackErrorInvalidLanguageTag),
		string(LanguagePackErrorInvalidInputMethod),
		string(LanguagePackErrorUserNotFound),
		string(LanguagePackErrorSystemLocaleChangeFailed),
		string(LanguagePackErrorUserLanguageListChangeFailed),
		string(LanguagePackErrorRebootRequired),
		string(LanguagePackErrorInsufficientPrivileges),
		string(LanguagePackErrorCapabilityNotAvailable),
		string(LanguagePackErrorInsufficientDiskSpace):
		return LanguagePackErrorKind(k)
	default:
		return LanguagePackErrorUnknown
	}
}

// stateFromLive combines the configured input mirrors with the observed live
// payload into a LanguagePackState.
func stateFromLive(in LanguagePackInput, live *languagePackLivePayload) *LanguagePackState {
	userTags := live.UserUILanguages
	if userTags == nil {
		userTags = []string{}
	}
	imTips := live.InputMethods
	if imTips == nil {
		imTips = []string{}
	}
	return &LanguagePackState{
		Language:              in.Language,
		Type:                  in.Type,
		Source:                in.Source,
		InstallViaCapability:  in.InstallViaCapability,
		SetAsSystemUILanguage: in.SetAsSystemUILanguage,
		SetAsUserUILanguage:   in.SetAsUserUILanguage,
		User:                  in.User,
		InputMethod:           in.InputMethod,
		AddInputMethod:        in.AddInputMethod,
		RegionalFormat:        live.RegionalFormat,
		InstallSpeech:         in.InstallSpeech,
		InstallHandwriting:    in.InstallHandwriting,
		InstallOCR:            in.InstallOCR,
		RemoveUnusedLanguages: in.RemoveUnusedLanguages,
		Installed:             live.Installed,
		CapabilityName:        live.CapabilityName,
		SystemUILanguage:      live.SystemUILanguage,
		UserUILanguages:       userTags,
		InputMethods:          imTips,
		SpeechInstalled:       live.SpeechInstalled,
		HandwritingInstalled:  live.HandwritingInstalled,
		OCRInstalled:          live.OCRInstalled,
		RebootRequired:        live.RebootRequired,
	}
}

// decodeLive unmarshals the envelope data into a live payload.
func decodeLive(resp *languagePackPSResponse, language string) (*languagePackLivePayload, error) {
	var live languagePackLivePayload
	if jerr := json.Unmarshal(resp.Data, &live); jerr != nil {
		return nil, NewLanguagePackError(LanguagePackErrorUnknown, "failed to parse language pack payload", jerr, map[string]string{"language": language})
	}
	if live.UserUILanguages == nil {
		live.UserUILanguages = []string{}
	}
	if live.InputMethods == nil {
		live.InputMethods = []string{}
	}
	return &live, nil
}

// psLanguagePackReadBody emits Get-LanguagePackLive for the tag, or a
// not-installed envelope (installed=false) that the client maps to (nil, nil).
const psLanguagePackReadBody = `
function Read-LanguagePack([string]$Tag) {
  try {
    if ([string]::IsNullOrWhiteSpace($Tag) -or -not ($Tag -match '^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})+$')) {
      Emit-Err 'invalid_language_tag' ('Invalid BCP-47 language tag: ' + $Tag) @{ language = $Tag }
      return
    }
    $live = Get-LanguagePackLive -Tag $Tag
    if (-not $live['installed']) {
      Emit-OK ([ordered]@{
        installed = $false; capability_name = [string]$live['capability_name']
        system_ui_language = [string]$live['system_ui_language']; user_ui_languages = $live['user_ui_languages']
        input_methods = $live['input_methods']; speech_installed = [bool]$live['speech_installed']
        handwriting_installed = [bool]$live['handwriting_installed']; ocr_installed = [bool]$live['ocr_installed']
        regional_format = [string]$live['regional_format']; reboot_required = [bool]$live['reboot_required']
      })
      return
    }
    Emit-OK $live
  } catch {
    Emit-Err (Classify-LanguagePack $_.Exception.Message) $_.Exception.Message @{ language = $Tag; phase = 'read' }
  }
}
`

// Read retrieves the language pack state.
//
// Returns (nil, nil) when the pack is not installed (drift signal).
// The resource Read handler MUST call resp.State.RemoveResource() on (nil, nil).
func (l *LanguagePackClientImpl) Read(ctx context.Context, language string) (*LanguagePackState, error) {
	if strings.TrimSpace(language) == "" {
		return nil, NewLanguagePackError(LanguagePackErrorInvalidLanguageTag, "language_pack: language tag is empty", nil, nil)
	}
	script := psLanguagePackReadBody + "\nRead-LanguagePack -Tag " + psQuote(language) + "\n"
	resp, err := l.runLanguagePackEnvelope(ctx, "read", language, script)
	if err != nil {
		return nil, err
	}
	live, derr := decodeLive(resp, language)
	if derr != nil {
		return nil, derr
	}
	if !live.Installed {
		return nil, nil
	}
	// Read has no configured input to mirror: report live values with the
	// language/capability identity filled in.
	return &LanguagePackState{
		Language:             language,
		RegionalFormat:       live.RegionalFormat,
		Installed:            live.Installed,
		CapabilityName:       live.CapabilityName,
		SystemUILanguage:     live.SystemUILanguage,
		UserUILanguages:      live.UserUILanguages,
		InputMethods:         live.InputMethods,
		SpeechInstalled:      live.SpeechInstalled,
		HandwritingInstalled: live.HandwritingInstalled,
		OCRInstalled:         live.OCRInstalled,
		RebootRequired:       live.RebootRequired,
	}, nil
}

// psLanguagePackApplyBody installs the pack (when missing) and applies the
// settings-only attributes in order: system UI, user UI, input method,
// regional format, optional Speech/Handwriting/OCR capabilities. Callers
// pass Prune=$true only from Update when remove_unused_languages is set.
const psLanguagePackApplyBody = `
function Invoke-LanguagePackApply(
  [string]$Tag, [string]$PackType, [string]$Source, [bool]$ViaCap,
  [bool]$SetSys, [bool]$SetUser, [string]$TargetUser,
  [string]$Method, [bool]$AddIM, [string]$Regional,
  [bool]$WantSpeech, [bool]$WantHW, [bool]$WantOCR, [bool]$Prune
) {
  try {
    if ([string]::IsNullOrWhiteSpace($Tag) -or -not ($Tag -match '^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})+$')) {
      Emit-Err 'invalid_language_tag' ('Invalid BCP-47 language tag: ' + $Tag + '. Expected e.g. fr-FR, de-DE, ja-JP.') @{ language = $Tag }
      return
    }
    $capName = ('Language.Basic~~~' + $Tag + '~0.0.1.0')
    $isLIP = ($PackType -eq 'LanguageInterfacePack')
    if ($SetSys -and $isLIP) {
      Emit-Err 'system_locale_change_failed' ('Pack type LanguageInterfacePack provides partial UI only; the system UI language cannot be set to a LIP-only tag ' + $Tag + '.') @{ language = $Tag; type = $PackType }
      return
    }

    # --- Install phase (idempotent): skip when already installed.
    $live0 = Get-LanguagePackLive -Tag $Tag
    $installed = [bool]$live0['installed']
    if (-not $installed) {
      if ($ViaCap) {
        try {
          $st = (Get-WindowsCapability -Online -Name $capName -ErrorAction Stop).State
          if ($st -eq 'Installed') { $installed = $true }
        } catch {}
        if (-not $installed) {
          if (-not (Assert-WCFreeDiskSpace)) { return }
          try {
            $r = Add-WindowsCapability -Online -Name $capName -ErrorAction Stop
            if ($r -and $r.PSObject.Properties['Online'] -and ($r.Online -eq $false)) {
              Emit-Err 'install_failed' ('Add-WindowsCapability reported Online=false for ' + $capName + '.') @{ language = $Tag; capability = $capName }
              return
            }
          } catch {
            Emit-Err (Classify-LanguagePack $_.Exception.Message) $_.Exception.Message @{ language = $Tag; capability = $capName; phase = 'install_capability' }
            return
          }
        }
      } else {
        if ([string]::IsNullOrWhiteSpace($Source)) {
          Emit-Err 'source_not_found' ('install_via_capability=false requires a source .cab path on the target.') @{ language = $Tag }
          return
        }
        if (-not (Test-Path -LiteralPath $Source)) {
          Emit-Err 'source_not_found' ('DISM source .cab not found on the target: ' + $Source) @{ language = $Tag; source = $Source }
          return
        }
        if (-not (Assert-WCFreeDiskSpace)) { return }
        try {
          $null = Add-WindowsPackage -Online -PackagePath $Source -NoRestart -ErrorAction Stop
        } catch {
          Emit-Err (Classify-LanguagePack $_.Exception.Message) $_.Exception.Message @{ language = $Tag; source = $Source; phase = 'install_package' }
          return
        }
      }
    }

    # --- Optional capabilities (idempotent per-capability checks).
    $optMap = @(
      @('Language.Speech~~~' + $Tag + '~0.0.1.0', $WantSpeech),
      @('Language.Handwriting~~~' + $Tag + '~0.0.1.0', $WantHW),
      @('Language.OCR~~~' + $Tag + '~0.0.1.0', $WantOCR)
    )
    foreach ($row in $optMap) {
      $optName = [string]$row[0]
      $want = [bool]$row[1]
      if (-not $want) { continue }
      $cur = $null
      try { $cur = (Get-WindowsCapability -Online -Name $optName -ErrorAction Stop).State } catch {}
      if ($cur -ne 'Installed') {
        if (-not (Assert-WCFreeDiskSpace)) { return }
        try { $null = Add-WindowsCapability -Online -Name $optName -ErrorAction Stop } catch {
          Emit-Err (Classify-LanguagePack $_.Exception.Message) $_.Exception.Message @{ language = $Tag; capability = $optName; phase = 'install_optional' }
          return
        }
      }
    }

    # --- System UI language (requires reboot; never reboot automatically).
    $reboot = $false
    if ($SetSys) {
      try {
        $before = ''
        try { $before = [string](Get-WinSystemLocale -ErrorAction Stop).Name } catch {}
        $null = Set-WinSystemLocale -SystemLocale $Tag -ErrorAction Stop
        $after = ''
        try { $after = [string](Get-WinSystemLocale -ErrorAction Stop).Name } catch {}
        if ($after -ne $before) { $reboot = $true }
      } catch {
        Emit-Err (Classify-LanguagePack $_.Exception.Message) $_.Exception.Message @{ language = $Tag; phase = 'system_locale' }
        return
      }
    }

    # --- User UI language (per-user, no reboot).
    if ($SetUser) {
      try {
        $list = Get-WinUserLanguageList -ErrorAction Stop
        $tags = @()
        foreach ($e in $list) { if ($e -and $e.LanguageTag) { $tags += [string]$e.LanguageTag } }
        if (-not ($tags -contains $Tag)) {
          $entry = New-WinUserLanguageList -Language $Tag -ErrorAction Stop
          if ($TargetUser -and $TargetUser -ne '') {
            Emit-Err 'user_not_found' ('Target user lookup is not supported by the Win32 per-user APIs from an SSH session; set user to the SSH connection user or leave it empty. (user=' + $TargetUser + ')') @{ language = $Tag; user = $TargetUser }
            return
          }
          $list.Add($entry[0])
          Set-WinUserLanguageList -LanguageList $list -Force -ErrorAction Stop
        }
        $null = Set-WinUILanguageOverride -Language $Tag -ErrorAction Stop
      } catch {
        $k = Classify-LanguagePack $_.Exception.Message
        if ($k -eq 'unknown') { $k = 'user_language_list_change_failed' }
        Emit-Err $k $_.Exception.Message @{ language = $Tag; phase = 'user_ui' }
        return
      }
    }

    # --- Input method.
    $effMethod = $Method
    if ($AddIM -and [string]::IsNullOrWhiteSpace($effMethod)) { $effMethod = $Tag }
    if ($AddIM -and -not [string]::IsNullOrWhiteSpace($effMethod)) {
      try {
        $list2 = Get-WinUserLanguageList -ErrorAction Stop
        $found = $false
        foreach ($e in $list2) {
          if ($e -and $e.InputMethodTips) { foreach ($t in $e.InputMethodTips) { if ([string]$t -like ('*' + $effMethod + '*')) { $found = $true } } }
        }
        if (-not $found) {
          $match = $null
          foreach ($e in $list2) { if ($e -and ([string]$e.LanguageTag -eq $Tag)) { $match = $e } }
          if ($null -eq $match) {
            $entry2 = New-WinUserLanguageList -Language $Tag -ErrorAction Stop
            $entry2[0].InputMethodTips.Clear()
            $entry2[0].InputMethodTips.Add($effMethod)
            $list2.Add($entry2[0])
          } else {
            $match.InputMethodTips.Add($effMethod)
          }
          Set-WinUserLanguageList -LanguageList $list2 -Force -ErrorAction Stop
        }
      } catch {
        Emit-Err 'invalid_input_method' $_.Exception.Message @{ language = $Tag; input_method = $effMethod; phase = 'input_method' }
        return
      }
    }

    # --- Regional format (F05: compare against the registry store, not
    # Get-Culture, which the InvariantCulture prelude pin renders empty).
    if (-not [string]::IsNullOrWhiteSpace($Regional)) {
      try {
        $cur = [string](Get-ItemProperty -Path 'HKCU:\Control Panel\International' -Name LocaleName -ErrorAction Stop).LocaleName
        if ($cur -ne $Regional) { $null = Set-Culture -CultureInfo $Regional -ErrorAction Stop }
      } catch {
        Emit-Err (Classify-LanguagePack $_.Exception.Message) $_.Exception.Message @{ language = $Tag; regional_format = $Regional; phase = 'regional_format' }
        return
      }
    }

    # --- Prune foreign languages (update only; never en-US or the live system UI).
    if ($Prune) {
      try {
        $sysNow = ''
        try { $sysNow = [string](Get-WinSystemLocale -ErrorAction Stop).Name } catch {}
        $foreign = Get-WindowsCapability -Online -ErrorAction Stop | Where-Object {
          $_.Name -like 'Language.*~~~*' -and $_.Name -notlike ('Language.*~~~' + $Tag + '*') -and $_.State -eq 'Installed'
        }
        foreach ($f in $foreign) {
          if ($f.Name -like 'Language.*~~~en-US*') { continue }
          if ($sysNow -ne '' -and ($f.Name -like ('Language.*~~~' + $sysNow + '*'))) { continue }
          try { $null = Remove-WindowsCapability -Online -Name $f.Name -ErrorAction Stop } catch {
            Emit-Err (Classify-LanguagePack $_.Exception.Message) $_.Exception.Message @{ language = $Tag; capability = [string]$f.Name; phase = 'prune' }
            return
          }
        }
      } catch {
        Emit-Err (Classify-LanguagePack $_.Exception.Message) $_.Exception.Message @{ language = $Tag; phase = 'prune' }
        return
      }
    }

    $live = Get-LanguagePackLive -Tag $Tag
    # #556 post-condition: Add-WindowsCapability/Add-WindowsPackage may
    # return without error yet leave the pack uninstalled; fail loudly
    # instead of recording an installed=false state the next (empty) plan
    # would never retry.
    if (-not $live['installed']) {
      Emit-Err 'install_failed' ('Language pack ' + $Tag + ' is not installed after apply (post-check). See C:\Windows\Logs\DISM\dism.log and C:\Windows\Logs\CBS\CBS.log.') @{ language = $Tag; capability = $capName; phase = 'postcheck' }
      return
    }
    # #652 post-condition: requested optional capabilities must be
    # present too, not just the Basic pack. Add-WindowsCapability for an
    # optional FoD can return without error yet leave it absent; without
    # this check apply records the request as converged and no later
    # plan retries it. Unrequested optionals are never required. Missing
    # names use the same Language.<Kind>~~~<tag>~0.0.1.0 convention as
    # the delete-side cleanup/post-check.
    $missingOpt = @()
    if ($WantSpeech -and -not $live['speech_installed']) { $missingOpt += ('Language.Speech~~~' + $Tag + '~0.0.1.0') }
    if ($WantHW -and -not $live['handwriting_installed']) { $missingOpt += ('Language.Handwriting~~~' + $Tag + '~0.0.1.0') }
    if ($WantOCR -and -not $live['ocr_installed']) { $missingOpt += ('Language.OCR~~~' + $Tag + '~0.0.1.0') }
    if ($missingOpt.Count -gt 0) {
      Emit-Err 'install_failed' ('Language pack ' + $Tag + ' is missing requested optional capabilities after apply (post-check): ' + ($missingOpt -join '; ') + '. See C:\Windows\Logs\DISM\dism.log and C:\Windows\Logs\CBS\CBS.log.') @{ language = $Tag; capability = ($missingOpt -join '; '); phase = 'postcheck' }
      return
    }
    if ($reboot) { $live['reboot_required'] = $true }
    Emit-OK $live
  } catch {
    Emit-Err (Classify-LanguagePack $_.Exception.Message) $_.Exception.Message @{ language = $Tag; phase = 'apply' }
  }
}
`

// applyCall renders the Invoke-LanguagePackApply invocation with every user
// value interpolated through psQuote and booleans as $true/$false literals.
func applyCall(in LanguagePackInput, prune bool) string {
	b := func(v bool) string { return "$" + psBool(v) }
	return "Invoke-LanguagePackApply" +
		" -Tag " + psQuote(in.Language) +
		" -PackType " + psQuote(in.Type) +
		" -Source " + psQuote(in.Source) +
		" -ViaCap:" + b(in.InstallViaCapability) +
		" -SetSys:" + b(in.SetAsSystemUILanguage) +
		" -SetUser:" + b(in.SetAsUserUILanguage) +
		" -TargetUser " + psQuote(in.User) +
		" -Method " + psQuote(in.InputMethod) +
		" -AddIM:" + b(in.AddInputMethod) +
		" -Regional " + psQuote(in.RegionalFormat) +
		" -WantSpeech:" + b(in.InstallSpeech) +
		" -WantHW:" + b(in.InstallHandwriting) +
		" -WantOCR:" + b(in.InstallOCR) +
		" -Prune:" + b(prune)
}

// missingRequestedLanguagePackOptionals returns the FoD capability names
// for requested optionals (speech/handwriting/OCR) that the live payload
// does not report as installed (#652). Unrequested optionals are never
// required. Names use the delete-side Language.<Kind>~~~<tag>~0.0.1.0
// convention.
func missingRequestedLanguagePackOptionals(input LanguagePackInput, live *languagePackLivePayload) []string {
	var missing []string
	if input.InstallSpeech && !live.SpeechInstalled {
		missing = append(missing, "Language.Speech~~~"+input.Language+"~0.0.1.0")
	}
	if input.InstallHandwriting && !live.HandwritingInstalled {
		missing = append(missing, "Language.Handwriting~~~"+input.Language+"~0.0.1.0")
	}
	if input.InstallOCR && !live.OCRInstalled {
		missing = append(missing, "Language.OCR~~~"+input.Language+"~0.0.1.0")
	}
	return missing
}

// Create installs the language pack and applies UI/input/regional settings.
func (l *LanguagePackClientImpl) Create(ctx context.Context, input LanguagePackInput) (*LanguagePackState, error) {
	if strings.TrimSpace(input.Language) == "" {
		return nil, NewLanguagePackError(LanguagePackErrorInvalidLanguageTag, "language_pack: language tag is empty", nil, nil)
	}
	if !input.InstallViaCapability && strings.TrimSpace(input.Source) == "" {
		return nil, NewLanguagePackError(LanguagePackErrorSourceNotFound, "language_pack: install_via_capability=false requires a source .cab path", nil, map[string]string{"language": input.Language})
	}
	script := psLanguagePackApplyBody + "\n" + applyCall(input, false) + "\n"
	resp, err := l.runLanguagePackEnvelope(ctx, "create", input.Language, script)
	if err != nil {
		return nil, fmt.Errorf("language_pack create: %w", err)
	}
	live, derr := decodeLive(resp, input.Language)
	if derr != nil {
		return nil, derr
	}
	// #556 Go-side post-condition (defence in depth behind the script-side
	// postcheck): a live payload reporting not-installed after apply must
	// fail instead of being persisted as a converged state.
	if !live.Installed {
		return nil, NewLanguagePackError(LanguagePackErrorInstallFailed,
			fmt.Sprintf("language_pack create: language pack %q is not installed after apply (post-check)", input.Language),
			nil, map[string]string{"language": input.Language, "phase": "postcheck"})
	}
	// #652 Go-side post-condition: requested Speech/Handwriting/OCR
	// optionals must be live too (mirrors the script post-check above);
	// unrequested optionals are never required.
	if missing := missingRequestedLanguagePackOptionals(input, live); len(missing) > 0 {
		return nil, NewLanguagePackError(LanguagePackErrorInstallFailed,
			fmt.Sprintf("language_pack create: language pack %q is missing requested optional capabilities after apply (post-check): %s", input.Language, strings.Join(missing, "; ")),
			nil, map[string]string{"language": input.Language, "capability": strings.Join(missing, "; "), "phase": "postcheck"})
	}
	return stateFromLive(input, live), nil
}

// Update applies settings-only changes in place (language/type/
// install_via_capability are ForceNew and never reach Update).
func (l *LanguagePackClientImpl) Update(ctx context.Context, input LanguagePackInput) (*LanguagePackState, error) {
	if strings.TrimSpace(input.Language) == "" {
		return nil, NewLanguagePackError(LanguagePackErrorInvalidLanguageTag, "language_pack: language tag is empty", nil, nil)
	}
	script := psLanguagePackApplyBody + "\n" + applyCall(input, input.RemoveUnusedLanguages) + "\n"
	resp, err := l.runLanguagePackEnvelope(ctx, "update", input.Language, script)
	if err != nil {
		if IsLanguagePackError(err, LanguagePackErrorNotFound) || IsLanguagePackError(err, LanguagePackErrorNotInstalled) {
			return nil, NewLanguagePackError(LanguagePackErrorNotInstalled, "language_pack: pack is not installed", err, map[string]string{"language": input.Language})
		}
		return nil, fmt.Errorf("language_pack update: %w", err)
	}
	live, derr := decodeLive(resp, input.Language)
	if derr != nil {
		return nil, derr
	}
	// #556 Go-side post-condition, mirroring Create (see there).
	if !live.Installed {
		return nil, NewLanguagePackError(LanguagePackErrorInstallFailed,
			fmt.Sprintf("language_pack update: language pack %q is not installed after apply (post-check)", input.Language),
			nil, map[string]string{"language": input.Language, "phase": "postcheck"})
	}
	// #652 Go-side post-condition, mirroring Create (see there).
	if missing := missingRequestedLanguagePackOptionals(input, live); len(missing) > 0 {
		return nil, NewLanguagePackError(LanguagePackErrorInstallFailed,
			fmt.Sprintf("language_pack update: language pack %q is missing requested optional capabilities after apply (post-check): %s", input.Language, strings.Join(missing, "; ")),
			nil, map[string]string{"language": input.Language, "capability": strings.Join(missing, "; "), "phase": "postcheck"})
	}
	return stateFromLive(input, live), nil
}

// psLanguagePackDeleteBody removes the FoD capability (and best-effort DISM
// packages matching the tag). Missing packs are success (no-op). Removing
// en-US or the live system UI language is refused.
const psLanguagePackDeleteBody = `
function Remove-LanguagePack([string]$Tag) {
  try {
    if ([string]::IsNullOrWhiteSpace($Tag) -or -not ($Tag -match '^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})+$')) {
      Emit-Err 'invalid_language_tag' ('Invalid BCP-47 language tag: ' + $Tag) @{ language = $Tag }
      return
    }
    if ($Tag -eq 'en-US') {
      Emit-Err 'remove_failed' 'Refusing to remove the en-US fallback language.' @{ language = $Tag }
      return
    }
    $capName = ('Language.Basic~~~' + $Tag + '~0.0.1.0')
    $live = Get-LanguagePackLive -Tag $Tag
    # Guards run BEFORE any cleanup loop (and before the not-installed
    # early return below): a protected language (en-US above, or the
    # active system UI language here) must never be partially stripped,
    # including optional FoDs/DISM packages on a retry where the Basic
    # capability is already gone. Previously the not-installed path
    # returned success before this guard and before the cleanup loops,
    # leaking optional FoDs/DISM residue on every retry.
    $sysNow = [string]$live['system_ui_language']
    if ($sysNow -ne '' -and ($sysNow -eq $Tag)) {
      Emit-Err 'remove_failed' ('Refusing to remove the active system UI language ' + $Tag + '. Change the system UI language first.') @{ language = $Tag }
      return
    }
    $removed = $false
    $removeFailures = @()
    try {
      $cap = Get-WindowsCapability -Online -Name $capName -ErrorAction Stop
      if ($cap -and $cap.State -eq 'Installed') {
        $null = Remove-WindowsCapability -Online -Name $capName -ErrorAction Stop
        $removed = $true
      }
    } catch {
      Emit-Err (Classify-LanguagePack $_.Exception.Message) $_.Exception.Message @{ language = $Tag; capability = $capName; phase = 'remove_capability' }
      return
    }
    # Optional FoDs for this tag (installed via
    # install_speech/install_handwriting/install_ocr): leaving them behind
    # would leak Language.Speech/Handwriting/OCR capabilities on destroy.
    # #556: failures used to be swallowed by bare catch{} blocks; they are
    # now collected and surfaced as remove_failed below. Enumerations use
    # -ErrorAction Stop inside the collecting try blocks so enumeration
    # failures surface too instead of making the catch unreachable (a
    # catalog-absent per-name Get returns an empty-Name object rather than
    # throwing — capability.go relies on the same signal — so absent
    # optionals still skip cleanly). These loops run even when the Basic
    # capability/DISM detection already reports not-installed, so a retry
    # converges residue instead of leaking it behind an early success.
    foreach ($opt in @('Language.Speech~~~' + $Tag + '~0.0.1.0', 'Language.Handwriting~~~' + $Tag + '~0.0.1.0', 'Language.OCR~~~' + $Tag + '~0.0.1.0')) {
      try {
        $oc = Get-WindowsCapability -Online -Name $opt -ErrorAction Stop
        if ($oc -and $oc.State -eq 'Installed') {
          try { $null = Remove-WindowsCapability -Online -Name $opt -ErrorAction Stop; $removed = $true } catch { $removeFailures += ($opt + ': ' + $_.Exception.Message) }
        }
      } catch { $removeFailures += ($opt + ': ' + $_.Exception.Message) }
    }
    # DISM packages matching the tag (source installs). Same #556
    # narrowing as Get-LanguagePackLive: tag substring AND a
    # Language*Pack token, never either alone on an unrelated package.
    # Names actually removed are collected for the exact-names postcheck.
    $removedDisms = @()
    try {
      $pkgs = Get-WindowsPackage -Online -ErrorAction Stop | Where-Object { ($_.PackageName -like ('*' + $Tag + '*')) -and ($_.PackageName -like '*Language*Pack*') }
      foreach ($p in $pkgs) {
        try { $null = Remove-WindowsPackage -Online -PackageName $p.PackageName -NoRestart -ErrorAction Stop; $removed = $true; $removedDisms += [string]$p.PackageName } catch { $removeFailures += ([string]$p.PackageName + ': ' + $_.Exception.Message) }
      }
    } catch { $removeFailures += $_.Exception.Message }
    if ($removeFailures.Count -gt 0) {
      Emit-Err 'remove_failed' ('Failed to remove one or more optional/DISM components for language pack ' + $Tag + ': ' + ($removeFailures -join '; ') + '. See C:\Windows\Logs\DISM\dism.log and C:\Windows\Logs\CBS\CBS.log.') @{ language = $Tag; phase = 'remove_optional'; failures = ($removeFailures -join '; ') }
      return
    }
    # #556 post-delete verification: re-read live state; Basic, any
    # optional FoD (speech/handwriting/OCR live flags — the same
    # capability enumeration that removed them, so no separate name
    # re-enumeration is needed for FoDs), or any DISM package name removed
    # above that is still enumerated must fail loudly, not green-destroy.
    $liveAfter = Get-LanguagePackLive -Tag $Tag
    $stillPresent = @()
    if ($liveAfter['installed']) { $stillPresent += $capName }
    if ($liveAfter['speech_installed']) { $stillPresent += ('Language.Speech~~~' + $Tag + '~0.0.1.0') }
    if ($liveAfter['handwriting_installed']) { $stillPresent += ('Language.Handwriting~~~' + $Tag + '~0.0.1.0') }
    if ($liveAfter['ocr_installed']) { $stillPresent += ('Language.OCR~~~' + $Tag + '~0.0.1.0') }
    if ($removedDisms.Count -gt 0) {
      try {
        $pkgsAfter = Get-WindowsPackage -Online -ErrorAction Stop
        foreach ($rn in $removedDisms) {
          if ($pkgsAfter | Where-Object { $_.PackageName -eq $rn }) { $stillPresent += $rn }
        }
      } catch { $removeFailures += $_.Exception.Message }
    }
    if ($stillPresent.Count -gt 0 -or $removeFailures.Count -gt 0) {
      $postDetail = @()
      if ($stillPresent.Count -gt 0) { $postDetail += ('still present: ' + ($stillPresent -join '; ')) }
      if ($removeFailures.Count -gt 0) { $postDetail += ('DISM re-enumeration failed: ' + ($removeFailures -join '; ')) }
      Emit-Err 'remove_failed' ('Language pack ' + $Tag + ' is still present after removal (post-check): ' + ($postDetail -join '; ') + '.') @{ language = $Tag; capability = $capName; phase = 'postcheck' }
      return
    }
    if (-not $live['installed'] -and -not $removed) {
      Emit-OK ([ordered]@{ removed = $false; installed = $false; reason = 'not_installed'; language = $Tag })
      return
    }
    Emit-OK ([ordered]@{ removed = [bool]$removed; installed = [bool]$liveAfter['installed']; reason = 'removed'; language = $Tag })
  } catch {
    Emit-Err (Classify-LanguagePack $_.Exception.Message) $_.Exception.Message @{ language = $Tag; phase = 'remove' }
  }
}
`

// Delete removes the language pack (FoD capability or DISM package).
//
// Idempotent: a missing pack is a silent no-op. System/user UI language
// and regional format are left as-is (best effort); removing the active
// system UI language or en-US is refused.
func (l *LanguagePackClientImpl) Delete(ctx context.Context, language string) error {
	if strings.TrimSpace(language) == "" {
		return NewLanguagePackError(LanguagePackErrorInvalidLanguageTag, "language_pack: language tag is empty", nil, nil)
	}
	script := psLanguagePackDeleteBody + "\nRemove-LanguagePack -Tag " + psQuote(language) + "\n"
	resp, err := l.runLanguagePackEnvelope(ctx, "delete", language, script)
	if err != nil {
		if IsLanguagePackError(err, LanguagePackErrorNotFound) || IsLanguagePackError(err, LanguagePackErrorNotInstalled) {
			return nil
		}
		return fmt.Errorf("language_pack delete: %w", err)
	}
	// #556 Go-side post-condition (defence in depth behind the script-side
	// postcheck): the delete script returns the post-delete live
	// `installed` flag in its payload on every success path. Present-true
	// is remove_failed; present-false passes. A non-null payload WITHOUT
	// the flag is a malformed/incomplete post-check response — surfaced
	// as `unknown` (the catch-all LanguagePackErrorKind) rather than
	// silently decoded to false and treated as converged.
	if resp != nil && len(resp.Data) > 0 && string(resp.Data) != "null" {
		var payload struct {
			Installed *bool `json:"installed"`
		}
		if jerr := json.Unmarshal(resp.Data, &payload); jerr != nil {
			return NewLanguagePackError(LanguagePackErrorUnknown, "language_pack delete: failed to parse delete payload", jerr, map[string]string{"language": language})
		}
		if payload.Installed == nil {
			return NewLanguagePackError(LanguagePackErrorUnknown,
				fmt.Sprintf("language_pack delete: delete payload for %q is missing the post-check `installed` flag", language),
				nil, map[string]string{"language": language, "phase": "postcheck"})
		}
		if *payload.Installed {
			return NewLanguagePackError(LanguagePackErrorRemoveFailed,
				fmt.Sprintf("language_pack delete: language pack %q is still installed after removal (post-check)", language),
				nil, map[string]string{"language": language, "phase": "postcheck"})
		}
	}
	return nil
}
