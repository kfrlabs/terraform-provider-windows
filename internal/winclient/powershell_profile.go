// Package winclient — PowershellProfileClientImpl
//
// Implements PowershellProfileClient by resolving the $PROFILE path
// host-side from (edition, profile_type) and delegating the actual file
// operations to the existing FileClient machinery (.NET [System.IO.File]
// write via temp file, host-computed SHA-256) over SSH.
//
// Path resolution precedence (spike-validated, issue #526 OQ1):
//  1. Same-edition session: read $PROFILE.<Property> directly.
//  2. Cross-edition: locate the target edition executable host-side and
//     invoke it with -NoProfile -NonInteractive to emit
//     $PROFILE.<Property>. A missing target executable is the typed
//     edition_not_available error — no path is guessed.
//  3. Spike-validated arithmetic fallback (known-folder / $PSHOME roots).
//  4. Typed path_resolution_failed — never a guessed write.
//
// Spec alignment: windows_powershell_profile spec v1 (issue #526).
package winclient

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Compile-time assertion: PowershellProfileClientImpl satisfies
// PowershellProfileClient.
var _ PowershellProfileClient = (*PowershellProfileClientImpl)(nil)

// PowershellProfileClient defines the contract for managing a PowerShell
// profile file ($PROFILE) on a remote Windows host over SSH.
//
// All methods accept a context.Context for cancellation and timeout
// propagation. All errors are returned as *PowershellProfileError (wrapped
// in error). Use errors.Is(err, ErrPowershellProfile*) or
// IsPowershellProfileError for programmatic branching.
//
// Notable invariants:
//   - The profile path is always re-resolved host-side from (edition,
//     profile_type); a stored path is output only, never a lookup key.
//   - Read returns (nil, nil) when the resolved profile file is absent, so
//     the resource Read handler removes the resource from state (drift).
//     The data source and import paths surface not_found as errors instead.
//   - Read never transfers content (D-1). ReadContent is the ONLY
//     content-transferring path and is reserved for ImportState, capped at
//     FileImportMaxBytes = 1 MiB.
//   - Delete is idempotent: an already-absent profile file is success, and
//     parent directories are always left in place.
//   - Content caps are inherited from windows_file: FileMaxContentBytes
//     (10 MiB) hard cap, FileWarnContentBytes (1 MiB) warning.
type PowershellProfileClient interface {
	// Create resolves the profile path host-side, then writes the encoded
	// content via the delegated FileClient.Set. Fails with already_exists
	// when Overwrite is false and the file exists, and with
	// checksum_mismatch when the observed post-write SHA-256 differs from
	// the desired digest.
	Create(ctx context.Context, input PowershellProfileInput) (*PowershellProfileState, error)

	// Read resolves the profile path host-side, then observes metadata
	// (path, SHA-256, size, last write time) via the delegated
	// FileClient.Read. Returns (nil, nil) when the file is absent.
	Read(ctx context.Context, edition, profileType string) (*PowershellProfileState, error)

	// Update resolves the profile path host-side, then writes the encoded
	// content via the delegated FileClient.Set. Update always overwrites
	// the owned file (the overwrite guardrail is create-only).
	Update(ctx context.Context, input PowershellProfileInput) (*PowershellProfileState, error)

	// Delete resolves the profile path host-side, then removes the profile
	// file only via the delegated FileClient.Delete. Parent directories
	// remain. Already absent is success.
	Delete(ctx context.Context, input PowershellProfileInput) error

	// ReadContent resolves the profile path host-side, then reads the
	// content back via the delegated FileClient.ReadContent (import only,
	// capped at maxBytes). Absent files return a not_found error.
	ReadContent(ctx context.Context, edition, profileType string, maxBytes int64) (*PowershellProfileContent, error)
}

// PowershellProfileClientImpl is the PowerShell/SSH-backed
// PowershellProfileClient.
type PowershellProfileClientImpl struct {
	c *Client

	// file is the delegated file client. It is normally built from c by
	// NewPowershellProfileClient; the field exists so in-package tests can
	// inject a fake without SSH.
	file FileClient
}

// NewPowershellProfileClient constructs a PowershellProfileClientImpl
// wrapping the given SSH Client.
func NewPowershellProfileClient(c *Client) *PowershellProfileClientImpl {
	return &PowershellProfileClientImpl{c: c, file: NewFileClient(c)}
}

// NewWindowsPowershellProfileClient is an alias for
// NewPowershellProfileClient, kept for callers that use the
// NewWindows<R>Client naming (windows_powershell_module precedent).
func NewWindowsPowershellProfileClient(c *Client) *PowershellProfileClientImpl {
	return NewPowershellProfileClient(c)
}

// fileClient returns the delegated FileClient, building it from the SSH
// client on first use when the impl was constructed as a bare struct
// literal (tests).
func (p *PowershellProfileClientImpl) fileClient() FileClient {
	if p.file != nil {
		return p.file
	}
	return NewFileClient(p.c)
}

// runPowershellProfilePowerShell is the package-level hook for test
// substitution. Tests can override it; production code must not.
var runPowershellProfilePowerShell = func(ctx context.Context, c *Client, script string) (string, string, error) {
	return c.RunPowerShell(ctx, script)
}

// powershellProfilePropertyName maps a profile_type enum value to its
// $PROFILE property name. Both sides are allowlisted constants.
func powershellProfilePropertyName(profileType string) string {
	switch profileType {
	case PowershellProfileTypeAllUsersAllHosts:
		return "AllUsersAllHosts"
	case PowershellProfileTypeAllUsersCurrentHost:
		return "AllUsersCurrentHost"
	case PowershellProfileTypeCurrentUserAllHosts:
		return "CurrentUserAllHosts"
	case PowershellProfileTypeCurrentUserCurrentHost:
		return "CurrentUserCurrentHost"
	default:
		return ""
	}
}

// powershellProfileFileName maps a profile_type enum value to its file
// name (*_all_hosts -> profile.ps1, *_current_host ->
// Microsoft.PowerShell_profile.ps1).
func powershellProfileFileName(profileType string) string {
	switch profileType {
	case PowershellProfileTypeAllUsersAllHosts, PowershellProfileTypeCurrentUserAllHosts:
		return "profile.ps1"
	case PowershellProfileTypeAllUsersCurrentHost, PowershellProfileTypeCurrentUserCurrentHost:
		return "Microsoft.PowerShell_profile.ps1"
	default:
		return ""
	}
}

// validatePowershellProfilePair validates (edition, profile_type) against
// the allowlists before any host interaction (defense in depth behind the
// schema validators).
func validatePowershellProfilePair(edition, profileType string) error {
	ctx := map[string]string{"edition": edition, "profile_type": profileType}
	if edition != PowershellProfileEditionPwsh && edition != PowershellProfileEditionPowershell {
		return NewPowershellProfileError(PowershellProfileErrorInvalidInput,
			fmt.Sprintf("edition %q is invalid: must be %q (PowerShell 7) or %q (Windows PowerShell 5.1)", edition, PowershellProfileEditionPwsh, PowershellProfileEditionPowershell), nil, ctx)
	}
	if powershellProfilePropertyName(profileType) == "" {
		return NewPowershellProfileError(PowershellProfileErrorInvalidInput,
			fmt.Sprintf("profile_type %q is invalid: must be one of %s", profileType,
				strings.Join([]string{
					PowershellProfileTypeAllUsersAllHosts,
					PowershellProfileTypeAllUsersCurrentHost,
					PowershellProfileTypeCurrentUserAllHosts,
					PowershellProfileTypeCurrentUserCurrentHost,
				}, ", ")), nil, ctx)
	}
	return nil
}

// validatePowershellProfileInput validates an input for Create/Update
// (content required) or Delete (content ignored).
func validatePowershellProfileInput(input PowershellProfileInput, needContent bool) error {
	if err := validatePowershellProfilePair(input.Edition, input.ProfileType); err != nil {
		return err
	}
	if !needContent {
		return nil
	}
	if _, err := ValidateFileContentBase64(input.ContentBase64); err != nil {
		// Re-express the windows_file validation failure (bad base64 or
		// over FileMaxContentBytes) in this resource's error taxonomy.
		msg := "content_base64 is not valid standard base64 or exceeds the size limit"
		var fe *FileError
		if errors.As(err, &fe) && fe.Message != "" {
			msg = fe.Message
		}
		return NewPowershellProfileError(PowershellProfileErrorInvalidInput, msg, err,
			map[string]string{"edition": input.Edition, "profile_type": input.ProfileType})
	}
	return nil
}

// desiredPowershellProfileSHA256 computes the SHA-256 of the decoded
// payload the provider layer resolved into ContentBase64. The second
// return is false when the payload cannot be decoded (the caller then
// skips post-write verification rather than guessing).
func desiredPowershellProfileSHA256(contentBase64 string) (string, bool) {
	stripped := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n', '\v', '\f':
			return -1
		}
		return r
	}, contentBase64)
	raw, err := base64.StdEncoding.DecodeString(stripped)
	if err != nil {
		return "", false
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), true
}

// powershellProfilePathRegex validates a resolved profile path: an
// absolute drive-letter or UNC Windows path without characters Windows
// forbids in a file name. The .ps1 suffix is checked separately.
var powershellProfilePathRegex = regexp.MustCompile(`^([A-Za-z]:\\|\\\\[^\\/:*?"<>|\x00-\x1f]+\\[^\\/:*?"<>|\x00-\x1f]+\\)[^<>:"|?*\x00-\x1f]*$`)

// isValidPowershellProfilePath reports whether p is a validated absolute
// .ps1 path (the output gate for every resolution method: a probe or
// arithmetic result failing this check is never written to).
func isValidPowershellProfilePath(p string) bool {
	if p == "" || len(p) > 1024 {
		return false
	}
	if !strings.HasSuffix(strings.ToLower(p), ".ps1") {
		return false
	}
	return powershellProfilePathRegex.MatchString(p)
}

// ---------------------------------------------------------------------------
// PowerShell header — path resolution
// ---------------------------------------------------------------------------

// psPowershellProfileHeader is prepended to every resolution script. It
// composes the shared envelope prelude (Emit-OK / Emit-Err) and the shared
// pattern classifier, then defines Classify-PowershellProfile and the
// resolution helpers. Scripts must never exit the shared persistent
// session (#81): every failure path emits an envelope and returns.
const psPowershellProfileHeader = psEnvelopePrelude + psClassifyPrelude + psPowershellProfileRemainder

// psPowershellProfileRemainder holds the per-resource classifier and the
// host-side path-resolution precedence chain.
const psPowershellProfileRemainder = `
function Classify-PowershellProfile([string]$Msg) {
  return (Classify-ByPatterns $Msg @(
    @('Access is denied|AccessDenied|not authorized|UnauthorizedAccess|requires elevation|run as administrator|0x80070005', 'permission_denied'),
    @('invalid.*(parameter|argument)|parameter.*invalid', 'invalid_input'),
    @('path.*(does not exist|not found)|directory.*(does not exist|not found)|DirectoryNotFound|ERROR_PATH_NOT_FOUND', 'path_not_found'),
    @('file.*(does not exist|not found)|FileNotFound|ERROR_FILE_NOT_FOUND', 'not_found')
  ))
}

function Test-PSPValidPath([string]$P) {
  # A usable profile path is a non-empty absolute Windows path ending in
  # .ps1 (drive-letter or UNC). Anything else is treated as a failed
  # resolution by the caller, never written to.
  if ([string]::IsNullOrWhiteSpace($P)) { return $false }
  if ($P.Length -gt 1024) { return $false }
  if ($P -notmatch '\.ps1$') { return $false }
  if ($P -match '^[A-Za-z]:\\') { return $true }
  if ($P -match '^\\\\[^\\]+\\[^\\]+\\') { return $true }
  return $false
}

function Get-PSPArithmeticPath([string]$Edition, [string]$ProfileType, [string]$FileName) {
  # Spike-validated arithmetic fallback (precedence step 3): known-folder
  # roots for CurrentUser, $PSHOME roots for AllUsers. Returns '' when a
  # root cannot be determined so the caller can fail typed instead of
  # guessing.
  if ($ProfileType -like 'current_user_*') {
    $docs = ''
    try { $docs = [System.Environment]::GetFolderPath('MyDocuments') } catch { $docs = '' }
    if ([string]::IsNullOrWhiteSpace($docs)) { return '' }
    $folder = if ($Edition -eq 'pwsh') { 'PowerShell' } else { 'WindowsPowerShell' }
    return [System.IO.Path]::Combine($docs, $folder, $FileName)
  }
  if ($Edition -eq 'pwsh') {
    if ([string]::IsNullOrWhiteSpace($env:ProgramFiles)) { return '' }
    return [System.IO.Path]::Combine($env:ProgramFiles, 'PowerShell\7', $FileName)
  }
  # Windows PowerShell 5.1 AllUsers lives under the System32
  # WindowsPowerShell directory (SysWOW64 under a 32-bit WOW64 session,
  # whose $PSHOME is the SysWOW64 tree).
  if ([string]::IsNullOrWhiteSpace($env:SystemRoot)) { return '' }
  $isWow = ([System.Environment]::Is64BitOperatingSystem -and -not [System.Environment]::Is64BitProcess)
  $sysDir = if ($isWow) { 'SysWOW64' } else { 'System32' }
  return [System.IO.Path]::Combine($env:SystemRoot, ($sysDir + '\WindowsPowerShell\v1.0'), $FileName)
}

function Get-PSPTargetExe([string]$Edition) {
  # Locate the target edition executable host-side: Get-Command first,
  # then the known install roots (MSI pwsh under Program Files, inbox
  # powershell under System32/SysWOW64). Returns '' when absent.
  $candidates = @()
  $cmd = Get-Command $Edition -ErrorAction SilentlyContinue
  if ($cmd -and $cmd.Source) { $candidates += [string]$cmd.Source }
  if ($Edition -eq 'pwsh') {
    if ($env:ProgramFiles) { $candidates += (Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe') }
  } else {
    if ($env:SystemRoot) {
      $candidates += (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe')
      $candidates += (Join-Path $env:SystemRoot 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe')
    }
  }
  foreach ($c in $candidates) {
    if ($c -and [System.IO.File]::Exists($c)) { return $c }
  }
  return ''
}

function Resolve-PowershellProfilePath([string]$Edition, [string]$ProfileType) {
  $prop = ''
  $fileName = ''
  switch ($ProfileType) {
    'all_users_all_hosts'       { $prop = 'AllUsersAllHosts';       $fileName = 'profile.ps1' }
    'all_users_current_host'    { $prop = 'AllUsersCurrentHost';    $fileName = 'Microsoft.PowerShell_profile.ps1' }
    'current_user_all_hosts'    { $prop = 'CurrentUserAllHosts';    $fileName = 'profile.ps1' }
    'current_user_current_host' { $prop = 'CurrentUserCurrentHost'; $fileName = 'Microsoft.PowerShell_profile.ps1' }
    default {
      Emit-Err 'invalid_input' ("unknown profile_type '" + $ProfileType + "'") @{ edition = $Edition; profile_type = $ProfileType }
      return
    }
  }
  try {
    $sessionEdition = if ($PSVersionTable.PSVersion.Major -ge 6) { 'pwsh' } else { 'powershell' }
    if ($sessionEdition -eq $Edition) {
      # Precedence 1: same-edition $PROFILE property, authoritative.
      $p = ''
      try { $p = [string]$PROFILE.PSObject.Properties[$prop].Value } catch { $p = '' }
      if ([string]::IsNullOrWhiteSpace($p)) {
        try { $p = [string]$PROFILE.$prop } catch { $p = '' }
      }
      if (Test-PSPValidPath $p) {
        Emit-OK ([ordered]@{ path = $p; source = 'same_edition' })
        return
      }
    } else {
      # Precedence 2: cross-edition target-edition -NoProfile probe. This
      # handles MSI and MSIX/store pwsh installs, redirected/Known-Folder
      # Documents and WOW64 redirection without guessing any of them.
      $exe = Get-PSPTargetExe $Edition
      if ([string]::IsNullOrWhiteSpace($exe)) {
        Emit-Err 'edition_not_available' ("Target PowerShell edition executable '" + $Edition + "' was not found host-side (Get-Command and the known install roots were probed), so the " + $prop + " profile path cannot be resolved. Install the target edition on the host or choose the edition the host provides; no path was guessed and nothing was written.") @{ edition = $Edition; profile_type = $ProfileType }
        return
      }
      $expr = '$PROFILE.' + $prop
      $p = ''
      try {
        $raw = & $exe -NoProfile -NonInteractive -Command $expr 2>$null
        if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -eq 0 -and $raw) {
          $p = ([string]($raw | Select-Object -Last 1)).Trim()
        }
      } catch {
        $p = ''
      }
      if (Test-PSPValidPath $p) {
        Emit-OK ([ordered]@{ path = $p; source = 'cross_edition_probe' })
        return
      }
    }
    # Precedence 3: arithmetic fallback (spike-validated roots only).
    $arith = Get-PSPArithmeticPath $Edition $ProfileType $fileName
    if (Test-PSPValidPath $arith) {
      Emit-OK ([ordered]@{ path = $arith; source = 'arithmetic' })
      return
    }
    # Precedence 4: fail typed. Never write to a guessed path.
    Emit-Err 'path_resolution_failed' ("Could not resolve the $prop profile path host-side for edition '" + $Edition + "': the $PROFILE probe and the arithmetic fallback both failed to produce a validated absolute .ps1 path. No file was written. Check the target edition install on the host (pwsh MSI/MSIX or inbox Windows PowerShell) and retry.") @{ edition = $Edition; profile_type = $ProfileType }
  } catch {
    Emit-Err (Classify-PowershellProfile $_.Exception.Message) $_.Exception.Message @{ edition = $Edition; profile_type = $ProfileType }
  }
}
`

// powershellProfileResolvePayload mirrors the ordered hashtable emitted
// by Resolve-PowershellProfilePath.
type powershellProfileResolvePayload struct {
	Path   string `json:"path"`
	Source string `json:"source"`
}

// powershellProfilePSResponse aliases the shared Envelope type.
type powershellProfilePSResponse = Envelope

// mapPowershellProfileKind translates a PS-side kind string into a
// PowershellProfileErrorKind.
func mapPowershellProfileKind(k string) PowershellProfileErrorKind {
	switch PowershellProfileErrorKind(k) {
	case PowershellProfileErrorNotFound,
		PowershellProfileErrorAlreadyExists,
		PowershellProfileErrorPermissionDenied,
		PowershellProfileErrorPathNotFound,
		PowershellProfileErrorInvalidInput,
		PowershellProfileErrorChecksumMismatch,
		PowershellProfileErrorEditionNotAvailable,
		PowershellProfileErrorPathResolutionFailed,
		PowershellProfileErrorTimeout:
		return PowershellProfileErrorKind(k)
	default:
		return PowershellProfileErrorUnknown
	}
}

// mapPowershellProfileFileErr translates a delegated FileClient error
// into this resource's taxonomy. op is the Terraform-facing operation
// name used in the wrapped message ("create", "read", ...).
func mapPowershellProfileFileErr(op string, err error, extraCtx map[string]string) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return fmt.Errorf("powershell_profile %s: %w", op,
			NewPowershellProfileError(PowershellProfileErrorTimeout,
				fmt.Sprintf("powershell_profile %s timed out or was cancelled", op), err, extraCtx))
	}
	var fe *FileError
	if errors.As(err, &fe) && fe.Resource == "windows_file" {
		msg := fe.Message
		if msg == "" {
			msg = fe.Error()
		}
		var kind PowershellProfileErrorKind = PowershellProfileErrorUnknown
		switch fe.Kind {
		case string(FileErrorAlreadyExists):
			kind = PowershellProfileErrorAlreadyExists
		case string(FileErrorPermission):
			kind = PowershellProfileErrorPermissionDenied
		case string(FileErrorPathNotFound):
			kind = PowershellProfileErrorPathNotFound
		case string(FileErrorChecksumMismatch):
			kind = PowershellProfileErrorChecksumMismatch
		case string(FileErrorInvalidInput):
			kind = PowershellProfileErrorInvalidInput
		case string(FileErrorNotFound):
			kind = PowershellProfileErrorNotFound
		case string(FileErrorTypeConflict):
			kind = PowershellProfileErrorInvalidInput
			msg += " (the resolved profile path exists and is a directory)"
		case string(FileErrorLocked):
			msg += " (another process holds the profile file open)"
		case string(FileErrorDiskFull):
			msg += " (the target file was left untouched)"
		}
		ctx := make(map[string]string, len(fe.Context)+len(extraCtx))
		for k, v := range fe.Context {
			ctx[k] = v
		}
		for k, v := range extraCtx {
			ctx[k] = v
		}
		return fmt.Errorf("powershell_profile %s: %w", op,
			NewPowershellProfileError(kind, msg, fe.Cause, ctx))
	}
	return fmt.Errorf("powershell_profile %s: %w", op,
		NewPowershellProfileError(PowershellProfileErrorUnknown, err.Error(), err, extraCtx))
}

// runPowershellProfileEnvelope executes a resolution script over SSH and
// parses the JSON envelope through the shared runEnvelope helper (#198).
func (p *PowershellProfileClientImpl) runPowershellProfileEnvelope(ctx context.Context, op, edition, profileType, script string) (*powershellProfilePSResponse, error) {
	baseContext := map[string]string{"edition": edition, "profile_type": profileType, "host": p.c.cfg.Host}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runPowershellProfilePowerShell(ctx, p.c, full)
		},
		op, psPowershellProfileHeader+"\n"+script, "", baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage == EnvelopeStageTimeout {
		eerr.Message = fmt.Sprintf("operation %q resolving the %s profile for edition %q timed out or was cancelled", op, powershellProfilePropertyName(profileType), edition)
		return nil, NewPowershellProfileError(PowershellProfileErrorTimeout, eerr.Message, eerr.Cause, eerr.Context)
	}
	if eerr.Stage != EnvelopeStageRemote {
		return nil, NewPowershellProfileError(PowershellProfileErrorUnknown, eerr.Message, eerr.Cause, eerr.Context)
	}
	kind := mapPowershellProfileKind(eerr.RemoteKind)
	msg := eerr.Message
	switch kind {
	case PowershellProfileErrorPermissionDenied:
		msg += " (AllUsers profiles under $PSHOME require an elevated/local-admin SSH account.)"
	case PowershellProfileErrorEditionNotAvailable:
		msg += " (Install the target PowerShell edition host-side; the provider never bootstraps host tooling.)"
	case PowershellProfileErrorPathResolutionFailed:
		msg += " (No path was guessed and nothing was written.)"
	}
	return resp, NewPowershellProfileError(kind, msg, nil, eerr.Context)
}

// resolvePath resolves the $PROFILE path host-side for (edition,
// profile_type) and validates it Go-side as a second gate.
func (p *PowershellProfileClientImpl) resolvePath(ctx context.Context, op, edition, profileType string) (string, error) {
	if err := validatePowershellProfilePair(edition, profileType); err != nil {
		return "", fmt.Errorf("powershell_profile %s: %w", op, err)
	}
	call := fmt.Sprintf("Resolve-PowershellProfilePath -Edition %s -ProfileType %s",
		psQuote(edition), psQuote(profileType))
	resp, err := p.runPowershellProfileEnvelope(ctx, "resolve_path", edition, profileType, call+"\n")
	if err != nil {
		return "", fmt.Errorf("powershell_profile %s: %w", op, err)
	}
	if resp == nil || len(resp.Data) == 0 || string(resp.Data) == "null" {
		return "", fmt.Errorf("powershell_profile %s: %w", op,
			NewPowershellProfileError(PowershellProfileErrorPathResolutionFailed,
				"host-side profile path resolution returned no payload; no path was guessed and nothing was written", nil,
				map[string]string{"edition": edition, "profile_type": profileType}))
	}
	var payload powershellProfileResolvePayload
	if jerr := json.Unmarshal(resp.Data, &payload); jerr != nil {
		return "", fmt.Errorf("powershell_profile %s: %w", op,
			NewPowershellProfileError(PowershellProfileErrorUnknown, "failed to parse profile path resolution payload", jerr,
				map[string]string{"edition": edition, "profile_type": profileType}))
	}
	resolved := strings.TrimSpace(payload.Path)
	if !isValidPowershellProfilePath(resolved) {
		return "", fmt.Errorf("powershell_profile %s: %w", op,
			NewPowershellProfileError(PowershellProfileErrorPathResolutionFailed,
				fmt.Sprintf("host-side profile path resolution returned %q, which is not a validated absolute .ps1 path; no path was guessed and nothing was written", resolved), nil,
				map[string]string{"edition": edition, "profile_type": profileType, "source": payload.Source}))
	}
	return resolved, nil
}

// stateFromPowershellProfileFile projects a delegated FileState onto a
// PowershellProfileState.
func stateFromPowershellProfileFile(edition, profileType string, fs *FileState) *PowershellProfileState {
	return &PowershellProfileState{
		Edition:       edition,
		ProfileType:   profileType,
		Path:          fs.Path,
		ContentSHA256: fs.SHA256,
		SizeBytes:     fs.SizeBytes,
		LastWriteTime: fs.LastWriteTime,
	}
}

// verifyPowershellProfileSHA enforces the post-write invariant: the
// SHA-256 observed after the delegated write must equal the desired
// digest of the payload, else checksum_mismatch (no state is written).
func verifyPowershellProfileSHA(op, edition, profileType, path, contentBase64 string, fs *FileState) error {
	desired, ok := desiredPowershellProfileSHA256(contentBase64)
	if !ok || fs == nil {
		return nil
	}
	if !strings.EqualFold(desired, fs.SHA256) {
		return fmt.Errorf("powershell_profile %s: %w", op,
			NewPowershellProfileError(PowershellProfileErrorChecksumMismatch,
				fmt.Sprintf("post-write SHA-256 mismatch for %s: desired %s, observed %s", path, desired, fs.SHA256), nil,
				map[string]string{"edition": edition, "profile_type": profileType, "path": path, "expected_sha256": desired, "actual_sha256": fs.SHA256}))
	}
	return nil
}

// Create implements PowershellProfileClient.Create: resolve the path
// host-side, then write via the delegated FileClient.Set (which streams
// the payload on stdin and preserves an existing file's security
// descriptor on overwrite). Overwrite=false fails already_exists before
// any write when the profile file is present.
func (p *PowershellProfileClientImpl) Create(ctx context.Context, input PowershellProfileInput) (*PowershellProfileState, error) {
	if err := validatePowershellProfileInput(input, true); err != nil {
		return nil, fmt.Errorf("powershell_profile create: %w", err)
	}
	resolved, err := p.resolvePath(ctx, "create", input.Edition, input.ProfileType)
	if err != nil {
		return nil, err
	}
	fs, err := p.fileClient().Set(ctx, FileInput{
		Path:          resolved,
		ContentBase64: input.ContentBase64,
		Overwrite:     input.Overwrite,
		CreateParents: input.CreateParents,
	})
	if err != nil {
		return nil, mapPowershellProfileFileErr("create", err,
			map[string]string{"edition": input.Edition, "profile_type": input.ProfileType, "path": resolved})
	}
	if fs == nil {
		return nil, fmt.Errorf("powershell_profile create: %w",
			NewPowershellProfileError(PowershellProfileErrorUnknown,
				"powershell profile write reported success but returned no file state", nil,
				map[string]string{"edition": input.Edition, "profile_type": input.ProfileType, "path": resolved}))
	}
	if verr := verifyPowershellProfileSHA("create", input.Edition, input.ProfileType, resolved, input.ContentBase64, fs); verr != nil {
		return nil, verr
	}
	return stateFromPowershellProfileFile(input.Edition, input.ProfileType, fs), nil
}

// Read implements PowershellProfileClient.Read: resolve the path
// host-side, then observe metadata only via the delegated
// FileClient.Read (never content, D-1). Returns (nil, nil) when the
// resolved profile file is absent (drift removal).
func (p *PowershellProfileClientImpl) Read(ctx context.Context, edition, profileType string) (*PowershellProfileState, error) {
	if err := validatePowershellProfilePair(edition, profileType); err != nil {
		return nil, fmt.Errorf("powershell_profile read: %w", err)
	}
	resolved, err := p.resolvePath(ctx, "read", edition, profileType)
	if err != nil {
		return nil, err
	}
	fs, err := p.fileClient().Read(ctx, resolved)
	if err != nil {
		return nil, mapPowershellProfileFileErr("read", err,
			map[string]string{"edition": edition, "profile_type": profileType, "path": resolved})
	}
	if fs == nil {
		return nil, nil
	}
	return stateFromPowershellProfileFile(edition, profileType, fs), nil
}

// Update implements PowershellProfileClient.Update: resolve the path
// host-side, then write via the delegated FileClient.Set. Update always
// overwrites the owned file (the overwrite guardrail is create-only).
// When the observed SHA-256 already equals the desired digest the write
// is skipped (refresh instead of rewriting, so last_write_time is not
// bumped).
func (p *PowershellProfileClientImpl) Update(ctx context.Context, input PowershellProfileInput) (*PowershellProfileState, error) {
	if err := validatePowershellProfileInput(input, true); err != nil {
		return nil, fmt.Errorf("powershell_profile update: %w", err)
	}
	resolved, err := p.resolvePath(ctx, "update", input.Edition, input.ProfileType)
	if err != nil {
		return nil, err
	}
	if desired, ok := desiredPowershellProfileSHA256(input.ContentBase64); ok {
		fs, rerr := p.fileClient().Read(ctx, resolved)
		if rerr != nil {
			// A read failure other than absence is surfaced: writing
			// blind over an unreadable profile would hide corruption.
			if !IsFileError(rerr, FileErrorNotFound) {
				return nil, mapPowershellProfileFileErr("update", rerr,
					map[string]string{"edition": input.Edition, "profile_type": input.ProfileType, "path": resolved})
			}
		} else if fs != nil && strings.EqualFold(fs.SHA256, desired) {
			return stateFromPowershellProfileFile(input.Edition, input.ProfileType, fs), nil
		}
	}
	fs, err := p.fileClient().Set(ctx, FileInput{
		Path:          resolved,
		ContentBase64: input.ContentBase64,
		Overwrite:     true, // an owned resource always overwrites (windows_file semantics)
		CreateParents: input.CreateParents,
	})
	if err != nil {
		return nil, mapPowershellProfileFileErr("update", err,
			map[string]string{"edition": input.Edition, "profile_type": input.ProfileType, "path": resolved})
	}
	if fs == nil {
		return nil, fmt.Errorf("powershell_profile update: %w",
			NewPowershellProfileError(PowershellProfileErrorUnknown,
				"powershell profile write reported success but returned no file state", nil,
				map[string]string{"edition": input.Edition, "profile_type": input.ProfileType, "path": resolved}))
	}
	if verr := verifyPowershellProfileSHA("update", input.Edition, input.ProfileType, resolved, input.ContentBase64, fs); verr != nil {
		return nil, verr
	}
	return stateFromPowershellProfileFile(input.Edition, input.ProfileType, fs), nil
}

// Delete implements PowershellProfileClient.Delete: resolve the path
// host-side, then remove the profile file only via the delegated
// FileClient.Delete. Parent directories always remain; an already-absent
// file is success.
func (p *PowershellProfileClientImpl) Delete(ctx context.Context, input PowershellProfileInput) error {
	if err := validatePowershellProfileInput(input, false); err != nil {
		return fmt.Errorf("powershell_profile delete: %w", err)
	}
	resolved, err := p.resolvePath(ctx, "delete", input.Edition, input.ProfileType)
	if err != nil {
		return err
	}
	if err := p.fileClient().Delete(ctx, resolved); err != nil {
		// The real FileClient.Delete is idempotent (absent = nil); a
		// not_found FileError surfacing anyway is mapped into this
		// resource's taxonomy and swallowed by the provider layer.
		return mapPowershellProfileFileErr("delete", err,
			map[string]string{"edition": input.Edition, "profile_type": input.ProfileType, "path": resolved})
	}
	return nil
}

// ReadContent implements PowershellProfileClient.ReadContent: resolve
// the path host-side, then read the content back via the delegated
// FileClient.ReadContent (the ONLY content-transferring path, reserved
// for ImportState and capped at maxBytes). An absent file is a typed
// not_found error here — unlike Read, import must never adopt silently.
func (p *PowershellProfileClientImpl) ReadContent(ctx context.Context, edition, profileType string, maxBytes int64) (*PowershellProfileContent, error) {
	if err := validatePowershellProfilePair(edition, profileType); err != nil {
		return nil, fmt.Errorf("powershell_profile read_content: %w", err)
	}
	if maxBytes <= 0 {
		maxBytes = FileImportMaxBytes
	}
	resolved, err := p.resolvePath(ctx, "read_content", edition, profileType)
	if err != nil {
		return nil, err
	}
	content, err := p.fileClient().ReadContent(ctx, resolved, maxBytes)
	if err != nil {
		return nil, mapPowershellProfileFileErr("read_content", err,
			map[string]string{"edition": edition, "profile_type": profileType, "path": resolved})
	}
	if content == nil {
		return nil, fmt.Errorf("powershell_profile read_content: %w",
			NewPowershellProfileError(PowershellProfileErrorNotFound,
				fmt.Sprintf("cannot import: profile does not exist at %s on the target host", resolved), nil,
				map[string]string{"edition": edition, "profile_type": profileType, "path": resolved}))
	}
	return &PowershellProfileContent{
		ContentBase64: content.ContentBase64,
		SizeBytes:     content.SizeBytes,
		ContentSHA256: content.SHA256,
		Truncated:     content.Truncated,
	}, nil
}
