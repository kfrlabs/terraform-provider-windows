// LegacyPackageClient PowerShell/SSH-backed implementation.
//
// Implements LegacyPackageClient by executing PowerShell scripts over SSH.
// The full input payload is forwarded to the script via stdin as JSON
// (Client.RunPowerShellWithInput) so that complex fields (lists, maps) are
// transferred without any PowerShell quoting concern. Every script emits a
// single JSON envelope through Emit-OK / Emit-Err so stdout is locale
// independent and machine-parseable.
//
// Spec alignment: windows_legacy_package spec v1 (2026-05-05).
package winclient

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Shared Uninstall hive paths
// ---------------------------------------------------------------------------

// UninstallRegistryHivePaths lists the machine-wide Uninstall registry hives
// scanned for installed software. Shared with windows_installed_software.
// The PS literal in Get-LpUninstallEntry is the second source of truth for
// the same hive set; keep both aligned (see TestUninstallHivesAligned).
// Kept as var (slices cannot be const); the test pins its exact contents.
var UninstallRegistryHivePaths = []string{
	"HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
	"HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
}

// ---------------------------------------------------------------------------
// LegacyPackageInput — desired configuration consumed by Create / Update
// ---------------------------------------------------------------------------

// LegacyPackageInput carries the user-provided configuration for a legacy
// package operation. Empty / zero values mean "unset" (use spec defaults).
//
// JSON tags match the lower_snake keys used by the PowerShell payloads
// emitted via ConvertTo-Json on the target host.
type LegacyPackageInput struct {
	// Name is the logical Terraform identifier and display label.
	Name string `json:"name"`

	// InstallerType selects the engine: "msi" (msiexec) or "exe" (Start-Process).
	InstallerType string `json:"installer_type"`

	// SourcePath is the local Windows path to the installer. Mutually
	// exclusive with SourceURL.
	SourcePath string `json:"source_path,omitempty"`

	// SourceURL is the http(s) URL the installer is downloaded from on the
	// target host. Mutually exclusive with SourcePath.
	SourceURL string `json:"source_url,omitempty"`

	// Checksum is the expected installer hash, format "<algo>:<hex>".
	Checksum string `json:"checksum,omitempty"`

	// InsecureSkipVerify disables TLS certificate validation for SourceURL.
	InsecureSkipVerify bool `json:"insecure_skip_verify,omitempty"`

	// ProductID is the MSI ProductCode GUID. Auto-extracted from the MSI
	// when empty (MSI only).
	ProductID string `json:"product_id,omitempty"`

	// DisplayNamePattern locates EXE installs in the Uninstall registry
	// hives by DisplayName. Required for EXE when UninstallCommand is empty.
	DisplayNamePattern string `json:"display_name_pattern,omitempty"`

	// DisplayNameMatch selects how DisplayNamePattern is evaluated:
	// "legacy" (default, -like then -match union), "wildcard" (-like
	// only), "regex" (-match only, unanchored) or "exact" (-ceq).
	// Ignored for MSI installs.
	DisplayNameMatch string `json:"display_name_match,omitempty"`

	// InstallArgs are extra arguments passed to the installer.
	InstallArgs []string `json:"install_args,omitempty"`

	// InstallArgsWO are extra installer arguments supplied via the
	// WriteOnly install_args_wo attribute. They are concatenated after
	// InstallArgs at exec time and never persisted in state. They travel
	// to the host inside the stdin JSON payload only and are never
	// interpolated into the script body.
	InstallArgsWO []string `json:"install_args_wo,omitempty"`

	// UninstallArgs are extra arguments passed at uninstall time.
	UninstallArgs []string `json:"uninstall_args,omitempty"`

	// UninstallCommand overrides the registry UninstallString for EXE.
	UninstallCommand string `json:"uninstall_command,omitempty"`

	// ValidExitCodes are the exit codes treated as success. Default [0, 3010].
	ValidExitCodes []int64 `json:"valid_exit_codes,omitempty"`

	// WorkingDirectory is the CWD for the installer process.
	WorkingDirectory string `json:"working_directory,omitempty"`

	// TimeoutSeconds bounds the install/uninstall execution. Default 1800.
	TimeoutSeconds int64 `json:"timeout_seconds,omitempty"`

	// LogPath is the path to the MSI /l*v log or EXE stdout/stderr capture.
	// A user-supplied path that already exists on the host (including a
	// directory, or a .out/.err sibling for EXE) fails closed with
	// invalid_parameter before the installer runs (#623), evaluated at
	// Create time on the resolved (absolutized) path; an empty or
	// whitespace-only value generates a provider-owned path under
	// $env:TEMP\windows_legacy_package (exempt from that guard).
	LogPath string `json:"log_path,omitempty"`

	// KeepLog preserves the installer log file after a successful run.
	// When false (default), the log is deleted after success and kept
	// after failure for troubleshooting. MSI verbose logs record public
	// property values, so keeping them persists any secrets passed via
	// install arguments in clear text on the host.
	KeepLog bool `json:"keep_log,omitempty"`

	// Environment holds extra env vars injected into the installer process.
	// Sensitive: may carry license keys or proxy credentials.
	Environment map[string]string `json:"environment,omitempty"`

	// EnvironmentWO holds extra env vars supplied via the WriteOnly
	// environment_wo attribute (#634). They are merged OVER Environment
	// (write-only wins per key) at installer exec time and never persisted
	// in state. They travel to the host inside the stdin JSON payload only
	// and are never interpolated into the script body.
	EnvironmentWO map[string]string `json:"environment_wo,omitempty"`
}

// ---------------------------------------------------------------------------
// LegacyPackageState — observed state returned by Read / Create / Update
// ---------------------------------------------------------------------------

// LegacyPackageState is the snapshot of the package as observed on the
// target host. JSON tags mirror the PowerShell ConvertTo-Json output
// produced by the read pipeline against the Uninstall registry hives.
type LegacyPackageState struct {
	// ID is the Terraform identifier: ProductCode GUID for MSI, exact
	// resolved DisplayName for EXE.
	ID string `json:"id"`

	// ProductID is the MSI ProductCode GUID (empty for EXE).
	ProductID string `json:"product_id,omitempty"`

	// LogPath is the resolved log path (auto-generated when not user-set).
	LogPath string `json:"log_path,omitempty"`

	// InstalledVersion is the DisplayVersion read from the registry.
	InstalledVersion string `json:"installed_version,omitempty"`

	// Installed reports whether the package is currently detected.
	Installed bool `json:"installed"`

	// InstallDate is the registry InstallDate, normalized to ISO-8601 when
	// parseable.
	InstallDate string `json:"install_date,omitempty"`
}

// ---------------------------------------------------------------------------
// LegacyPackageClient — CRUD contract
// ---------------------------------------------------------------------------

// LegacyPackageClient is the contract used by the resource layer to manage
// legacy Windows installers via PowerShell over SSH.
//
// Implementations MUST:
//
//   - Treat MSI exit code 3010 as success (reboot pending) by default.
//   - Search both the 64-bit and Wow6432Node Uninstall hives at Read time.
//   - Return (nil, nil) from Read when the package is no longer detected so
//     the resource layer can flag drift and schedule re-create.
//   - Validate Checksum BEFORE executing the installer.
//   - Kill the entire process tree on TimeoutSeconds expiry, not just the
//     parent process.
type LegacyPackageClient interface {
	// Create runs the installer end-to-end: source resolution, checksum
	// verification, exec, and state read-back.
	Create(ctx context.Context, in LegacyPackageInput) (*LegacyPackageState, error)

	// Read refreshes the observed state from the Uninstall registry hives.
	// Returns (nil, nil) when the package is no longer present.
	Read(ctx context.Context, id string) (*LegacyPackageState, error)

	// Update applies in-place mutations (valid_exit_codes, timeout_seconds,
	// log_path, environment, keep_log, and the uninstall-time inputs
	// uninstall_args, uninstall_command and display_name_pattern — #553).
	// All other changes are ForceNew at the resource layer and never reach
	// this method.
	Update(ctx context.Context, id string, in LegacyPackageInput) (*LegacyPackageState, error)

	// Delete uninstalls the package. MSI uses msiexec /x; EXE prefers
	// UninstallCommand and falls back to the parsed registry UninstallString.
	// The input carries the in-place uninstall settings (uninstall_args,
	// valid_exit_codes, timeout_seconds, keep_log) from state so the
	// uninstall log lifecycle matches the install one.
	Delete(ctx context.Context, id string, in LegacyPackageInput) error
}

// Compile-time assertion: LegacyPackageClientImpl satisfies LegacyPackageClient.
var _ LegacyPackageClient = (*LegacyPackageClientImpl)(nil)

// LegacyPackageError is the structured error type returned by every
// LegacyPackageClient method on a non-transport failure (Emit-Err on the
// PowerShell side or a Go-side parse error). It mirrors the shape of
// ServiceError / WingetPackageError used by the rest of the package.
type LegacyPackageError = ResourceError

// IsLegacyPackageError reports whether err is a *LegacyPackageError with the
// given kind.
func IsLegacyPackageError(err error, kind string) bool {
	return IsResourceError(err, "windows_legacy_package", kind)
}

// LegacyPackageClientImpl is the concrete LegacyPackageClient.
type LegacyPackageClientImpl struct {
	c *Client
}

// NewLegacyPackageClient constructs a LegacyPackageClientImpl wrapping the
// given SSH Client.
func NewLegacyPackageClient(c *Client) *LegacyPackageClientImpl {
	return &LegacyPackageClientImpl{c: c}
}

// readPayload is the stdin JSON payload consumed by the read script.
type readPayload struct {
	ID string `json:"id"`
}

// deletePayload is the stdin JSON payload consumed by the delete script.
type deletePayload struct {
	ID               string   `json:"id"`
	UninstallCommand string   `json:"uninstall_command,omitempty"`
	UninstallArgs    []string `json:"uninstall_args,omitempty"`
	ValidExitCodes   []int64  `json:"valid_exit_codes,omitempty"`
	TimeoutSeconds   int64    `json:"timeout_seconds,omitempty"`
	// KeepLog mirrors LegacyPackageInput.KeepLog: when false the MSI
	// uninstall log is deleted after a successful uninstall and kept
	// after failure.
	KeepLog bool `json:"keep_log,omitempty"`
}

// runEnvelope executes script over SSH with stdin piped from payload (JSON
// encoded) and decodes the JSON envelope written to stdout by Emit-OK /
// Emit-Err through the shared runEnvelope helper (#198). Transport errors
// are wrapped as LegacyPackageError{Kind:"unknown"}.
func (l *LegacyPackageClientImpl) runEnvelope(ctx context.Context, op string, payload any, script string) (*psResponse, error) {
	stdin, err := json.Marshal(payload)
	if err != nil {
		return nil, &LegacyPackageError{Resource: "windows_legacy_package",
			Kind: "unknown", Message: "marshal payload", Cause: err,
			Context: map[string]string{"operation": op},
		}
	}
	baseContext := map[string]string{"host": l.c.cfg.Host}
	resp, eerr := runEnvelope(ctx,
		// Route through the package-level runPSInput seam (also used by local_user.go)
		// so unit tests can stub the SSH transport without a real host.
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runPSInput(ctx, l.c, full, stdin)
		},
		op, lpHeader+"\n"+script, string(stdin), baseContext)
	if eerr == nil {
		return resp, nil
	}
	// Preserve the historical legacy timeout kind and message.
	if eerr.Stage == EnvelopeStageTimeout {
		return nil, &LegacyPackageError{Resource: "windows_legacy_package",
			Kind: "timeout", Message: fmt.Sprintf("operation %q cancelled or timed out", op),
			Cause: eerr.Cause, Context: eerr.Context,
		}
	}
	if eerr.Stage != EnvelopeStageRemote {
		return nil, &LegacyPackageError{Resource: "windows_legacy_package",
			Kind: "unknown", Message: eerr.Message,
			Cause: eerr.Cause, Context: eerr.Context,
		}
	}
	return resp, &LegacyPackageError{Resource: "windows_legacy_package",
		Kind: eerr.RemoteKind, Message: eerr.Message, Context: eerr.Context,
	}
}

// parseLPState decodes the Data field of resp into a *LegacyPackageState.
// Returns (nil, nil) when resp.Data is JSON null (package absent).
func parseLPState(resp *psResponse) (*LegacyPackageState, error) {
	if resp.Data == nil || string(resp.Data) == "null" {
		return nil, nil
	}
	var st LegacyPackageState
	if err := json.Unmarshal(resp.Data, &st); err != nil {
		return nil, &LegacyPackageError{Resource: "windows_legacy_package",
			Kind: "unknown", Message: "failed to parse legacy package state JSON", Cause: err,
		}
	}
	return &st, nil
}

// ---------------------------------------------------------------------------
// LegacyPackageClient interface implementation
// ---------------------------------------------------------------------------

// Create runs the installer end-to-end: source resolution, checksum
// verification, exec, exit-code validation, and state read-back.
func (l *LegacyPackageClientImpl) Create(ctx context.Context, in LegacyPackageInput) (*LegacyPackageState, error) {
	resp, err := l.runEnvelope(ctx, "Create", in, lpCreateScript())
	if err != nil {
		return nil, err
	}
	return parseLPState(resp)
}

// Read refreshes the observed state from the Uninstall registry hives.
// Returns (nil, nil) when the package is no longer present so the resource
// layer can flag drift and schedule re-create.
func (l *LegacyPackageClientImpl) Read(ctx context.Context, id string) (*LegacyPackageState, error) {
	resp, err := l.runEnvelope(ctx, "Read", readPayload{ID: id}, lpReadBody)
	if err != nil {
		return nil, err
	}
	return parseLPState(resp)
}

// Update is a no-op on the Windows host: only state-level fields
// (valid_exit_codes, timeout_seconds, log_path, environment, keep_log,
// plus the uninstall-time inputs uninstall_args, uninstall_command and
// display_name_pattern — #553) are updatable in place and they affect
// future invocations only. The current observed state is refreshed via
// Read.
func (l *LegacyPackageClientImpl) Update(ctx context.Context, id string, _ LegacyPackageInput) (*LegacyPackageState, error) {
	return l.Read(ctx, id)
}

// Delete uninstalls the package. MSI uses msiexec /x; EXE prefers
// UninstallCommand and falls back to the parsed registry UninstallString
// (QuietUninstallString preferred). The input carries the uninstall settings
// so the MSI uninstall log honors keep_log like the install log.
func (l *LegacyPackageClientImpl) Delete(ctx context.Context, id string, in LegacyPackageInput) error {
	_, err := l.runEnvelope(ctx, "Delete", deletePayload{
		ID:               id,
		UninstallCommand: in.UninstallCommand,
		UninstallArgs:    in.UninstallArgs,
		ValidExitCodes:   in.ValidExitCodes,
		TimeoutSeconds:   in.TimeoutSeconds,
		KeepLog:          in.KeepLog,
	}, lpDeleteBody)
	return err
}

// ---------------------------------------------------------------------------
// PowerShell scripts
//
// All scripts read their input payload from stdin as JSON
// (Client.RunPowerShellWithInput) and emit a single JSON envelope to stdout
// via Emit-OK / Emit-Err. They are designed to be locale-independent and
// safe to run repeatedly.
// ---------------------------------------------------------------------------

// lpHeader is prepended to every legacy package script. It defines:
//
//   - Emit-OK / Emit-Err  : JSON envelope emitters.
//   - Read-LpInput        : reads stdin once and returns a parsed PSObject.
//   - Get-LpUninstallEntry: scans the 64-bit and Wow6432Node Uninstall hives
//     and returns matching entries by ProductCode (MSI) or DisplayName /
//     pattern (EXE).
//   - To-LpIsoDate        : normalises registry InstallDate (YYYYMMDD) to
//     ISO-8601 (YYYY-MM-DD); pass-through for unknown formats.
//   - Invoke-LpProcess    : runs an executable with a hard timeout, killing
//     the entire process tree on expiry.
const lpHeader = psEnvelopePrelude + lpRemainder

// lpRemainder Input readers, uninstall lookup, date and process helpers stay here; envelope emitters come from the prelude. Emit depth 10->8: payloads are flat install states and string-map contexts.
const lpRemainder = `
function Read-LpInput {
  $raw = [Console]::In.ReadToEnd()
  if ([string]::IsNullOrWhiteSpace($raw)) { return [pscustomobject]@{} }
  return ($raw | ConvertFrom-Json)
}

function Get-LpUninstallEntry {
  param(
    [string]$Id,
    [string]$Type,
    [string]$Pattern,
    [string]$MatchMode
  )
  $hives = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
  )
  $found = New-Object System.Collections.ArrayList
  foreach ($h in $hives) {
    if (-not (Test-Path $h)) { continue }
    Get-ChildItem -Path $h -ErrorAction SilentlyContinue | ForEach-Object {
      $key = $_.PSChildName
      $p   = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
      if (-not $p) { return }
      if ($Type -eq 'msi') {
        if ($Id -and ($key -ieq $Id)) { [void]$found.Add($p) }
      } else {
        $dn = [string]$p.DisplayName
        if ([string]::IsNullOrEmpty($dn)) { return }
        if ($Id -and ($dn -ceq $Id)) {
          [void]$found.Add($p)
        } elseif ($Pattern) {
          $mode = [string]$MatchMode
          if ([string]::IsNullOrEmpty($mode)) { $mode = 'legacy' }
          $mode = $mode.ToLowerInvariant()
          $matched = $false
          switch ($mode) {
            'wildcard' {
              try { if ($dn -like $Pattern) { $matched = $true } } catch { throw }
            }
            'regex' {
              try { if ($dn -match $Pattern) { $matched = $true } } catch { throw }
            }
            'exact' {
              if ($dn -ceq $Pattern) { $matched = $true }
            }
            default {
              try { if ($dn -like $Pattern) { $matched = $true } } catch {}
              if (-not $matched) {
                try { if ($dn -match $Pattern) { $matched = $true } } catch {}
              }
            }
          }
          if ($matched) { [void]$found.Add($p) }
        }
      }
    }
  }
  # NOTE: an empty result must be returned BARE (not wrapped with the unary
  # comma): return ,$found.ToArray() on an empty list yields a 1-element
  # array containing an empty array, so every caller testing
  # $entries.Count -eq 0 would see a phantom match (id='', installed=true).
  # The comma form is still required for non-empty results so a single match
  # stays an array.
  if ($found.Count -eq 0) { return }
  return ,$found.ToArray()
}

function To-LpIsoDate([string]$s) {
  if ([string]::IsNullOrEmpty($s)) { return '' }
  if ($s -match '^(\d{4})(\d{2})(\d{2})$') {
    return ('{0}-{1}-{2}' -f $Matches[1], $Matches[2], $Matches[3])
  }
  return $s
}

# Quotes one installer argument following the Windows command-line rules
# (CommandLineToArgvW), so values with spaces or embedded quotes survive
# as a single argument. Required because Invoke-LpProcess forwards the
# argument array through Start-Process -ArgumentList, which on Windows
# PowerShell 5.1 joins elements with spaces and performs NO quoting: an
# unquoted element like SALVOPROP=hello world would otherwise corrupt the
# msiexec command line (aggressive CLI campaign, 2026-11-17). Elements
# without whitespace or quotes are returned untouched. An element that is
# already wrapped in double quotes is passed through as-is to preserve the
# pre-quoting workaround callers may already rely on.
function ConvertTo-LpArg([string]$Arg) {
  if ($Arg -eq '') { return '""' }
  if ($Arg.Length -ge 2 -and $Arg.StartsWith('"') -and $Arg.EndsWith('"')) { return $Arg }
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

# Removes a downloaded installer left behind by a pre-execution failure
# (download, checksum, or ProductCode validation). Post-execution failures
# keep every artifact for troubleshooting by design.
function Remove-LpDownload([string]$Path) {
  if (-not [string]::IsNullOrEmpty($Path) -and (Test-Path -LiteralPath $Path)) {
    Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
  }
}

# Polls the Uninstall hives until the id disappears (or ~60s elapse).
# Returns true when the entry is gone. Self-relocating EXE uninstallers
# (NSIS copies itself to TEMP and the parent exits immediately) finish
# asynchronously after their parent exits: without this check a child that
# dies right after the parent looks exactly like a success, and Terraform
# drops a still-installed package from state. A lingering entry is always
# reported as still_installed instead.
function Confirm-LpGone {
  param(
    [string]$Id,
    [string]$Type
  )
  for ($i = 0; $i -lt 30; $i++) {
    $left = @(Get-LpUninstallEntry -Id $Id -Type $Type -Pattern '')
    if ($left.Count -eq 0) { return $true }
    Start-Sleep -Seconds 2
  }
  return $false
}

# Polls until an MSI product is really gone (or ~60s elapse), mirroring
# Confirm-LpGone's budget. Gone means the Uninstall entry is absent OR --
# when a (possibly empty) entry key still exists -- Windows Installer no
# longer reports the product as installed: ProductState is authoritative
# in that case, exactly as in lpReadBody (installed iff ProductState is
# in {3,4,5}; msiexec /x can leave an empty Uninstall key behind). A COM
# probe failure throws to the caller, which fails closed as
# msi_inspect_failed instead of trusting the msiexec exit code.
function Confirm-LpMsiGone {
  param([string]$Id)
  for ($i = 0; $i -lt 30; $i++) {
    $left = @(Get-LpUninstallEntry -Id $Id -Type 'msi' -Pattern '')
    if ($left.Count -eq 0) { return $true }
    $msiInst = $null
    try {
      $msiInst = New-Object -ComObject WindowsInstaller.Installer
      $productState = [int]$msiInst.ProductState($Id)
    } finally {
      if ($null -ne $msiInst -and [System.Runtime.InteropServices.Marshal]::IsComObject($msiInst)) {
        [System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($msiInst) | Out-Null
      }
    }
    if ($productState -notin @(3, 4, 5)) { return $true }
    Start-Sleep -Seconds 2
  }
  return $false
}

function Invoke-LpProcess {
  param(
    [string]$FilePath,
    [string[]]$ArgumentList,
    [string]$WorkingDirectory,
    [int]$TimeoutSeconds,
    [string]$RedirectOut,
    [string]$RedirectErr
  )
  $sp = @{
    FilePath    = $FilePath
    PassThru    = $true
    WindowStyle = 'Hidden'
  }
  if ($ArgumentList -and $ArgumentList.Count -gt 0) { $sp['ArgumentList'] = $ArgumentList }
  if ($WorkingDirectory) { $sp['WorkingDirectory'] = $WorkingDirectory }
  if ($RedirectOut) { $sp['RedirectStandardOutput'] = $RedirectOut }
  if ($RedirectErr) { $sp['RedirectStandardError']  = $RedirectErr }

  $proc = Start-Process @sp
  $ms = $TimeoutSeconds * 1000
  if (-not $proc.WaitForExit($ms)) {
    try { & taskkill.exe /T /F /PID $proc.Id 2>$null | Out-Null } catch {}
    return [pscustomobject]@{ TimedOut = $true; ExitCode = -1; Pid = $proc.Id }
  }
  return [pscustomobject]@{ TimedOut = $false; ExitCode = $proc.ExitCode; Pid = $proc.Id }
}
`

// lpCreateScript renders the Create pipeline: lpCreateBody with the
// installer-download step expanded to the shared TLS-safe fragment (see
// download.go). Download failures keep the download_failed envelope the
// previous inline block emitted.
func lpCreateScript() string {
	fragment := psInvokeDownload(
		"([string]$cfg.source_url)",
		"",
		"([bool]$cfg.insecure_skip_verify)",
		"$installerPath",
		targetDownloadMaxBytes,
	)
	indented := "    " + strings.ReplaceAll(fragment, "\n", "\n    ")
	// Redacted URL for the error context only (#617): Authority excludes
	// userinfo, AbsolutePath excludes query/fragment. Computed before the
	// try so the catch can use it even when the download itself failed
	// while parsing the URL.
	redacted := "  try { $__lpU = [System.Uri][string]$cfg.source_url; $__lpRedacted = $__lpU.Scheme + '://' + $__lpU.Authority + $__lpU.AbsolutePath } catch { $__lpRedacted = '[invalid source_url]' }\n"
	download := redacted + "  try {\n" + indented + "\n" +
		"  } catch {\n" +
		`    Emit-Err 'download_failed' ("download error: " + $_.Exception.Message) @{ url = $__lpRedacted }` + "\n" +
		"    if ($downloaded) { Remove-LpDownload $installerPath }\n" +
		"    return\n" +
		"  }"
	return strings.NewReplacer("@@LP_DOWNLOAD@@", download).Replace(lpCreateBody)
}

// lpCreateBody runs the full install pipeline:
//  1. Resolve the installer (download via Invoke-WebRequest if source_url).
//  2. Verify the checksum (Get-FileHash).
//  3. For MSI: extract the ProductCode via WindowsInstaller.Installer COM
//     and reject if it conflicts with a user-supplied product_id.
//  4. Build the argument list and execute under a timeout.
//  5. Validate the exit code against valid_exit_codes (default [0,3010]).
//  6. Read back the state from the Uninstall registry hives.
const lpCreateBody = `
$cfg = Read-LpInput
$installerType = [string]$cfg.installer_type
if ($installerType -ne 'msi' -and $installerType -ne 'exe') {
  Emit-Err 'invalid_parameter' ("installer_type must be 'msi' or 'exe', got: " + $installerType) @{}
  return
}
if ($installerType -eq 'exe' -and -not $cfg.display_name_pattern -and -not $cfg.uninstall_command) {
  Emit-Err 'invalid_parameter' "installer_type=exe requires display_name_pattern or uninstall_command" @{}
  return
}

# 1) Resolve installer file
$installerPath = ''
$downloaded = $false
if ($cfg.source_path) {
  $installerPath = [string]$cfg.source_path
  if (-not (Test-Path -LiteralPath $installerPath)) {
    Emit-Err 'source_not_found' ("source_path does not exist: " + $installerPath) @{ source_path = $installerPath }
    return
  }
} elseif ($cfg.source_url) {
  $tmpDir = Join-Path $env:TEMP 'windows_legacy_package'
  New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
  try { $fname = [System.IO.Path]::GetFileName(([Uri]([string]$cfg.source_url)).AbsolutePath) } catch { $fname = '' }
  if ([string]::IsNullOrEmpty($fname)) { $fname = 'installer.bin' }
  # Per-run nonce: parallel creates fetching the same URL must not share one
  # TEMP file (aggressive CLI campaign, 2026-11-17: concurrent downloads of
  # the same filename collided with "file is being used by another process").
  $installerPath = Join-Path $tmpDir ([guid]::NewGuid().ToString('N') + '_' + $fname)
  $downloaded = $true
@@LP_DOWNLOAD@@
} else {
  Emit-Err 'invalid_parameter' "either source_path or source_url is required" @{}
  return
}

# 2) Checksum verification
if ($cfg.checksum) {
  $parts = ([string]$cfg.checksum).Split(':', 2)
  if ($parts.Count -ne 2) {
    Emit-Err 'invalid_parameter' "checksum must be '<algo>:<hex>'" @{ checksum = [string]$cfg.checksum }
    return
  }
  $algo = $parts[0].ToUpperInvariant()
  $expected = $parts[1].ToLowerInvariant()
  try {
    $got = (Get-FileHash -LiteralPath $installerPath -Algorithm $algo -ErrorAction Stop).Hash.ToLowerInvariant()
  } catch {
    Emit-Err 'checksum_failed' ("hash compute error: " + $_.Exception.Message) @{ algo = $algo }
    if ($downloaded) { Remove-LpDownload $installerPath }
    return
  }
  if ($got -ne $expected) {
    Emit-Err 'checksum_mismatch' ("checksum mismatch (algo=" + $algo + " expected=" + $expected + " got=" + $got + ")") @{ algo = $algo; expected = $expected; got = $got; path = $installerPath }
    if ($downloaded) { Remove-LpDownload $installerPath }
    return
  }
}

# 3) MSI ProductCode extraction
$productId = [string]$cfg.product_id
if ($installerType -eq 'msi') {
  $extracted = ''
  $msiInst = $null
  $db = $null
  $view = $null
  try {
    $msiInst = New-Object -ComObject WindowsInstaller.Installer
    $db = $msiInst.OpenDatabase($installerPath, 0)
    $view = $db.OpenView("SELECT Value FROM Property WHERE Property='ProductCode'")
    $view.Execute()
    $rec = $view.Fetch()
    if ($rec) {
      $extracted = [string]$rec.StringData(1)
    }
  } catch {
    Emit-Err 'msi_inspect_failed' ("failed to read MSI ProductCode: " + $_.Exception.Message) @{ path = $installerPath }
    if ($downloaded) { Remove-LpDownload $installerPath }
    return
  } finally {
    foreach ($comObject in @($view, $db, $msiInst)) {
      if ($null -ne $comObject -and [System.Runtime.InteropServices.Marshal]::IsComObject($comObject)) {
        [System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($comObject) | Out-Null
      }
    }
  }
  if ([string]::IsNullOrEmpty($extracted)) {
    Emit-Err 'msi_no_product_code' "MSI does not expose a ProductCode property" @{ path = $installerPath }
    if ($downloaded) { Remove-LpDownload $installerPath }
    return
  }
  if ($productId -and ($productId -ne $extracted)) {
    Emit-Err 'product_id_mismatch' ("configured product_id (" + $productId + ") does not match MSI ProductCode (" + $extracted + ")") @{ configured = $productId; actual = $extracted }
    if ($downloaded) { Remove-LpDownload $installerPath }
    return
  }
  $productId = $extracted
}

# 4) Log path resolution
$logDir = Join-Path $env:TEMP 'windows_legacy_package'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$logPath = [string]$cfg.log_path
# Whitespace-only counts as omitted (#623 review): a " " log_path is not
# a usable user path, so it takes the generated branch below instead of
# creating stray " .out"/" .err" files. Non-whitespace-only values
# (spaces inside a legitimate name included) stay user-supplied.
$lpUserLogPath = -not [string]::IsNullOrWhiteSpace($logPath)
if (-not $lpUserLogPath) {
  $stamp = (Get-Date).ToString('yyyyMMddHHmmss')
  $safeName = (([string]$cfg.name) -replace '[^A-Za-z0-9._-]', '_')
  $logPath = Join-Path $logDir ($safeName + '_install_' + $stamp + '.log')
}
# Absolutize once, after the user/generated branches converge and before
# the step-4b guard: Test-Path probes resolve a relative path against
# this PowerShell session's location, while the msiexec child (whose
# WorkingDirectory is the installer directory or working_directory) and
# the EXE stdout/stderr redirects resolve a relative path against the
# child's working directory. Without this, "install.log" could pass the
# guard for the session-location file while msiexec overwrites (and the
# success cleanup then deletes) a different file in the installer
# directory. After absolutization the guard, the MSI /l*v argument, the
# EXE .out/.err redirects (.out/.err are derived from $logPath below),
# the merge and the cleanup all name the same absolute file regardless
# of any process working directory. GetUnresolvedProviderPathFromPSPath
# keeps provider-qualified spellings (UNC shares, extended-length
# \\?\ paths) on the FileSystem provider path; generated paths are
# already absolute, so this is a no-op for them. The call is wrapped:
# a log_path naming a nonexistent PSDrive (e.g. "Foo:\install.log")
# throws DriveNotFoundException, and a bare call under
# $ErrorActionPreference='Stop' would escape this script without an
# Emit-Err envelope (degraded unknown/no_envelope diagnostics) and skip
# the downloaded-installer cleanup below. The catch mirrors the step-4b
# guard failure: invalid_parameter naming the pre-absolutize value,
# downloaded-installer removal, return. $logPath is only assigned on
# success, so the absolutization still happens exactly once.
$lpPreAbsLogPath = $logPath
try {
  $logPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($logPath)
} catch {
  Emit-Err 'invalid_parameter' ("log_path cannot be resolved to an absolute provider path: " + $lpPreAbsLogPath + ": " + $_.Exception.Message) @{ log_path = $lpPreAbsLogPath }
  if ($downloaded) { Remove-LpDownload $installerPath }
  return
}

# 4b) Log ownership guard (#623): a user-supplied log_path is provider-
# created scratch space only when nothing is there yet. If the path (or,
# for EXE, its .out/.err redirect siblings) already exists on the host --
# a pre-existing user file, a directory, or a log retained by a previous
# failed run -- fail closed with invalid_parameter BEFORE the installer
# runs, leaving the existing path byte-identical: msiexec /l*v, the EXE
# stdout/stderr redirects and the merge Set-Content would otherwise
# overwrite it, and the success cleanup would then delete it. A retry
# after a failed run therefore fails here until the operator removes or
# renames the retained log (or picks a different log_path); the error
# message says so. Auto-generated paths keep the historical behaviour:
# they live in the provider-owned $env:TEMP\windows_legacy_package
# directory under a provider-chosen name, so a stale collision there is
# the provider overwriting its own scratch file, and a retry (new
# stamp) never collides with a log retained by a failed run.
# The guard is evaluated here, at Create time, on the resolved
# (absolutized) path; a file created at log_path between this check
# and the installer run by a same-trust actor is not covered (TOCTOU).
# $lpLogOwned records this run's ownership verdict and gates every
# later deletion of the log / EXE siblings (defence in depth): it only
# becomes true for a user-supplied path once the candidates are known
# absent, and is always true for a provider-generated path.
$lpLogOwned = -not $lpUserLogPath
if ($lpUserLogPath) {
  $lpLogCandidates = @($logPath)
  if ($installerType -eq 'exe') {
    $lpLogCandidates += @(($logPath + '.out'), ($logPath + '.err'))
  }
  foreach ($lpLogCandidate in $lpLogCandidates) {
    if (Test-Path -LiteralPath $lpLogCandidate) {
      $lpLogKind = if (Test-Path -LiteralPath $lpLogCandidate -PathType Container) { 'directory' } else { 'file' }
      Emit-Err 'invalid_parameter' ("log_path already exists on the host as a " + $lpLogKind + " and will not be overwritten or deleted: " + $lpLogCandidate + "; remove or rename the existing path (for example a log retained by a previous failed run) or choose a different log_path, then re-apply") @{ log_path = $lpLogCandidate }
      if ($downloaded) { Remove-LpDownload $installerPath }
      return
    }
  }
  $lpLogOwned = $true
}

# 5) Build argument list (install_args_wo travels in the stdin payload
# alongside install_args so secrets never appear in the script body or logs)
# User-supplied elements are quoted via ConvertTo-LpArg so values with
# spaces survive Start-Process -ArgumentList intact (see its comment).
$extraInstall = @()
if ($cfg.install_args) { $extraInstall = @([string[]]$cfg.install_args | ForEach-Object { ConvertTo-LpArg $_ }) }
if ($cfg.install_args_wo) { $extraInstall += @([string[]]$cfg.install_args_wo | ForEach-Object { ConvertTo-LpArg $_ }) }

$argList = @()
if ($installerType -eq 'msi') {
  $argList += '/i'
  $argList += ('"' + $installerPath + '"')
  $argList += '/qn'
  $argList += '/norestart'
  $argList += '/l*v'
  $argList += ('"' + $logPath + '"')
  if ($extraInstall.Count -gt 0) { $argList += $extraInstall }
  $exe = 'msiexec.exe'
  $redirOut = $null
  $redirErr = $null
} else {
  if ($extraInstall.Count -gt 0) { $argList += $extraInstall }
  $exe = $installerPath
  $redirOut = $logPath + '.out'
  $redirErr = $logPath + '.err'
}

# Working directory
$cwd = [string]$cfg.working_directory
if ([string]::IsNullOrEmpty($cwd)) { $cwd = Split-Path -Parent $installerPath }

# valid exit codes
$valid = @(0, 3010)
if ($cfg.valid_exit_codes -and (@($cfg.valid_exit_codes)).Count -gt 0) {
  $valid = @($cfg.valid_exit_codes | ForEach-Object { [int]$_ })
}

# Timeout
$timeout = 1800
if ($cfg.timeout_seconds -and [int]$cfg.timeout_seconds -gt 0) { $timeout = [int]$cfg.timeout_seconds }

# 5b) EXE effective search + adoption snapshot (#556): the install
# read-back in step 7 searches by display_name_pattern when one is set;
# uninstall_command-only EXE installs (no pattern — a supported shape, see
# the step-0 validation above and the provider's conditional rule) fall
# back to an EXACT cfg.name DisplayName search, mirroring the pre-#556
# idOut=cfg.name behaviour for that shape. Both the snapshot here and the
# step-7 read-back use this same effective search ($lpSearchId /
# $lpSearchPattern / $lpSearchMode) so the adoption comparison below stays
# consistent. The snapshot records PSChildName|DisplayName|DisplayVersion|
# Publisher tuples BEFORE the installer runs; the post-install check in
# step 7 fails loudly when the matched set is exactly this pre-set, i.e.
# the installer merely adopted a pre-existing entry instead of installing
# anything new. Tradeoff (deliberate): a same-version in-place reinstall
# over an existing entry also fails loudly rather than silently adopting
# it — remove the pre-existing match or narrow the search first, then
# re-apply. The tuple does not distinguish the 64-bit vs WOW6432Node hive
# for identical keys, so a cross-hive duplicate compares equal and fails
# loudly (the safe direction). MSI is exempt: its ProductCode-keyed
# read-back cannot adopt an unrelated entry. Snapshot runs before the
# environment overrides below so its failure return cannot leak overridden
# variables into the persistent session.
$lpSearchId = ''
$lpSearchPattern = ''
$lpSearchMode = [string]$cfg.display_name_match
if ($installerType -eq 'exe') {
  if (-not [string]::IsNullOrEmpty([string]$cfg.display_name_pattern)) {
    $lpSearchPattern = [string]$cfg.display_name_pattern
  } else {
    $lpSearchId = [string]$cfg.name
  }
}
$preInstallTuples = @()
if ($installerType -eq 'exe') {
  try {
    $preEntries = @(Get-LpUninstallEntry -Id $lpSearchId -Type 'exe' -Pattern $lpSearchPattern -MatchMode $lpSearchMode)
    $preInstallTuples = @($preEntries | ForEach-Object { ([string]$_.PSChildName) + '|' + ([string]$_.DisplayName) + '|' + ([string]$_.DisplayVersion) + '|' + ([string]$_.Publisher) } | Sort-Object)
  } catch {
    Emit-Err 'invalid_parameter' ("invalid EXE install search (pattern='" + $lpSearchPattern + "', exact_name='" + $lpSearchId + "', display_name_match='" + $lpSearchMode + "'): " + $_.Exception.Message) @{ pattern = $lpSearchPattern; display_name_match = $lpSearchMode }
    if ($downloaded) { Remove-LpDownload $installerPath }
    return
  }
}

# Environment overrides (process scope; restored after exec).
# environment_wo is merged OVER environment (write-only wins per key, #634):
# both travel in the stdin payload so secrets never appear in the script body.
$envSnapshot = @{}
$lpEnvVars = @{}
if ($cfg.environment) {
  foreach ($prop in $cfg.environment.PSObject.Properties) {
    $lpEnvVars[$prop.Name] = [string]$prop.Value
  }
}
if ($cfg.environment_wo) {
  foreach ($prop in $cfg.environment_wo.PSObject.Properties) {
    $lpEnvVars[$prop.Name] = [string]$prop.Value
  }
}
try {
  foreach ($lpEnvName in $lpEnvVars.Keys) {
    $envSnapshot[$lpEnvName] = [Environment]::GetEnvironmentVariable($lpEnvName, 'Process')
    [Environment]::SetEnvironmentVariable($lpEnvName, $lpEnvVars[$lpEnvName], 'Process')
  }
} catch {
  # A bad variable name (empty or containing '=') throws mid-loop; restore
  # every variable already set from the snapshot before emitting the error
  # so nothing leaks into this persistent PS session (#81, #634 review).
  foreach ($k in $envSnapshot.Keys) { [Environment]::SetEnvironmentVariable($k, $envSnapshot[$k], 'Process') }
  Emit-Err 'invalid_parameter' ("failed to set installer environment variable: " + $_.Exception.Message) @{ log_path = $logPath }
  return
}

# 6) Execute
try {
  $r = Invoke-LpProcess -FilePath $exe -ArgumentList $argList -WorkingDirectory $cwd -TimeoutSeconds $timeout -RedirectOut $redirOut -RedirectErr $redirErr
} catch {
  foreach ($k in $envSnapshot.Keys) { [Environment]::SetEnvironmentVariable($k, $envSnapshot[$k], 'Process') }
  Emit-Err 'exec_failed' ("installer exec failed: " + $_.Exception.Message) @{ exe = $exe; log_path = $logPath }
  return
}

foreach ($k in $envSnapshot.Keys) { [Environment]::SetEnvironmentVariable($k, $envSnapshot[$k], 'Process') }

# Merge EXE redirected streams into the single log file
if ($installerType -eq 'exe') {
  try {
    $sb = New-Object System.Text.StringBuilder
    if (Test-Path -LiteralPath ($logPath + '.out')) {
      [void]$sb.AppendLine('--- stdout ---')
      [void]$sb.AppendLine((Get-Content -LiteralPath ($logPath + '.out') -Raw -ErrorAction SilentlyContinue))
    }
    if (Test-Path -LiteralPath ($logPath + '.err')) {
      [void]$sb.AppendLine('--- stderr ---')
      [void]$sb.AppendLine((Get-Content -LiteralPath ($logPath + '.err') -Raw -ErrorAction SilentlyContinue))
    }
    # The merge write and the .out/.err redirects are provider-created
    # this run (the step 4b ownership guard rejected pre-existing
    # siblings for a user-supplied log_path); only write the merged log
    # and delete them when this run owns them (#623).
    if ($lpLogOwned) {
      Set-Content -LiteralPath $logPath -Value $sb.ToString() -Encoding UTF8 -ErrorAction SilentlyContinue
      Remove-Item -LiteralPath ($logPath + '.out') -Force -ErrorAction SilentlyContinue
      Remove-Item -LiteralPath ($logPath + '.err') -Force -ErrorAction SilentlyContinue
    }
  } catch {}
}

if ($r.TimedOut) {
  Emit-Err 'timeout' ("installer timed out after " + $timeout + " seconds") @{ pid = [string]$r.Pid; log_path = $logPath }
  return
}
$exitCode = [int]$r.ExitCode
if ($valid -notcontains $exitCode) {
  $kind = 'exit_code_invalid'
  if ($exitCode -eq 1618) { $kind = 'msi_in_progress' }
  Emit-Err $kind ("installer exited with code " + $exitCode + " (valid: " + ($valid -join ',') + ")") @{ exit_code = [string]$exitCode; log_path = $logPath }
  return
}

# 7) Read state from Uninstall hives. Every failure path below returns
# before the success cleanup in step 8, keeping the log for troubleshooting.
$searchId = ''
$searchPattern = ''
if ($installerType -eq 'msi') { $searchId = $productId } else { $searchId = $lpSearchId; $searchPattern = $lpSearchPattern }
$searchMode = $lpSearchMode
try { $entries = @(Get-LpUninstallEntry -Id $searchId -Type $installerType -Pattern $searchPattern -MatchMode $searchMode) }
catch {
  Emit-Err 'invalid_parameter' ("invalid display_name_pattern '" + $searchPattern + "' for display_name_match '" + $searchMode + "': " + $_.Exception.Message) @{ pattern = $searchPattern; display_name_match = $searchMode }
  return
}

if ($entries.Count -eq 0) {
  # Installer reported success but the entry is not detectable (#556):
  # fail loudly and keep the log (the error context points at log_path)
  # instead of recording a phantom installed=false state and deleting the
  # only troubleshooting evidence.
  Emit-Err 'install_not_detected' ("installer reported success but no Uninstall registry entry for the expected product was detected after install (installer_type=" + $installerType + "); see the installer log for details") @{ log_path = $logPath }
  if ($downloaded -and (Test-Path -LiteralPath $installerPath)) {
    Remove-Item -LiteralPath $installerPath -Force -ErrorAction SilentlyContinue
  }
  return
}
if ($installerType -eq 'exe' -and $preInstallTuples.Count -gt 0) {
  # #556 adoption guard (EXE installs — pattern search or exact-name
  # fallback; see the 5b snapshot): the matched set is exactly the
  # pre-install set — no new or changed tuple — so the installer adopted
  # a pre-existing entry (or changed nothing). Fail loudly and keep the
  # log instead of green-lighting. Comparison is a deterministic join of
  # the sorted tuples (multiset by construction, identical on PS 5.1 and
  # pwsh) rather than Compare-Object set semantics, which would collapse
  # duplicate tuples.
  $postTuples = @($entries | ForEach-Object { ([string]$_.PSChildName) + '|' + ([string]$_.DisplayName) + '|' + ([string]$_.DisplayVersion) + '|' + ([string]$_.Publisher) } | Sort-Object)
  if ((($preInstallTuples -join [Environment]::NewLine) -ceq ($postTuples -join [Environment]::NewLine))) {
    $adoptNames = ($entries | ForEach-Object { [string]$_.DisplayName }) -join '; '
    Emit-Err 'install_not_detected' ("installer reported success but the Uninstall registry entries matching the install search are unchanged from before the install — a pre-existing installation was adopted rather than a new install detected: " + $adoptNames + "; remove the pre-existing match or narrow the search (display_name_pattern), then re-apply; see the installer log for details") @{ log_path = $logPath; matches = $adoptNames }
    if ($downloaded -and (Test-Path -LiteralPath $installerPath)) {
      Remove-Item -LiteralPath $installerPath -Force -ErrorAction SilentlyContinue
    }
    return
  }
}
if ($installerType -eq 'exe' -and $entries.Count -gt 1) {
  $names = ($entries | ForEach-Object { [string]$_.DisplayName }) -join '; '
  Emit-Err 'multiple_matches' ("display_name_pattern matches multiple installed entries: " + $names) @{ matches = $names }
  return
}

# 8) Cleanup on success. Unless keep_log is set, the installer log is
# deleted too: a verbose MSI log records public property values, so it
# would otherwise persist any secrets passed via install arguments in
# clear text on the host. Deletion is gated on $lpLogOwned (step 4b,
# #623): only a log created by this run is removed -- a path that
# pre-existed for a user-supplied log_path fails closed before exec and
# never reaches here, and the gate keeps it that way.
if ($downloaded -and (Test-Path -LiteralPath $installerPath)) {
  Remove-Item -LiteralPath $installerPath -Force -ErrorAction SilentlyContinue
}
if (-not $cfg.keep_log) {
  if ($lpLogOwned) {
    Remove-Item -LiteralPath $logPath -Force -ErrorAction SilentlyContinue
  }
}

$e = $entries[0]
$dn = [string]$e.DisplayName
$idOut = if ($installerType -eq 'msi') { $productId } else { $dn }
Emit-OK ([ordered]@{
  id                = $idOut
  product_id        = $productId
  log_path          = $logPath
  installed_version = [string]$e.DisplayVersion
  installed         = $true
  install_date      = (To-LpIsoDate ([string]$e.InstallDate))
})
`

// lpReadBody scans the Uninstall hives for the supplied id. The id format
// determines the lookup mode: a GUID-in-braces is treated as an MSI
// ProductCode (matched against the registry sub-key name); anything else is
// matched verbatim (case-sensitive) against DisplayName for EXE.
const lpReadBody = `
$cfg = Read-LpInput
$id = [string]$cfg.id
if ([string]::IsNullOrEmpty($id)) {
  Emit-Err 'invalid_parameter' "id is required" @{}
  return
}
$isMsi = $id -match '^\{[0-9A-Fa-f-]{36}\}$'
$type = if ($isMsi) { 'msi' } else { 'exe' }
$entries = @(Get-LpUninstallEntry -Id $id -Type $type -Pattern '')
if ($entries.Count -eq 0) {
  Emit-OK $null
  return
}
if ($isMsi) {
  # Windows Installer can leave an empty Uninstall registry key after
  # msiexec /x. A matching key name alone is not proof the product is still
  # installed; consult the Installer API so external uninstall is detected.
  $msiInst = $null
  try {
    $msiInst = New-Object -ComObject WindowsInstaller.Installer
    $productState = [int]$msiInst.ProductState($id)
  } catch {
    Emit-Err 'msi_inspect_failed' ("failed to query MSI ProductState: " + $_.Exception.Message) @{ product_id = $id }
    return
  } finally {
    if ($null -ne $msiInst -and [System.Runtime.InteropServices.Marshal]::IsComObject($msiInst)) {
      [System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($msiInst) | Out-Null
    }
  }
  if ($productState -notin @(3, 4, 5)) {
    Emit-OK $null
    return
  }
}
$e = $entries[0]
$pidOut = if ($isMsi) { $id } else { '' }
$dn = [string]$e.DisplayName
Emit-OK ([ordered]@{
  id                = if ($isMsi) { $id } else { $dn }
  product_id        = $pidOut
  log_path          = ''
  installed_version = [string]$e.DisplayVersion
  installed         = $true
  install_date      = (To-LpIsoDate ([string]$e.InstallDate))
})
`

// lpDeleteBody uninstalls the package keyed by id.
//
// MSI path: msiexec /x <ProductCode> /qn /norestart [+ uninstall_args].
// EXE path: prefer the user-supplied uninstall_command; otherwise parse
//
//	QuietUninstallString / UninstallString from the matched key,
//	splitting executable and inline arguments on the first quoted
//	token boundary, then append uninstall_args.
const lpDeleteBody = `
$cfg = Read-LpInput
$id = [string]$cfg.id
if ([string]::IsNullOrEmpty($id)) {
  Emit-Err 'invalid_parameter' "id is required" @{}
  return
}
$isMsi = $id -match '^\{[0-9A-Fa-f-]{36}\}$'

$timeout = 1800
if ($cfg.timeout_seconds -and [int]$cfg.timeout_seconds -gt 0) { $timeout = [int]$cfg.timeout_seconds }
$valid = @(0, 3010)
if ($cfg.valid_exit_codes -and (@($cfg.valid_exit_codes)).Count -gt 0) {
  $valid = @($cfg.valid_exit_codes | ForEach-Object { [int]$_ })
}
$extraUninstall = @()
# User-supplied elements are quoted via ConvertTo-LpArg so values with
# spaces survive Start-Process -ArgumentList intact (see its comment).
if ($cfg.uninstall_args) { $extraUninstall = @([string[]]$cfg.uninstall_args | ForEach-Object { ConvertTo-LpArg $_ }) }

if ($isMsi) {
  $entries = @(Get-LpUninstallEntry -Id $id -Type 'msi' -Pattern '')
  if ($entries.Count -eq 0) { Emit-OK $null; return }
  $logDir = Join-Path $env:TEMP 'windows_legacy_package'
  New-Item -ItemType Directory -Force -Path $logDir | Out-Null
  $stamp = (Get-Date).ToString('yyyyMMddHHmmss')
  $logPath = Join-Path $logDir ("uninstall_" + $stamp + ".log")
  $argList = @('/x', $id, '/qn', '/norestart', '/l*v', ('"' + $logPath + '"'))
  if ($extraUninstall.Count -gt 0) { $argList += $extraUninstall }
  try {
    $r = Invoke-LpProcess -FilePath 'msiexec.exe' -ArgumentList $argList -WorkingDirectory $env:TEMP -TimeoutSeconds $timeout
  } catch {
    Emit-Err 'exec_failed' ("msiexec exec failed: " + $_.Exception.Message) @{}
    return
  }
  if ($r.TimedOut) {
    Emit-Err 'timeout' ("uninstall timed out after " + $timeout + " seconds") @{ pid = [string]$r.Pid; log_path = $logPath }
    return
  }
  $exitCode = [int]$r.ExitCode
  # Exit 1605 (ERROR_UNKNOWN_PRODUCT) is exempt from valid_exit_codes: it
  # takes the confirm path below instead of being rejected here. After a
  # still_installed/msi_inspect_failed attempt the product may already be
  # gone while an empty Uninstall key remains (so the entry pre-check
  # above still finds a match), and a retry's msiexec /x then exits 1605.
  # Rejecting that as exit_code_invalid would deadlock every retry; the
  # Confirm-LpMsiGone poll below decides instead (gone = success path,
  # still present = still_installed). All other codes keep their meaning.
  if (($valid -notcontains $exitCode) -and ($exitCode -ne 1605)) {
    $kind = 'exit_code_invalid'
    if ($exitCode -eq 1618) { $kind = 'msi_in_progress' }
    Emit-Err $kind ("msiexec exited with code " + $exitCode + " (valid: " + ($valid -join ',') + ")") @{ exit_code = [string]$exitCode; log_path = $logPath }
    return
  }
  # #652 post-condition: an acceptable msiexec exit code is not proof the
  # product is gone (a failed or partial remove can still exit 0 and
  # leave the product registered). Confirm the product is really gone --
  # Uninstall entry absent, or ProductState no longer installed when an
  # entry key remains -- before reporting success. This confirm also
  # decides exit 1605 (see the valid-code check above): gone takes the
  # success path below, still present fails as still_installed with the
  # 1605 exit code in context. Exit code 3010 is the documented
  # exception: it means "success, reboot required to finish", so the
  # product may legitimately still be reported installed until the
  # reboot and the confirm poll is skipped. A COM probe failure fails
  # closed as msi_inspect_failed; every failure path below returns
  # before the log deletion, so the uninstall log is retained.
  if ($exitCode -ne 3010) {
    try {
      $gone = Confirm-LpMsiGone -Id $id
    } catch {
      Emit-Err 'msi_inspect_failed' ("failed to query MSI ProductState after uninstall: " + $_.Exception.Message) @{ exit_code = [string]$exitCode; log_path = $logPath; product_id = $id }
      return
    }
    if (-not $gone) {
      Emit-Err 'still_installed' ("msiexec exited with code " + $exitCode + " but the package is still installed after 60s; the entry was left in state so a retry or manual uninstall can converge it") @{ exit_code = [string]$exitCode; log_path = $logPath }
      return
    }
  }
  # Uninstall succeeded and is confirmed gone (including a 1605 confirmed
  # gone by the poll above, or exit 3010 reported a pending reboot, which
  # skips the confirm above): unless keep_log is set, delete the verbose
  # MSI log (it records public property values,
  # i.e. any secrets passed as install or uninstall arguments). Failure
  # paths return above and keep the log.
  if (-not $cfg.keep_log) {
    Remove-Item -LiteralPath $logPath -Force -ErrorAction SilentlyContinue
  }
  Emit-OK $null
  return
}

# EXE branch
$entries = @(Get-LpUninstallEntry -Id $id -Type 'exe' -Pattern '')
if ($entries.Count -eq 0) { Emit-OK $null; return }
$e = $entries[0]
$cmd = [string]$cfg.uninstall_command
if ([string]::IsNullOrEmpty($cmd)) {
  $cmd = [string]$e.QuietUninstallString
  if ([string]::IsNullOrEmpty($cmd)) { $cmd = [string]$e.UninstallString }
}
if ([string]::IsNullOrEmpty($cmd)) {
  Emit-Err 'no_uninstall_string' "matched entry has no UninstallString and no uninstall_command was provided" @{ display_name = [string]$e.DisplayName }
  return
}

$exePart = ''
$argPart = ''
$cmd = $cmd.Trim()
if ($cmd.StartsWith('"')) {
  $endIdx = $cmd.IndexOf('"', 1)
  if ($endIdx -gt 0) {
    $exePart = $cmd.Substring(1, $endIdx - 1)
    if ($endIdx + 1 -lt $cmd.Length) { $argPart = $cmd.Substring($endIdx + 1).Trim() }
  } else {
    Emit-Err 'invalid_parameter' ("unterminated quoted UninstallString: " + $cmd) @{}
    return
  }
} else {
  $sp = $cmd.IndexOf(' ')
  if ($sp -lt 0) {
    $exePart = $cmd
  } else {
    $exePart = $cmd.Substring(0, $sp)
    $argPart = $cmd.Substring($sp + 1).Trim()
  }
}

$argList = @()
if (-not [string]::IsNullOrEmpty($argPart)) { $argList += $argPart }
if ($extraUninstall.Count -gt 0) { $argList += $extraUninstall }

try {
  $r = Invoke-LpProcess -FilePath $exePart -ArgumentList $argList -TimeoutSeconds $timeout
} catch {
  Emit-Err 'exec_failed' ("uninstaller exec failed: " + $_.Exception.Message) @{ exe = $exePart }
  return
}
if ($r.TimedOut) {
  Emit-Err 'timeout' ("uninstall timed out after " + $timeout + " seconds") @{ pid = [string]$r.Pid }
  return
}
$exitCode = [int]$r.ExitCode
if ($valid -notcontains $exitCode) {
  Emit-Err 'exit_code_invalid' ("uninstaller exited with code " + $exitCode + " (valid: " + ($valid -join ',') + ")") @{ exit_code = [string]$exitCode }
  return
}
# The exit code only proves the parent process ended: self-relocating
# uninstallers (NSIS) do their work in a TEMP child after the parent exits.
# Confirm the entry is really gone instead of reporting a success that
# leaves residue behind (salvo-6: VLC entry survived a code-0 destroy).
if (-not (Confirm-LpGone -Id $id -Type 'exe')) {
  Emit-Err 'still_installed' ("uninstaller exited with code " + $exitCode + " but the package is still detected in the Uninstall registry hives after 60s; the entry was left in state so a retry or manual uninstall can converge it") @{ exit_code = [string]$exitCode }
  return
}
Emit-OK $null
`
