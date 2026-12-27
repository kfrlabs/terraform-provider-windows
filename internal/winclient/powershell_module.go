// Package winclient — PowershellModuleClientImpl
//
// Implements PowershellModuleClient by executing PowerShell cmdlets
// (Install-PSResource / Get-InstalledPSResource / Uninstall-PSResource via
// Microsoft.PowerShell.PSResourceGet) over SSH. Every script is emitted
// through the standard JSON envelope (Emit-OK / Emit-Err) so output is
// machine-parseable regardless of Windows locale.
//
// Scope is always AllUsers (explicit -Scope AllUsers): both engines default
// to CurrentUser, which would silently lie about scope. Installs always pass
// -TrustRepository -AcceptLicense -Confirm:$false so a registered-but-
// Untrusted repository never blocks the persistent session on a prompt.
//
// Requires pwsh >= 7.4 with Microsoft.PowerShell.PSResourceGet on the host;
// a PowerShell 5.1-only host fails with module_missing. The provider never
// bootstraps pwsh/PSResourceGet/PowerShellGet/NuGet itself.
//
// Spec alignment: windows_powershell_module spec v1 (issue #525).
package winclient

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// Compile-time assertion: PowershellModuleClientImpl satisfies
// PowershellModuleClient.
var _ PowershellModuleClient = (*PowershellModuleClientImpl)(nil)

// PowershellModuleClient defines the contract for managing Windows
// PowerShell modules (AllUsers scope) by executing PSResourceGet cmdlets
// over SSH.
//
// All methods accept a context.Context for cancellation and timeout
// propagation. All errors are returned as *PowershellModuleError (wrapped in
// error). Use errors.Is(err, ErrPowershellModule*) or
// IsPowershellModuleError for programmatic branching.
//
// Notable invariants:
//   - Read returns (nil, nil) when no matching AllUsers module is present
//     (including inbox-only or CurrentUser-only matches), so the resource
//     Read handler removes the resource from state (drift).
//   - Delete is idempotent: an already-absent module is success.
//   - A pinned install/update that does not converge to the pin fails with
//     version_not_converged and no state is written.
type PowershellModuleClient interface {
	// Create installs the module via Install-PSResource -Scope AllUsers
	// (adopting an already-present pinned/any version when present).
	Create(ctx context.Context, input PowershellModuleInput) (*PowershellModuleState, error)

	// Read retrieves the current installed state via Get-InstalledPSResource
	// -Scope AllUsers. Returns (nil, nil) when not present in AllUsers scope.
	// version is the exact pin to govern presence, or "" when unpinned.
	Read(ctx context.Context, name, version string) (*PowershellModuleState, error)

	// Update converges the module to the (possibly changed) pinned version
	// in place via Install-PSResource -Scope AllUsers.
	Update(ctx context.Context, input PowershellModuleInput) (*PowershellModuleState, error)

	// Delete removes the module via Uninstall-PSResource -Scope AllUsers.
	// Pinned inputs remove only the pinned version; unpinned inputs remove
	// all AllUsers versions. Already absent is success.
	Delete(ctx context.Context, input PowershellModuleInput) error
}

// PowershellModuleClientImpl is the PowerShell/SSH-backed
// PowershellModuleClient.
type PowershellModuleClientImpl struct {
	c *Client
}

// NewPowershellModuleClient constructs a PowershellModuleClientImpl wrapping
// the given SSH Client.
func NewPowershellModuleClient(c *Client) *PowershellModuleClientImpl {
	return &PowershellModuleClientImpl{c: c}
}

// NewWindowsPowershellModuleClient is an alias for NewPowershellModuleClient,
// kept for callers that use the NewWindows<R>Client naming.
func NewWindowsPowershellModuleClient(c *Client) *PowershellModuleClientImpl {
	return NewPowershellModuleClient(c)
}

// runPowershellModulePowerShell is the package-level hook for test
// substitution. Tests can override it; production code must not.
var runPowershellModulePowerShell = func(ctx context.Context, c *Client, script string) (string, string, error) {
	return c.RunPowerShell(ctx, script)
}

// powershellModulePSResponse is the parsed JSON envelope for PowerShell
// module operations. It aliases the shared Envelope type so the resource
// parses the same shape through runEnvelope (#198).
type powershellModulePSResponse = Envelope

// Validation mirrors the provider schema validators (defense in depth):
// invalid names / versions / repositories never reach the engine. In
// particular NuGet version-range syntax ([1.0,2.0), wildcards) is rejected
// as invalid_parameter instead of being forwarded to PSResourceGet.
var (
	powershellModuleNameRegex       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	powershellModuleVersionRegex    = regexp.MustCompile(`^[0-9][A-Za-z0-9._+\-]*$`)
	powershellModuleRepositoryRegex = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// powershellModuleDefaultRepository is the effective repository when the
// caller leaves Repository empty (matches the schema default).
const powershellModuleDefaultRepository = "PSGallery"

// normalizePowershellModuleInput trims copy-paste padding and applies the
// PSGallery default for an empty repository.
func normalizePowershellModuleInput(input PowershellModuleInput) PowershellModuleInput {
	input.Name = strings.TrimSpace(input.Name)
	input.Version = strings.TrimSpace(input.Version)
	input.Repository = strings.TrimSpace(input.Repository)
	if input.Repository == "" {
		input.Repository = powershellModuleDefaultRepository
	}
	return input
}

// validatePowershellModuleNameVersion validates the name and (when set) the
// exact version pin. checkRepository additionally validates the repository.
func validatePowershellModuleNameVersion(name, version, repository string, checkRepository bool) error {
	ctx := map[string]string{"name": name}
	if version != "" {
		ctx["version"] = version
	}
	if name == "" {
		return NewPowershellModuleError(PowershellModuleErrorInvalidParameter, "PowerShell module name is empty", nil, ctx)
	}
	if len(name) > 256 || !powershellModuleNameRegex.MatchString(name) {
		return NewPowershellModuleError(PowershellModuleErrorInvalidParameter,
			fmt.Sprintf("PowerShell module name %q is invalid: must start with an alphanumeric character and contain only alphanumeric characters, dots (.), underscores (_), and hyphens (-), length 1-256", name), nil, ctx)
	}
	if version != "" && (len(version) > 128 || !powershellModuleVersionRegex.MatchString(version)) {
		return NewPowershellModuleError(PowershellModuleErrorInvalidParameter,
			fmt.Sprintf("PowerShell module version %q is invalid: must be an exact version (e.g. 1.2.3 or 1.0.0-beta1) starting with a digit and containing only alphanumeric characters, dots (.), underscores (_), plus signs (+) and hyphens (-), length 1-128; version ranges and wildcards are not supported", version), nil, ctx)
	}
	if checkRepository {
		ctx["repository"] = repository
		if repository == "" || len(repository) > 128 || !powershellModuleRepositoryRegex.MatchString(repository) {
			return NewPowershellModuleError(PowershellModuleErrorInvalidParameter,
				fmt.Sprintf("PowerShell module repository %q is invalid: must start with an alphanumeric character and contain only alphanumeric characters, dots (.), underscores (_), and hyphens (-), length 1-128", repository), nil, ctx)
		}
	}
	return nil
}

// validatePowershellModuleInput validates a normalized input for
// Create/Update/Delete.
func validatePowershellModuleInput(input PowershellModuleInput) error {
	return validatePowershellModuleNameVersion(input.Name, input.Version, input.Repository, true)
}

// PowershellModuleVersionsEqual reports whether a pinned module version and
// an installed version denote the same release. Comparison is numeric per
// dot-separated component (missing components count as 0, so "1.0" matches
// "1.0.0") and any prerelease remainder must match case-insensitively,
// mirroring the host-side Test-PSMVersionEqual (-ine) so a pin such as
// "6.0.0-beta1" converges against an installed "6.0.0-BETA1".
func PowershellModuleVersionsEqual(pin, installed string) bool {
	if strings.EqualFold(pin, installed) {
		return true
	}
	pNums, pRest := splitVersionHead(pin)
	iNums, iRest := splitVersionHead(installed)
	if !strings.EqualFold(pRest, iRest) {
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

// ---------------------------------------------------------------------------
// PowerShell header — shared across all PowerShell module scripts
// ---------------------------------------------------------------------------

// psPowershellModuleHeader is prepended to every PowerShell module script.
// It composes the shared envelope prelude (Emit-OK / Emit-Err) and the
// shared pattern classifier, then defines Classify-PowerShellModule, the
// engine guard, inbox detection, managed-installed enumeration, description
// fallback, repository preflight and the install helper. Scripts must never
// exit the shared persistent session (#81): guards return $false after
// Emit-Err and callers stop.
const psPowershellModuleHeader = psEnvelopePrelude + psClassifyPrelude + psWinclientFreeDiskGuard + psPowershellModuleRemainder

// psPowershellModuleRemainder holds the per-resource classifier and helpers;
// envelope emitters come from the prelude.
const psPowershellModuleRemainder = `# PSResourceGet reports an unknown package / pinned version as
# "Package(s) '<name>' could not be installed from repository '<repo>'."
# (ResourceNotFoundException). Mapping that verbatim phrasing to not_found
# lets Emit-PSMInstallErr remap a pinned install to version_not_available
# while an unpinned install stays install_failed (F06). The quoted names
# are matched with \S+ so no literal single quote appears inside this
# single-quoted pattern, and requiring the repository clause keeps generic
# download/network failures out of not_found.
function Classify-PowerShellModule([string]$Msg) {
  return (Classify-ByPatterns $Msg @(
    @('Access is denied|AccessDenied|not authorized|UnauthorizedAccess|requires elevation|run as administrator|0x80070005', 'permission_denied'),
    @('repository.*(not found|could not be found|cannot find|does not exist|not registered|is not a registered)', 'repository_not_found'),
    @('No repository.*found|Unable to find repository', 'repository_not_found'),
    @('CommandNotFoundException|is not recognized as the name of a cmdlet|Install-PSResource.*(not found|not recognized)|Get-InstalledPSResource.*(not found|not recognized)|Uninstall-PSResource.*(not found|not recognized)|Get-PSResourceRepository.*(not found|not recognized)|PSResourceGet.*not (installed|found|available)', 'module_missing'),
    @('version.*(not found|does not exist|not available|could not be found|no match)|No match was found for.*version|Cannot find.*version|Unable to find.*version|specified version.*(not found|does not exist|not available)|prerelease.*(not found|not available)', 'version_not_available'),
    @('No match was found|No package.*found|module.*(not found|could not be found)|package.*not installed|Package\(s\)\s+\S+\s+could not be installed from repository\s+\S+', 'not_found'),
    @('invalid.*(parameter|argument)|parameter.*invalid', 'invalid_parameter'),
    @('uninstall.*(fail|failed|error|cannot|unable)|remove.*(fail|failed|error|cannot|unable)', 'remove_failed'),
    @('install.*(fail|failed|error|cannot|unable)|download.*(fail|failed|error)|network.*(fail|unreachable)', 'install_failed')
  ))
}

function Ensure-PowerShellModuleEngine {
  # Returns $false (after Emit-Err) instead of exiting the process: since #81
  # this script may run inside a long-lived, reused PowerShell session, where
  # "exit" would kill that session instead of just this call.
  $required = @('Install-PSResource', 'Get-InstalledPSResource', 'Uninstall-PSResource', 'Get-PSResourceRepository')
  foreach ($cmdlet in $required) {
    if (-not (Get-Command $cmdlet -ErrorAction SilentlyContinue)) {
      Emit-Err 'module_missing' ("The Microsoft.PowerShell.PSResourceGet cmdlets are not available on this host (missing '" + $cmdlet + "'). windows_powershell_module requires PowerShell 7.4+ (pwsh) with Microsoft.PowerShell.PSResourceGet on the target host; a PowerShell 5.1-only host is not supported. Install PowerShell 7.4+ host-side - the provider never bootstraps host tooling.") @{}
      return $false
    }
  }
  return $true
}

function Test-PSMPathUnder([string]$Location, [string]$Base) {
  if ([string]::IsNullOrWhiteSpace($Location) -or [string]::IsNullOrWhiteSpace($Base)) { return $false }
  $baseNorm = ($Base -replace '\\', '/').TrimEnd('/')
  $locNorm = ($Location -replace '\\', '/')
  if ($locNorm.Length -lt $baseNorm.Length) { return $false }
  if (-not ($locNorm.Substring(0, $baseNorm.Length) -ieq $baseNorm)) { return $false }
  if ($locNorm.Length -eq $baseNorm.Length) { return $true }
  return ($locNorm[$baseNorm.Length] -eq '/')
}

function Get-PSMInfoLocation($Info) {
  if ($Info.PSObject.Properties['InstalledLocation'] -and $Info.InstalledLocation) { return [string]$Info.InstalledLocation }
  if ($Info.PSObject.Properties['ModuleBase'] -and $Info.ModuleBase) { return [string]$Info.ModuleBase }
  if ($Info.PSObject.Properties['Path'] -and $Info.Path) { return [string]$Info.Path }
  return ''
}

function Test-PSMInboxInfo($Info, [string]$Name) {
  $loc = Get-PSMInfoLocation $Info
  if (-not [string]::IsNullOrWhiteSpace($loc)) { return (Test-PSMPathUnder $loc ([string]$PSHOME)) }
  # No location on the PSResourceGet object: fall back to Get-Module. The
  # info counts as inbox only when every ListAvailable match lives under
  # $PSHOME (a match outside $PSHOME is a manageable install).
  try {
    $mods = @(Get-Module -ListAvailable -Name $Name -ErrorAction Stop)
  } catch {
    return $false
  }
  if ($mods.Count -eq 0) { return $false }
  foreach ($m in $mods) {
    $mb = ''
    if ($m.PSObject.Properties['ModuleBase']) { $mb = [string]$m.ModuleBase }
    if (-not (Test-PSMPathUnder $mb ([string]$PSHOME))) { return $false }
  }
  return $true
}

function Test-PSMVersionEqual([string]$A, [string]$B) {
  if ($A -ieq $B) { return $true }
  $ai = $A.IndexOf('-')
  $bi = $B.IndexOf('-')
  $aPre = if ($ai -ge 0) { $A.Substring($ai + 1) } else { '' }
  $bPre = if ($bi -ge 0) { $B.Substring($bi + 1) } else { '' }
  if ($aPre -ine $bPre) { return $false }
  $aBase = if ($ai -ge 0) { $A.Substring(0, $ai) } else { $A }
  $bBase = if ($bi -ge 0) { $B.Substring(0, $bi) } else { $B }
  $aParts = $aBase -split '\.'
  $bParts = $bBase -split '\.'
  $n = [Math]::Max($aParts.Count, $bParts.Count)
  for ($i = 0; $i -lt $n; $i++) {
    $av = 0
    $bv = 0
    if ($i -lt $aParts.Count) { if (-not [int]::TryParse([string]$aParts[$i], [ref]$av)) { return $false } }
    if ($i -lt $bParts.Count) { if (-not [int]::TryParse([string]$bParts[$i], [ref]$bv)) { return $false } }
    if ($av -ne $bv) { return $false }
  }
  return $true
}

function Get-PSMFullVersion($Info) {
  # PSResourceInfo.Version is a System.Version (numeric components only);
  # the prerelease label lives separately in Prerelease (with IsPrerelease
  # flagging it). Reconstruct the full pinned form ("6.0.0-beta1") at every
  # site that emits, compares, sorts or uninstalls a version — using
  # [string]$Info.Version alone silently truncates prereleases.
  if ($null -eq $Info) { return '' }
  $ver = ''
  if ($Info.PSObject.Properties['Version'] -and $null -ne $Info.Version) { $ver = [string]$Info.Version }
  $pre = ''
  if ($Info.PSObject.Properties['Prerelease'] -and $null -ne $Info.Prerelease) { $pre = [string]$Info.Prerelease }
  if (-not [string]::IsNullOrWhiteSpace($pre)) {
    if ($ver -match '-') { return $ver }
    return ($ver + '-' + $pre)
  }
  return $ver
}

function Test-PSMInfoIsPrerelease($Info) {
  if ($null -eq $Info) { return $false }
  if ((Get-PSMFullVersion $Info) -match '-') { return $true }
  if ($Info.PSObject.Properties['IsPrerelease']) { return [bool]$Info.IsPrerelease }
  return $false
}

function Get-PSMVersionSortKey([string]$V) {
  $base = ($V -split '-')[0]
  try { return [version]$base } catch { return [version]'0.0.0.0' }
}

function Get-PSMHighestInstalled($Infos) {
  # Highest numeric version wins; a release outranks a prerelease of the
  # same base version (6.0.0 > 6.0.0-beta), then the full label breaks ties.
  $sorted = @($Infos | Sort-Object @{ Expression = { Get-PSMVersionSortKey (Get-PSMFullVersion $_) }; Descending = $true }, @{ Expression = { if (Test-PSMInfoIsPrerelease $_) { 0 } else { 1 } }; Descending = $true }, @{ Expression = { Get-PSMFullVersion $_ }; Descending = $true })
  if ($sorted.Count -eq 0) { return $null }
  return $sorted[0]
}

function Get-PSMDescription($Info, [string]$Name) {
  if ($Info.PSObject.Properties['Description'] -and -not [string]::IsNullOrWhiteSpace([string]$Info.Description)) {
    return [string]$Info.Description
  }
  try {
    $mods = @(Get-Module -ListAvailable -Name $Name -ErrorAction Stop)
  } catch {
    return ''
  }
  foreach ($m in $mods) {
    if ($m.PSObject.Properties['Description'] -and -not [string]::IsNullOrWhiteSpace([string]$m.Description)) {
      if (([string]$m.Version -eq [string]$Info.Version) -or ([string]$m.Version -eq (Get-PSMFullVersion $Info))) { return [string]$m.Description }
    }
  }
  foreach ($m in $mods) {
    if ($m.PSObject.Properties['Description'] -and -not [string]::IsNullOrWhiteSpace([string]$m.Description)) {
      return [string]$m.Description
    }
  }
  return ''
}

function ConvertTo-PSMData($Info, [string]$Repo) {
  return [ordered]@{
    found             = $true
    name              = [string]$Info.Name
    repository        = $Repo
    installed_version = (Get-PSMFullVersion $Info)
    description       = (Get-PSMDescription $Info ([string]$Info.Name))
  }
}

# Returns the AllUsers-managed installed infos for $Name (optionally filtered
# to the exact $Pin by the cmdlet). Inbox ($PSHOME) matches are excluded.
# "No match was found" (including the empty-host case) returns an empty
# array; any other failure is thrown for the caller to classify.
function Get-PSMManagedInstalled([string]$Name, [string]$Pin) {
  $infos = @()
  try {
    if (-not [string]::IsNullOrWhiteSpace($Pin)) {
      $infos = @(Get-InstalledPSResource -Name $Name -Version $Pin -Scope AllUsers -ErrorAction Stop)
    } else {
      $infos = @(Get-InstalledPSResource -Name $Name -Scope AllUsers -ErrorAction Stop)
    }
  } catch {
    $msg = $_.Exception.Message
    if ($msg -match 'No match was found') { return @() }
    if ((Classify-PowerShellModule $msg) -eq 'not_found') { return @() }
    throw $msg
  }
  $managed = @()
  foreach ($info in $infos) {
    if (-not $info) { continue }
    if ([string]::IsNullOrWhiteSpace([string]$info.Name)) { continue }
    if (Test-PSMInboxInfo $info $Name) { continue }
    $managed += $info
  }
  return $managed
}

function Test-PSMRepository([string]$Repo) {
  $found = $null
  try {
    $found = Get-PSResourceRepository -Name $Repo -ErrorAction Stop
  } catch {
    Emit-Err 'repository_not_found' ("Repository '" + $Repo + "' is not registered on this host (" + $_.Exception.Message + "). Register the repository host-side before using windows_powershell_module; the provider never registers repositories in v1.") @{ repository = $Repo }
    return $false
  }
  if (@($found).Count -eq 0) {
    Emit-Err 'repository_not_found' ("Repository '" + $Repo + "' is not registered on this host. Register the repository host-side before using windows_powershell_module; the provider never registers repositories in v1.") @{ repository = $Repo }
    return $false
  }
  return $true
}

# Runs Install-PSResource with the non-interactive invariant always applied.
# Returns $false (after the free-disk guard's Emit-Err, #662) when the
# preflight fails and $true on success; throws the cmdlet message on failure
# for the caller to classify.
function Invoke-PSMInstall([string]$Name, [string]$Pin, [string]$Repo, [bool]$Pre, [bool]$Reinstall) {
  if (-not (Assert-WCFreeDiskSpace)) { return $false }
  $params = @{ Name = $Name; Scope = 'AllUsers'; Repository = $Repo; TrustRepository = $true; AcceptLicense = $true; Confirm = $false; ErrorAction = 'Stop' }
  if (-not [string]::IsNullOrWhiteSpace($Pin)) { $params['Version'] = $Pin }
  if ($Pre) { $params['Prerelease'] = $true }
  if ($Reinstall) { $params['Reinstall'] = $true }
  Install-PSResource @params | Out-Null
  return $true
}

# Post-install verification shared by Create and Update: re-reads the
# managed installed set, requires presence, enforces the pin when set, and
# emits the resulting state (or a typed error envelope).
function Emit-PSMPostInstall([string]$Name, [string]$Pin, [string]$Repo) {
  try {
    $managed = @(Get-PSMManagedInstalled $Name $Pin)
  } catch {
    Emit-Err 'install_failed' ("Install-PSResource reported success for '" + $Name + "' but the post-install state could not be verified (" + $_.Exception.Message + "). Check the host state and retry.") @{ name = $Name; repository = $Repo; phase = 'postcheck' }
    return
  }
  if ($managed.Count -eq 0) {
    Emit-Err 'install_failed' ("Install-PSResource reported success for '" + $Name + "' but no matching module is present in AllUsers scope after install.") @{ name = $Name; repository = $Repo; phase = 'postcheck' }
    return
  }
  $pick = $null
  if (-not [string]::IsNullOrWhiteSpace($Pin)) { $pick = $managed[0] } else { $pick = Get-PSMHighestInstalled $managed }
  $pickFull = Get-PSMFullVersion $pick
  if (-not [string]::IsNullOrWhiteSpace($Pin) -and -not (Test-PSMVersionEqual $Pin $pickFull)) {
    Emit-Err 'version_not_converged' ("Install-PSResource did not converge '" + $Name + "' to pinned version '" + $Pin + "' (observed '" + $pickFull + "'). No state claiming the pin will be written.") @{ name = $Name; repository = $Repo; desired_version = $Pin; installed_version = $pickFull; phase = 'postcheck' }
    return
  }
  Emit-OK (ConvertTo-PSMData $pick $Repo)
}

# Classifies an install-phase failure, mapping a bare not_found (the engine
# could not find the requested package/version in the repository) to the
# phase-appropriate kind and adding the prerelease hint where relevant.
function Emit-PSMInstallErr([string]$Msg, [string]$Name, [string]$Pin, [string]$Repo, [bool]$Pre) {
  $k = Classify-PowerShellModule $Msg
  if ($k -eq 'not_found') {
    if (-not [string]::IsNullOrWhiteSpace($Pin)) { $k = 'version_not_available' } else { $k = 'install_failed' }
  } elseif ($k -eq 'unknown') {
    $k = 'install_failed'
  }
  if (($k -eq 'version_not_available') -and ($Pin -match '-') -and (-not $Pre)) {
    $Msg = $Msg + " Hint: pinned version '" + $Pin + "' looks like a prerelease; set allow_prerelease = true to install it."
  }
  Emit-Err $k $Msg @{ name = $Name; repository = $Repo; phase = 'install' }
}
`

// ---------------------------------------------------------------------------
// PowerShell script bodies (one Invoke-PSM* entry point per operation)
// ---------------------------------------------------------------------------

// psPowershellModuleReadBody reads the AllUsers-managed installed module.
// Absent and inbox-only reads emit found=$false (drift); the caller (Go)
// maps that to (nil, nil).
const psPowershellModuleReadBody = `
function Invoke-PSMRead([string]$Name, [string]$Pin) {
  try {
    $managed = @(Get-PSMManagedInstalled $Name $Pin)
  } catch {
    $msg = $_.Exception.Message
    $k = Classify-PowerShellModule $msg
    if ($k -eq 'not_found') {
      Emit-OK ([ordered]@{ found = $false; name = $Name; repository = ''; installed_version = ''; description = '' })
      return
    }
    Emit-Err $k $msg @{ name = $Name; phase = 'read' }
    return
  }
  if ($managed.Count -eq 0) {
    Emit-OK ([ordered]@{ found = $false; name = $Name; repository = ''; installed_version = ''; description = '' })
    return
  }
  $pick = $null
  if (-not [string]::IsNullOrWhiteSpace($Pin)) { $pick = $managed[0] } else { $pick = Get-PSMHighestInstalled $managed }
  Emit-OK (ConvertTo-PSMData $pick '')
}
`

// psPowershellModuleCreateBody adopts an already-present pinned (exact) or
// unpinned (any) AllUsers version without installing, otherwise installs
// and post-verifies. The repository preflight runs before any install. A
// prerelease-looking pin ('-' in the version) with allow_prerelease=false
// is rejected as version_not_available before any adoption or install
// (F05): an explicit prerelease -Version bypasses PSResourceGet's
// prerelease filter, so omitting -Prerelease alone does not enforce the
// gate.
// The pinned install passes -Reinstall: reaching it means the exact pin
// is absent (Get-PSMManagedInstalled -Version $Pin found nothing), yet a
// same-numeric-base cousin (e.g. 6.1.0-rc1 when pinning stable 6.1.0)
// may be present, and Install-PSResource without -Reinstall warns
// "already installed" and no-ops in that case (F01). -Reinstall replaces
// that single PSResourceGet slot per numeric version; different numeric
// versions still install side-by-side.
const psPowershellModuleCreateBody = `
function Invoke-PSMCreate([string]$Name, [string]$Pin, [string]$Repo, [bool]$Pre) {
  if (-not (Test-PSMRepository $Repo)) { return }
  if (-not [string]::IsNullOrWhiteSpace($Pin) -and ($Pin -match '-') -and (-not $Pre)) {
    Emit-Err 'version_not_available' ("Pinned version '" + $Pin + "' looks like a prerelease but allow_prerelease is false. Hint: pinned version '" + $Pin + "' looks like a prerelease; set allow_prerelease = true to install it.") @{ name = $Name; repository = $Repo; desired_version = $Pin; phase = 'install' }
    return
  }
  try {
    $managed = @(Get-PSMManagedInstalled $Name $Pin)
    if ($managed.Count -gt 0) {
      $pick = $null
      if (-not [string]::IsNullOrWhiteSpace($Pin)) { $pick = $managed[0] } else { $pick = Get-PSMHighestInstalled $managed }
      Emit-OK (ConvertTo-PSMData $pick $Repo)
      return
    }
    if (-not (Invoke-PSMInstall $Name $Pin $Repo $Pre $true)) { return }
  } catch {
    Emit-PSMInstallErr $_.Exception.Message $Name $Pin $Repo $Pre
    return
  }
  Emit-PSMPostInstall $Name $Pin $Repo
}
`

// psPowershellModuleUpdateBody converges in place. A pinned version that is
// already present (exact full-version match) is adopted without
// reinstalling; otherwise the pinned install passes -Reinstall so a
// same-numeric-base cousin already present (prerelease <-> stable of the
// same base, e.g. 6.1.0-rc1 -> 6.1.0) is replaced instead of making
// Install-PSResource warn "already installed" and no-op, which the
// post-install check would then report as install_failed (F01). A cleared
// pin reinstalls the latest (-Reinstall) so the track-latest semantics
// take effect. The repository preflight runs before any install. As in
// Create, a prerelease-looking pin with allow_prerelease=false is rejected
// as version_not_available before any adoption or install (F05), so an
// allow_prerelease true->false toggle with the pin unchanged also fails
// instead of silently adopting the already-present prerelease.
const psPowershellModuleUpdateBody = `
function Invoke-PSMUpdate([string]$Name, [string]$Pin, [string]$Repo, [bool]$Pre) {
  if (-not (Test-PSMRepository $Repo)) { return }
  if (-not [string]::IsNullOrWhiteSpace($Pin) -and ($Pin -match '-') -and (-not $Pre)) {
    Emit-Err 'version_not_available' ("Pinned version '" + $Pin + "' looks like a prerelease but allow_prerelease is false. Hint: pinned version '" + $Pin + "' looks like a prerelease; set allow_prerelease = true to install it.") @{ name = $Name; repository = $Repo; desired_version = $Pin; phase = 'install' }
    return
  }
  try {
    if (-not [string]::IsNullOrWhiteSpace($Pin)) {
      $managed = @(Get-PSMManagedInstalled $Name $Pin)
      if ($managed.Count -gt 0) {
        Emit-OK (ConvertTo-PSMData $managed[0] $Repo)
        return
      }
      if (-not (Invoke-PSMInstall $Name $Pin $Repo $Pre $true)) { return }
    } else {
      if (-not (Invoke-PSMInstall $Name $Pin $Repo $Pre $true)) { return }
    }
  } catch {
    Emit-PSMInstallErr $_.Exception.Message $Name $Pin $Repo $Pre
    return
  }
  Emit-PSMPostInstall $Name $Pin $Repo
}
`

// psPowershellModuleDeleteBody removes the module idempotently and verifies
// the removal. Pinned deletes remove only the pin (other side-by-side
// versions remain); unpinned deletes remove every AllUsers version, one
// Uninstall-PSResource call per observed version. Inbox-only targets fail
// with guidance. Invoke-PSMDeleteEntry routes around a missing engine: when
// PSResourceGet is absent but absence in the AllUsers locations (and hence
// unambiguously) can be established via Get-Module, the delete is a silent
// success instead of failing spuriously on a 5.1-only host.
const psPowershellModuleDeleteBody = `
function Invoke-PSMDelete([string]$Name, [string]$Pin) {
  try {
    $all = @(Get-PSMManagedInstalled $Name '')
  } catch {
    $msg = $_.Exception.Message
    $k = Classify-PowerShellModule $msg
    if ($k -eq 'not_found') {
      $all = @()
    } else {
      Emit-Err $k $msg @{ name = $Name; phase = 'delete' }
      return
    }
  }
  if ($all.Count -eq 0) {
    $inbox = $false
    try {
      $mods = @(Get-Module -ListAvailable -Name $Name -ErrorAction Stop)
      foreach ($m in $mods) {
        if (Test-PSMPathUnder ([string]$m.ModuleBase) ([string]$PSHOME)) { $inbox = $true }
      }
    } catch {}
    if ($inbox) {
      Emit-Err 'remove_failed' ("Module '" + $Name + "' is an inbox module under $PSHOME (" + [string]$PSHOME + ") and cannot be uninstalled. windows_powershell_module only manages repository-sourced modules in AllUsers scope; remove this resource from Terraform configuration/state instead of destroying it.") @{ name = $Name; phase = 'delete' }
      return
    }
    Emit-OK ([ordered]@{ found = $false; removed = $false; name = $Name; repository = ''; installed_version = ''; description = '' })
    return
  }
  $targets = @()
  if (-not [string]::IsNullOrWhiteSpace($Pin)) {
    foreach ($info in $all) {
      if (Test-PSMVersionEqual $Pin (Get-PSMFullVersion $info)) { $targets += $info }
    }
  } else {
    $targets = $all
  }
  if ($targets.Count -eq 0) {
    # Pinned version already absent in AllUsers scope; other side-by-side
    # versions remain untouched (documented pinned-delete semantics).
    Emit-OK ([ordered]@{ found = $false; removed = $false; name = $Name; repository = ''; installed_version = ''; description = '' })
    return
  }
  try {
    foreach ($t in $targets) {
      $ver = Get-PSMFullVersion $t
      $params = @{ Name = $Name; Scope = 'AllUsers'; Confirm = $false; Version = $ver; ErrorAction = 'Stop' }
      if ((Test-PSMInfoIsPrerelease $t) -or ($ver -match '-')) { $params['Prerelease'] = $true }
      Uninstall-PSResource @params | Out-Null
    }
  } catch {
    $msg = $_.Exception.Message
    $k = Classify-PowerShellModule $msg
    if ($k -eq 'unknown' -or $k -eq 'install_failed') { $k = 'remove_failed' }
    Emit-Err $k $msg @{ name = $Name; phase = 'delete' }
    return
  }
  try {
    $remainingAll = @(Get-PSMManagedInstalled $Name '')
  } catch {
    Emit-Err 'remove_failed' ("Uninstall-PSResource ran for '" + $Name + "' but the post-delete state could not be verified (" + $_.Exception.Message + "). Check the host state and retry the destroy.") @{ name = $Name; phase = 'postcheck' }
    return
  }
  $remaining = @()
  if (-not [string]::IsNullOrWhiteSpace($Pin)) {
    foreach ($info in $remainingAll) {
      if (Test-PSMVersionEqual $Pin (Get-PSMFullVersion $info)) { $remaining += $info }
    }
  } else {
    $remaining = $remainingAll
  }
  if ($remaining.Count -gt 0) {
    Emit-Err 'remove_failed' ("Uninstall-PSResource did not remove '" + $Name + "' from AllUsers scope (post-delete verification still finds it). Retry the destroy.") @{ name = $Name; phase = 'postcheck' }
    return
  }
  Emit-OK ([ordered]@{ found = $false; removed = $true; name = $Name; repository = ''; installed_version = ''; description = '' })
}

function Invoke-PSMDeleteWithoutEngine([string]$Name, [string]$Pin) {
  # PSResourceGet cmdlets are absent (e.g. 5.1-only host). Absence can still
  # be established unambiguously when Get-Module -ListAvailable finds no
  # module in an AllUsers location for this name; otherwise surface
  # module_missing rather than claiming a removal that cannot be performed.
  $auDirs = @()
  if ($env:ProgramFiles) {
    $auDirs += (Join-Path $env:ProgramFiles 'PowerShell\Modules')
    $auDirs += (Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules')
  }
  $foundManaged = $false
  $foundInbox = $false
  try {
    $mods = @(Get-Module -ListAvailable -Name $Name -ErrorAction Stop)
  } catch {
    $mods = @()
  }
  foreach ($m in $mods) {
    $mb = ''
    if ($m.PSObject.Properties['ModuleBase']) { $mb = [string]$m.ModuleBase }
    if (Test-PSMPathUnder $mb ([string]$PSHOME)) { $foundInbox = $true; continue }
    foreach ($dir in $auDirs) {
      if (Test-PSMPathUnder $mb $dir) { $foundManaged = $true }
    }
  }
  if ($foundManaged) {
    Emit-Err 'module_missing' ("The Microsoft.PowerShell.PSResourceGet cmdlets are not available on this host, so module '" + $Name + "' present in AllUsers scope cannot be uninstalled. windows_powershell_module requires PowerShell 7.4+ (pwsh) with Microsoft.PowerShell.PSResourceGet on the target host. Install PowerShell 7.4+ host-side - the provider never bootstraps host tooling.") @{ name = $Name; phase = 'delete' }
    return
  }
  if ($foundInbox) {
    Emit-Err 'remove_failed' ("Module '" + $Name + "' is an inbox module under $PSHOME (" + [string]$PSHOME + ") and cannot be uninstalled. windows_powershell_module only manages repository-sourced modules in AllUsers scope; remove this resource from Terraform configuration/state instead of destroying it.") @{ name = $Name; phase = 'delete' }
    return
  }
  Emit-OK ([ordered]@{ found = $false; removed = $false; name = $Name; repository = ''; installed_version = ''; description = '' })
}

function Invoke-PSMDeleteEntry([string]$Name, [string]$Pin) {
  if (Get-Command Uninstall-PSResource -ErrorAction SilentlyContinue) {
    Invoke-PSMDelete $Name $Pin
  } else {
    Invoke-PSMDeleteWithoutEngine $Name $Pin
  }
}
`

// ---------------------------------------------------------------------------
// Internal JSON payload model
// ---------------------------------------------------------------------------

// powershellModuleDataPayload mirrors the ordered hashtable emitted by
// every Emit-OK call in the PowerShell module scripts.
type powershellModuleDataPayload struct {
	Found            bool   `json:"found"`
	Name             string `json:"name"`
	Repository       string `json:"repository"`
	InstalledVersion string `json:"installed_version"`
	Description      string `json:"description"`
	Removed          bool   `json:"removed"`
}

// mapPowershellModuleKind translates the PS-side "kind" string into a
// PowershellModuleErrorKind.
func mapPowershellModuleKind(k string) PowershellModuleErrorKind {
	switch PowershellModuleErrorKind(k) {
	case PowershellModuleErrorNotFound,
		PowershellModuleErrorVersionNotAvailable,
		PowershellModuleErrorVersionNotConverged,
		PowershellModuleErrorRepositoryNotFound,
		PowershellModuleErrorPermissionDenied,
		PowershellModuleErrorModuleMissing,
		PowershellModuleErrorInstallFailed,
		PowershellModuleErrorRemoveFailed,
		PowershellModuleErrorInvalidParameter,
		PowershellModuleErrorTimeout,
		PowershellModuleErrorInsufficientDiskSpace:
		return PowershellModuleErrorKind(k)
	default:
		return PowershellModuleErrorUnknown
	}
}

// runPowershellModuleEnvelope executes a PowerShell module script (prefixed
// with psPowershellModuleHeader) over SSH and parses the JSON envelope
// through the shared runEnvelope helper (#198).
func (p *PowershellModuleClientImpl) runPowershellModuleEnvelope(ctx context.Context, op, name, script string) (*powershellModulePSResponse, error) {
	baseContext := map[string]string{"name": name, "host": p.c.cfg.Host}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runPowershellModulePowerShell(ctx, p.c, full)
		},
		op, psPowershellModuleHeader+"\n"+script, "", baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage == EnvelopeStageTimeout {
		eerr.Message = fmt.Sprintf("operation %q on PowerShell module %q timed out or was cancelled (module installs involve network downloads; consider increasing the resource timeouts block, e.g. timeouts.create — the provider timeout only bounds connection establishment)", op, name)
		return nil, NewPowershellModuleError(PowershellModuleErrorTimeout, eerr.Message, eerr.Cause, eerr.Context)
	}
	if eerr.Stage != EnvelopeStageRemote {
		return nil, NewPowershellModuleError(PowershellModuleErrorUnknown, eerr.Message, eerr.Cause, eerr.Context)
	}
	kind := mapPowershellModuleKind(eerr.RemoteKind)
	msg := eerr.Message
	switch kind {
	case PowershellModuleErrorPermissionDenied:
		msg += ` (Local Administrator on the target host is required: AllUsers-scope install/uninstall writes under C:\Program Files\PowerShell\Modules.)`
	case PowershellModuleErrorRepositoryNotFound:
		msg += " (The repository must already be registered host-side; the provider never registers repositories in v1.)"
	case PowershellModuleErrorModuleMissing:
		msg += " (Install PowerShell 7.4+ (pwsh) with Microsoft.PowerShell.PSResourceGet on the target host; the provider never bootstraps host tooling.)"
	}
	return resp, NewPowershellModuleError(kind, msg, nil, eerr.Context)
}

// parsePowershellModulePayload unmarshals the Data field of an envelope. A
// JSON null payload is reported as found=$false.
func parsePowershellModulePayload(resp *powershellModulePSResponse) (*powershellModuleDataPayload, error) {
	if resp == nil || len(resp.Data) == 0 || string(resp.Data) == "null" {
		return &powershellModuleDataPayload{Found: false}, nil
	}
	var payload powershellModuleDataPayload
	if err := json.Unmarshal(resp.Data, &payload); err != nil {
		return nil, NewPowershellModuleError(PowershellModuleErrorUnknown, "failed to parse PowerShell module payload", err, nil)
	}
	return &payload, nil
}

// stateFromPowershellModulePayload projects a payload onto a
// PowershellModuleState. The canonical host Name wins; the effective
// repository (already defaulted) wins over the payload echo when set.
func stateFromPowershellModulePayload(payload *powershellModuleDataPayload, fallbackName, effectiveRepository string) *PowershellModuleState {
	name := payload.Name
	if strings.TrimSpace(name) == "" {
		name = fallbackName
	}
	repo := effectiveRepository
	if repo == "" {
		repo = payload.Repository
	}
	return &PowershellModuleState{
		Name:             name,
		Repository:       repo,
		InstalledVersion: payload.InstalledVersion,
		Description:      payload.Description,
	}
}

// checkPowershellModuleConverged enforces the post-install invariant in Go
// (defense in depth behind the host-side post-check): a pinned install that
// leaves a different (or no) version installed is version_not_converged, an
// unpinned install that leaves nothing is install_failed.
func checkPowershellModuleConverged(op string, input PowershellModuleInput, st *PowershellModuleState, found bool) error {
	ctx := map[string]string{"name": input.Name, "repository": input.Repository}
	if input.Version != "" {
		ctx["desired_version"] = input.Version
	}
	if st != nil && st.InstalledVersion != "" {
		ctx["installed_version"] = st.InstalledVersion
	}
	if !found || st == nil || st.InstalledVersion == "" {
		if input.Version != "" {
			return fmt.Errorf("powershell_module %s: %w", op, NewPowershellModuleError(PowershellModuleErrorVersionNotConverged,
				fmt.Sprintf("PowerShell module %q install did not converge: pinned version %q is not present in AllUsers scope after %s; no state claiming the pin will be written", input.Name, input.Version, op),
				nil, ctx))
		}
		return fmt.Errorf("powershell_module %s: %w", op, NewPowershellModuleError(PowershellModuleErrorInstallFailed,
			fmt.Sprintf("PowerShell module %q install reported success but no matching module is present in AllUsers scope afterwards", input.Name),
			nil, ctx))
	}
	if input.Version != "" && !PowershellModuleVersionsEqual(input.Version, st.InstalledVersion) {
		return fmt.Errorf("powershell_module %s: %w", op, NewPowershellModuleError(PowershellModuleErrorVersionNotConverged,
			fmt.Sprintf("PowerShell module %q install did not converge: pinned version %q requested but %q is installed in AllUsers scope; no state claiming the pin will be written", input.Name, input.Version, st.InstalledVersion),
			nil, ctx))
	}
	return nil
}

// Create implements PowershellModuleClient.Create. The engine and
// repository preflights, the adopt-already-present check and the
// post-install verification all run host-side in one script; the pinned
// convergence invariant is re-checked in Go.
func (p *PowershellModuleClientImpl) Create(ctx context.Context, input PowershellModuleInput) (*PowershellModuleState, error) {
	input = normalizePowershellModuleInput(input)
	if err := validatePowershellModuleInput(input); err != nil {
		return nil, err
	}
	call := fmt.Sprintf("if (Ensure-PowerShellModuleEngine) { Invoke-PSMCreate -Name %s -Pin %s -Repo %s -Pre:$%s }",
		psQuote(input.Name), psQuote(input.Version), psQuote(input.Repository), psBool(input.AllowPrerelease))
	script := psPowershellModuleCreateBody + "\n" + call + "\n"
	resp, err := p.runPowershellModuleEnvelope(ctx, "create", input.Name, script)
	if err != nil {
		return nil, fmt.Errorf("powershell_module create: %w", err)
	}
	payload, jerr := parsePowershellModulePayload(resp)
	if jerr != nil {
		return nil, jerr
	}
	st := stateFromPowershellModulePayload(payload, input.Name, input.Repository)
	if cerr := checkPowershellModuleConverged("create", input, st, payload.Found); cerr != nil {
		return nil, cerr
	}
	return st, nil
}

// Update implements PowershellModuleClient.Update. Name and repository are
// ForceNew at the provider layer, so only version pin and allow_prerelease
// changes reach this method; convergence is the same install pipeline as
// Create with the update-specific host-side semantics.
func (p *PowershellModuleClientImpl) Update(ctx context.Context, input PowershellModuleInput) (*PowershellModuleState, error) {
	input = normalizePowershellModuleInput(input)
	if err := validatePowershellModuleInput(input); err != nil {
		return nil, err
	}
	call := fmt.Sprintf("if (Ensure-PowerShellModuleEngine) { Invoke-PSMUpdate -Name %s -Pin %s -Repo %s -Pre:$%s }",
		psQuote(input.Name), psQuote(input.Version), psQuote(input.Repository), psBool(input.AllowPrerelease))
	script := psPowershellModuleUpdateBody + "\n" + call + "\n"
	resp, err := p.runPowershellModuleEnvelope(ctx, "update", input.Name, script)
	if err != nil {
		return nil, fmt.Errorf("powershell_module update: %w", err)
	}
	payload, jerr := parsePowershellModulePayload(resp)
	if jerr != nil {
		return nil, jerr
	}
	st := stateFromPowershellModulePayload(payload, input.Name, input.Repository)
	if cerr := checkPowershellModuleConverged("update", input, st, payload.Found); cerr != nil {
		return nil, cerr
	}
	return st, nil
}

// Read implements PowershellModuleClient.Read.
//
// Returns (nil, nil) when no AllUsers-managed module matching the optional
// pin is present — including inbox-only and CurrentUser-only matches — so
// the resource Read handler removes the resource from state (drift). The
// returned Repository is the payload echo (empty on this path): repository
// is config-echoed, not observed, and has no input on the Read signature.
func (p *PowershellModuleClientImpl) Read(ctx context.Context, name, version string) (*PowershellModuleState, error) {
	name = strings.TrimSpace(name)
	version = strings.TrimSpace(version)
	if err := validatePowershellModuleNameVersion(name, version, "", false); err != nil {
		return nil, err
	}
	call := fmt.Sprintf("if (Ensure-PowerShellModuleEngine) { Invoke-PSMRead -Name %s -Pin %s }",
		psQuote(name), psQuote(version))
	script := psPowershellModuleReadBody + "\n" + call + "\n"
	resp, err := p.runPowershellModuleEnvelope(ctx, "read", name, script)
	if err != nil {
		if IsPowershellModuleError(err, PowershellModuleErrorNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("powershell_module read: %w", err)
	}
	payload, jerr := parsePowershellModulePayload(resp)
	if jerr != nil {
		return nil, jerr
	}
	if !payload.Found {
		return nil, nil
	}
	return stateFromPowershellModulePayload(payload, name, ""), nil
}

// Delete implements PowershellModuleClient.Delete.
//
// Idempotent: an already-absent module in AllUsers scope is success. The
// repository preflight is deliberately not required for delete (uninstall
// needs no repository). A target still present after the uninstall calls
// is a remove_failed error (enforced host-side and re-checked here against
// the payload's found flag).
func (p *PowershellModuleClientImpl) Delete(ctx context.Context, input PowershellModuleInput) error {
	input = normalizePowershellModuleInput(input)
	if err := validatePowershellModuleInput(input); err != nil {
		return err
	}
	call := fmt.Sprintf("Invoke-PSMDeleteEntry -Name %s -Pin %s",
		psQuote(input.Name), psQuote(input.Version))
	script := psPowershellModuleDeleteBody + "\n" + call + "\n"
	resp, err := p.runPowershellModuleEnvelope(ctx, "delete", input.Name, script)
	if err != nil {
		if IsPowershellModuleError(err, PowershellModuleErrorNotFound) {
			return nil
		}
		return fmt.Errorf("powershell_module delete: %w", err)
	}
	payload, jerr := parsePowershellModulePayload(resp)
	if jerr != nil {
		return jerr
	}
	if payload != nil && payload.Found {
		return fmt.Errorf("powershell_module delete: %w", NewPowershellModuleError(PowershellModuleErrorRemoveFailed,
			fmt.Sprintf("PowerShell module %q is still present in AllUsers scope after Uninstall-PSResource; retry the destroy", input.Name),
			nil, map[string]string{"name": input.Name, "phase": "postcheck"}))
	}
	return nil
}
