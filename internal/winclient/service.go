// Package winclient: Windows service CRUD implementation over SSH.
//
// This file provides ServiceClient, the concrete WindowsServiceClient used by
// the Terraform provider. All operations are executed as PowerShell scripts
// wrapped in a JSON envelope so stdout is machine-parseable regardless of the
// Windows locale (see psHeader below).
//
// Security invariants:
//   - service_password is NEVER interpolated into the PowerShell script body.
//     It is injected on stdin via runEnvelopeWithInput / RunPowerShellWithInput
//     and read by the script through [Console]::In.ReadLine(). This keeps the
//     plaintext out of the SSH -EncodedCommand payload, SSH trace logs,
//     IIS WMSvc traces, and any host-side Set-PSDebug/Start-Transcript output
//     (mirrors the pattern documented in ADR-LU-3 for windows_local_user).
//   - All other user-supplied strings are interpolated only through psQuote
//     (single-quoted PowerShell literal where every embedded apostrophe is
//     doubled, per the PowerShell single-quoted-string escape rule).
//   - The password value is NEVER copied into ServiceError context or logged.
//   - All scripts are rendered as UTF-16LE / base64 via the underlying Client
//     (-EncodedCommand); no shell metacharacters ever reach cmd.exe.
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Compile-time assertion: ServiceClient satisfies WindowsServiceClient.
var _ WindowsServiceClient = (*ServiceClient)(nil)

// ServiceClient is the PowerShell/SSH-backed WindowsServiceClient.
type ServiceClient struct {
	c *Client
}

// NewServiceClient constructs a ServiceClient wrapping the given SSH Client.
func NewServiceClient(c *Client) *ServiceClient { return &ServiceClient{c: c} }

// -----------------------------------------------------------------------------
// PowerShell JSON envelope
// -----------------------------------------------------------------------------
//
// Note: safe string quoting lives in psquote.go. Every user-supplied string
// reaching a script must go through psQuote/psQuoteList; secrets additionally
// travel on stdin, never in the script body.

// psHeader is prepended to every script. It defines:
//
//   - Emit-OK  / Emit-Err : JSON envelope emitters. The provider parses the
//     single JSON line written to stdout.
//   - Classify            : maps Win32 error codes (5/87/1056/1058/1060/1062)
//     to ServiceErrorKind strings for robust, locale-independent error
//     handling (SS12).
const psHeader = psEnvelopePrelude + psClassifyPrelude + psHeaderRemainder

// psHeaderRemainder Classify and service helpers stay here; envelope emitters come from the prelude.
const psHeaderRemainder = `
function Classify([string]$Msg) {
  return (Classify-ByPatterns $Msg @(
    @('\b1060\b', 'not_found'),
    @('\b5\b.*[Dd]enied|[Aa]ccess is denied', 'permission_denied'),
    @('\b87\b', 'invalid_parameter'),
    @('\b1056\b', 'already_running'),
    @('\b1058\b', 'disabled'),
    @('\b1062\b', 'not_running')
  ))
}
`

// runPowerShell is the hook used by ServiceClient to execute PowerShell
// scripts on the remote host. It is a package-level variable so tests can
// substitute a deterministic, in-memory fake for the real SSH transport
// (see service_client_impl_test.go). Production code must not reassign this
// outside tests.
var runPowerShell = func(ctx context.Context, c *Client, script string) (string, string, error) {
	return c.RunPowerShell(ctx, script)
}

// psResponse is the unmarshalled JSON envelope produced by Emit-OK/Emit-Err.
// It aliases the shared Envelope type so every resource parses the same
// shape through runEnvelope (#198).
type psResponse = Envelope

// runEnvelope executes script (prefixed with psHeader) and returns the parsed
// envelope through the shared runEnvelope helper (#198). Transport /
// PS-level errors that bypass Emit-Err (non-zero exit, context cancellation)
// are translated into *ServiceError with Kind=unknown or Kind=timeout as
// appropriate.
func (s *ServiceClient) runEnvelope(ctx context.Context, op, name, script string) (*psResponse, error) {
	baseContext := map[string]string{"name": name, "host": s.c.cfg.Host}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runPowerShell(ctx, s.c, full)
		},
		op, psHeader+"\n"+script, "", baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage == EnvelopeStageTimeout {
		return nil, NewServiceError(ServiceErrorTimeout, eerr.Message, eerr.Cause, eerr.Context)
	}
	if eerr.Stage != EnvelopeStageRemote {
		return nil, NewServiceError(ServiceErrorUnknown, eerr.Message, eerr.Cause, eerr.Context)
	}
	kind := mapKind(eerr.RemoteKind)
	msg := eerr.Message
	return resp, NewServiceError(kind, msg, nil, eerr.Context)
}

// runEnvelopeWithInput is the stdin-aware sibling of runEnvelope. It is used
// by Create / Update to inject service_password via stdin instead of the
// script body. The stdin value is NEVER copied into error context or logs.
//
// Transport / parsing semantics are identical to runEnvelope.
func (s *ServiceClient) runEnvelopeWithInput(ctx context.Context, op, name, script, stdin string) (*psResponse, error) {
	baseContext := map[string]string{"name": name, "host": s.c.cfg.Host}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runPSInput(ctx, s.c, full, stdin)
		},
		op, psHeader+"\n"+script, stdin, baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage == EnvelopeStageTimeout {
		return nil, NewServiceError(ServiceErrorTimeout, eerr.Message, eerr.Cause, eerr.Context)
	}
	if eerr.Stage != EnvelopeStageRemote {
		return nil, NewServiceError(ServiceErrorUnknown, eerr.Message, eerr.Cause, eerr.Context)
	}
	kind := mapKind(eerr.RemoteKind)
	msg := eerr.Message
	return resp, NewServiceError(kind, msg, nil, eerr.Context)
}

// mapKind translates a PS-side "kind" string to a typed ServiceErrorKind.
func mapKind(k string) ServiceErrorKind {
	switch k {
	case string(ServiceErrorNotFound),
		string(ServiceErrorAlreadyExists),
		string(ServiceErrorPermission),
		string(ServiceErrorTimeout),
		string(ServiceErrorInvalidParameter),
		string(ServiceErrorRunning),
		string(ServiceErrorNotRunning),
		string(ServiceErrorDisabled):
		return ServiceErrorKind(k)
	default:
		return ServiceErrorUnknown
	}
}

// -----------------------------------------------------------------------------
// Read-state PowerShell snippet
// -----------------------------------------------------------------------------

// psReadStateBody produces a PowerShell fragment that reads the service state
// for $Name, normalises .\ into HOSTNAME\ and LocalSystem / NT AUTHORITY\SYSTEM,
// and emits it via Emit-OK. If the service does not exist, it emits
// ok=true / data=null so the caller can surface ErrServiceNotFound.
const psReadStateBody = `
function Read-ServiceState([string]$Name) {
  # #626: -ErrorAction Stop with explicit not-found classification.
  # Verified on Server 2025 (build 26100): absent service raises
  # ObjectNotFound / NoServiceFoundForGivenName with message
  # "Cannot find any service with service name '<name>'." Only that
  # failure returns $null (the EC-2 state-removal signal, mirroring
  # the sc.exe qc 1060 handling below); any other Get-Service failure
  # throws so the caller's Classify/Emit-Err preserves prior state
  # instead of silently treating the service as gone.
  $svc = $null
  try {
    $svc = Get-Service -Name $Name -ErrorAction Stop
  } catch {
    $cat = ''
    try { $cat = [string]$_.CategoryInfo.Category } catch {}
    $fqid = ''
    try { $fqid = [string]$_.FullyQualifiedErrorId } catch {}
    $msg = $_.Exception.Message
    if ($cat -eq 'ObjectNotFound' -or $fqid -match '^NoServiceFoundForGivenName' -or $msg -match 'Cannot find any service') {
      return $null
    }
    throw
  }
  if (-not $svc) { return $null }

  # sc.exe qc
  $qcRaw  = & sc.exe qc $Name 2>&1 | Out-String
  $qcCode = $LASTEXITCODE
  if ($qcCode -ne 0) {
    if ($qcRaw -match '\b1060\b') { return $null }
    throw "sc.exe qc failed (exit=$qcCode): $qcRaw"
  }

  # Description via CIM (Unicode-safe). sc.exe qdescription round-trips the
  # description through the console OEM codepage and irreversibly folds
  # non-ASCII (e.g. em-dash U+2014 becomes '-'), which produced
  # "inconsistent result after apply" for non-ASCII descriptions. WMI keeps
  # the exact string Set-Service wrote. Non-fatal on failure, as before.
  $description = ''
  try {
    $cimDesc = Get-CimInstance Win32_Service -Filter ("Name='$Name'") -ErrorAction Stop
    if ($null -ne $cimDesc.Description) { $description = $cimDesc.Description.Trim() }
  } catch { $description = '' }

  # Parse qc
  $binary     = ''
  $startType  = 'Automatic'
  $account    = 'LocalSystem'
  $deps       = New-Object System.Collections.Generic.List[string]
  $inDeps     = $false

  foreach ($raw in ($qcRaw -split [char]10)) {
    $line = $raw.TrimEnd()
    if ($line -match '^\s*BINARY_PATH_NAME\s*:\s*(.*)$')  { $binary = $Matches[1].Trim(); $inDeps=$false; continue }
    if ($line -match '^\s*START_TYPE\s*:\s*(.*)$') {
      $st = $Matches[1].Trim()
      if ($st -match 'DELAYED')           { $startType = 'AutomaticDelayedStart' }
      elseif ($st -match 'AUTO_START')    { $startType = 'Automatic' }
      elseif ($st -match 'DEMAND_START')  { $startType = 'Manual' }
      elseif ($st -match 'DISABLED')      { $startType = 'Disabled' }
      $inDeps=$false; continue
    }
    if ($line -match '^\s*SERVICE_START_NAME\s*:\s*(.*)$') { $account = $Matches[1].Trim(); $inDeps=$false; continue }
    if ($line -match '^\s*DEPENDENCIES\s*:\s*(.*)$') {
      $inDeps = $true
      $rest = $Matches[1].Trim()
      if ($rest) { $deps.Add($rest) | Out-Null }
      continue
    }
    if ($inDeps) {
      # subsequent DEPENDENCIES entries are indented; a new key resets
      if ($line -match '^\s*[A-Z_]+\s*:') { $inDeps = $false; continue }
      $v = $line.Trim() -replace '^:\s*',''
      if ($v) { $deps.Add($v) | Out-Null }
    }
  }

  # (description already populated from CIM above)

  # Map Get-Service status enum -> provider values
  $statusName = [string]$svc.Status
  switch ($statusName) {
    'Running'       { $current = 'Running' }
    'Stopped'       { $current = 'Stopped' }
    'Paused'        { $current = 'Paused' }
    'StartPending'  { $current = 'Stopped' }
    'StopPending'   { $current = 'Running' }
    'PausePending'  { $current = 'Running' }
    'ContinuePending'{ $current = 'Paused' }
    default         { $current = 'Stopped' }
  }

  return [ordered]@{
    name            = $svc.Name
    display_name    = $svc.DisplayName
    description     = $description
    binary_path     = $binary
    start_type      = $startType
    current_status  = $current
    service_account = $account
    dependencies    = @($deps)
    hostname        = $env:COMPUTERNAME
  }
}
`

// stateData mirrors the shape produced by Read-ServiceState (psReadStateBody).
type stateData struct {
	Name           string   `json:"name"`
	DisplayName    string   `json:"display_name"`
	Description    string   `json:"description"`
	BinaryPath     string   `json:"binary_path"`
	StartType      string   `json:"start_type"`
	CurrentStatus  string   `json:"current_status"`
	ServiceAccount string   `json:"service_account"`
	Dependencies   []string `json:"dependencies"`
	Hostname       string   `json:"hostname"`
}

// quoteOuterRe strips symmetric outer double-quotes from binary paths (EC-14).
var quoteOuterRe = regexp.MustCompile(`^"(.*)"$`)

// normaliseState applies EC-14 (outer quote strip) and SS10 (service_account
// normalisation) on a raw stateData, producing a canonical *ServiceState.
func normaliseState(d *stateData) *ServiceState {
	if d == nil {
		return nil
	}
	bin := d.BinaryPath
	if m := quoteOuterRe.FindStringSubmatch(bin); m != nil {
		bin = m[1]
	}
	account := strings.TrimSpace(d.ServiceAccount)
	switch {
	case strings.EqualFold(account, "NT AUTHORITY\\SYSTEM"), strings.EqualFold(account, "LocalSystem"):
		account = "LocalSystem"
	case strings.HasPrefix(account, ".\\") && d.Hostname != "":
		account = d.Hostname + "\\" + strings.TrimPrefix(account, ".\\")
	}
	deps := d.Dependencies
	if deps == nil {
		deps = []string{}
	}
	return &ServiceState{
		Name:           d.Name,
		DisplayName:    d.DisplayName,
		Description:    d.Description,
		BinaryPath:     bin,
		StartType:      d.StartType,
		CurrentStatus:  d.CurrentStatus,
		ServiceAccount: account,
		Dependencies:   deps,
	}
}

// trimDependencyNames trims leading/trailing whitespace from each dependency
// name (F12): SCM stores dependency names trimmed and Read-ServiceState
// parses them trimmed, so forwarding a padded spelling verbatim produces an
// "inconsistent result after apply" diagnostic plus a perpetual diff.
// Nil (preserve on Update) and empty (clear) are returned unchanged: trimming
// never adds or removes entries.
func trimDependencyNames(deps []string) []string {
	if deps == nil {
		return nil
	}
	out := make([]string, len(deps))
	for i, d := range deps {
		out[i] = strings.TrimSpace(d)
	}
	return out
}

// builtinServiceAccountRe matches built-in service accounts that need no
// password: LocalSystem exactly, or any NT AUTHORITY\* account.
// Case-insensitive. This mirrors the provider-side builtinAccountRe
// (internal/provider, separate package so it cannot be shared) and the
// host-side PowerShell check in the Create/Update scripts below.
var builtinServiceAccountRe = regexp.MustCompile(`(?i)^(LocalSystem$|NT AUTHORITY\\)`)

// validateServiceAccountPassword is the Go-side defence-in-depth for
// issue #624: a non-built-in account without a password must never reach
// the host, where the account-without-password branch would run
// `sc.exe config obj= <account>` with no password= (which may clear the
// stored credential). Runs before any script is sent, so a rejected
// Create leaves no orphaned service and a rejected Update mutates
// nothing. An empty account without a password is allowed: Create
// defaults to LocalSystem and Update leaves the stored account untouched
// (the provider omits an unchanged account on Update). An empty account
// WITH a password is rejected: neither script branch consumes a password
// without an account, so the rotation would silently no-op while the
// caller records success (review LOW-3). The account is TrimSpace'd
// before every check (review LOW-1): SCM, the provider's
// serviceAccountChanged and normaliseState all treat padded spellings as
// the trimmed account, so the built-in regex must too — otherwise
// " LocalSystem" is spuriously rejected as non-built-in while
// "LocalSystem " passes (the regex $ anchor only tolerates one side).
func validateServiceAccountPassword(account, password string) error {
	account = strings.TrimSpace(account)
	if account == "" && password != "" {
		return NewServiceError(ServiceErrorInvalidParameter,
			fmt.Sprintf("service_account %q is empty: a password requires an explicit service_account; refusing to apply a password without an account, which would silently no-op the rotation (issue #624)", account),
			nil, map[string]string{"service_account": account})
	}
	if account != "" && password == "" && !builtinServiceAccountRe.MatchString(account) {
		return NewServiceError(ServiceErrorInvalidParameter,
			fmt.Sprintf("service_account %q is not a built-in account (LocalSystem, NT AUTHORITY\\*) and requires a password; refusing to apply it passwordlessly (issue #624)", account),
			nil, map[string]string{"service_account": account})
	}
	return nil
}

// -----------------------------------------------------------------------------
// Create
// -----------------------------------------------------------------------------

// Create registers a new Windows service. EC-1: fails with AlreadyExists if a
// service with the same name is already registered.
func (s *ServiceClient) Create(ctx context.Context, input ServiceInput) (*ServiceState, error) {
	if input.Name == "" {
		return nil, NewServiceError(ServiceErrorInvalidParameter, "Name is required", nil, nil)
	}
	if input.BinaryPath == "" {
		return nil, NewServiceError(ServiceErrorInvalidParameter, "BinaryPath is required", nil, nil)
	}
	// Trim the account once (review LOW-1): validation and the script's
	// $account literal must agree on the canonical spelling, because the
	// PowerShell $isBuiltin guard (-ieq / -like) is padding-sensitive —
	// a padded input forwarded verbatim would be rejected host-side even
	// though the Go layers accept it as the trimmed account. The only
	// other uses of input.ServiceAccount are psQuote($account) here and
	// the host-observed state projection, so mutating this by-value copy
	// is safe (state always comes from the host read, never the input).
	input.ServiceAccount = strings.TrimSpace(input.ServiceAccount)
	if err := validateServiceAccountPassword(input.ServiceAccount, input.ServicePassword); err != nil {
		return nil, err
	}

	startType := input.StartType
	if startType == "" {
		startType = "Automatic"
	}
	// New-Service only accepts Automatic / Manual / Disabled; DelayedStart is
	// applied via sc.exe post-create (ADR SS3).
	newSvcStart := startType
	if newSvcStart == "AutomaticDelayedStart" {
		newSvcStart = "Automatic"
	}

	display := input.DisplayName
	if display == "" {
		display = input.Name
	}

	script := psReadStateBody + `
try {
  $name    = ` + psQuote(input.Name) + `
  $binary  = ` + psQuote(input.BinaryPath) + `
  $display = ` + psQuote(display) + `
  $desc    = ` + psQuote(input.Description) + `
  $stype   = ` + psQuote(newSvcStart) + `
  $finalStart = ` + psQuote(startType) + `
  $account = ` + psQuote(input.ServiceAccount) + `
  # service_password is read from stdin (never embedded in the script body, see ADR-LU-3 pattern).
  $password = [Console]::In.ReadLine()
  if ($null -eq $password) { $password = '' }
  $deps     = ` + psQuoteList(trimDependencyNames(input.Dependencies)) + `

  # EC-1 pre-existence check
  $existing = Get-Service -Name $name -ErrorAction SilentlyContinue
  if ($existing) { Emit-Err 'already_exists' "service '$name' already exists" @{}; return }

  # Issue #624 defence-in-depth (mirrors validateServiceAccountPassword):
  # a non-built-in account without a password must fail closed before
  # New-Service, instead of reaching sc.exe config obj= passwordlessly.
  $isBuiltin = ($account -ieq 'LocalSystem') -or ($account -like 'NT AUTHORITY\*')
  if ($account -and -not $password -and -not $isBuiltin) { Emit-Err 'invalid_parameter' ("service_account '" + $account + "' is not a built-in account (LocalSystem, NT AUTHORITY\*) and requires a password; refusing to apply it passwordlessly") @{}; return }

  $args = @{ Name = $name; BinaryPathName = $binary; StartupType = $stype; DisplayName = $display }
  if ($desc) { $args['Description'] = $desc }
  if ($account -and $password) {
    $sec  = ConvertTo-SecureString $password -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential($account, $sec)
    $args['Credential'] = $cred
  } elseif ($account) {
    # Built-in account (LocalSystem / NT AUTHORITY\*): New-Service has no
    # -Credential-less account param; apply via sc.exe config obj=.
  }
  New-Service @args | Out-Null

  # Apply built-in account via sc.exe (no Credential) if needed
  if ($account -and -not $password) {
    $out = & sc.exe config $name obj= $account 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { Emit-Err (Classify $out) ("sc.exe config obj= failed: " + $out.Trim()) @{}; return }
  }

  # DelayedStart via sc.exe (ADR SS3)
  if ($finalStart -eq 'AutomaticDelayedStart') {
    $out = & sc.exe config $name start= delayed-auto 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { Emit-Err (Classify $out) ("sc.exe delayed-auto failed: " + $out.Trim()) @{}; return }
  }

  # Dependencies (always via sc.exe)
  if ($deps.Count -gt 0) {
    $depArg = ($deps -join '/')
    $out = & sc.exe config $name depend= $depArg 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { Emit-Err (Classify $out) ("sc.exe depend= failed: " + $out.Trim()) @{}; return }
  }

  $st = Read-ServiceState $name
  if (-not $st) { Emit-Err 'unknown' "service disappeared after create" @{}; return }
  Emit-OK $st
} catch {
  $msg  = $_.Exception.Message
  $kind = Classify $msg
  Emit-Err $kind $msg @{}
}
`

	// service_password is piped on stdin; passing "" + "\n" when no password
	// is required is intentional and harmless (the script reads "" from stdin
	// and skips the credential branch).
	//
	// Script-level failures before Read-ServiceState (sc.exe obj=/delayed-auto/
	// depend= Emit-Err paths) return a nil state on purpose: the envelope
	// reports only kind/message, so Go cannot distinguish a post-New-Service
	// orphan from the already_exists pre-check without kind-branching plus an
	// extra SSH round-trip, and automatic sc.exe delete rollback is out of
	// scope without an ADR. Only reconcileStatus failures return (state, err)
	// for provider-side taint (issue #341).
	resp, err := s.runEnvelopeWithInput(ctx, "Create", input.Name, script, input.ServicePassword+"\n")
	if err != nil {
		return nil, err
	}
	var data stateData
	if jerr := json.Unmarshal(resp.Data, &data); jerr != nil {
		return nil, NewServiceError(ServiceErrorUnknown, "invalid create state payload", jerr, nil)
	}
	state := normaliseState(&data)

	// Reconcile runtime state if DesiredStatus set.
	if input.DesiredStatus != "" {
		if err := s.reconcileStatus(ctx, input.Name, input.DesiredStatus); err != nil {
			return state, err
		}
		// Re-read to capture new current_status.
		ns, rerr := s.Read(ctx, input.Name)
		if rerr == nil && ns != nil {
			state = ns
		}
	}
	return state, nil
}

// -----------------------------------------------------------------------------
// Read (EC-2)
// -----------------------------------------------------------------------------

// Read returns the current state. (nil, nil) if the service does not exist.
func (s *ServiceClient) Read(ctx context.Context, name string) (*ServiceState, error) {
	if name == "" {
		return nil, NewServiceError(ServiceErrorInvalidParameter, "name is required", nil, nil)
	}
	script := psReadStateBody + `
try {
  $name = ` + psQuote(name) + `
  $st = Read-ServiceState $name
  if (-not $st) { Emit-OK $null; return }
  Emit-OK $st
} catch {
  $msg  = $_.Exception.Message
  $kind = Classify $msg
  Emit-Err $kind $msg @{}
}
`
	resp, err := s.runEnvelope(ctx, "Read", name, script)
	if err != nil {
		if errors.Is(err, ErrServiceNotFound) {
			return nil, nil
		}
		return nil, err
	}
	if len(resp.Data) == 0 || string(resp.Data) == "null" {
		return nil, nil
	}
	var d stateData
	if jerr := json.Unmarshal(resp.Data, &d); jerr != nil {
		return nil, NewServiceError(ServiceErrorUnknown, "invalid read payload", jerr, nil)
	}
	return normaliseState(&d), nil
}

// -----------------------------------------------------------------------------
// Update
// -----------------------------------------------------------------------------

// Update applies in-place configuration changes. BinaryPath is ForceNew and
// must not be mutated here; any non-empty input.BinaryPath is ignored.
func (s *ServiceClient) Update(ctx context.Context, name string, input ServiceInput) (*ServiceState, error) {
	if name == "" {
		return nil, NewServiceError(ServiceErrorInvalidParameter, "name is required", nil, nil)
	}
	// Trim the account once (review LOW-1), mirroring Create: the script
	// $account literal must be the canonical spelling the Go guard (and
	// the padding-sensitive PowerShell $isBuiltin check) evaluated.
	// input is taken by value and the returned state is projected from
	// the host read, so mutating this copy cannot corrupt caller state.
	input.ServiceAccount = strings.TrimSpace(input.ServiceAccount)
	if err := validateServiceAccountPassword(input.ServiceAccount, input.ServicePassword); err != nil {
		return nil, err
	}
	startType := input.StartType
	if startType == "" {
		startType = "Automatic"
	}
	setSvcStart := startType
	if setSvcStart == "AutomaticDelayedStart" {
		setSvcStart = "Automatic"
	}

	// Dependencies == nil means "do not touch". Empty slice means "clear".
	depsMode := "skip"
	depArg := ""
	if input.Dependencies != nil {
		if len(input.Dependencies) == 0 {
			depsMode = "clear"
			depArg = "/"
		} else {
			depsMode = "set"
			depArg = strings.Join(trimDependencyNames(input.Dependencies), "/")
		}
	}

	script := psReadStateBody + `
try {
  $name     = ` + psQuote(name) + `
  $display  = ` + psQuote(input.DisplayName) + `
  $desc     = ` + psQuote(input.Description) + `
  $stype    = ` + psQuote(setSvcStart) + `
  $finalStart = ` + psQuote(startType) + `
  $account  = ` + psQuote(input.ServiceAccount) + `
  # service_password is read from stdin (never embedded in the script body, see ADR-LU-3 pattern).
  $password = [Console]::In.ReadLine()
  if ($null -eq $password) { $password = '' }
  $depsMode = ` + psQuote(depsMode) + `
  $depArg   = ` + psQuote(depArg) + `

  $existing = Get-Service -Name $name -ErrorAction SilentlyContinue
  if (-not $existing) { Emit-Err 'not_found' "service '$name' does not exist" @{}; return }

  # Issue #624 defence-in-depth (mirrors validateServiceAccountPassword):
  # refuse a non-built-in account without a password before Set-Service
  # mutates anything, instead of reaching sc.exe config obj=
  # passwordlessly below. An empty $account (unchanged account omitted by
  # the provider) skips both credential branches and leaves the stored
  # account+credential untouched.
  $isBuiltin = ($account -ieq 'LocalSystem') -or ($account -like 'NT AUTHORITY\*')
  if ($account -and -not $password -and -not $isBuiltin) { Emit-Err 'invalid_parameter' ("service_account '" + $account + "' is not a built-in account (LocalSystem, NT AUTHORITY\*) and requires a password; refusing to apply it passwordlessly") @{}; return }

  # Set-Service handles display_name, description, and start_type only.
  $setArgs = @{ Name = $name; StartupType = $stype }
  if ($display) { $setArgs['DisplayName'] = $display }
  if ($desc) { $setArgs['Description'] = $desc }
  Set-Service @setArgs

  # Win32_Service.Change updates the service account without putting the
  # password on sc.exe's command line. Set-Service has no Credential parameter.
  # Return codes are WMI Win32_Service.Change values (0=success, 2=access
  # denied, 15=service logon failed, 21=invalid parameter, 22=invalid account
  # name), not sc.exe exit codes (5/87).
  if ($account -and $password) {
    $svcCim = Get-CimInstance Win32_Service -Filter ("Name='$name'") -ErrorAction Stop
    $change = Invoke-CimMethod -InputObject $svcCim -MethodName Change -Arguments @{ StartName = $account; StartPassword = $password } -ErrorAction Stop
    $changeCode = [int]$change.ReturnValue
    if ($changeCode -ne 0) {
      $changeKind = switch ($changeCode) { 2 { 'permission_denied' } 15 { 'invalid_parameter' } 21 { 'invalid_parameter' } 22 { 'invalid_parameter' } default { 'unknown' } }
      Emit-Err $changeKind ("Win32_Service.Change returned " + $changeCode + "; verify the service account name and password") @{ win32_code = $changeCode }
      return
    }
  } elseif ($account) {
    # Built-in account only (LocalSystem / NT AUTHORITY\*): non-built-in
    # accounts without a password are refused above (and Go-side).
    $out = & sc.exe config $name obj= $account 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { Emit-Err (Classify $out) ("sc.exe config obj= failed: " + $out.Trim()) @{}; return }
  }

  if ($finalStart -eq 'AutomaticDelayedStart') {
    $out = & sc.exe config $name start= delayed-auto 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { Emit-Err (Classify $out) ("sc.exe delayed-auto failed: " + $out.Trim()) @{}; return }
  }

  if ($depsMode -ne 'skip') {
    $out = & sc.exe config $name depend= $depArg 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { Emit-Err (Classify $out) ("sc.exe depend= failed: " + $out.Trim()) @{}; return }
  }

  $st = Read-ServiceState $name
  if (-not $st) { Emit-Err 'not_found' "service disappeared after update" @{}; return }
  Emit-OK $st
} catch {
  $msg  = $_.Exception.Message
  $kind = Classify $msg
  Emit-Err $kind $msg @{}
}
`
	// service_password is piped on stdin; passing "" + "\n" when no password
	// is required is intentional and harmless (see Create).
	//
	// As in Create, script-level failures before Read-ServiceState return a
	// nil state (no re-read, no rollback); only reconcileStatus failures
	// return (state, err) for provider-side taint (issue #341).
	resp, err := s.runEnvelopeWithInput(ctx, "Update", name, script, input.ServicePassword+"\n")
	if err != nil {
		return nil, err
	}
	var d stateData
	if jerr := json.Unmarshal(resp.Data, &d); jerr != nil {
		return nil, NewServiceError(ServiceErrorUnknown, "invalid update payload", jerr, nil)
	}
	state := normaliseState(&d)

	if input.DesiredStatus != "" {
		if err := s.reconcileStatus(ctx, name, input.DesiredStatus); err != nil {
			return state, err
		}
		if ns, rerr := s.Read(ctx, name); rerr == nil && ns != nil {
			state = ns
		}
	}
	return state, nil
}

// -----------------------------------------------------------------------------
// Delete (SS11: Stop → WaitForStatus → Remove)
// -----------------------------------------------------------------------------

// Delete stops and removes the service. Win32 1060 (not found) is success.
func (s *ServiceClient) Delete(ctx context.Context, name string) error {
	if name == "" {
		return NewServiceError(ServiceErrorInvalidParameter, "name is required", nil, nil)
	}
	waitSec := int(s.c.cfg.Timeout / time.Second)
	if waitSec < 10 {
		waitSec = 30
	}

	script := `
try {
  $name = ` + psQuote(name) + `
  $waitSec = ` + fmt.Sprintf("%d", waitSec) + `

  $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
  if (-not $svc) { Emit-OK @{ deleted = $true; already_absent = $true }; return }

  if ($svc.Status -eq 'Running' -or $svc.Status -eq 'Paused') {
    try { Stop-Service -Name $name -Force -ErrorAction Stop } catch {
      $m = $_.Exception.Message
      if ($m -notmatch '1062') { Emit-Err (Classify $m) $m @{}; return }
    }
    try {
      $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds($waitSec))
    } catch {
      Emit-Err 'timeout' ("service '$name' did not stop within $waitSec s") @{ elapsed = ($waitSec.ToString() + 's') }
      return
    }
  }

  if (Get-Command Remove-Service -ErrorAction SilentlyContinue) {
    try { Remove-Service -Name $name -ErrorAction Stop } catch {
      $m = $_.Exception.Message
      if ($m -match '1060') { Emit-OK @{ deleted = $true; already_absent = $true }; return }
      Emit-Err (Classify $m) $m @{}; return
    }
  } else {
    $out = & sc.exe delete $name 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
      if ($out -match '1060') { Emit-OK @{ deleted = $true; already_absent = $true }; return }
      Emit-Err (Classify $out) ("sc.exe delete failed: " + $out.Trim()) @{}; return
    }
  }
  Emit-OK @{ deleted = $true }
} catch {
  $msg  = $_.Exception.Message
  $kind = Classify $msg
  if ($kind -eq 'not_found') { Emit-OK @{ deleted = $true; already_absent = $true }; return }
  Emit-Err $kind $msg @{}
}
`
	_, err := s.runEnvelope(ctx, "Delete", name, script)
	if err != nil {
		if errors.Is(err, ErrServiceNotFound) {
			return nil
		}
		return err
	}
	return nil
}

// -----------------------------------------------------------------------------
// StartService / StopService / PauseService
// -----------------------------------------------------------------------------

// StartService starts the named service.
func (s *ServiceClient) StartService(ctx context.Context, name string) error {
	return s.runStateOp(ctx, "Start", name, `
  try {
    Start-Service -Name $name -ErrorAction Stop
    $svc = Get-Service -Name $name
    $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds($waitSec))
    Emit-OK @{ status = 'Running' }
  } catch {
    $m = $_.Exception.Message
    if ($m -match '1056') { Emit-Err 'already_running' $m @{}; return }
    if ($m -match '1058') { Emit-Err 'disabled' $m @{}; return }
    $k = Classify $m
    if ($k -eq 'unknown' -and $m -match 'time') { $k = 'timeout' }
    Emit-Err $k $m @{}
  }`)
}

// StopService stops the named service (cascades to dependents).
func (s *ServiceClient) StopService(ctx context.Context, name string) error {
	return s.runStateOp(ctx, "Stop", name, `
  try {
    Stop-Service -Name $name -Force -ErrorAction Stop
    $svc = Get-Service -Name $name
    $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds($waitSec))
    Emit-OK @{ status = 'Stopped' }
  } catch {
    $m = $_.Exception.Message
    if ($m -match '1062') { Emit-Err 'not_running' $m @{}; return }
    $k = Classify $m
    if ($k -eq 'unknown' -and $m -match 'time') { $k = 'timeout' }
    Emit-Err $k $m @{}
  }`)
}

// PauseService suspends the named service. EC-13: verifies CanPauseAndContinue.
func (s *ServiceClient) PauseService(ctx context.Context, name string) error {
	return s.runStateOp(ctx, "Pause", name, `
  try {
    $svc = Get-Service -Name $name -ErrorAction Stop
    if (-not $svc.CanPauseAndContinue) {
      Emit-Err 'invalid_parameter' ("service '$name' does not support Pause (CanPauseAndContinue=false, EC-13)") @{}
      return
    }
    Suspend-Service -Name $name -ErrorAction Stop
    $svc.WaitForStatus('Paused', [TimeSpan]::FromSeconds($waitSec))
    Emit-OK @{ status = 'Paused' }
  } catch {
    $m = $_.Exception.Message
    $k = Classify $m
    if ($k -eq 'unknown' -and $m -match 'time') { $k = 'timeout' }
    Emit-Err $k $m @{}
  }`)
}

// runStateOp factors the body used by Start/Stop/Pause.
func (s *ServiceClient) runStateOp(ctx context.Context, op, name, body string) error {
	waitSec := int(s.c.cfg.Timeout / time.Second)
	if waitSec < 10 {
		waitSec = 30
	}
	script := `
$name    = ` + psQuote(name) + `
$waitSec = ` + fmt.Sprintf("%d", waitSec) + `
` + body + "\n"
	_, err := s.runEnvelope(ctx, op, name, script)
	return err
}

// reconcileStatus dispatches to Start / Stop / Pause based on desired. Idempotent
// "already in target state" responses are swallowed.
func (s *ServiceClient) reconcileStatus(ctx context.Context, name, desired string) error {
	var err error
	switch desired {
	case "Running":
		err = s.StartService(ctx, name)
		if errors.Is(err, ErrServiceRunning) {
			return nil
		}
	case "Stopped":
		err = s.StopService(ctx, name)
		if errors.Is(err, ErrServiceNotRunning) {
			return nil
		}
	case "Paused":
		err = s.PauseService(ctx, name)
	default:
		return NewServiceError(ServiceErrorInvalidParameter,
			fmt.Sprintf("unknown desired status %q", desired), nil, nil)
	}
	return err
}
