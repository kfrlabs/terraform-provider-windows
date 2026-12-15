// Package winclient: OpenSSH Server (sshd) management over SSH.
//
// All operations execute PowerShell scripts wrapped in a JSON envelope
// (Emit-OK/Emit-Err via psEnvelopePrelude) so stdout is machine-parseable
// regardless of the Windows locale. Error classification goes through
// Classify-SSHServer (backed by the shared Classify-ByPatterns helper).
//
// Failure model:
//   - All sshd_config writes go through a temp file + `sshd -t`
//     validation + rename; rollback on failure, and sshd is never
//     restarted with an unvalidated config.
//   - Host keys are generated with ssh-keygen -A when missing and their
//     ACLs are repaired with icacls to SYSTEM/Administrators-only (a
//     ContainerAdministrator-owned key is rejected by sshd as "permissions
//     are too open").
//   - Changing the port or the in-use auth method drops the provider's own
//     SSH session: the apply completes server-side first, then the client
//     reconnects with the new endpoint/credentials.
//
// Security invariants:
//   - User-supplied values (directives, keys, usernames) are interpolated
//     only via psQuote (single-quoted PS literal) — no raw concatenation
//     of user input. Port is a validated integer literal.
//   - All scripts are sent via -EncodedCommand (UTF-16LE base64) by
//     Client.RunPowerShell.
package winclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// SSHServerClientImpl is the PowerShell/SSH-backed SSHServerClient.
type SSHServerClientImpl struct {
	c *Client
}

// NewSSHServerClient constructs an SSHServerClientImpl wrapping the given SSH Client.
func NewSSHServerClient(c *Client) *SSHServerClientImpl {
	return &SSHServerClientImpl{c: c}
}

// runSSHServerPowerShell is the hook used to execute PowerShell scripts on
// the remote host. It is a package-level variable so tests can substitute a
// deterministic, in-memory fake for the real SSH transport. Production code
// must not reassign this outside tests.
var runSSHServerPowerShell = func(ctx context.Context, c *Client, script string) (string, string, error) {
	return c.RunPowerShell(ctx, script)
}

// sshServerPSResponse is the unmarshalled JSON envelope produced by
// Emit-OK/Emit-Err. It aliases the shared Envelope type so every resource
// parses the same shape through runEnvelope.
type sshServerPSResponse = Envelope

// sshServerData mirrors the JSON object returned by the read/apply/delete
// PowerShell scripts.
type sshServerData struct {
	Found                bool              `json:"found"`
	Port                 int64             `json:"port"`
	PasswordAuth         bool              `json:"password_authentication"`
	PubkeyAuth           bool              `json:"pubkey_authentication"`
	PermitEmptyPasswords bool              `json:"permit_empty_passwords"`
	StrictModes          bool              `json:"strict_modes"`
	ServiceStartup       string            `json:"service_startup"`
	ServiceState         string            `json:"service_state"`
	FirewallEnabled      bool              `json:"firewall_enabled"`
	AuthorizedKeys       map[string]string `json:"authorized_keys"`
	HostKeyFingerprints  []string          `json:"host_key_fingerprints"`
	Restarted            bool              `json:"restarted"`
}

// runScript executes a PS script and parses the JSON envelope through the
// shared runEnvelope helper.
func (s *SSHServerClientImpl) runScript(ctx context.Context, op, script string) (*sshServerPSResponse, error) {
	baseContext := map[string]string{"host": s.c.cfg.Host, "resource": "windows_ssh_server"}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runSSHServerPowerShell(ctx, s.c, full)
		},
		op, script, "", baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage != EnvelopeStageRemote {
		return nil, &SSHServerError{Resource: "windows_ssh_server",
			Kind:    string(SSHServerErrorUnknown),
			Message: eerr.Message,
			Cause:   eerr.Cause,
			Context: eerr.Context,
		}
	}
	return resp, &SSHServerError{Resource: "windows_ssh_server",
		Kind:    string(mapSSHServerErrorKind(eerr.RemoteKind)),
		Message: eerr.Message,
		Context: eerr.Context,
	}
}

// mapSSHServerErrorKind translates the PS-side "kind" string to a typed
// SSHServerErrorKind.
func mapSSHServerErrorKind(k string) SSHServerErrorKind {
	switch k {
	case string(SSHServerErrorInvalidConfig),
		string(SSHServerErrorPermission),
		string(SSHServerErrorNotFound):
		return SSHServerErrorKind(k)
	default:
		return SSHServerErrorUnknown
	}
}

// sshServerYesNo renders a bool as the sshd_config yes/no literal.
func sshServerYesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// parseSSHServerYesNo parses an sshd_config yes/no value (case-insensitive,
// first token). Unknown values default to false.
func parseSSHServerYesNo(s string) bool {
	tok := strings.ToLower(strings.TrimSpace(s))
	if i := strings.IndexAny(tok, " \t"); i >= 0 {
		tok = tok[:i]
	}
	return tok == "yes" || tok == "true" || tok == "1"
}

// sshServerCanonical builds the canonical effective-directives string whose
// SHA256 is the config_hash. The PowerShell header builds the identical
// string for restart gating, so keep the two formats in sync.
func sshServerCanonical(port int64, pw, pub, permit, strict bool) string {
	return "Port=" + strconv.FormatInt(port, 10) +
		";PasswordAuthentication=" + sshServerYesNo(pw) +
		";PubkeyAuthentication=" + sshServerYesNo(pub) +
		";PermitEmptyPasswords=" + sshServerYesNo(permit) +
		";StrictModes=" + sshServerYesNo(strict)
}

// sshServerConfigHash returns the hex SHA256 of the canonical
// effective-directives string, for drift detection and restart gating.
func sshServerConfigHash(port int64, pw, pub, permit, strict bool) string {
	sum := sha256.Sum256([]byte(sshServerCanonical(port, pw, pub, permit, strict)))
	return hex.EncodeToString(sum[:])
}

// stateFromData converts parsed script output into an SSHServerState,
// recomputing ConfigHash in Go so it is stable across calls.
func stateFromData(d *sshServerData) *SSHServerState {
	fps := d.HostKeyFingerprints
	if fps == nil {
		fps = []string{}
	}
	keys := d.AuthorizedKeys
	if keys == nil {
		keys = map[string]string{}
	}
	st := &SSHServerState{
		ID:                     SSHServerSingletonID,
		Port:                   d.Port,
		PasswordAuthentication: d.PasswordAuth,
		PubkeyAuthentication:   d.PubkeyAuth,
		PermitEmptyPasswords:   d.PermitEmptyPasswords,
		StrictModes:            d.StrictModes,
		ServiceStartup:         d.ServiceStartup,
		ServiceState:           d.ServiceState,
		FirewallEnabled:        d.FirewallEnabled,
		AuthorizedKeys:         keys,
		HostKeyFingerprints:    fps,
	}
	st.ConfigHash = sshServerConfigHash(st.Port, st.PasswordAuthentication, st.PubkeyAuthentication, st.PermitEmptyPasswords, st.StrictModes)
	return st
}

// validateSSHServerInput rejects out-of-range ports, unknown service
// enums and unsafe usernames before any remote call.
func validateSSHServerInput(input SSHServerInput) error {
	if input.Port != nil && (*input.Port < 1 || *input.Port > 65535) {
		return NewSSHServerError(SSHServerErrorInvalidConfig,
			fmt.Sprintf("port must be between 1 and 65535, got %d", *input.Port), nil, nil)
	}
	switch input.ServiceStartup {
	case "", SSHServerStartupAutomatic, SSHServerStartupManual, SSHServerStartupDisabled:
	default:
		return NewSSHServerError(SSHServerErrorInvalidConfig,
			fmt.Sprintf("service_startup must be Automatic, Manual or Disabled, got %q", input.ServiceStartup), nil, nil)
	}
	switch input.ServiceState {
	case "", SSHServerStateRunning, SSHServerStateStopped:
	default:
		return NewSSHServerError(SSHServerErrorInvalidConfig,
			fmt.Sprintf("service_state must be running or stopped, got %q", input.ServiceState), nil, nil)
	}
	for u := range input.AuthorizedKeys {
		if err := validateSSHServerUsername(u); err != nil {
			return err
		}
	}
	return nil
}

// validateSSHServerUsername rejects authorized_keys usernames that could
// escape the intended key path (path traversal) or that Windows cannot
// resolve. DOMAIN\user is accepted (at most one backslash separator); each
// part must be non-empty, must not contain /:*?"<>|, must not be "." or
// "..", must not have leading/trailing spaces or dots, and the short
// (SAM) name is capped at 20 characters.
func validateSSHServerUsername(u string) error {
	invalid := func(reason string) error {
		return NewSSHServerError(SSHServerErrorInvalidConfig,
			fmt.Sprintf("authorized_keys username %q is invalid: %s", u, reason), nil, nil)
	}
	if strings.TrimSpace(u) == "" {
		return invalid("must not be empty or whitespace-only")
	}
	if u != strings.TrimSpace(u) {
		return invalid("must not have leading or trailing whitespace")
	}
	parts := strings.Split(u, "\\")
	if len(parts) > 2 {
		return invalid("at most one domain separator (\\) is allowed")
	}
	for _, p := range parts {
		if p == "" {
			return invalid("domain and username parts must both be non-empty")
		}
		if p == "." || p == ".." {
			return invalid("must not be \".\" or \"..\"")
		}
		if strings.HasSuffix(p, " ") || strings.HasSuffix(p, ".") {
			return invalid("must not end with a space or dot")
		}
		if strings.ContainsAny(p, "/:*?\"<>|") {
			return invalid("must not contain any of /:*?\"<>|")
		}
		for _, r := range p {
			if r < 0x20 {
				return invalid("must not contain control characters")
			}
		}
	}
	if short := parts[len(parts)-1]; len(short) > 20 {
		return invalid("short name must be at most 20 characters (SAM limit)")
	}
	return nil
}

// ---------------------------------------------------------------------------
// PowerShell header: shared helpers (envelope + classifier + sshd helpers)
// ---------------------------------------------------------------------------

// psSSHServerHeader composes the shared envelope/classifier preludes with the
// resource-specific Classify-SSHServer function and the sshd helpers used by
// every script body. Bodies must never redefine Emit-OK/Emit-Err.
const psSSHServerHeader = psEnvelopePrelude + psClassifyPrelude + psSSHServerRemainder

// psSSHServerRemainder holds Classify-SSHServer plus all shared sshd
// helpers. Globals are always written before the first Match block; Match
// blocks and unknown directives are preserved verbatim.
const psSSHServerRemainder = `
function Classify-SSHServer([string]$Msg) {
  return (Classify-ByPatterns $Msg @(
    @('Access is denied|UnauthorizedAccess|PermissionDenied|OpenError|requires elevation|icacls.*denied|Set-Acl.*denied', 'permission_denied'),
    @('service was not found|service does not exist|sshd service.*not installed|sshd_config not found|OpenSSH.*not installed|Cannot find.*sshd', 'not_found'),
    @('Bad configuration|Invalid configuration|Directive.*bad|Missing privilege|sshd -t|validation failed|port.*between|startup.*Automatic|state.*running', 'invalid_config')
  ))
}

function Get-SshdExePath {
  try {
    $cmd = Get-Command sshd.exe -ErrorAction Stop
    return $cmd.Source
  } catch {}
  $cand = Join-Path $env:ProgramFiles 'OpenSSH\sshd.exe'
  if (Test-Path $cand) { return $cand }
  return $null
}

function Get-KeygenExePath {
  try {
    $cmd = Get-Command ssh-keygen.exe -ErrorAction Stop
    return $cmd.Source
  } catch {}
  $cand = Join-Path $env:ProgramFiles 'OpenSSH\ssh-keygen.exe'
  if (Test-Path $cand) { return $cand }
  return $null
}

function Get-SSHGlobals([string]$CfgPath) {
  $raw = Get-Content -Path $CfgPath -Raw -ErrorAction Stop
  $lines = @($raw -split "\r?\n")
  $matchIdx = -1
  for ($i = 0; $i -lt $lines.Count; $i++) {
    if ($lines[$i] -match '^\s*Match\b') { $matchIdx = $i; break }
  }
  if ($matchIdx -lt 0) { $matchIdx = $lines.Count }
  $globals = @($lines | Select-Object -First $matchIdx)
  $tail = @()
  if ($matchIdx -lt $lines.Count) { $tail = @($lines | Select-Object -Skip $matchIdx) }
  $vals = @{}
  foreach ($ln in $globals) {
    $t = $ln.Trim()
    if ($t -eq '' -or $t.StartsWith('#')) { continue }
    if ($t -match '^(?i)(Port|PasswordAuthentication|PubkeyAuthentication|PermitEmptyPasswords|StrictModes)\s+(.+?)\s*$') {
      $vals[$Matches[1].ToLower()] = $Matches[2].Trim()
    }
  }
  return @{ Values = $vals; Globals = $globals; Tail = $tail }
}

function Get-EffectiveDirectives([hashtable]$Vals) {
  $port = 22
  if ($Vals.ContainsKey('port')) {
    $n = 0
    if ([int]::TryParse((($Vals['port'] -split '\s+')[0]), [ref]$n)) { $port = $n }
  }
  $pw = 'yes'; if ($Vals.ContainsKey('passwordauthentication')) { $pw = (($Vals['passwordauthentication'] -split '\s+')[0]).ToLower() }
  $pub = 'yes'; if ($Vals.ContainsKey('pubkeyauthentication')) { $pub = (($Vals['pubkeyauthentication'] -split '\s+')[0]).ToLower() }
  $permit = 'no'; if ($Vals.ContainsKey('permitemptypasswords')) { $permit = (($Vals['permitemptypasswords'] -split '\s+')[0]).ToLower() }
  $strict = 'yes'; if ($Vals.ContainsKey('strictmodes')) { $strict = (($Vals['strictmodes'] -split '\s+')[0]).ToLower() }
  return @{
    Port = $port
    PasswordAuthentication = ($pw -eq 'yes' -or $pw -eq 'true' -or $pw -eq '1')
    PubkeyAuthentication = ($pub -eq 'yes' -or $pub -eq 'true' -or $pub -eq '1')
    PermitEmptyPasswords = ($permit -eq 'yes' -or $permit -eq 'true' -or $permit -eq '1')
    StrictModes = ($strict -eq 'yes' -or $strict -eq 'true' -or $strict -eq '1')
  }
}

function Get-CanonicalHash([hashtable]$Eff) {
  $yn = { param($b) if ($b) { 'yes' } else { 'no' } }
  $canon = ('Port=' + $Eff.Port + ';PasswordAuthentication=' + (& $yn $Eff.PasswordAuthentication) + ';PubkeyAuthentication=' + (& $yn $Eff.PubkeyAuthentication) + ';PermitEmptyPasswords=' + (& $yn $Eff.PermitEmptyPasswords) + ';StrictModes=' + (& $yn $Eff.StrictModes))
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($canon)
  $h = [System.Security.Cryptography.SHA256]::Create()
  return (([System.BitConverter]::ToString($h.ComputeHash($bytes)) -replace '-', '').ToLower())
}

function Get-ServiceInfo {
  $svc = Get-Service -Name sshd -ErrorAction SilentlyContinue
  if (-not $svc) { return $null }
  $state = 'stopped'
  if ($svc.Status -eq 'Running') { $state = 'running' }
  $startup = 'Automatic'
  try {
    $cim = Get-CimInstance Win32_Service -Filter "Name='sshd'" -ErrorAction Stop
    switch ($cim.StartMode) {
      'Auto' { $startup = 'Automatic' }
      'Manual' { $startup = 'Manual' }
      'Disabled' { $startup = 'Disabled' }
      default { $startup = $cim.StartMode }
    }
  } catch {}
  return @{ Startup = $startup; State = $state }
}

function Get-FirewallPresent([string]$FwName, [int]$Port) {
  try {
    $rules = @(Get-NetFirewallRule -DisplayName $FwName -ErrorAction Stop)
    if ($rules.Count -eq 0) { return $false }
    foreach ($r in $rules) {
      try { $filters = @($r | Get-NetFirewallPortFilter -ErrorAction Stop) }
      catch { continue }
      foreach ($f in $filters) {
        foreach ($lp in @($f.LocalPort)) {
          if ([string]$lp -eq [string]$Port) { return $true }
        }
      }
    }
    return $false
  } catch { return $false }
}

function Get-HostKeyFingerprints([string]$SSHDir, [string]$Keygen) {
  $out = @()
  if (-not $Keygen) { return $out }
  $pubs = @(Get-ChildItem -Path $SSHDir -Filter 'ssh_host_*_key.pub' -ErrorAction SilentlyContinue)
  foreach ($p in $pubs) {
    try {
      $line = (& $Keygen -l -f $p.FullName 2>$null | Out-String).Trim()
      if ($line -ne '') { $out += $line }
    } catch {}
  }
  return $out
}

function Test-IsAdminUser([string]$User) {
  $short = ($User -split '\\')[-1]
  try {
    $members = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop | ForEach-Object { $_.Name })
    foreach ($m in $members) {
      if ($m -eq $User -or ($m -split '\\')[-1] -eq $short) { return $true }
    }
  } catch {}
  return $false
}

function Get-UserProfileDir([string]$User) {
  $short = ($User -split '\\')[-1]
  try {
    $lu = Get-LocalUser -Name $short -ErrorAction Stop
    $sid = $lu.SID.Value
    $prof = Get-CimInstance Win32_UserProfile -Filter ("SID='" + $sid + "'") -ErrorAction Stop
    if ($prof -and $prof.LocalPath -and (Test-Path $prof.LocalPath)) { return $prof.LocalPath }
  } catch {}
  $cand = Join-Path $env:SystemDrive ('Users\' + $short)
  return $cand
}

function Set-StrictKeyAcl([string]$Path, [string[]]$ExtraUsers) {
  & icacls.exe $Path /inheritance:r /grant:r 'SYSTEM:(F)' /grant:r 'Administrators:(F)' 2>&1 | Out-Null
  foreach ($u in $ExtraUsers) {
    & icacls.exe $Path /grant:r ($u + ':(R,W)') 2>&1 | Out-Null
  }
}

function Repair-HostKeyAcls([string]$SSHDir) {
  $privs = @(Get-ChildItem -Path $SSHDir -Filter 'ssh_host_*_key' -ErrorAction SilentlyContinue | Where-Object { -not $_.Name.EndsWith('.pub') })
  foreach ($k in $privs) {
    try { & icacls.exe $k.FullName /setowner 'SYSTEM' 2>&1 | Out-Null } catch {}
    Set-StrictKeyAcl $k.FullName @()
  }
}

function Read-ManagedKeys([string]$SSHDir, [string]$AdminKeys) {
  $result = @{}
  if (Test-Path $AdminKeys) {
    $content = (Get-Content -Path $AdminKeys -Raw -ErrorAction SilentlyContinue)
    if ($null -eq $content) { $content = '' }
    $cur = $null
    $buf = @()
    foreach ($ln in ($content -split "\r?\n")) {
      if ($ln -match '^# BEGIN terraform windows_ssh_server user:(.+)$') {
        $cur = $Matches[1].Trim()
        $buf = @()
        continue
      }
      if ($ln -match '^# END terraform windows_ssh_server user:(.+)$') {
        if ($cur) { $result[$cur] = (($buf -join "\n").Trim()) }
        $cur = $null
        $buf = @()
        continue
      }
      if ($cur) { $buf += $ln }
    }
  }
  $usersDir = Join-Path $env:SystemDrive 'Users'
  $dirs = @(Get-ChildItem -Path $usersDir -Directory -ErrorAction SilentlyContinue)
  foreach ($d in $dirs) {
    $name = $d.Name
    if ($result.ContainsKey($name)) { continue }
    if (Test-IsAdminUser $name) { continue }
    $f = Join-Path $d.FullName '.ssh\authorized_keys'
    if (Test-Path $f) {
      # Per-user files carry the same BEGIN/END managed markers as the
      # shared administrators file; files without a marker for this user
      # are unmanaged and must never be imported into state (otherwise a
      # later destroy would delete keys Terraform never managed).
      $c = (Get-Content -Path $f -Raw -ErrorAction SilentlyContinue)
      if ($null -eq $c) { $c = '' }
      $inManaged = $false
      $sawMarker = $false
      $buf = @()
      foreach ($ln in ($c -split "\r?\n")) {
        if ($ln -match '^# BEGIN terraform windows_ssh_server user:(.+)$') {
          if ($Matches[1].Trim() -eq $name) { $inManaged = $true; $sawMarker = $true; $buf = @() }
          continue
        }
        if ($ln -match '^# END terraform windows_ssh_server user:(.+)$') {
          if ($Matches[1].Trim() -eq $name) { $inManaged = $false }
          continue
        }
        if ($inManaged) { $buf += $ln }
      }
      if ($sawMarker) { $result[$name] = (($buf -join "\n").Trim()) }
    }
  }
  return $result
}
`

// ---------------------------------------------------------------------------
// Read script
// ---------------------------------------------------------------------------

// psSSHServerReadBody gathers the live sshd state without mutating anything.
// Emits ok=false/found=false when sshd is absent so the caller can surface
// not_found.
const psSSHServerReadBody = `
& {
  try {
    $CfgPath = Join-Path $env:ProgramData 'ssh\sshd_config'
    $SSHDir = Split-Path $CfgPath
    $AdminKeys = Join-Path $SSHDir 'administrators_authorized_keys'
    $FwName = 'Terraform windows_ssh_server sshd'
    $svc = Get-Service -Name sshd -ErrorAction SilentlyContinue
    if ((-not $svc) -or (-not (Test-Path $CfgPath))) {
      Emit-OK @{ found = $false }
      return
    }
    $parsed = Get-SSHGlobals $CfgPath
    $eff = Get-EffectiveDirectives $parsed.Values
    $info = Get-ServiceInfo
    if (-not $info) { Emit-OK @{ found = $false }; return }
    $fw = Get-FirewallPresent $FwName $eff.Port
    $keys = Read-ManagedKeys $SSHDir $AdminKeys
    $fps = @(Get-HostKeyFingerprints $SSHDir (Get-KeygenExePath))
    Emit-OK @{
      found = $true
      port = $eff.Port
      password_authentication = $eff.PasswordAuthentication
      pubkey_authentication = $eff.PubkeyAuthentication
      permit_empty_passwords = $eff.PermitEmptyPasswords
      strict_modes = $eff.StrictModes
      service_startup = $info.Startup
      service_state = $info.State
      firewall_enabled = $fw
      authorized_keys = $keys
      host_key_fingerprints = $fps
      restarted = $false
    }
  } catch {
    Emit-Err (Classify-SSHServer $_.Exception.Message) $_.Exception.Message @{}
  }
}
`

// ---------------------------------------------------------------------------
// Apply script (Create + Update share it; nil desired values leave host)
// ---------------------------------------------------------------------------

// Placeholders: @@PORT@@ (int literal or $null), @@PW@@/@@PUB@@/@@PERMIT@@/@@STRICT@@
// ('yes'/'no' PS-quoted or $null), @@STARTUP@@/@@STATE@@ (PS-quoted or $null),
// @@FW@@ ($true/$false/$null), @@KEYS@@ (PS hashtable literal or $null).
const psSSHServerApplyBody = `
& {
  try {
    $CfgPath = Join-Path $env:ProgramData 'ssh\sshd_config'
    $SSHDir = Split-Path $CfgPath
    $AdminKeys = Join-Path $SSHDir 'administrators_authorized_keys'
    $FwName = 'Terraform windows_ssh_server sshd'
    $DesiredPort = @@PORT@@
    $DesiredPW = @@PW@@
    $DesiredPub = @@PUB@@
    $DesiredPermit = @@PERMIT@@
    $DesiredStrict = @@STRICT@@
    $DesiredStartup = @@STARTUP@@
    $DesiredState = @@STATE@@
    $DesiredFW = @@FW@@
    $DesiredKeys = @@KEYS@@

    $Sshd = Get-SshdExePath
    if (-not $Sshd) { Emit-Err 'not_found' 'OpenSSH Server (sshd.exe) is not installed on the target host.' @{}; return }
    $svc = Get-Service -Name sshd -ErrorAction SilentlyContinue
    if (-not $svc) { Emit-Err 'not_found' 'OpenSSH Server (sshd service) is not installed on the target host.' @{}; return }
    if (-not (Test-Path $CfgPath)) { Emit-Err 'not_found' ('sshd_config not found at ' + $CfgPath) @{}; return }

    $parsed = Get-SSHGlobals $CfgPath
    $eff = Get-EffectiveDirectives $parsed.Values
    if ($null -ne $DesiredPort) { $eff.Port = $DesiredPort }
    if ($null -ne $DesiredPW) { $eff.PasswordAuthentication = ($DesiredPW -eq 'yes') }
    if ($null -ne $DesiredPub) { $eff.PubkeyAuthentication = ($DesiredPub -eq 'yes') }
    if ($null -ne $DesiredPermit) { $eff.PermitEmptyPasswords = ($DesiredPermit -eq 'yes') }
    if ($null -ne $DesiredStrict) { $eff.StrictModes = ($DesiredStrict -eq 'yes') }

    $oldHash = Get-CanonicalHash (Get-EffectiveDirectives $parsed.Values)
    $newHash = Get-CanonicalHash $eff
    $configChanged = ($oldHash -ne $newHash)
    $restarted = $false

    if ($configChanged) {
      $yn = { param($b) if ($b) { 'yes' } else { 'no' } }
      $managed = @(
        ('Port ' + $eff.Port),
        ('PasswordAuthentication ' + (& $yn $eff.PasswordAuthentication)),
        ('PubkeyAuthentication ' + (& $yn $eff.PubkeyAuthentication)),
        ('PermitEmptyPasswords ' + (& $yn $eff.PermitEmptyPasswords)),
        ('StrictModes ' + (& $yn $eff.StrictModes))
      )
      $kept = @()
      foreach ($ln in $parsed.Globals) {
        $t = $ln.Trim()
        if ($t -match '^(?i)(Port|PasswordAuthentication|PubkeyAuthentication|PermitEmptyPasswords|StrictModes)\s+.+$') { continue }
        $kept += $ln
      }
      $newLines = @($kept + $managed)
      if ($parsed.Tail.Count -gt 0) { $newLines = @($newLines + $parsed.Tail) }
      $newContent = ($newLines -join "\r\n")
      $tmp = Join-Path $SSHDir ('sshd_config.terraform.' + [System.Guid]::NewGuid().ToString('N'))
      try {
        Set-Content -Path $tmp -Value $newContent -Encoding ascii -Force -ErrorAction Stop
        & $Sshd -t -f $tmp 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) {
          Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue
          Emit-Err 'invalid_config' ('sshd -t rejected the new sshd_config (exit ' + $LASTEXITCODE + '); live config untouched.') @{}
          return
        }
        Move-Item -Path $tmp -Destination $CfgPath -Force -ErrorAction Stop
      } catch {
        Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue
        throw
      }
      & $Sshd -t 2>&1 | Out-Null
      if ($LASTEXITCODE -ne 0) {
        Emit-Err 'invalid_config' ('sshd -t rejects the live sshd_config after write (exit ' + $LASTEXITCODE + ').') @{}
        return
      }
    }

    $Keygen = Get-KeygenExePath
    if ($Keygen) {
      $have = @(Get-ChildItem -Path $SSHDir -Filter 'ssh_host_*_key' -ErrorAction SilentlyContinue | Where-Object { -not $_.Name.EndsWith('.pub') })
      if ($have.Count -eq 0) {
        & $Keygen -A 2>&1 | Out-Null
      }
      Repair-HostKeyAcls $SSHDir
    }

    if ($null -ne $DesiredKeys) {
      $adminUsers = @()
      $adminBlocks = @{}
      foreach ($uname in @($DesiredKeys.Keys)) {
        $content = [string]$DesiredKeys[$uname]
        if ($content) { $content = $content.Trim() } else { $content = '' }
        if (Test-IsAdminUser $uname) {
          $adminUsers += $uname
          $adminBlocks[$uname] = $content
        } else {
          $short = ($uname -split '\\')[-1]
          $base = Get-UserProfileDir $uname
          $sshDir = Join-Path $base '.ssh'
          $f = Join-Path $sshDir 'authorized_keys'
          # Split the existing file into unmanaged lines (preserved
          # verbatim) and the managed BEGIN/END block for this user.
          # Files without a managed block are unmanaged: an empty desired
          # value must leave them alone, never delete them.
          $unmanaged = @()
          if (Test-Path $f) {
            $prev = (Get-Content -Path $f -Raw -ErrorAction SilentlyContinue)
            if ($null -eq $prev) { $prev = '' }
            $inM = $false
            foreach ($ln in ($prev -split "\r?\n")) {
              if ($ln -match '^# BEGIN terraform windows_ssh_server user:(.+)$') {
                if ($Matches[1].Trim() -eq $uname) { $inM = $true; continue }
                $unmanaged += $ln; continue
              }
              if ($ln -match '^# END terraform windows_ssh_server user:(.+)$') {
                if ($Matches[1].Trim() -eq $uname) { $inM = $false; continue }
                $unmanaged += $ln; continue
              }
              if (-not $inM) { $unmanaged += $ln }
            }
          }
          if ($content -eq '') {
            $final = (($unmanaged -join "\r\n").Trim())
            if ($final -eq '') {
              if (Test-Path $f) { Remove-Item -Path $f -Force -ErrorAction SilentlyContinue }
            } else {
              Set-Content -Path $f -Value $final -Encoding ascii -Force -ErrorAction Stop
              Set-StrictKeyAcl $f @($uname, $short)
            }
          } else {
            $out = @($unmanaged)
            $out += @('# BEGIN terraform windows_ssh_server user:' + $uname, $content, '# END terraform windows_ssh_server user:' + $uname)
            $final = (($out -join "\r\n").Trim())
            if (-not (Test-Path $sshDir)) { New-Item -Path $sshDir -ItemType Directory -Force -ErrorAction Stop | Out-Null }
            Set-Content -Path $f -Value $final -Encoding ascii -NoNewline:$false -Force -ErrorAction Stop
            Set-StrictKeyAcl $f @($uname, $short)
          }
        }
      }
      $existing = ''
      if (Test-Path $AdminKeys) {
        $existing = (Get-Content -Path $AdminKeys -Raw -ErrorAction SilentlyContinue)
        if ($null -eq $existing) { $existing = '' }
      }
      $keptLines = @()
      $skip = $false
      $managedUsers = @($DesiredKeys.Keys)
      foreach ($ln in ($existing -split "\r?\n")) {
        if ($ln -match '^# BEGIN terraform windows_ssh_server user:(.+)$') {
          $bu = $Matches[1].Trim()
          if ($managedUsers -contains $bu) { $skip = $true; continue } else { $keptLines += $ln; $skip = $false; continue }
        }
        if ($ln -match '^# END terraform windows_ssh_server user:(.+)$') {
          if ($skip) { $skip = $false; continue }
          $keptLines += $ln
          continue
        }
        if (-not $skip) { $keptLines += $ln }
      }
      $out = @($keptLines)
      foreach ($uname in $adminUsers) {
        $content = [string]$adminBlocks[$uname]
        if ($content -eq '') { continue }
        $out += @('# BEGIN terraform windows_ssh_server user:' + $uname, $content, '# END terraform windows_ssh_server user:' + $uname)
      }
      $final = (($out -join "\r\n").Trim())
      $hadFile = Test-Path $AdminKeys
      if ($final -eq '') {
        if ($hadFile -and ($keptLines -join '').Trim() -eq '') { Remove-Item -Path $AdminKeys -Force -ErrorAction SilentlyContinue }
        elseif ($hadFile) { Set-Content -Path $AdminKeys -Value $final -Encoding ascii -Force -ErrorAction Stop }
      } else {
        if (-not (Test-Path $AdminKeys)) { New-Item -Path $AdminKeys -ItemType File -Force -ErrorAction Stop | Out-Null }
        Set-Content -Path $AdminKeys -Value $final -Encoding ascii -Force -ErrorAction Stop
        Set-StrictKeyAcl $AdminKeys @()
      }
    }

    if ($null -ne $DesiredFW) {
      $rules = @(Get-NetFirewallRule -DisplayName $FwName -ErrorAction SilentlyContinue)
      if ($DesiredFW) {
        if ($rules.Count -eq 0) {
          New-NetFirewallRule -DisplayName $FwName -Direction Inbound -Protocol TCP -LocalPort $eff.Port -Action Allow -ErrorAction Stop | Out-Null
        } else {
          Set-NetFirewallRule -DisplayName $FwName -LocalPort $eff.Port -ErrorAction Stop | Out-Null
        }
      } else {
        if ($rules.Count -gt 0) {
          Remove-NetFirewallRule -DisplayName $FwName -ErrorAction SilentlyContinue
        }
      }
    }

    if ($null -ne $DesiredStartup) {
      Set-Service -Name sshd -StartupType $DesiredStartup -ErrorAction Stop
    }
    if ($null -ne $DesiredState) {
      if ($DesiredState -eq 'running') { Start-Service -Name sshd -ErrorAction Stop }
      else { Stop-Service -Name sshd -Force -ErrorAction Stop }
    }
    if ($configChanged) {
      $nowStatus = (Get-Service -Name sshd -ErrorAction SilentlyContinue).Status.ToString()
      if ($nowStatus -eq 'Running' -and $DesiredState -ne 'stopped') {
        Restart-Service -Name sshd -Force -ErrorAction Stop
        $restarted = $true
      }
    }

    $parsed2 = Get-SSHGlobals $CfgPath
    $eff2 = Get-EffectiveDirectives $parsed2.Values
    $info = Get-ServiceInfo
    $fw = Get-FirewallPresent $FwName $eff2.Port
    $keys = Read-ManagedKeys $SSHDir $AdminKeys
    $fps = @(Get-HostKeyFingerprints $SSHDir $Keygen)
    Emit-OK @{
      found = $true
      port = $eff2.Port
      password_authentication = $eff2.PasswordAuthentication
      pubkey_authentication = $eff2.PubkeyAuthentication
      permit_empty_passwords = $eff2.PermitEmptyPasswords
      strict_modes = $eff2.StrictModes
      service_startup = $info.Startup
      service_state = $info.State
      firewall_enabled = $fw
      authorized_keys = $keys
      host_key_fingerprints = $fps
      restarted = $restarted
    }
  } catch {
    Emit-Err (Classify-SSHServer $_.Exception.Message) $_.Exception.Message @{}
  }
}
`

// ---------------------------------------------------------------------------
// Delete script: singleton — never uninstalls OpenSSH
// ---------------------------------------------------------------------------

const psSSHServerDeleteBody = `
& {
  try {
    $CfgPath = Join-Path $env:ProgramData 'ssh\sshd_config'
    $SSHDir = Split-Path $CfgPath
    $AdminKeys = Join-Path $SSHDir 'administrators_authorized_keys'
    $FwName = 'Terraform windows_ssh_server sshd'
    $Sshd = Get-SshdExePath
    if (-not $Sshd) { Emit-Err 'not_found' 'OpenSSH Server (sshd.exe) is not installed on the target host.' @{}; return }
    $svc = Get-Service -Name sshd -ErrorAction SilentlyContinue
    if (-not $svc) { Emit-Err 'not_found' 'OpenSSH Server (sshd service) is not installed on the target host.' @{}; return }

    if (Test-Path $CfgPath) {
      $parsed = Get-SSHGlobals $CfgPath
      $eff = Get-EffectiveDirectives $parsed.Values
      $eff.Port = 22
      $eff.PasswordAuthentication = $true
      $eff.PubkeyAuthentication = $true
      $eff.PermitEmptyPasswords = $false
      $eff.StrictModes = $true
      $oldHash = Get-CanonicalHash (Get-EffectiveDirectives $parsed.Values)
      $newHash = Get-CanonicalHash $eff
      if ($oldHash -ne $newHash) {
        $managed = @('Port 22', 'PasswordAuthentication yes', 'PubkeyAuthentication yes', 'PermitEmptyPasswords no', 'StrictModes yes')
        $kept = @()
        foreach ($ln in $parsed.Globals) {
          $t = $ln.Trim()
          if ($t -match '^(?i)(Port|PasswordAuthentication|PubkeyAuthentication|PermitEmptyPasswords|StrictModes)\s+.+$') { continue }
          $kept += $ln
        }
        $newLines = @($kept + $managed)
        if ($parsed.Tail.Count -gt 0) { $newLines = @($newLines + $parsed.Tail) }
        $newContent = ($newLines -join "\r\n")
        $tmp = Join-Path $SSHDir ('sshd_config.terraform.' + [System.Guid]::NewGuid().ToString('N'))
        try {
          Set-Content -Path $tmp -Value $newContent -Encoding ascii -Force -ErrorAction Stop
          & $Sshd -t -f $tmp 2>&1 | Out-Null
          if ($LASTEXITCODE -ne 0) {
            Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue
            Emit-Err 'invalid_config' ('sshd -t rejected the restored sshd_config (exit ' + $LASTEXITCODE + ').') @{}
            return
          }
          Move-Item -Path $tmp -Destination $CfgPath -Force -ErrorAction Stop
        } catch {
          Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue
          throw
        }
        if ((Get-Service -Name sshd -ErrorAction SilentlyContinue).Status.ToString() -eq 'Running') {
          Restart-Service -Name sshd -Force -ErrorAction Stop
        }
      }
    }

    if (Test-Path $AdminKeys) {
      $existing = (Get-Content -Path $AdminKeys -Raw -ErrorAction SilentlyContinue)
      if ($null -eq $existing) { $existing = '' }
      $keptLines = @()
      $skip = $false
      foreach ($ln in ($existing -split "\r?\n")) {
        if ($ln -match '^# BEGIN terraform windows_ssh_server user:.+$') { $skip = $true; continue }
        if ($ln -match '^# END terraform windows_ssh_server user:.+$') { $skip = $false; continue }
        if (-not $skip) { $keptLines += $ln }
      }
      $final = (($keptLines -join "\r\n").Trim())
      if ($final -eq '') {
        if (($keptLines -join '').Trim() -eq '') { Remove-Item -Path $AdminKeys -Force -ErrorAction SilentlyContinue }
      } else {
        Set-Content -Path $AdminKeys -Value $final -Encoding ascii -Force -ErrorAction Stop
      }
    }

    $rules = @(Get-NetFirewallRule -DisplayName $FwName -ErrorAction SilentlyContinue)
    if ($rules.Count -gt 0) { Remove-NetFirewallRule -DisplayName $FwName -ErrorAction SilentlyContinue }

    $cur = Get-Service -Name sshd -ErrorAction SilentlyContinue
    if ($cur -and $cur.Status -ne 'Running') { Start-Service -Name sshd -ErrorAction Stop }

    Emit-OK @{ deleted = $true }
  } catch {
    Emit-Err (Classify-SSHServer $_.Exception.Message) $_.Exception.Message @{}
  }
}
`

// buildApplyScript renders the apply script for the given input. Nil pointer
// fields become $null (leave host value untouched); a nil AuthorizedKeys map
// becomes $null (untouched) while a non-nil map (even empty) is applied.
func buildApplyScript(input SSHServerInput) string {
	port := "$null"
	if input.Port != nil {
		port = strconv.FormatInt(*input.Port, 10)
	}
	yn := func(b *bool) string {
		if b == nil {
			return "$null"
		}
		return psQuote(sshServerYesNo(*b))
	}
	startup := "$null"
	if input.ServiceStartup != "" {
		startup = psQuote(input.ServiceStartup)
	}
	state := "$null"
	if input.ServiceState != "" {
		state = psQuote(input.ServiceState)
	}
	fw := "$null"
	if input.FirewallEnabled != nil {
		fw = "$" + psBool(*input.FirewallEnabled)
	}
	keys := "$null"
	if input.AuthorizedKeys != nil {
		parts := make([]string, 0, len(input.AuthorizedKeys))
		for u, k := range input.AuthorizedKeys {
			parts = append(parts, psQuote(u)+" = "+psQuote(k))
		}
		keys = "@{" + strings.Join(parts, "; ") + "}"
	}
	repl := strings.NewReplacer(
		"@@PORT@@", port,
		"@@PW@@", yn(input.PasswordAuthentication),
		"@@PUB@@", yn(input.PubkeyAuthentication),
		"@@PERMIT@@", yn(input.PermitEmptyPasswords),
		"@@STRICT@@", yn(input.StrictModes),
		"@@STARTUP@@", startup,
		"@@STATE@@", state,
		"@@FW@@", fw,
		"@@KEYS@@", keys,
	)
	return repl.Replace(psSSHServerHeader + psSSHServerApplyBody)
}

// parseState unmarshals envelope data into an SSHServerState.
func parseSSHServerState(resp *sshServerPSResponse) (*SSHServerState, error) {
	var data sshServerData
	if err := json.Unmarshal(resp.Data, &data); err != nil {
		return nil, NewSSHServerError(SSHServerErrorUnknown,
			"failed to parse sshd response data", err, nil)
	}
	return stateFromData(&data), nil
}

// Create writes the sshd configuration atomically (temp file + `sshd -t`
// validation + rename), generates missing host keys as SYSTEM (with icacls
// ACL repair), writes authorized_keys with strict ACLs, ensures the firewall
// rule, sets the service startup type and starts sshd. Restart happens only
// when the effective config changed. Nil input fields leave the host value
// untouched.
//
// Godoc: SSHServerClient.Create implementation.
func (s *SSHServerClientImpl) Create(ctx context.Context, input SSHServerInput) (*SSHServerState, error) {
	if err := validateSSHServerInput(input); err != nil {
		return nil, fmt.Errorf("ssh_server create: %w", err)
	}
	resp, err := s.runScript(ctx, "create", buildApplyScript(input))
	if err != nil {
		return nil, fmt.Errorf("ssh_server create: %w", err)
	}
	st, err := parseSSHServerState(resp)
	if err != nil {
		return nil, fmt.Errorf("ssh_server create: %w", err)
	}
	return st, nil
}

// Read returns the live sshd state. It returns (nil, nil) when sshd or its
// config is absent; the resource Read handler MUST call
// resp.State.RemoveResource() in that case.
//
// Godoc: SSHServerClient.Read implementation.
func (s *SSHServerClientImpl) Read(ctx context.Context) (*SSHServerState, error) {
	resp, err := s.runScript(ctx, "read", psSSHServerHeader+psSSHServerReadBody)
	if err != nil {
		return nil, fmt.Errorf("ssh_server read: %w", err)
	}
	var data sshServerData
	if err := json.Unmarshal(resp.Data, &data); err != nil {
		return nil, fmt.Errorf("ssh_server read: %w", NewSSHServerError(SSHServerErrorUnknown,
			"failed to parse sshd response data", err, nil))
	}
	if !data.Found {
		return nil, nil
	}
	return stateFromData(&data), nil
}

// Update applies sshd configuration changes in place. The config is
// validated with `sshd -t` before any restart, and sshd restarts only when
// the effective config changed. Port/auth changes may drop the provider's
// own SSH session: the apply completes server-side first, then the client
// reconnects with the new endpoint/credentials.
//
// Godoc: SSHServerClient.Update implementation.
func (s *SSHServerClientImpl) Update(ctx context.Context, input SSHServerInput) (*SSHServerState, error) {
	if err := validateSSHServerInput(input); err != nil {
		return nil, fmt.Errorf("ssh_server update: %w", err)
	}
	resp, err := s.runScript(ctx, "update", buildApplyScript(input))
	if err != nil {
		return nil, fmt.Errorf("ssh_server update: %w", err)
	}
	st, err := parseSSHServerState(resp)
	if err != nil {
		return nil, fmt.Errorf("ssh_server update: %w", err)
	}
	return st, nil
}

// Delete is the singleton teardown: it never uninstalls OpenSSH. It removes
// terraform-managed blocks from administrators_authorized_keys (per-user
// files for managed users are cleared by the provider via Update before
// calling Delete), removes the managed firewall rule, restores Port 22 +
// pubkey defaults (validated, restart only on change), and leaves sshd
// running.
//
// Godoc: SSHServerClient.Delete implementation.
func (s *SSHServerClientImpl) Delete(ctx context.Context) error {
	if _, err := s.runScript(ctx, "delete", psSSHServerHeader+psSSHServerDeleteBody); err != nil {
		return fmt.Errorf("ssh_server delete: %w", err)
	}
	return nil
}
