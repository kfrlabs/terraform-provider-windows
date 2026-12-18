// Package winclient: OpenSSH Server (sshd) management over SSH.
//
// All operations execute PowerShell scripts wrapped in a JSON envelope
// (Emit-OK/Emit-Err via psEnvelopePrelude) so stdout is machine-parseable
// regardless of the Windows locale. Error classification goes through
// Classify-SSHServer (backed by the shared Classify-ByPatterns helper).
//
// Failure model:
//   - All sshd_config writes go through a temp file + `sshd -t`
//     validation + rename; the strict SYSTEM/Administrators-only ACL
//     is restored on the installed file after the rename (the temp
//     file inherits the ssh directory ACLs, F08) and trailing blank
//     lines are trimmed so rewrites do not accumulate them; rollback
//     on failure, and sshd is never restarted with an unvalidated
//     config.
//   - Host keys are generated with ssh-keygen -A when missing and their
//     ACLs are repaired with icacls to SYSTEM/Administrators-only (a
//     ContainerAdministrator-owned key is rejected by sshd as "permissions
//     are too open").
//   - Changing the port or the in-use auth method drops the provider's own
//     SSH session: the apply completes server-side first, then the client
//     reconnects with the new endpoint/credentials.
//   - sshd is never restarted or stopped from inside the managed persistent
//     session (that would kill the transport before the Emit-OK envelope
//     is delivered): restarts and stops are delegated to a detached
//     grandchild powershell.exe (Invoke-DetachedSshdRestart, 5 s delay)
//     launched via CIM Win32_Process.Create so the grandchild is owned by
//     the WMI service and survives SSH session/job teardown (a
//     Start-Process child was killed during the 5 s sleep, F07); its
//     payload is -EncodedCommand (Unicode base64). Callers record intent
//     during the body and launch only immediately before Emit-OK, so the
//     5 s delay starts at envelope flush, the result is delivered, and
//     the call returns BEFORE sshd drops the transport (F02). The
//     grandchild logs its outcome to the absolute path
//     %SystemRoot%\Temp\terraform-windows_ssh_server-sshd-restart.log
//     (valid in both user and SYSTEM contexts; $env:TEMP is not).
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
	"regexp"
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

// sshServerMarkerLineRe matches a content line shaped like the provider's
// managed-block markers (F18). It is deliberately a superset of the exact
// PowerShell -match grammar used by Read-ManagedKeys (leading whitespace,
// case-insensitive) so marker-shaped content can never reach the wire and
// hijack the read-back parse.
var sshServerMarkerLineRe = regexp.MustCompile(`(?i)^\s*#\s+(BEGIN|END)\s+terraform\s+windows_ssh_server\s+user:\s*\S`)

// validateSSHServerInput rejects out-of-range ports, unknown service
// enums, unsafe usernames and unsafe authorized_keys content before any
// remote call.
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
	for u, content := range input.AuthorizedKeys {
		if err := validateSSHServerUsername(u); err != nil {
			return err
		}
		if err := validateSSHServerKeyContent(u, content); err != nil {
			return err
		}
	}
	return nil
}

// validateSSHServerKeyContent rejects authorized_keys content that cannot
// round-trip faithfully. Every key-file write uses Set-Content -Encoding
// ascii, which silently replaces non-ASCII characters with '?' (F17), so
// only printable ASCII plus tab/CR/LF is allowed. A content line shaped
// like a managed-block marker would hijack the Read-ManagedKeys parse on
// read-back (F18), so marker-shaped lines are rejected too. Empty content
// (the dropped-user injection) always passes. Errors name the user (and,
// for markers, the truncated offending line) but never dump full content.
func validateSSHServerKeyContent(u, content string) error {
	if content == "" {
		return nil
	}
	for _, r := range content {
		if r == '\t' || r == '\r' || r == '\n' {
			continue
		}
		if r < 0x20 || r > 0x7e {
			return NewSSHServerError(SSHServerErrorInvalidConfig,
				fmt.Sprintf("authorized_keys content for user %q must be ASCII (printable characters, tab or newline); found non-ASCII/control character %U", u, r), nil, nil)
		}
	}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if sshServerMarkerLineRe.MatchString(line) {
			shown := line
			if len(shown) > 80 {
				shown = shown[:80] + "..."
			}
			return NewSSHServerError(SSHServerErrorInvalidConfig,
				fmt.Sprintf("authorized_keys content for user %q must not contain a terraform windows_ssh_server marker line: %q", u, shown), nil, nil)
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
  # Line joins use real newline characters ([char]10 for state strings,
  # [Environment]::NewLine for CRLF files): an escaped backslash-n inside
  # a PowerShell double-quoted string is literal text, NOT a newline, and
  # would glue every line into one (F05/F06). The -split patterns below
  # stay regexes, where those escapes ARE correct.
  $result = @{}
  if (Test-Path $AdminKeys) {
    $content = (Get-Content -Path $AdminKeys -Raw -ErrorAction SilentlyContinue)
    if ($null -eq $content) { $content = '' }
    $cur = $null
    $buf = @()
    foreach ($ln in ($content -split "\r?\n")) {
      if ($ln -match '^# BEGIN terraform windows_ssh_server user:(.+)$') {
        # F18 defense-in-depth: a nested BEGIN while already capturing must
        # not hijack the capture (overwrite $cur / reset $buf); keep the
        # outer user and treat the line as ordinary content.
        if ($null -eq $cur) {
          $cur = $Matches[1].Trim()
          $buf = @()
        } elseif ($cur) {
          $buf += $ln
        }
        continue
      }
      if ($ln -match '^# END terraform windows_ssh_server user:(.+)$') {
        # F18: only the END matching the captured user closes the block; a
        # mismatched END is ordinary content while capturing.
        if ($cur -and $Matches[1].Trim() -eq $cur) {
          $result[$cur] = (($buf -join [char]10).Trim())
          $cur = $null
          $buf = @()
        } elseif ($cur) {
          $buf += $ln
        }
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
          # F18 defense-in-depth (mirror of the admin branch): a nested
          # BEGIN while already capturing must not reset $buf; keep the
          # outer capture and treat the line as ordinary content.
          if ($inManaged) {
            $buf += $ln
          } elseif ($Matches[1].Trim() -eq $name) {
            $inManaged = $true; $sawMarker = $true; $buf = @()
          }
          continue
        }
        if ($ln -match '^# END terraform windows_ssh_server user:(.+)$') {
          if ($Matches[1].Trim() -eq $name) {
            $inManaged = $false
          } elseif ($inManaged) {
            $buf += $ln
          }
          continue
        }
        if ($inManaged) { $buf += $ln }
      }
      if ($sawMarker) { $result[$name] = (($buf -join [char]10).Trim()) }
    }
  }
  return $result
}
`

// psSSHServerDetachedRestart defines Invoke-DetachedSshdRestart, used by
// the apply and delete bodies to restart (or stop) sshd WITHOUT killing
// the managed persistent session.
//
// Background (ADR-0010 2026-08-28 amendment): the provider reuses one
// persistent powershell.exe per SSH connection, so an inline
// Restart-Service/Stop-Service sshd -Force kills the very transport the
// Emit-OK envelope must travel on: the client reports a transport error
// even though the remote work succeeded (tainted state, F02). Instead the
// restart/stop is delegated to a detached grandchild powershell.exe that
// outlives both this session and the sshd restart.
//
// Launch mechanism (F07): the grandchild is spawned via CIM
// Win32_Process.Create (Invoke-CimMethod), so it is owned by the WMI
// service and is independent of the SSH session/job. The earlier
// Start-Process spawn left the grandchild inside the session job: live
// evidence showed it killed during its 5 s sleep when the session was
// torn down (no outcome log line >=16 s after dispatch), silently losing
// the restart. CIM creation also avoids stdout/stderr pipe inheritance
// entirely (no redirects needed, so the R1 identical-redirect-target
// constraint no longer applies), and the caller checks ReturnValue,
// throwing on non-zero so a launch failure surfaces as Emit-Err via the
// outer catch instead of failing silently.
//   - The grandchild script is passed as -EncodedCommand (Unicode
//     base64), never -Command: the embedded script contains double
//     quotes and quoting of embedded quotes mangles -Command payloads
//     (R1/R4). EncodedCommand stays the safest carrier regardless of
//     the spawning API.
//   - A 5 s delay inside the grandchild, starting when the helper is
//     launched, lets Emit-OK flush and the call return BEFORE sshd drops
//     the transport. Callers invoke the helper only immediately before
//     Emit-OK (R2), so no remaining script work can burn the fuse.
//
// restarted=true is envelope-only: nothing in the Go layer consumes it,
// and the same-script read-back already reflects the validated on-disk
// config regardless of whether the detached restart later succeeds. The
// grandchild appends one line per run to the ABSOLUTE log path
// %SystemRoot%\Temp\terraform-windows_ssh_server-sshd-restart.log
// (Join-Path $env:SystemRoot 'Temp\...') recording success or the failure
// message; unhandled grandchild errors (escaping the inner try/catch)
// go to the matching .err file. SystemRoot\Temp is valid in both user
// and SYSTEM contexts, unlike $env:TEMP which is context-dependent.
// That log is the only signal of a detached failure (LOW 2, tempered
// per R6). Operators can inspect that log (or the System event log sshd
// writes to) when the service does not converge on the next refresh.
//
// It lives in its own const (composed only into the apply/delete scripts,
// never read) so the read path carries no service-control code at all.
const psSSHServerDetachedRestart = `
function Invoke-DetachedSshdRestart([switch]$Stop) {
  if ($Stop) { $action = 'Stop-Service -Name sshd -Force' } else { $action = 'Restart-Service -Name sshd -Force' }
  # Absolute outcome paths (F07): Join-Path $env:SystemRoot 'Temp\...'
  # (C:\Windows\Temp) is valid in both user and SYSTEM contexts, unlike
  # the context-dependent $env:TEMP. The grandchild appends one line per
  # run to the log; errors escaping the inner try/catch (e.g. the log
  # write itself failing) land in the matching .err file.
  $logPath = Join-Path $env:SystemRoot 'Temp\terraform-windows_ssh_server-sshd-restart.log'
  $errPath = Join-Path $env:SystemRoot 'Temp\terraform-windows_ssh_server-sshd-restart.err'
  $cmd = 'try { try { Start-Sleep -Seconds 5; ' + $action + ' -ErrorAction Stop; Add-Content -Path "' + $logPath + '" -Value ((Get-Date -Format o) + " sshd detached action succeeded") } catch { Add-Content -Path "' + $logPath + '" -Value ((Get-Date -Format o) + " sshd detached action FAILED: " + $_.Exception.Message) } } catch { Add-Content -Path "' + $errPath + '" -Value ((Get-Date -Format o) + " sshd detached action unhandled error: " + $_.Exception.Message) }'
  # Launch mechanics (F07): CIM Win32_Process.Create (WMI-service-owned,
  # independent of the SSH session/job, no inherited pipes to hold open)
  # with an -EncodedCommand (Unicode base64) payload. A non-zero
  # ReturnValue throws into the caller's outer catch (loud failure).
  $enc = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($cmd))
  $cmdLine = 'powershell.exe -NoProfile -NonInteractive -EncodedCommand ' + $enc
  $created = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmdLine } -ErrorAction Stop
  if ($created.ReturnValue -ne 0) { throw ('Win32_Process.Create failed to launch the detached sshd action (ReturnValue ' + $created.ReturnValue + ')') }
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
      # Drop trailing blank lines (F08): Get-SSHGlobals splits the raw
      # file on CRLF, so every trailing CRLF leaves an empty element at
      # the end of the assembled list; preserved verbatim, and with
      # Set-Content adding its own final CRLF, blanks accumulated on
      # every rewrite (live: 10 -> 11 -> 12 lines). Interior blanks are
      # preserved — only the tail is trimmed, before the join, so the
      # split-back invariant below compares against the trimmed count.
      while ($newLines.Count -gt 0 -and $newLines[$newLines.Count - 1] -eq '') { $newLines = @($newLines | Select-Object -First ($newLines.Count - 1)) }
      # Real CRLF separator (F05): a literal escaped separator in a
      # PowerShell double-quoted string is text, not a newline, and
      # would glue the whole config into one physical line.
      $newContent = ($newLines -join [Environment]::NewLine)
      # Defence-in-depth (F05): the joined text must split back (regex
      # split is safe) into exactly the lines we joined, or a separator
      # regression would silently install a glued one-line config.
      if ((@($newContent -split "\r?\n")).Count -ne $newLines.Count) { throw 'sshd_config validation failed: joined content does not split back to the expected line count' }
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
      # ACL repair (F08): Move-Item on the same volume preserves the
      # temp file's security descriptor, inherited from the ssh
      # directory (SYSTEM/Administrators (I)(F) plus Authenticated
      # Users (I)(RX)), replacing the strict baseline descriptor.
      # Restore SYSTEM/Administrators-only, non-inherited, on EVERY
      # install: this block runs only on the configChanged write path,
      # and installation happens only here. Loud on failure, mirroring
      # the admin-key /setowner repairs — capture the icacls output
      # and throw embedding it single-lined, so the outer catch's
      # Emit-Err surfaces it (a denied repair classifies
      # permission_denied via the existing classifier patterns; no new
      # pattern). No /setowner: Move-Item preserves the owner
      # (BUILTIN\Administrators, baseline-matching live), unlike the
      # Set-Content-rewritten key files whose owner flips.
      $cfgAclOut = & icacls.exe $CfgPath /inheritance:r /grant:r 'SYSTEM:(F)' /grant:r 'Administrators:(F)' 2>&1
      if ($LASTEXITCODE -ne 0) { throw ('icacls ACL repair failed for sshd_config (exit ' + $LASTEXITCODE + '): ' + (($cfgAclOut | Out-String).Trim() -replace '\s+', ' ')) }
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
          $sawManaged = $false
          if (Test-Path $f) {
            $prev = (Get-Content -Path $f -Raw -ErrorAction SilentlyContinue)
            if ($null -eq $prev) { $prev = '' }
            $inM = $false
            foreach ($ln in ($prev -split "\r?\n")) {
              if ($ln -match '^# BEGIN terraform windows_ssh_server user:(.+)$') {
                if ($Matches[1].Trim() -eq $uname) { $inM = $true; $sawManaged = $true; continue }
                $unmanaged += $ln; continue
              }
              if ($ln -match '^# END terraform windows_ssh_server user:(.+)$') {
                if ($Matches[1].Trim() -eq $uname) { $inM = $false; continue }
                $unmanaged += $ln; continue
              }
              if (-not $inM) { $unmanaged += $ln }
            }
          }
          # Drop trailing blank lines (F15, mirror of the F08 config
          # trim): the split above leaves an empty element for the
          # file-final CRLF, which would otherwise sit immediately
          # before the appended BEGIN marker and accumulate one blank
          # per rewrite. Interior blanks are preserved — only the
          # tail is trimmed, before the block append below.
          while ($unmanaged.Count -gt 0 -and $unmanaged[$unmanaged.Count - 1] -eq '') { $unmanaged = @($unmanaged | Select-Object -First ($unmanaged.Count - 1)) }
          if ($content -eq '' -and -not $sawManaged) {
            # Empty desired value + no managed block for this user: the
            # file is unmanaged (or absent) — leave it byte-identical
            # (F01). Never rewrite, never delete.
          } elseif ($content -eq '') {
            $final = (($unmanaged -join [Environment]::NewLine).Trim())
            if ($final -eq '') {
              if (Test-Path $f) { Remove-Item -Path $f -Force -ErrorAction SilentlyContinue }
            } else {
              Set-Content -Path $f -Value $final -Encoding ascii -Force -ErrorAction Stop
              Set-StrictKeyAcl $f @($uname, $short)
            }
          } else {
            $out = @($unmanaged)
            $out += @(('# BEGIN terraform windows_ssh_server user:' + $uname), $content, ('# END terraform windows_ssh_server user:' + $uname))
            $final = (($out -join [Environment]::NewLine).Trim())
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
      # Marker gate (F01): without a managed BEGIN block there is nothing
      # Terraform manages in this file — an unmanaged-only file must be
      # left byte-identical below (no rewrite, no delete). The gate is
      # anchored (?m)^ to line start, matching the per-line strip logic:
      # a key comment merely containing the marker text mid-line must NOT
      # count as managed.
      $adminSawManaged = ($existing -match '(?m)^# BEGIN terraform windows_ssh_server user:')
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
      # Drop trailing blank lines (F15, mirror of the F08 config
      # trim): the split above leaves an empty element for the
      # file-final CRLF, which would otherwise sit immediately
      # before the appended BEGIN marker and accumulate one blank
      # per rewrite. Interior blanks are preserved — only the tail
      # is trimmed, before the block append and join, so the
      # split-back invariant below counts the trimmed list.
      while ($keptLines.Count -gt 0 -and $keptLines[$keptLines.Count - 1] -eq '') { $keptLines = @($keptLines | Select-Object -First ($keptLines.Count - 1)) }
      $out = @($keptLines)
      foreach ($uname in $adminUsers) {
        $content = [string]$adminBlocks[$uname]
        if ($content -eq '') { continue }
        $out += @(('# BEGIN terraform windows_ssh_server user:' + $uname), $content, ('# END terraform windows_ssh_server user:' + $uname))
      }
      # Real CRLF separator + defence-in-depth (F06): a literal escaped
      # separator would glue every key onto one line, swallowing all but
      # the first. Assert (before Trim, and counting any newlines inside
      # multi-line key content element-wise) that the joined text splits
      # back (regex split is safe) into exactly the expected lines, or
      # refuse to rewrite the admin login file at all.
      $joined = ($out -join [Environment]::NewLine)
      $expectedLines = 0
      foreach ($el in $out) { $expectedLines += @(([string]$el) -split "\r?\n").Count }
      if ($out.Count -gt 0 -and ((@($joined -split "\r?\n")).Count -ne $expectedLines)) { throw 'administrators_authorized_keys validation failed: joined content does not split back to the expected line count' }
      $final = ($joined.Trim())
      $hadFile = Test-Path $AdminKeys
      if ($final -eq '') {
        if ($adminSawManaged -and ($keptLines -join '').Trim() -eq '') {
          # Only managed blocks (and blanks) remain: safe to remove.
          Remove-Item -Path $AdminKeys -Force -ErrorAction SilentlyContinue
        } elseif ($hadFile -and $adminSawManaged) {
          # Unmanaged residue remains: keep the file (managed-empty) and
          # ALWAYS repair the ACL — a Set-Content rewrite without
          # Set-StrictKeyAcl flips ownership to the SSH user, which sshd
          # rejects under StrictModes=yes (F01 admin key-auth lockout).
          # Owner repair (shared admin file only, F06): also restore
          # ownership to SYSTEM (host-key repair form) so a Set-Content
          # owner flip cannot persist; loud on failure. Per-user files
          # keep user ownership and get no /setowner.
          Set-Content -Path $AdminKeys -Value $final -Encoding ascii -Force -ErrorAction Stop
          Set-StrictKeyAcl $AdminKeys @()
          $ownerOut = & icacls.exe $AdminKeys /setowner 'SYSTEM' 2>&1
          if ($LASTEXITCODE -ne 0) { throw ('icacls /setowner SYSTEM failed for administrators_authorized_keys (exit ' + $LASTEXITCODE + '): ' + (($ownerOut | Out-String).Trim() -replace '\s+', ' ')) }
        }
        # else: unmanaged-only (or empty/absent) file with nothing managed
        # to clear — leave it byte-identical: never rewrite, never delete.
      } else {
        if (-not (Test-Path $AdminKeys)) { New-Item -Path $AdminKeys -ItemType File -Force -ErrorAction Stop | Out-Null }
        # Owner repair (shared admin file only, F06): after the ACL
        # repair, restore ownership to SYSTEM (host-key repair form) so
        # a Set-Content/New-Item owner flip cannot persist under
        # StrictModes=yes; loud on failure. Per-user files unchanged.
        Set-Content -Path $AdminKeys -Value $final -Encoding ascii -Force -ErrorAction Stop
        Set-StrictKeyAcl $AdminKeys @()
        $ownerOut = & icacls.exe $AdminKeys /setowner 'SYSTEM' 2>&1
        if ($LASTEXITCODE -ne 0) { throw ('icacls /setowner SYSTEM failed for administrators_authorized_keys (exit ' + $LASTEXITCODE + '): ' + (($ownerOut | Out-String).Trim() -replace '\s+', ' ')) }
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
    $pendingStop = $false
    $pendingRestart = $false
    $stopScheduled = $false
    if ($null -ne $DesiredState) {
      if ($DesiredState -eq 'running') { Start-Service -Name sshd -ErrorAction Stop }
      else {
        # Record intent only (R2): the detached launch happens after the
        # read-back below, immediately before Emit-OK, so the 5 s fuse
        # starts at envelope flush and cannot be burned by the remaining
        # work. An inline Stop-Service would kill this managed session
        # before Emit-OK (same transport-kill as restart, F02). The stop
        # lands ~5 s after that launch; the state re-read below still
        # observes 'running', which converges on the next refresh.
        # Eventual consistency (LOW 3): service_state=stopped shows a ~5 s
        # spurious diff (state says running until the detached stop lands).
        # Never Stop-Service inline here — always via the detached helper.
        $pendingStop = $true
        $stopScheduled = $true
      }
    }
    if ($configChanged -and -not $stopScheduled) {
      $nowStatus = (Get-Service -Name sshd -ErrorAction SilentlyContinue).Status.ToString()
      if ($nowStatus -eq 'Running' -and $DesiredState -ne 'stopped') {
        # Record intent only (R2): launched after the read-back below,
        # immediately before Emit-OK, so Emit-OK is delivered before sshd
        # drops the transport (F02). Never Restart-Service inline here.
        $pendingRestart = $true
        $restarted = $true
      }
    }

    $parsed2 = Get-SSHGlobals $CfgPath
    $eff2 = Get-EffectiveDirectives $parsed2.Values
    $info = Get-ServiceInfo
    $fw = Get-FirewallPresent $FwName $eff2.Port
    $keys = Read-ManagedKeys $SSHDir $AdminKeys
    $fps = @(Get-HostKeyFingerprints $SSHDir $Keygen)
    # Dispatch the detached stop/restart only now (R2): launching here,
    # immediately before Emit-OK, starts the 5 s delay at envelope flush.
    # Stop wins over restart: pendingRestart is only set when no stop is
    # scheduled, and -Stop is bound to pendingStop. A launch failure
    # throws (-ErrorAction Stop in the helper) into the outer catch and
    # surfaces as Emit-Err instead of failing silently (R1).
    if ($pendingStop -or $pendingRestart) {
      Invoke-DetachedSshdRestart -Stop:$pendingStop
    }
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
    $pendingRestart = $false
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
        # Drop trailing blank lines (F08, delete twin of the apply
        # site): trailing CRLFs leave empty elements at the end of the
        # assembled list and blanks accumulated per rewrite (live:
        # 10 -> 11 -> 12 lines). Interior blanks are preserved — only
        # the tail is trimmed, before the join, so the split-back
        # invariant below compares against the trimmed count.
        while ($newLines.Count -gt 0 -and $newLines[$newLines.Count - 1] -eq '') { $newLines = @($newLines | Select-Object -First ($newLines.Count - 1)) }
        # Real CRLF separator + defence-in-depth (F05, delete twin of
        # the apply site): the joined text must split back (regex split
        # is safe) into exactly the joined lines, or abort instead of
        # installing a glued one-line config.
        $newContent = ($newLines -join [Environment]::NewLine)
        if ((@($newContent -split "\r?\n")).Count -ne $newLines.Count) { throw 'sshd_config validation failed: joined content does not split back to the expected line count' }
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
        # ACL repair (F08, delete twin of the apply site): Move-Item
        # preserves the temp file's directory-inherited descriptor
        # (incl. Authenticated Users (I)(RX)); restore
        # SYSTEM/Administrators-only, non-inherited, on EVERY install
        # (this block runs only on the config-change write path, and
        # installation happens only here). Loud on failure, mirroring
        # the admin-key /setowner repairs: capture the icacls output
        # and throw embedding it single-lined, so the outer catch's
        # Emit-Err surfaces it (a denied repair classifies
        # permission_denied via the existing classifier patterns). No
        # /setowner: the owner (BUILTIN\Administrators) is preserved
        # by Move-Item, unlike the Set-Content-rewritten key files.
        $cfgAclOut = & icacls.exe $CfgPath /inheritance:r /grant:r 'SYSTEM:(F)' /grant:r 'Administrators:(F)' 2>&1
        if ($LASTEXITCODE -ne 0) { throw ('icacls ACL repair failed for sshd_config (exit ' + $LASTEXITCODE + '): ' + (($cfgAclOut | Out-String).Trim() -replace '\s+', ' ')) }
        if ((Get-Service -Name sshd -ErrorAction SilentlyContinue).Status.ToString() -eq 'Running') {
          # Record intent only (R2): the detached launch happens after
          # the admin-key strip and firewall removal below, immediately
          # before Emit-OK, so the 5 s fuse cannot be burned by that
          # remaining work. Emit-OK must be delivered before sshd drops
          # the transport (F02). Never Restart-Service inline.
          $pendingRestart = $true
        }
      }
    }

    # Strip ONLY terraform-managed BEGIN/END blocks; unmanaged lines are
    # preserved verbatim. A file without any managed marker is unmanaged
    # (e.g. lab keys Delete never managed): leave it byte-identical — no
    # rewrite (which would flip ownership/ACLs) and no delete (F01).
    # The gate is anchored (?m)^ to line start, matching the per-line
    # strip logic: marker text appearing mid-line is NOT managed.
    if (Test-Path $AdminKeys) {
      $existing = (Get-Content -Path $AdminKeys -Raw -ErrorAction SilentlyContinue)
      if ($null -eq $existing) { $existing = '' }
      $adminSawManaged = ($existing -match '(?m)^# BEGIN terraform windows_ssh_server user:')
      if ($adminSawManaged) {
        $keptLines = @()
        $skip = $false
        foreach ($ln in ($existing -split "\r?\n")) {
          if ($ln -match '^# BEGIN terraform windows_ssh_server user:.+$') { $skip = $true; continue }
          if ($ln -match '^# END terraform windows_ssh_server user:.+$') { $skip = $false; continue }
          if (-not $skip) { $keptLines += $ln }
        }
        # Drop trailing blank lines (F15, delete-strip mirror of the
        # F08/F15 apply trims): removes the split-artifact tail before
        # the join/invariant below. Residue/remove decisions are
        # unchanged — $residue below keeps only lines with Trim() -ne
        # '', so trailing '' elements never counted there, and the
        # $final Trim() makes the joined text identical either way.
        while ($keptLines.Count -gt 0 -and $keptLines[$keptLines.Count - 1] -eq '') { $keptLines = @($keptLines | Select-Object -First ($keptLines.Count - 1)) }
        # Real CRLF separator + defence-in-depth (F06, delete twin of
        # the apply site): the joined text must split back (regex split
        # is safe) into exactly the kept lines, or abort before
        # rewriting the admin login file glued into one line.
        $joined = ($keptLines -join [Environment]::NewLine)
        if ($keptLines.Count -gt 0 -and ((@($joined -split "\r?\n")).Count -ne $keptLines.Count)) { throw 'administrators_authorized_keys validation failed: joined content does not split back to the expected line count' }
        $final = ($joined.Trim())
        $residue = @($keptLines | Where-Object { $_.Trim() -ne '' })
        if ($residue.Count -eq 0) {
          # Nothing but managed blocks (and blanks): safe to remove.
          Remove-Item -Path $AdminKeys -Force -ErrorAction SilentlyContinue
        } else {
          # Unmanaged entries remain: keep the file (managed-empty) and
          # ALWAYS repair the ACL — Set-Content flips ownership to the SSH
          # user, which sshd rejects under StrictModes=yes (F01).
          # Owner repair (shared admin file only, F06): also restore
          # ownership to SYSTEM (host-key repair form) so a Set-Content
          # owner flip cannot persist; loud on failure.
          Set-Content -Path $AdminKeys -Value $final -Encoding ascii -Force -ErrorAction Stop
          Set-StrictKeyAcl $AdminKeys @()
          $ownerOut = & icacls.exe $AdminKeys /setowner 'SYSTEM' 2>&1
          if ($LASTEXITCODE -ne 0) { throw ('icacls /setowner SYSTEM failed for administrators_authorized_keys (exit ' + $LASTEXITCODE + '): ' + (($ownerOut | Out-String).Trim() -replace '\s+', ' ')) }
        }
      }
    }

    $rules = @(Get-NetFirewallRule -DisplayName $FwName -ErrorAction SilentlyContinue)
    if ($rules.Count -gt 0) { Remove-NetFirewallRule -DisplayName $FwName -ErrorAction SilentlyContinue }

    $cur = Get-Service -Name sshd -ErrorAction SilentlyContinue
    if ($cur -and $cur.Status -ne 'Running') { Start-Service -Name sshd -ErrorAction Stop }

    # Dispatch the detached restart only now (R2): launching here,
    # immediately before Emit-OK, starts the 5 s delay at envelope flush.
    # A launch failure throws (-ErrorAction Stop in the helper) into the
    # outer catch and surfaces as Emit-Err instead of failing silently.
    if ($pendingRestart) {
      Invoke-DetachedSshdRestart
    }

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
	return repl.Replace(psSSHServerHeader + psSSHServerDetachedRestart + psSSHServerApplyBody)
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
// The restart is detached (queued ~5 s out via Invoke-DetachedSshdRestart,
// launched immediately before Emit-OK) so the result envelope is delivered
// before sshd drops the transport. restarted=true is envelope-only — the
// Go layer does not consume it and the read-back already reflects the
// on-disk config — so the detached grandchild's outcome line in
// %SystemRoot%\Temp\terraform-windows_ssh_server-sshd-restart.log is the only signal
// if the detached restart later fails.
// Requesting service_state=stopped is eventually consistent: the returned
// state still says running until the detached stop lands (~5 s) and
// converges on the next refresh.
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
// the effective config changed. The restart is detached (queued ~5 s out
// via Invoke-DetachedSshdRestart, launched immediately before Emit-OK) so
// the result envelope is delivered before sshd drops the transport.
// restarted=true is envelope-only (not consumed by the Go layer; the
// read-back already reflects the on-disk config), so the detached
// grandchild's outcome line in
// %SystemRoot%\Temp\terraform-windows_ssh_server-sshd-restart.log is the only signal
// if the detached restart later fails. Port/auth changes may drop the
// provider's own SSH session:
// the apply completes server-side first, then the client reconnects with the
// new endpoint/credentials. Requesting service_state=stopped is eventually
// consistent: the returned state still says running until the detached stop
// lands (~5 s) and converges on the next refresh; never stop sshd inline.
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

// Delete is the singleton teardown: it never uninstalls OpenSSH. It strips
// only terraform-managed BEGIN/END blocks from
// administrators_authorized_keys (per-user files for managed users are
// cleared by the provider via Update before calling Delete), removes the
// managed firewall rule, restores Port 22 + pubkey defaults (validated,
// restart only on change, detached so the result is delivered first), and
// leaves sshd running. A key file without any managed marker is unmanaged
// and is left byte-identical (never rewritten, never deleted, ACLs
// untouched); every admin-file rewrite is followed by a SYSTEM +
// Administrators ACL repair so StrictModes=yes keeps accepting admin keys.
// The post-restore restart is detached, launched immediately before
// Emit-OK, and envelope-only like Update's; its outcome line in
// %SystemRoot%\Temp\terraform-windows_ssh_server-sshd-restart.log is the only signal
// if the detached restart later fails.
//
// Godoc: SSHServerClient.Delete implementation.
func (s *SSHServerClientImpl) Delete(ctx context.Context) error {
	if _, err := s.runScript(ctx, "delete", psSSHServerHeader+psSSHServerDetachedRestart+psSSHServerDeleteBody); err != nil {
		return fmt.Errorf("ssh_server delete: %w", err)
	}
	return nil
}
