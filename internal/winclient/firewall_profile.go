// Package winclient - FirewallProfileClient is the concrete
// WindowsFirewallProfileClient backed by PowerShell over SSH.
//
// Security invariants:
//   - All user-supplied strings are interpolated via psQuote (single-quoted
//     PowerShell literal with embedded single-quotes doubled); no raw
//     concatenation of user input into PS scripts.
//   - DisabledInterfaceAliases renders through psQuoteList; no raw injection.
//   - No credentials are written to FirewallProfileError.Message or Context.
//
// Reused helpers from the same package:
//   - psQuote, psQuoteList      - safe PS string/array literals (psquote.go)
//   - runEnvelope               - shared JSON envelope pipeline (envelope.go)
//   - runPowerShell             - package-level hook, stubbed in tests
//   - psResponse                - Emit-OK / Emit-Err JSON envelope (service.go)
//   - sshProfilePSFragment      - shared SSH-profile resolution (sshpath.go)
package winclient

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// Compile-time assertion: FirewallProfileClient satisfies WindowsFirewallProfileClient.
var _ WindowsFirewallProfileClient = (*FirewallProfileClient)(nil)

// FirewallProfileClient is the PowerShell/SSH-backed WindowsFirewallProfileClient.
type FirewallProfileClient struct {
	c *Client
}

// NewFirewallProfileClient constructs a FirewallProfileClient wrapping the given SSH Client.
func NewFirewallProfileClient(c *Client) *FirewallProfileClient {
	return &FirewallProfileClient{c: c}
}

// ---------------------------------------------------------------------------
// PowerShell header
// ---------------------------------------------------------------------------

// fpPsHeader is prepended to every firewall-profile PS script.
// It pins the session culture to InvariantCulture so enum .ToString() values
// are always English regardless of the host locale, and defines the shared
// Emit-OK / Emit-Err / Classify-FirewallProfile helpers.
//
// Note: Go raw-string literals (backtick-delimited) must not contain PS
// backtick sequences (`n, `t). None are needed here; single-quoted PS
// literals avoid all expansion.
const fpPsHeader = psEnvelopePrelude + fpPsHeaderRemainder

// fpPsHeaderRemainder Classify + profile bodies stay here; envelope emitters come from the prelude. Emit depth 10->8: payloads are flat profile dicts. Gains WarningPreference (suppression only).
const fpPsHeaderRemainder = `
function Classify-FirewallProfile([object]$Rec) {
  $msg = ''
  try { $msg = [string]$Rec.Exception.Message } catch { $msg = [string]$Rec }
  if ($msg -match 'MpsSvc' -or $msg -match 'Windows Firewall service') {
    return 'firewall_service_unavailable'
  }
  if ($msg -match 'Access is denied' -or
      $msg -match 'PermissionDenied' -or
      $msg -match 'UnauthorizedAccess' -or
      $msg -match 'Unauthorized') {
    return 'access_denied'
  }
  if ($msg -match 'No MSFT_NetFirewallProfile' -or
      $msg -match 'Invalid profile' -or
      $msg -match 'InvalidProfile' -or
      $msg -match 'Cannot validate argument on parameter .Name.') {
    return 'invalid_profile'
  }
  return 'unknown'
}

function Test-FirewallPortCovers([object]$FilterPorts, [int]$WantPort) {
  foreach ($entry in @($FilterPorts)) {
    $token = [string]$entry
    if ($token -eq '' -or $token -eq 'Any' -or $token -eq '*') { return $true }
    foreach ($part in @($token -split ',')) {
      $p = $part.Trim()
      if ($p -eq 'Any' -or $p -eq '*') { return $true }
      if ($p -match '^\d+$' -and [int]$p -eq $WantPort) { return $true }
      if ($p -match '^(\d+)\s*-\s*(\d+)$') {
        $lo = [int]$Matches[1]
        $hi = [int]$Matches[2]
        if ($WantPort -ge $lo -and $WantPort -le $hi) { return $true }
      }
    }
  }
  return $false
}
`

// ---------------------------------------------------------------------------
// Read body
// ---------------------------------------------------------------------------

// fpReadBody reads one firewall profile and emits a normalised state JSON.
// Uses the @@NAME@@ placeholder replaced by buildFirewallProfileReplacer.
const fpReadBody = `
$profileName = @@NAME@@

& {
  try {
    $p = Get-NetFirewallProfile -Name $profileName -ErrorAction Stop
  } catch {
    Emit-Err (Classify-FirewallProfile $_) ([string]$_.Exception.Message) @{ profile = $profileName }
    return
  }

  $disabledRaw = @($p.DisabledInterfaceAliases | ForEach-Object { [string]$_ } | Where-Object { $_ -ne '' -and $_ -ne 'NotConfigured' })
  if ($null -eq $disabledRaw) { $disabledRaw = @() }

  $state = [ordered]@{
    name                               = [string]$profileName
    enabled                            = [bool]$p.Enabled
    default_inbound_action             = [string]$p.DefaultInboundAction
    default_outbound_action            = [string]$p.DefaultOutboundAction
    allow_inbound_rules                = [string]$p.AllowInboundRules
    allow_local_firewall_rules         = [string]$p.AllowLocalFirewallRules
    allow_local_ipsec_rules            = [string]$p.AllowLocalIPsecRules
    allow_unicast_response_to_multicast = [string]$p.AllowUnicastResponseToMulticast
    notify_on_listen                   = [bool]$p.NotifyOnListen
    log_file_name                      = [string]$p.LogFileName
    log_max_size_kilobytes             = [int64]$p.LogMaxSizeKilobytes
    log_allowed                        = [string]$p.LogAllowed
    log_blocked                        = [string]$p.LogBlocked
    log_ignored                        = [string]$p.LogIgnored
    disabled_interface_aliases         = [array]$disabledRaw
  }
  Emit-OK $state
}
`

// ---------------------------------------------------------------------------
// Apply body (Create and Update share it: profiles always exist)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Lockout guard fragment (shared by Apply and Restore)
// ---------------------------------------------------------------------------

// fpGuardFragment is the SSH lockout guard shared by fpApplyBody and
// fpRestoreBody. Go includes it before any Set-NetFirewallProfile call
// unless the caller opted out (unsafe_skip_management_check), so Apply and
// Restore are guarded in lockstep; with the opt-out the fragment is absent
// entirely. It expects $profileName and $cur (the live target profile) from
// the embedding body. Placeholders: @@SSHPROFILE@@ (the shared
// sshProfilePSFragment, which also probes the session endpoint: coverage is
// never judged against the configured provider port), @@RESULT_INBOUND@@, @@RESULT_ALLOW_INBOUND@@,
// @@RESULT_ALLOW_LOCAL@@, @@RESULT_ENABLED@@. The RESULT_* placeholders
// carry the effective post-apply values: the configured value when set
// (for Restore, the snapshot value verbatim), otherwise the token CURRENT
// (resolved from $cur inside the script). RESULT_ENABLED is the RESULTING
// Enabled value ('True'/'False', or CURRENT = the live profile's): the
// NotConfigured-inbound clause reasons about the profile as the change
// leaves it, never its pre-change Enabled state.
//
// A change is risky when inbound would be blocked by default (Block, or
// NotConfigured on an enabled profile, whose default action effectively
// blocks) or when inbound rules would no longer be honoured
// (AllowInboundRules False). For a risky change on the profile carrying
// this SSH session, coverage requires an enabled inbound Allow rule that
// truly admits this session (see Test-FirewallRuleCoversSSH below) and no
// enabled inbound Block rule that likewise admits it. Failure to prove
// coverage refuses fail-closed with kind would_lock_out before anything is
// written. The service axis (#685) is probed host-side (verified listener
// plus session ancestry, Get-SSHServerServiceName): a competing Block
// counts for any specific service unless the probed session service name
// proves exclusion, and an unknown probe counts as competing.
const fpGuardFragment = `
  # --- SSH lockout guard (shared Apply/Restore) ---
  function Compare-FirewallIPBytes([byte[]]$A, [byte[]]$B) {
    $n = [Math]::Min($A.Count, $B.Count)
    for ($i = 0; $i -lt $n; $i++) {
      if ($A[$i] -lt $B[$i]) { return -1 }
      if ($A[$i] -gt $B[$i]) { return 1 }
    }
    if ($A.Count -lt $B.Count) { return -1 }
    if ($A.Count -gt $B.Count) { return 1 }
    return 0
  }

  # Prefix length of a CIDR suffix, either a number or a contiguous netmask
  # (10.0.0.0/255.255.255.0). -1 when unprovable.
  function Get-FirewallPrefixLength([string]$Suffix) {
    $prefix = 0
    if ([int]::TryParse($Suffix, [ref]$prefix)) { return $prefix }
    $mask = $null
    if (-not [System.Net.IPAddress]::TryParse($Suffix, [ref]$mask)) { return -1 }
    $bits = -join @($mask.GetAddressBytes() | ForEach-Object { [Convert]::ToString([int]$_, 2).PadLeft(8, '0') })
    if ($bits -notmatch '^1*0*$') { return -1 }
    return $bits.TrimEnd('0').Length
  }

  # True when any address token covers $WantIP: Any/*, an exact IP literal,
  # a CIDR containing it, or an inclusive ip-ip range containing it.
  # Keyword tokens (LocalSubnet incl. 4/6 forms, Internet, Intranet,
  # IntranetRemoteAccess, PlayToDevice, CaptivePortal, DNS, DHCP, WINS,
  # DefaultGateway) never count as covering: their
  # expansion depends on host state this guard cannot prove, so the guard
  # stays conservative and refuses instead of guessing.
  function Test-FirewallAddressCovers([object]$Tokens, [string]$WantIP) {
    if ([string]::IsNullOrWhiteSpace($WantIP)) { return $false }
    $want = $null
    try { $want = [System.Net.IPAddress]::Parse($WantIP) } catch { return $false }
    if ($want.IsIPv4MappedToIPv6) { $want = $want.MapToIPv4() }
    foreach ($raw in @($Tokens)) {
      foreach ($token in @(([string]$raw) -split '[,\s]+' | Where-Object { $_ -ne '' })) {
        if ($token -eq 'Any' -or $token -eq '*') { return $true }
        if ($token -match '/') {
          $cidrParts = @($token -split '/')
          $prefix = 0
          if ($cidrParts.Count -eq 2) {
            $prefix = Get-FirewallPrefixLength $cidrParts[1].Trim()
            try {
              $net = [System.Net.IPAddress]::Parse($cidrParts[0].Trim())
              if ($net.IsIPv4MappedToIPv6) {
                $net = $net.MapToIPv4()
                if ($prefix -ge 96) { $prefix = $prefix - 96 } else { $prefix = 0 }
              }
              if ($net.AddressFamily -eq $want.AddressFamily) {
                $netBytes = $net.GetAddressBytes()
                $wantBytes = $want.GetAddressBytes()
                if ($prefix -ge 0 -and $prefix -le ($netBytes.Count * 8)) {
                  $fullBytes = [int]($prefix / 8)
                  $remBits = $prefix % 8
                  $inside = $true
                  for ($i = 0; $i -lt $fullBytes; $i++) {
                    if ($netBytes[$i] -ne $wantBytes[$i]) { $inside = $false; break }
                  }
                  if ($inside -and $remBits -gt 0 -and $fullBytes -lt $netBytes.Count) {
                    $mask = (0xFF -shl (8 - $remBits)) -band 0xFF
                    if (($netBytes[$fullBytes] -band $mask) -ne ($wantBytes[$fullBytes] -band $mask)) { $inside = $false }
                  }
                  if ($inside) { return $true }
                }
              }
            } catch { }
          }
          continue
        }
        if ($token -match '^(.+)-(.+)$') {
          try {
            $rangeLo = [System.Net.IPAddress]::Parse($Matches[1].Trim())
            $rangeHi = [System.Net.IPAddress]::Parse($Matches[2].Trim())
            if ($rangeLo.IsIPv4MappedToIPv6) { $rangeLo = $rangeLo.MapToIPv4() }
            if ($rangeHi.IsIPv4MappedToIPv6) { $rangeHi = $rangeHi.MapToIPv4() }
            if ($rangeLo.AddressFamily -eq $want.AddressFamily -and $rangeHi.AddressFamily -eq $want.AddressFamily) {
              $wantBytes = $want.GetAddressBytes()
              $loBytes = $rangeLo.GetAddressBytes()
              $hiBytes = $rangeHi.GetAddressBytes()
              if ((Compare-FirewallIPBytes $wantBytes $loBytes) -ge 0 -and (Compare-FirewallIPBytes $wantBytes $hiBytes) -le 0) { return $true }
            }
          } catch { }
          continue
        }
        try {
          $literal = [System.Net.IPAddress]::Parse($token)
          if ($literal.IsIPv4MappedToIPv6) { $literal = $literal.MapToIPv4() }
          if ($literal.Equals($want)) { return $true }
        } catch { }
      }
    }
    return $false
  }

  # True when every address token is a literal (IP, CIDR, ip-ip range) and
  # none covers $WantIP. Keywords and unparseable tokens exclude nothing.
  function Test-FirewallAddressExcludes([object]$Tokens, [string]$WantIP) {
    $all = @(@($Tokens) | ForEach-Object { ([string]$_) -split '[,\s]+' } | Where-Object { $_ -ne '' })
    if ($all.Count -eq 0) { return $false }
    foreach ($token in $all) {
      $parts = @($token -split '[/-]')
      $ip = $null
      if (-not [System.Net.IPAddress]::TryParse($parts[0], [ref]$ip)) { return $false }
      if ($parts.Count -gt 2) { return $false }
      if ($parts.Count -eq 2) {
        if ($token -match '/') {
          if ((Get-FirewallPrefixLength $parts[1]) -lt 0) { return $false }
        } elseif (-not [System.Net.IPAddress]::TryParse($parts[1], [ref]$ip)) { return $false }
      }
      if (Test-FirewallAddressCovers $token $WantIP) { return $false }
    }
    return $true
  }

  # Remote port scoping against the session's ephemeral source port. For an
  # Allow only Any or a range covering 1024-65535 is coverage (the next
  # connection uses another source port). A Block competes under the same
  # future-port reasoning: it counts whenever a numeric token overlaps the
  # ephemeral window [1024,65535] (or contains the current port), and is
  # excluded only when every numeric token lies outside that window.
  function Test-FirewallRemotePortAdmits([object]$Tokens, [int]$ClientPort, [bool]$ForBlock) {
    $all = @(@($Tokens) | ForEach-Object { ([string]$_) -split '[,\s]+' } | Where-Object { $_ -ne '' })
    if ($all.Count -eq 0) { return $true }
    foreach ($token in $all) {
      if ($token -eq 'Any' -or $token -eq '*') { return $true }
      if ($token -match '^(\d+)-(\d+)$') {
        $lo = [int]$Matches[1]; $hi = [int]$Matches[2]
        if ($ForBlock) {
          if (($lo -le 65535 -and $hi -ge 1024) -or ($ClientPort -ge $lo -and $ClientPort -le $hi)) { return $true }
        } elseif ($lo -le 1024 -and $hi -ge 65535) { return $true }
      } elseif ($ForBlock) {
        if ($token -notmatch '^\d+$') { return $true }
        $single = [int]$token
        if ($single -ge 1024 -or $single -eq $ClientPort) { return $true }
      }
    }
    return $false
  }

  # Ancestor chain (self included) of a process as pid -> Win32_Process,
  # bounded. PIDs are host integers only, so the CIM filter interpolates no
  # caller-controlled text.
  function Get-SSHProcessAncestors([int]$StartId) {
    $byId = @{}
    $cur = $StartId
    for ($i = 0; $i -lt 16 -and $cur -gt 0; $i++) {
      if ($byId.ContainsKey($cur)) { break }
      try {
        $proc = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId=' + $cur) -ErrorAction Stop | Select-Object -First 1
      } catch { break }
      if ($null -eq $proc) { break }
      $byId[$cur] = $proc
      $cur = [int]$proc.ParentProcessId
    }
    return $byId
  }

  # PIDs bound to this session: this script's own process ancestry ($PID
  # is the PowerShell the per-connection sshd spawned, whose chain runs
  # powershell -> session sshd -> service sshd) plus the ancestry of the
  # owner of the established connection matching the probed endpoint
  # (exact 4-tuple preferred; a lone remote-port match is the fallback,
  # mirroring the management-path probe). Empty when nothing binds.
  function Get-SSHSessionBoundIds([int]$Port, [string]$ClientIP, [int]$ClientPort, [string]$ServerIP) {
    $bound = @{}
    $anc = Get-SSHProcessAncestors $PID
    if ($null -ne $anc) {
      foreach ($id in @($anc.Keys)) { $bound[[int]$id] = $true }
    }
    if ($ClientPort -gt 0) {
      try {
        $allEst = @(Get-NetTCPConnection -State Established -LocalPort $Port -ErrorAction Stop)
        $est = @($allEst | Where-Object { $_.RemotePort -eq $ClientPort -and $_.LocalAddress -eq $ServerIP -and $_.RemoteAddress -eq $ClientIP })
        if ($est.Count -eq 0) {
          $byPort = @($allEst | Where-Object { $_.RemotePort -eq $ClientPort })
          if ($byPort.Count -eq 1) { $est = $byPort }
        }
        foreach ($e in $est) {
          $eAnc = Get-SSHProcessAncestors ([int]$e.OwningProcess)
          if ($null -ne $eAnc) {
            foreach ($id in @($eAnc.Keys)) { $bound[[int]$id] = $true }
          }
        }
      } catch { }
    }
    return $bound
  }

  # Listener on $Port verified to belong to this session (#685 C4): its
  # OwningProcess lies in the session-bound ancestry above ($PID itself
  # never owns the listener — the service sshd is an ancestor, through the
  # per-connection sshd child). Taking the first listener unverified
  # would silently adopt another listener's binary/service when several
  # processes bind the port on different addresses. $null when no
  # listener can be bound to the session.
  function Get-SSHVerifiedListener([int]$Port, [string]$ClientIP, [int]$ClientPort, [string]$ServerIP) {
    $listeners = @()
    try { $listeners = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction Stop) } catch { return $null }
    if ($listeners.Count -eq 0) { return $null }
    $bound = Get-SSHSessionBoundIds $Port $ClientIP $ClientPort $ServerIP
    if ($null -eq $bound) { return $null }
    foreach ($l in $listeners) {
      if ($bound.ContainsKey([int]$l.OwningProcess)) { return $l }
    }
    return $null
  }

  # Full path of the binary serving this session: the verified listener's
  # image, else the sshd ancestor that spawned this script (session-bound
  # by construction), else the conventional sshd service image. $null
  # when none can be read; callers then admit only Any-program Allows
  # (fail closed). The conventional-name fallback is last-resort legacy
  # only — it never overrides a session-bound result.
  function Get-SSHServerPath([int]$Port, [string]$ClientIP, [int]$ClientPort, [string]$ServerIP) {
    try {
      $listener = Get-SSHVerifiedListener $Port $ClientIP $ClientPort $ServerIP
      if ($null -ne $listener) {
        $path = [string](Get-Process -Id $listener.OwningProcess -ErrorAction Stop).Path
        if ($path -ne '') { return $path }
      }
    } catch { }
    try {
      $anc = Get-SSHProcessAncestors $PID
      if ($null -ne $anc) {
        foreach ($proc in @($anc.Values)) {
          $exe = [string]$proc.ExecutablePath
          if ($exe -ne '' -and ($exe -split '[\\/]')[-1] -eq 'sshd.exe') { return $exe }
        }
      }
    } catch { }
    try {
      $image = [string](Get-CimInstance -ClassName Win32_Service -Filter "Name='sshd'" -ErrorAction Stop).PathName
      if ($image -match '^\s*"([^"]+)"' -or $image -match '^\s*(.+?\.exe)') { return $Matches[1] }
    } catch { }
    return $null
  }

  # Name of the Windows service owning this session's sshd process
  # (#685): the service whose ProcessId is the verified listener, else
  # any session-bound ancestor (the service pid sits in the chain above
  # the per-connection sshd). Service names are identifiers, so an exact
  # (case-insensitive) hit is proof either way. '' when unprobed —
  # callers must treat unknown fail-closed, never as exclusion.
  function Get-SSHServerServiceName([int]$Port, [string]$ClientIP, [int]$ClientPort, [string]$ServerIP) {
    $candidateIds = @()
    try {
      $listener = Get-SSHVerifiedListener $Port $ClientIP $ClientPort $ServerIP
      if ($null -ne $listener) { $candidateIds += [int]$listener.OwningProcess }
    } catch { }
    try {
      $bound = Get-SSHSessionBoundIds $Port $ClientIP $ClientPort $ServerIP
      if ($null -ne $bound) {
        foreach ($id in @($bound.Keys)) { $candidateIds += [int]$id }
      }
    } catch { }
    foreach ($candId in $candidateIds) {
      if ($candId -le 0) { continue }
      try {
        $svc = Get-CimInstance -ClassName Win32_Service -Filter ('ProcessId=' + $candId) -ErrorAction Stop | Select-Object -First 1
        if ($null -ne $svc -and [string]$svc.Name -ne '') { return [string]$svc.Name }
      } catch { }
    }
    return ''
  }

  # Service-axis admission (#685). Empty/Any/* always admits. For a
  # competing Block, any specific service counts unless the probed
  # session service name proves exclusion (probed name known and this
  # service is a different name — service names are exact identifiers,
  # unlike program path spellings); an unknown probe ('') never
  # excludes (fail closed). For an Allow, only the legacy 'sshd' or the
  # probed session service name admits (Allow behaviour otherwise
  # unchanged). No further service names are hard-coded: renames of
  # the sshd service are unbounded, hence the probe.
  function Test-FirewallServiceAdmits([string]$Svc, [string]$SshdService, [bool]$ForBlock) {
    $svc = ([string]$Svc).Trim()
    if ($svc -eq '' -or $svc -eq 'Any' -or $svc -eq '*') { return $true }
    if ($ForBlock) {
      if ($SshdService -eq '' -or $svc -eq $SshdService) { return $true }
      return $false
    }
    if ($svc -eq 'sshd') { return $true }
    if ($SshdService -ne '' -and $svc -eq $SshdService) { return $true }
    return $false
  }

  # True when one candidate rule admits this SSH session: policy store,
  # profile, TCP/Any port, local and remote port, addresses, program,
  # service, interface alias and interface type. The judgement is
  # directional: an Allow counts only when every dimension provably admits
  # the session, a competing Block counts unless a dimension provably
  # excludes it ($ForBlock). The per-candidate filter cmdlets run only after
  # the cheap store/profile/port checks pass.
  #
  # Policy store: when local firewall rules are not honoured
  # (AllowLocalFirewallRules effectively False), only rules from a non-local
  # store count. 'PersistentStore' is the local store; RSOP/GPO stores
  # count. A missing PolicyStore property fails closed (treated as local).
  function Test-FirewallRuleCoversSSH([object]$Rule, [int]$Port, [string]$ClientIP, [string]$ServerIP, [string]$AllowLocal, [string]$SshProfile, [int]$ClientPort, [string]$Alias, [string]$SshdPath, [string]$SshdService, [bool]$ForBlock) {
    if ($AllowLocal -eq 'False') {
      $storeProp = $Rule.PSObject.Properties['PolicyStore']
      if ($null -eq $storeProp) { return $false }
      if ([string]$storeProp.Value -eq 'PersistentStore') { return $false }
    }
    $ruleProfiles = @([string]$Rule.Profile -split ',\s*' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
    $applies = ($ruleProfiles.Count -eq 0)
    foreach ($rp in $ruleProfiles) {
      if ($rp -eq 'Any' -or $rp -eq $SshProfile) { $applies = $true }
    }
    if (-not $applies) { return $false }
    $portOk = $false
    foreach ($f in @($Rule | Get-NetFirewallPortFilter -ErrorAction Stop)) {
      if (([string]$f.Protocol -eq 'TCP' -or [string]$f.Protocol -eq 'Any' -or [string]$f.Protocol -eq '6') -and (Test-FirewallPortCovers $f.LocalPort $Port) -and (Test-FirewallRemotePortAdmits $f.RemotePort $ClientPort $ForBlock)) {
        $portOk = $true
        break
      }
    }
    if (-not $portOk) { return $false }
    $addrFilters = @($Rule | Get-NetFirewallAddressFilter -ErrorAction Stop)
    foreach ($side in @(@{ Name = 'RemoteAddress'; IP = $ClientIP }, @{ Name = 'LocalAddress'; IP = $ServerIP })) {
      $sideOk = $false
      foreach ($af in $addrFilters) {
        $tokens = $af.($side.Name)
        if ($ForBlock) {
          if (-not (Test-FirewallAddressExcludes $tokens $side.IP)) { $sideOk = $true; break }
        } elseif (Test-FirewallAddressCovers $tokens $side.IP) { $sideOk = $true; break }
      }
      if (-not $sideOk) { return $false }
    }
    $appOk = $false
    foreach ($apf in @($Rule | Get-NetFirewallApplicationFilter -ErrorAction Stop)) {
      $app = ''
      $progProp = $apf.PSObject.Properties['Program']
      if ($null -ne $progProp) { $app = [string]$progProp.Value }
      if ($app -eq '') {
        $appProp = $apf.PSObject.Properties['Application']
        if ($null -ne $appProp) { $app = [string]$appProp.Value }
      }
      if ($app -eq '' -or $app -eq 'Any' -or $app -eq '*') { $appOk = $true; break }
      $app = [Environment]::ExpandEnvironmentVariables($app)
      if ($SshdPath -ne '' -and $app -eq $SshdPath) { $appOk = $true; break }
      if ($ForBlock -and ($app -split '[\\/]')[-1] -eq 'sshd.exe') { $appOk = $true; break }
    }
    if (-not $appOk) { return $false }
    $svcOk = $false
    foreach ($sf in @($Rule | Get-NetFirewallServiceFilter -ErrorAction Stop)) {
      if (Test-FirewallServiceAdmits ([string]$sf.Service) $SshdService $ForBlock) { $svcOk = $true; break }
    }
    if (-not $svcOk) { return $false }
    $aliasOk = $false
    foreach ($nif in @($Rule | Get-NetFirewallInterfaceFilter -ErrorAction Stop)) {
      foreach ($a in @($nif.InterfaceAlias)) {
        $a = [string]$a
        if ($a -eq '' -or $a -eq 'Any' -or $a -eq $Alias -or ($ForBlock -and $Alias -like $a)) { $aliasOk = $true }
      }
    }
    if (-not $aliasOk) { return $false }
    # Mapping the session interface to Wired/Wireless/RemoteAccess is
    # unreliable, so a specific type never counts for an Allow.
    if ($ForBlock) { return $true }
    foreach ($itf in @($Rule | Get-NetFirewallInterfaceTypeFilter -ErrorAction Stop)) {
      $itStr = [string]$itf.InterfaceType
      if ($itStr -eq '' -or $itStr -eq 'Any' -or $itStr -eq '*') { return $true }
      $itInt = -1
      try { $itInt = [int]$itf.InterfaceType } catch { $itInt = -1 }
      if ($itInt -eq 0) { return $true }
    }
    return $false
  }

  # Effective post-apply values: configured values win, otherwise current.
  $wantInbound = @@RESULT_INBOUND@@
  if ($wantInbound -eq 'CURRENT') { $wantInbound = [string]$cur.DefaultInboundAction }
  $wantAllowInbound = @@RESULT_ALLOW_INBOUND@@
  if ($wantAllowInbound -eq 'CURRENT') { $wantAllowInbound = [string]$cur.AllowInboundRules }
  $wantAllowLocal = @@RESULT_ALLOW_LOCAL@@
  if ($wantAllowLocal -eq 'CURRENT') { $wantAllowLocal = [string]$cur.AllowLocalFirewallRules }
  $wantEnabled = @@RESULT_ENABLED@@

  # A change is risky when inbound would be blocked by default or inbound
  # rules would no longer be honoured. A NotConfigured default inbound
  # action on a resulting-enabled profile effectively blocks, so it is
  # risky too. Enabled is the RESULTING value (configured Enabled wins,
  # otherwise the live profile's): a change that enables a disabled
  # profile must not slip past the guard on the pre-change Enabled state,
  # and disabling a profile must not demand coverage it does not need.
  $profEnabled = $false
  if ($wantEnabled -eq 'CURRENT') {
    $profEnabled = ($cur.Enabled -eq $true) -or ([string]$cur.Enabled -eq 'True')
  } else {
    $profEnabled = ($wantEnabled -eq 'True')
  }
  $risky = ($wantInbound -eq 'Block') -or ($wantInbound -eq 'NotConfigured' -and $profEnabled) -or ($wantAllowInbound -eq 'False')

  if ($risky) {
    @@SSHPROFILE@@

    if ($null -ne $sshProfileError -and $sshProfileError -ne '') {
      Emit-Err 'would_lock_out' ('Refusing to tighten firewall profile ' + $profileName + ': the change would block inbound traffic or disable inbound rules, and the SSH session profile could not be determined (' + $sshProfileError + '). Nothing was applied.') @{ profile = $profileName; step = 'guard' }
      return
    }

    if ([string]$profileName -eq [string]$sshProfile) {
      # This profile carries the SSH session: an enabled inbound Allow rule
      # admitting this session on its probed endpoint must exist, and no
      # enabled inbound Block rule may admit it, or this change severs the
      # session wherever the default action would block it.
      $covered = $false
      try {
        $sshdPath = Get-SSHServerPath $sshServerPort $sshClientIP $sshClientPort $sshServerIP
        $sshdService = Get-SSHServerServiceName $sshServerPort $sshClientIP $sshClientPort $sshServerIP
        $allowRules = @(Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow -ErrorAction Stop)
        foreach ($r in $allowRules) {
          if (Test-FirewallRuleCoversSSH $r $sshServerPort $sshClientIP $sshServerIP $wantAllowLocal $sshProfile $sshClientPort $sshAlias $sshdPath $sshdService $false) {
            $covered = $true
            break
          }
        }
        if ($covered) {
          $blockRules = @(Get-NetFirewallRule -Enabled True -Direction Inbound -Action Block -ErrorAction Stop)
          foreach ($r in $blockRules) {
            if (Test-FirewallRuleCoversSSH $r $sshServerPort $sshClientIP $sshServerIP $wantAllowLocal $sshProfile $sshClientPort $sshAlias $sshdPath $sshdService $true) {
              $covered = $false
              break
            }
          }
        }
      } catch {
        Emit-Err 'would_lock_out' ('Refusing to tighten firewall profile ' + $profileName + ': the change would block inbound traffic or disable inbound rules, and inbound Allow coverage for the SSH port could not be verified (' + [string]$_.Exception.Message + '). Nothing was applied.') @{ profile = $profileName; step = 'guard' }
        return
      }
      if (-not $covered) {
        Emit-Err 'would_lock_out' ('Refusing to tighten firewall profile ' + $profileName + ': the change would block inbound traffic or disable inbound rules on the profile carrying this SSH session, and no enabled inbound Allow TCP rule for port ' + [string]$sshServerPort + ' covers that profile without a competing covering Block rule. Add one with windows_firewall_rule first (for example an OpenSSH-Server-In-TCP style rule), then re-apply. Nothing was applied.') @{ profile = $profileName; step = 'guard'; ssh_profile = [string]$sshProfile; ssh_port = [string]$sshServerPort }
        return
      }
    }
  }
`

// fpApplyBody guards against SSH lockout fail-closed (see fpGuardFragment,
// included via @@GUARD@@ unless unsafe_skip_management_check is set), then
// writes only the configured attributes via Set-NetFirewallProfile
// -PolicyStore PersistentStore, then emits the read-back state.
// Placeholders: @@NAME@@, @@PARAMS@@ (Go-built $params entries, possibly
// empty), @@GUARD@@.
const fpApplyBody = `
$profileName = @@NAME@@

& {
  try {
    $cur = Get-NetFirewallProfile -Name $profileName -ErrorAction Stop
  } catch {
    Emit-Err (Classify-FirewallProfile $_) ([string]$_.Exception.Message) @{ profile = $profileName; step = 'preflight' }
    return
  }

  @@GUARD@@

  @@PARAMS@@

  try {
    Set-NetFirewallProfile @params -ErrorAction Stop
  } catch {
    Emit-Err (Classify-FirewallProfile $_) ([string]$_.Exception.Message) @{ profile = $profileName; step = 'set' }
    return
  }

  try {
    $p = Get-NetFirewallProfile -Name $profileName -ErrorAction Stop
  } catch {
    Emit-Err (Classify-FirewallProfile $_) ([string]$_.Exception.Message) @{ profile = $profileName; step = 'readback' }
    return
  }

  $disabledRaw = @($p.DisabledInterfaceAliases | ForEach-Object { [string]$_ } | Where-Object { $_ -ne '' -and $_ -ne 'NotConfigured' })
  if ($null -eq $disabledRaw) { $disabledRaw = @() }

  $state = [ordered]@{
    name                               = [string]$profileName
    enabled                            = [bool]$p.Enabled
    default_inbound_action             = [string]$p.DefaultInboundAction
    default_outbound_action            = [string]$p.DefaultOutboundAction
    allow_inbound_rules                = [string]$p.AllowInboundRules
    allow_local_firewall_rules         = [string]$p.AllowLocalFirewallRules
    allow_local_ipsec_rules            = [string]$p.AllowLocalIPsecRules
    allow_unicast_response_to_multicast = [string]$p.AllowUnicastResponseToMulticast
    notify_on_listen                   = [bool]$p.NotifyOnListen
    log_file_name                      = [string]$p.LogFileName
    log_max_size_kilobytes             = [int64]$p.LogMaxSizeKilobytes
    log_allowed                        = [string]$p.LogAllowed
    log_blocked                        = [string]$p.LogBlocked
    log_ignored                        = [string]$p.LogIgnored
    disabled_interface_aliases         = [array]$disabledRaw
  }
  Emit-OK $state
}
`

// ---------------------------------------------------------------------------
// Restore body (Delete with restore_on_destroy)
// ---------------------------------------------------------------------------

// fpRestoreBody re-applies a captured snapshot verbatim, guarded by the
// same lockout guard as Apply (see fpGuardFragment, included via @@GUARD@@
// unless unsafe_skip_management_check is set): a snapshot that would lock
// out the SSH session is refused fail-closed before anything is written.
// Placeholders: @@NAME@@, @@GUARD@@, @@PARAMS@@ (Go-built $params entries
// covering every snapshot field, including NotConfigured tri-states).
const fpRestoreBody = `
$profileName = @@NAME@@

& {
  try {
    $cur = Get-NetFirewallProfile -Name $profileName -ErrorAction Stop
  } catch {
    Emit-Err (Classify-FirewallProfile $_) ([string]$_.Exception.Message) @{ profile = $profileName; step = 'preflight' }
    return
  }

  @@GUARD@@

  @@PARAMS@@

  try {
    Set-NetFirewallProfile @params -ErrorAction Stop
  } catch {
    Emit-Err (Classify-FirewallProfile $_) ([string]$_.Exception.Message) @{ profile = $profileName; step = 'restore' }
    return
  }

  try {
    $p = Get-NetFirewallProfile -Name $profileName -ErrorAction Stop
  } catch {
    Emit-Err (Classify-FirewallProfile $_) ([string]$_.Exception.Message) @{ profile = $profileName; step = 'readback' }
    return
  }

  $disabledRaw = @($p.DisabledInterfaceAliases | ForEach-Object { [string]$_ } | Where-Object { $_ -ne '' -and $_ -ne 'NotConfigured' })
  if ($null -eq $disabledRaw) { $disabledRaw = @() }

  $state = [ordered]@{
    name                               = [string]$profileName
    enabled                            = [bool]$p.Enabled
    default_inbound_action             = [string]$p.DefaultInboundAction
    default_outbound_action            = [string]$p.DefaultOutboundAction
    allow_inbound_rules                = [string]$p.AllowInboundRules
    allow_local_firewall_rules         = [string]$p.AllowLocalFirewallRules
    allow_local_ipsec_rules            = [string]$p.AllowLocalIPsecRules
    allow_unicast_response_to_multicast = [string]$p.AllowUnicastResponseToMulticast
    notify_on_listen                   = [bool]$p.NotifyOnListen
    log_file_name                      = [string]$p.LogFileName
    log_max_size_kilobytes             = [int64]$p.LogMaxSizeKilobytes
    log_allowed                        = [string]$p.LogAllowed
    log_blocked                        = [string]$p.LogBlocked
    log_ignored                        = [string]$p.LogIgnored
    disabled_interface_aliases         = [array]$disabledRaw
  }
  Emit-OK $state
}
`

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// firewallProfileValidNames is the closed set of Windows firewall profiles.
var firewallProfileValidNames = []string{"Domain", "Private", "Public"}

// ValidateFirewallProfileName rejects anything but Domain/Private/Public
// (case-insensitive) so typos fail fast without reaching the host.
func ValidateFirewallProfileName(name string) error {
	for _, n := range firewallProfileValidNames {
		if strings.EqualFold(n, name) {
			return nil
		}
	}
	return NewFirewallProfileError(
		FirewallProfileErrorInvalidProfile,
		fmt.Sprintf("invalid firewall profile %q: must be one of Domain, Private, Public", name),
		nil,
		map[string]string{"profile": name},
	)
}

// canonicalFirewallProfileName returns the canonical-cased profile name.
func canonicalFirewallProfileName(name string) string {
	for _, n := range firewallProfileValidNames {
		if strings.EqualFold(n, name) {
			return n
		}
	}
	return name
}

// mapFirewallProfileKind maps a PS-emitted kind string to FirewallProfileErrorKind.
func mapFirewallProfileKind(k string) FirewallProfileErrorKind {
	switch FirewallProfileErrorKind(k) {
	case FirewallProfileErrorInvalidProfile,
		FirewallProfileErrorAccessDenied,
		FirewallProfileErrorWouldLockOut,
		FirewallProfileErrorServiceUnavailable:
		return FirewallProfileErrorKind(k)
	default:
		return FirewallProfileErrorUnknown
	}
}

// buildFirewallProfileReplacer returns a strings.Replacer for the @@NAME@@
// placeholder shared by all firewall-profile PS scripts.
func buildFirewallProfileReplacer(name string) *strings.Replacer {
	return strings.NewReplacer(
		"@@NAME@@", psQuote(name),
	)
}

// psGpoBoolToken renders a Go bool as a quoted PowerShell string for
// Set-NetFirewallProfile parameters typed GpoBoolean (Enabled,
// AllowInboundRules, AllowLocalFirewallRules, AllowLocalIPsecRules,
// AllowUnicastResponseToMulticast, NotifyOnListen, LogAllowed, LogBlocked,
// LogIgnored on current Windows builds). A splatted $true/$false fails to
// bind ("Invalid cast from 'System.Boolean' to 'GpoBoolean'"); the
// strings 'True'/'False' bind on GpoBoolean hosts and still convert on
// older hosts where the parameters are plain bool.
func psGpoBoolToken(b bool) string {
	if b {
		return "'True'"
	}
	return "'False'"
}

// triToken renders a tri-state host spelling as a PowerShell token:
// True/False become quoted GpoBoolean-compatible strings (see
// psGpoBoolToken), anything else (NotConfigured) stays quoted verbatim.
func triToken(v string) string {
	switch v {
	case "True":
		return "'True'"
	case "False":
		return "'False'"
	default:
		return psQuote(v)
	}
}

// buildFirewallProfileParams constructs the PowerShell $params hashtable
// covering ONLY the configured settings (partial management): nil pointers
// and an unset DisabledInterfaceAliases are omitted so the host value is
// left untouched. The -PolicyStore is always PersistentStore: group policy
// owns ActiveStore and Terraform never writes there.
func buildFirewallProfileParams(name string, s FirewallProfileSettings) string {
	var sb strings.Builder
	sb.WriteString("$params = @{\n")
	fmt.Fprintf(&sb, "  Name        = %s\n", psQuote(name))
	sb.WriteString("  PolicyStore = 'PersistentStore'\n")
	if s.Enabled != nil {
		fmt.Fprintf(&sb, "  Enabled = %s\n", psGpoBoolToken(*s.Enabled))
	}
	if s.DefaultInboundAction != nil {
		fmt.Fprintf(&sb, "  DefaultInboundAction = %s\n", psQuote(*s.DefaultInboundAction))
	}
	if s.DefaultOutboundAction != nil {
		fmt.Fprintf(&sb, "  DefaultOutboundAction = %s\n", psQuote(*s.DefaultOutboundAction))
	}
	if s.AllowInboundRules != nil {
		fmt.Fprintf(&sb, "  AllowInboundRules = %s\n", psGpoBoolToken(*s.AllowInboundRules))
	}
	if s.AllowLocalFirewallRules != nil {
		fmt.Fprintf(&sb, "  AllowLocalFirewallRules = %s\n", psGpoBoolToken(*s.AllowLocalFirewallRules))
	}
	if s.AllowLocalIPsecRules != nil {
		fmt.Fprintf(&sb, "  AllowLocalIPsecRules = %s\n", psGpoBoolToken(*s.AllowLocalIPsecRules))
	}
	if s.AllowUnicastResponseToMulticast != nil {
		fmt.Fprintf(&sb, "  AllowUnicastResponseToMulticast = %s\n", psGpoBoolToken(*s.AllowUnicastResponseToMulticast))
	}
	if s.NotifyOnListen != nil {
		fmt.Fprintf(&sb, "  NotifyOnListen = %s\n", psGpoBoolToken(*s.NotifyOnListen))
	}
	if s.LogFileName != nil {
		fmt.Fprintf(&sb, "  LogFileName = %s\n", psQuote(*s.LogFileName))
	}
	if s.LogMaxSizeKilobytes != nil {
		fmt.Fprintf(&sb, "  LogMaxSizeKilobytes = %d\n", *s.LogMaxSizeKilobytes)
	}
	if s.LogAllowed != nil {
		fmt.Fprintf(&sb, "  LogAllowed = %s\n", psGpoBoolToken(*s.LogAllowed))
	}
	if s.LogBlocked != nil {
		fmt.Fprintf(&sb, "  LogBlocked = %s\n", psGpoBoolToken(*s.LogBlocked))
	}
	if s.LogIgnored != nil {
		fmt.Fprintf(&sb, "  LogIgnored = %s\n", psGpoBoolToken(*s.LogIgnored))
	}
	if s.DisabledInterfaceAliasesSet {
		fmt.Fprintf(&sb, "  DisabledInterfaceAliases = %s\n", psQuoteList(s.DisabledInterfaceAliases))
	}
	sb.WriteString("}")
	return sb.String()
}

// buildFirewallProfileRestoreParams constructs the $params hashtable that
// re-applies a captured snapshot verbatim, including NotConfigured
// tri-states (round-tripped quoted) and the full interface-alias list.
func buildFirewallProfileRestoreParams(name string, snap FirewallProfileState) string {
	var sb strings.Builder
	sb.WriteString("$params = @{\n")
	fmt.Fprintf(&sb, "  Name        = %s\n", psQuote(name))
	sb.WriteString("  PolicyStore = 'PersistentStore'\n")
	fmt.Fprintf(&sb, "  Enabled = %s\n", psGpoBoolToken(snap.Enabled))
	fmt.Fprintf(&sb, "  DefaultInboundAction = %s\n", psQuote(snap.DefaultInboundAction))
	fmt.Fprintf(&sb, "  DefaultOutboundAction = %s\n", psQuote(snap.DefaultOutboundAction))
	fmt.Fprintf(&sb, "  AllowInboundRules = %s\n", triToken(snap.AllowInboundRules))
	fmt.Fprintf(&sb, "  AllowLocalFirewallRules = %s\n", triToken(snap.AllowLocalFirewallRules))
	fmt.Fprintf(&sb, "  AllowLocalIPsecRules = %s\n", triToken(snap.AllowLocalIPsecRules))
	fmt.Fprintf(&sb, "  AllowUnicastResponseToMulticast = %s\n", triToken(snap.AllowUnicastResponseToMulticast))
	fmt.Fprintf(&sb, "  NotifyOnListen = %s\n", psGpoBoolToken(snap.NotifyOnListen))
	fmt.Fprintf(&sb, "  LogFileName = %s\n", psQuote(snap.LogFileName))
	fmt.Fprintf(&sb, "  LogMaxSizeKilobytes = %d\n", snap.LogMaxSizeKilobytes)
	fmt.Fprintf(&sb, "  LogAllowed = %s\n", triToken(snap.LogAllowed))
	fmt.Fprintf(&sb, "  LogBlocked = %s\n", triToken(snap.LogBlocked))
	fmt.Fprintf(&sb, "  LogIgnored = %s\n", triToken(snap.LogIgnored))
	fmt.Fprintf(&sb, "  DisabledInterfaceAliases = %s\n", psQuoteList(snap.DisabledInterfaceAliases))
	sb.WriteString("}")
	return sb.String()
}

// effectiveGuardInputs resolves the post-apply inbound values the guard
// reasons about: the configured value when set, otherwise the CURRENT token
// the script resolves from the live profile. allowLocal is the effective
// AllowLocalFirewallRules value ("True"/"False"/CURRENT): when it resolves
// to False, locally stored (PersistentStore) rules no longer count as SSH
// coverage inside the guard. enabled is the RESULTING Enabled value
// ("True"/"False"/CURRENT from settings.Enabled): the guard's
// NotConfigured-inbound clause must reason about the profile as the change
// leaves it — enabling a disabled profile is risky, disabling an enabled
// one is not — never about the pre-change live Enabled.
func effectiveGuardInputs(s FirewallProfileSettings) (inbound, allowInbound, allowLocal, enabled string) {
	inbound = "CURRENT"
	if s.DefaultInboundAction != nil {
		inbound = *s.DefaultInboundAction
	}
	boolToken := func(b *bool) string {
		if b == nil {
			return "CURRENT"
		}
		if *b {
			return "True"
		}
		return "False"
	}
	allowInbound = boolToken(s.AllowInboundRules)
	allowLocal = boolToken(s.AllowLocalFirewallRules)
	enabled = boolToken(s.Enabled)
	return inbound, allowInbound, allowLocal, enabled
}

// buildFirewallProfileGuard renders fpGuardFragment with the effective
// post-apply (Apply) or snapshot (Restore) values. A "CURRENT" value is
// emitted as the quoted token the script resolves from $cur; every other
// value is a quoted literal via psQuote.
func buildFirewallProfileGuard(resultInbound, resultAllowInbound, resultAllowLocal, resultEnabled string) string {
	quoted := func(v string) string {
		if v == "CURRENT" {
			return "'CURRENT'"
		}
		return psQuote(v)
	}
	return strings.NewReplacer(
		"@@SSHPROFILE@@", sshProfilePSFragment,
		"@@RESULT_INBOUND@@", quoted(resultInbound),
		"@@RESULT_ALLOW_INBOUND@@", quoted(resultAllowInbound),
		"@@RESULT_ALLOW_LOCAL@@", quoted(resultAllowLocal),
		"@@RESULT_ENABLED@@", quoted(resultEnabled),
	).Replace(fpGuardFragment)
}

// runFirewallProfileEnvelope executes script (prefixed with fpPsHeader) and
// returns the parsed psResponse envelope through the shared runEnvelope
// helper. Transport/PS-level errors that bypass Emit-Err are translated into
// *FirewallProfileError.
func (c *FirewallProfileClient) runFirewallProfileEnvelope(ctx context.Context, op, name, script string) (*psResponse, error) {
	baseContext := map[string]string{"profile": name, "host": c.c.cfg.Host}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runPowerShell(ctx, c.c, full)
		},
		op, fpPsHeader+"\n"+script, "", baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage == EnvelopeStageTimeout {
		return nil, NewFirewallProfileError(
			FirewallProfileErrorUnknown,
			fmt.Sprintf("operation %q on firewall profile %q timed out or was cancelled", op, name),
			eerr.Cause,
			eerr.Context,
		)
	}
	if eerr.Stage != EnvelopeStageRemote {
		return nil, NewFirewallProfileError(
			FirewallProfileErrorUnknown,
			eerr.Message,
			eerr.Cause,
			eerr.Context,
		)
	}
	return resp, NewFirewallProfileError(mapFirewallProfileKind(eerr.RemoteKind), eerr.Message, nil, eerr.Context)
}

// ---------------------------------------------------------------------------
// fpStateJSON - mirrors the JSON emitted by the read/readback bodies
// ---------------------------------------------------------------------------

type fpStateJSON struct {
	Name                            string          `json:"name"`
	Enabled                         bool            `json:"enabled"`
	DefaultInboundAction            string          `json:"default_inbound_action"`
	DefaultOutboundAction           string          `json:"default_outbound_action"`
	AllowInboundRules               string          `json:"allow_inbound_rules"`
	AllowLocalFirewallRules         string          `json:"allow_local_firewall_rules"`
	AllowLocalIPsecRules            string          `json:"allow_local_ipsec_rules"`
	AllowUnicastResponseToMulticast string          `json:"allow_unicast_response_to_multicast"`
	NotifyOnListen                  bool            `json:"notify_on_listen"`
	LogFileName                     string          `json:"log_file_name"`
	LogMaxSizeKilobytes             int64           `json:"log_max_size_kilobytes"`
	LogAllowed                      string          `json:"log_allowed"`
	LogBlocked                      string          `json:"log_blocked"`
	LogIgnored                      string          `json:"log_ignored"`
	DisabledInterfaceAliases        json.RawMessage `json:"disabled_interface_aliases"`
}

// parseFirewallProfileState parses the psResponse.Data field into a
// *FirewallProfileState. Returns (nil, nil) when Data is JSON null.
// DisabledInterfaceAliases tolerates the ConvertTo-Json single-element
// object quirk (bare string instead of an array) plus null/missing.
func parseFirewallProfileState(resp *psResponse, name string) (*FirewallProfileState, error) {
	if resp.Data == nil || string(resp.Data) == "null" {
		return nil, nil
	}
	var j fpStateJSON
	if err := json.Unmarshal(resp.Data, &j); err != nil {
		return nil, NewFirewallProfileError(
			FirewallProfileErrorUnknown,
			"failed to parse firewall profile state JSON",
			err,
			map[string]string{"raw": truncate(string(resp.Data), 512)},
		)
	}
	aliases, err := parseFirewallProfileAliases(j.DisabledInterfaceAliases)
	if err != nil {
		return nil, err
	}
	profile := j.Name
	if profile == "" {
		profile = name
	}
	return &FirewallProfileState{
		Name:                            canonicalFirewallProfileName(profile),
		Enabled:                         j.Enabled,
		DefaultInboundAction:            j.DefaultInboundAction,
		DefaultOutboundAction:           j.DefaultOutboundAction,
		AllowInboundRules:               j.AllowInboundRules,
		AllowLocalFirewallRules:         j.AllowLocalFirewallRules,
		AllowLocalIPsecRules:            j.AllowLocalIPsecRules,
		AllowUnicastResponseToMulticast: j.AllowUnicastResponseToMulticast,
		NotifyOnListen:                  j.NotifyOnListen,
		LogFileName:                     j.LogFileName,
		LogMaxSizeKilobytes:             j.LogMaxSizeKilobytes,
		LogAllowed:                      j.LogAllowed,
		LogBlocked:                      j.LogBlocked,
		LogIgnored:                      j.LogIgnored,
		DisabledInterfaceAliases:        aliases,
	}, nil
}

// parseFirewallProfileAliases decodes the disabled_interface_aliases blob,
// tolerating null, a bare string (single-element ConvertTo-Json quirk) and
// an array, and filtering the "NotConfigured" sentinel the host reports when
// no interface is excluded.
func parseFirewallProfileAliases(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return []string{}, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	var items []string
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal(raw, &items); err != nil {
			// A single-element array may arrive as ["x"]; fall through to the
			// single-string attempt for anything else shaped.
			var single string
			if serr := json.Unmarshal(raw, &single); serr != nil {
				return nil, NewFirewallProfileError(
					FirewallProfileErrorUnknown,
					"failed to parse disabled interface aliases",
					err,
					nil,
				)
			}
			items = []string{single}
		}
	} else {
		var single string
		if err := json.Unmarshal(raw, &single); err != nil {
			var n json.Number
			if nerr := json.Unmarshal(raw, &n); nerr != nil {
				return nil, NewFirewallProfileError(
					FirewallProfileErrorUnknown,
					"failed to parse disabled interface aliases",
					err,
					nil,
				)
			}
			items = []string{n.String()}
		} else {
			items = []string{single}
		}
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		t := strings.TrimSpace(it)
		if t == "" || strings.EqualFold(t, "NotConfigured") {
			continue
		}
		out = append(out, t)
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// SSHProfile
// ---------------------------------------------------------------------------

// fpSSHProfileBody resolves the profile carrying the current SSH session.
// Emits Emit-OK with the profile name, or Emit-Err 'unknown' fail-closed
// when it cannot be determined.
const fpSSHProfileBody = `
& {
  @@SSHPROFILE@@

  if ([string]::IsNullOrWhiteSpace($sshProfile)) {
    if ([string]::IsNullOrWhiteSpace($sshProfileError)) {
      $sshProfileError = 'could not determine the SSH session profile'
    }
    Emit-Err 'unknown' $sshProfileError @{ step = 'ssh_profile' }
    return
  }
  Emit-OK $sshProfile
}
`

// SSHProfile resolves which firewall profile carries the provider's own SSH
// session. A resolution failure is a typed unknown error (fail closed).
func (c *FirewallProfileClient) SSHProfile(ctx context.Context) (string, error) {
	script := strings.NewReplacer(
		"@@SSHPROFILE@@", sshProfilePSFragment,
	).Replace(fpSSHProfileBody)

	resp, err := c.runFirewallProfileEnvelope(ctx, "SSHProfile", "", script)
	if err != nil {
		return "", err
	}
	if resp.Data == nil || string(resp.Data) == "null" {
		return "", NewFirewallProfileError(
			FirewallProfileErrorUnknown,
			"could not determine the SSH session profile: empty response",
			nil,
			nil,
		)
	}
	var profile string
	if uerr := json.Unmarshal(resp.Data, &profile); uerr != nil {
		return "", NewFirewallProfileError(
			FirewallProfileErrorUnknown,
			"failed to parse SSH session profile JSON",
			uerr,
			map[string]string{"raw": truncate(string(resp.Data), 512)},
		)
	}
	if err := ValidateFirewallProfileName(profile); err != nil {
		return "", NewFirewallProfileError(
			FirewallProfileErrorUnknown,
			fmt.Sprintf("SSH session profile %q is not a known firewall profile", profile),
			nil,
			map[string]string{"profile": profile},
		)
	}
	return canonicalFirewallProfileName(profile), nil
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

// Read retrieves the current state of the named firewall profile using
// Get-NetFirewallProfile. Returns (nil, nil) when the host reports no data
// (invalid names are rejected client-side by ValidateFirewallProfileName, so
// this only happens on genuinely unexpected responses).
func (c *FirewallProfileClient) Read(ctx context.Context, name string) (*FirewallProfileState, error) {
	if err := ValidateFirewallProfileName(name); err != nil {
		return nil, err
	}
	canonical := canonicalFirewallProfileName(name)
	script := buildFirewallProfileReplacer(canonical).Replace(fpReadBody)
	resp, err := c.runFirewallProfileEnvelope(ctx, "Read", canonical, script)
	if err != nil {
		return nil, err
	}
	st, perr := parseFirewallProfileState(resp, canonical)
	if perr != nil {
		return nil, perr
	}
	if st == nil {
		return nil, NewFirewallProfileError(
			FirewallProfileErrorInvalidProfile,
			fmt.Sprintf("firewall profile %q was not found on the target host", canonical),
			nil,
			map[string]string{"profile": canonical},
		)
	}
	return st, nil
}

// ---------------------------------------------------------------------------
// Apply (Create and Update share it: profiles always exist)
// ---------------------------------------------------------------------------

// Apply writes only the configured settings to the named profile after the
// SSH lockout guard passes, then returns the read-back state. When no
// setting is configured it short-circuits to Read (nothing to guard, nothing
// to write).
func (c *FirewallProfileClient) Apply(ctx context.Context, name string, settings FirewallProfileSettings) (*FirewallProfileState, error) {
	if err := ValidateFirewallProfileName(name); err != nil {
		return nil, err
	}
	canonical := canonicalFirewallProfileName(name)
	if !settings.FirewallProfileConfigured() {
		return c.Read(ctx, canonical)
	}
	guard := ""
	if !settings.UnsafeSkipManagementCheck {
		inbound, allowInbound, allowLocal, enabled := effectiveGuardInputs(settings)
		guard = buildFirewallProfileGuard(inbound, allowInbound, allowLocal, enabled)
	}
	script := strings.NewReplacer(
		"@@NAME@@", psQuote(canonical),
		"@@GUARD@@", guard,
		"@@PARAMS@@", buildFirewallProfileParams(canonical, settings),
	).Replace(fpApplyBody)

	resp, err := c.runFirewallProfileEnvelope(ctx, "Apply", canonical, script)
	if err != nil {
		return nil, err
	}
	return parseFirewallProfileState(resp, canonical)
}

// ---------------------------------------------------------------------------
// Restore
// ---------------------------------------------------------------------------

// Restore re-applies a previously captured snapshot verbatim (Delete with
// restore_on_destroy), then returns the read-back state. Unless
// unsafeSkipManagementCheck is set, the shared lockout guard runs first
// with the snapshot's own tri-state values as the effective inputs: a
// snapshot that would lock out the SSH session is refused fail-closed
// (would_lock_out, nothing applied).
func (c *FirewallProfileClient) Restore(ctx context.Context, snapshot FirewallProfileState, unsafeSkipManagementCheck bool) (*FirewallProfileState, error) {
	if err := ValidateFirewallProfileName(snapshot.Name); err != nil {
		return nil, err
	}
	canonical := canonicalFirewallProfileName(snapshot.Name)
	guard := ""
	if !unsafeSkipManagementCheck {
		snapEnabled := "False"
		if snapshot.Enabled {
			snapEnabled = "True"
		}
		guard = buildFirewallProfileGuard(snapshot.DefaultInboundAction, snapshot.AllowInboundRules, snapshot.AllowLocalFirewallRules,
			snapEnabled)
	}
	script := strings.NewReplacer(
		"@@NAME@@", psQuote(canonical),
		"@@GUARD@@", guard,
		"@@PARAMS@@", buildFirewallProfileRestoreParams(canonical, snapshot),
	).Replace(fpRestoreBody)

	resp, err := c.runFirewallProfileEnvelope(ctx, "Restore", canonical, script)
	if err != nil {
		return nil, err
	}
	return parseFirewallProfileState(resp, canonical)
}
