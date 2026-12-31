// Package winclient: IIS binding CRUD over SSH.
//
// This file implements WindowsIISBindingClient, the concrete client used by
// the windows_iis_binding Terraform resource. All operations execute
// PowerShell scripts (WebAdministration module) wrapped in a JSON envelope
// (Emit-OK/Emit-Err) so stdout is machine-parseable regardless of Windows
// locale.
//
// Create flow: SSH-port guard (Go-side, fail-closed) -> site-exists ->
// global conflict scan -> certificate plus private-key plus SslBindings
// checks -> New-WebBinding -SslFlags -> AddSslCertificate with binding
// rollback on failure -> auto-start the site when its serverAutoStart asks
// for it. Read matches the exact binding (site plus protocol plus
// bindingInformation). Update removes and re-adds the binding with the new
// certificate/SNI pair in one script (identity fields are ForceNew and are
// never re-written; the certificate tri-state is threaded to the script as
// $ThumbMode alongside $Thumb (#690): keep (nil thumbprint) leaves the
// HTTP.sys SslBinding intact so the re-added binding re-inherits the bound
// certificate — pure-skip only while the SNI bit is unchanged; an SNI flip
// changes the sslcert key (ipport <-> hostnameport), so keep then re-binds
// the observed old pair under the new key through the bind machinery and
// verifies it fail-loud at read-back (#690 review loop 1); when the scan
// getters themselves threw (hostile header) the old pair is first resolved
// under the OLD endpoint shape before any mutation, and a hostile-header
// keep with an SNI flip whose old pair cannot be verified fails loud
// pre-mutation instead (such flips go through replacement, #690 review
// loop 2) — a genuine detach (pointer to "") clears it first so the
// re-added binding cannot re-inherit it, and bind (re-)binds the configured
// thumbprint; same applicationHost.config removal fallback as Delete). The
// re-add derives its SslFlags from the observed flags ((old &^ 1) | managed
// bit, #632), so unmanaged bits above bit 0 survive an in-place update —
// keep-mode migration included. Delete removes the SSL certificate first
// and then the binding (with a lock-tolerant applicationHost.config
// fallback when the cmdlet's own host-header match cannot find a resolved
// target) and verifies the removal by re-resolving the binding; a missing
// binding is already absent.
//
// Security invariants:
//   - Site names, protocols and every other user-supplied string are
//     interpolated only through psQuote (single-quoted PS literal).
//     Lookups filter with Where-Object { ... -eq ... } (literal
//     comparison, same rule as windows_net_ip_address); -Name parameters
//     that accept wildcards receive the wildcard-escaped spelling via the
//     script-side Escape-Wildcard helper — host-enumerated site names are
//     escaped where they are used because they may predate validation.
//     Site names cannot contain * ? [ ] characters
//     (ValidateIISSiteName), but a legal backtick must be doubled so it
//     is not consumed as an escape character (#555).
//   - Thumbprints are hex only (no wildcard or quote characters) after
//     normalisation, so -eq comparisons cannot expand.
//
// Reused helpers from the same package:
//   - psQuote                  — safe single-quote escaping (psquote.go)
//   - psEscapeWildcard         — backtick-escape of * ? [ ] and backtick itself (iis_common.go)
//   - psIISHeader              — shared prelude, Ensure-IIS, Classify-IIS
//   - IISConfigChangedOnDisk   — concurrent-writer flake detector
//   - iisRetryBackoff          — short retry backoff, stubbed in tests
//   - runEnvelope              — shared JSON envelope pipeline (envelope.go)
//   - runIISPowerShell          — package-level hook (one-shot 5.1), stubbed in tests
//   - psResponse               — Emit-OK / Emit-Err envelope (service.go)
//   - sshProviderPort          — sshd port default (sshpath.go)
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Compile-time assertion: IISBindingClient satisfies WindowsIISBindingClient.
var _ WindowsIISBindingClient = (*IISBindingClient)(nil)

// IISBindingClient is the PowerShell/SSH-backed WindowsIISBindingClient.
type IISBindingClient struct {
	c *Client
}

// NewIISBindingClient constructs an IISBindingClient wrapping the given SSH Client.
func NewIISBindingClient(c *Client) *IISBindingClient { return &IISBindingClient{c: c} }

// iisBindingManagementPath is the package-level indirection for the shared
// management-path probe. Tests may override it; production code must not.
var iisBindingManagementPath = func(ctx context.Context, c *Client) (*ManagementPath, error) {
	return c.ManagementPath(ctx)
}

// ---------------------------------------------------------------------------
// PowerShell fragments
// ---------------------------------------------------------------------------

// iisBindingWildcardEscape renders the script-side wildcard escaper. It is
// a Go interpreted string (not a raw string) because the PowerShell
// replacement text contains a backtick, which cannot appear in a Go raw
// string literal.
const iisBindingWildcardEscape = "function Escape-BindingWildcard([string]$s) { return ($s -replace '([*?\\[\\]`])', '`$1') }\n"

// iisBindingReadFragment defines Get-BindingParts (bracket-aware
// IP:port:host split), Test-BindingIdentity (parsed-tuple comparison of
// protocol plus IP/port/host so a host-enumerated bindingInformation
// spelling that differs textually from the canonical form — e.g. the
// unbracketed "::1:port:host" IIS stores natively vs the canonical
// "[::1]:port:host" — still matches) and Get-BindingData, which returns
// the exact binding match (site plus protocol plus binding identity) as an
// ordered hashtable, or $null when absent. The
// certificate pair comes from the binding object itself (certificateHash /
// certificateStoreName), so no IIS:\SslBindings property guessing is
// needed on the read path. On an https binding whose host header makes the
// WebAdministration property getters throw the hostile Value-range family
// (F12: backtick U+0060), the getters are NOT defaulted to ”: the read
// throws a loud hostile-header limitation instead, so a refresh can never
// project "SNI with no certificate" while the host still carries one (a
// loud read error beats a lying state). http bindings keep the silent
// defaults (no certificate meaning; F06/F07/F11 paths unchanged).
const iisBindingReadFragment = `
function Get-BindingParts([string]$BI) {
  $ip = ''; $port = 0; $hostHeader = ''
  $rest = $BI
  if ($rest.StartsWith('[')) {
    $end = $rest.IndexOf(']')
    if ($end -lt 0) { return $null }
    $ip = $rest.Substring(1, $end - 1)
    $rest = $rest.Substring($end + 1)
    if (-not $rest.StartsWith(':')) { return $null }
    $rest = $rest.Substring(1)
  } else {
    # Host-native unbracketed IPv6 (e.g. "::1:443:example.com") carries
    # colons inside the IP, so a left Split(':',3) mis-splits (ip="",
    # port/host garbage). Split from the right instead: the last ':'
    # separates the host header, the one before it the port, and the
    # remainder is the IP (IPv4, '*', '' or unbracketed IPv6 alike).
    $hIdx = $rest.LastIndexOf(':')
    if ($hIdx -lt 0) { return $null }
    $hostHeader = $rest.Substring($hIdx + 1)
    $head = $rest.Substring(0, $hIdx)
    $pIdx = $head.LastIndexOf(':')
    if ($pIdx -lt 0) { return $null }
    $ip = $head.Substring(0, $pIdx)
    $portText = $head.Substring($pIdx + 1)
    $port = 0
    if (-not [int]::TryParse($portText, [ref]$port)) { return $null }
    return [ordered]@{ ip = $ip; port = $port; host_header = $hostHeader }
  }
  $tail = $rest.Split(':', 2)
  if ($tail.Count -ne 2) { return $null }
  $port = [int]$tail[0]
  $hostHeader = $tail[1]
  return [ordered]@{ ip = $ip; port = $port; host_header = $hostHeader }
}

function Test-BindingIdentity([object]$b, [string]$Protocol, [object]$Wanted) {
  if ([string]$b.protocol -ne $Protocol) { return $false }
  $parts = Get-BindingParts ([string]$b.bindingInformation)
  if ($null -eq $parts) { return $false }
  if ([string]$parts.ip -ne [string]$Wanted.ip) { return $false }
  if ([int]$parts.port -ne [int]$Wanted.port) { return $false }
  if ([string]$parts.host_header -ne [string]$Wanted.host_header) { return $false }
  return $true
}

function Get-BindingData([string]$SiteName, [string]$Protocol, [string]$BindingInfo) {
  $escSite = Escape-BindingWildcard $SiteName
  $wanted = Get-BindingParts $BindingInfo
  if ($null -eq $wanted) { return $null }
  $bs = @(Get-WebBinding -Name $escSite -ErrorAction Stop)
  foreach ($b in $bs) {
    if ($null -eq $b) { continue }
    if (-not (Test-BindingIdentity $b $Protocol $wanted)) { continue }
    $parts = Get-BindingParts ([string]$b.bindingInformation)
    if ($null -eq $parts) { continue }
    $flags = 0
    $flagsHostile = $false
    try { $flags = [int]$b.sslFlags } catch {
      if ([string]$_.Exception.Message -match 'Value does not fall within the expected range|Input string was not in a correct format') { $flagsHostile = $true }
    }
    $certHash = ''
    $certHostile = $false
    try { $certHash = [string]$b.certificateHash } catch {
      if ([string]$_.Exception.Message -match 'Value does not fall within the expected range|Input string was not in a correct format') { $certHostile = $true }
    }
    $certStore = ''
    try { $certStore = [string]$b.certificateStoreName } catch {}
    # F12: never silently default hostile getters on https bindings. The
    # WebAdministration property getters throw the same Value-range family
    # as the enumeration on some literal host headers (backtick U+0060);
    # projecting '' for the certificate then lies to the refresh (SNI true
    # with no thumbprint while the host still carries the cert) and the next
    # plan re-adds an already-bound certificate. A loud read error beats a
    # lying state: the Update read-back below matches this signature and
    # falls back to the XML-verified known-good values, while a plain Read
    # surfaces it fail-closed. http bindings carry no certificate meaning,
    # so their silent defaults stay (F06/F07/F11 paths unchanged).
    if ($Protocol -eq 'https' -and ($flagsHostile -or $certHostile)) {
      throw ('The certificate properties of IIS binding ''' + $BindingInfo + ''' on site ''' + $SiteName + ''' cannot be read through WebAdministration for this host header (hostile-header read limitation; Value does not fall within the expected range). The binding was found but its certificate state is unknown; inspect the site before retrying.')
    }
    $sni = $false
    if (($flags -band 1) -ne 0) { $sni = $true }
    return [ordered]@{
      protocol               = [string]$b.protocol
      binding_information    = [string]$b.bindingInformation
      ip_address             = [string]$parts.ip
      port                   = [int]$parts.port
      host_header            = [string]$parts.host_header
      ssl_flags              = $flags
      require_sni            = $sni
      certificate_thumbprint = $certHash
      certificate_store_name = $certStore
    }
  }
  return $null
}

function Classify-Binding([string]$Msg) {
  $shared = Classify-IIS $Msg
  if ($shared -ne 'unknown') { return $shared }
  return (Classify-ByPatterns $Msg @(
    @('already exists|0x800700b7', 'already_exists'),
    @('was not found|Cannot find path|0x80070490', 'not_found'),
    @('in use|conflict|0x80076380', 'ssl_binding_conflict')
  ))
}
`

// iisBindingScanFragment enumerates every binding on the host into
// $allBound (@{ site, protocol, binding_information, ssl_flags, cert_hash,
// cert_store, ssl_flags_hostile, cert_hash_hostile, ssl_flags_threw,
// cert_hash_threw, cert_store_threw, ip, port, host_header }) so
// Create/Update can detect same-site duplicates (already_exists),
// cross-site duplicates (conflict) and HTTP.sys SSL ownership clashes
// (ssl_binding_conflict) without guessing IIS:\SslBindings property
// names. Site names come from the host and are wildcard-escaped where
// they are used; every comparison below is a literal -eq/-ne. The
// ssl_flags_hostile/cert_hash_hostile flags (#632 review) record when
// the sslFlags/certificateHash getters threw the hostile Value-range
// family instead of silently fabricating 0/empty values: entries for
// other bindings keep the F12/F13 tolerance, but Update fails loud before
// deriving $NewFlags from its own ($mine) https entry when either flag
// is set, mirroring Get-BindingData. The *_threw markers (#690 review
// loop 2) record scan provenance for any getter throw: they are true
// exactly when the WebAdministration getter for that field threw and
// the value beside it is the defaulted one (flags 0, empty hash/store).
// Only the Update keep logic reads the markers — Create and the conflict
// scans keep their pre-existing behaviour on the defaulted values
// unchanged.
const iisBindingScanFragment = `
$siteNames = @(Get-ChildItem 'IIS:\Sites' -ErrorAction Stop | ForEach-Object { $_.Name })
$allBound = @()
foreach ($sn in $siteNames) {
  $escSn = Escape-BindingWildcard $sn
  # F13: concurrent backtick creates race this enumeration (Get-WebBinding
  # throws Value-range via get-webconfigurationproperty on a partially
  # written sibling). A per-site try/catch keeps one hostile site from
  # killing the whole scan before any Emit: the site is skipped this pass
  # and the Go writer retry re-runs the full scan after backoff. Skipping
  # is fail-loud, never silent: a missed duplicate surfaces as
  # already_exists/conflict from the write itself.
  try {
    $siteBs = @(Get-WebBinding -Name $escSn -ErrorAction Stop)
  } catch {
    $scanErr = [string]$_.Exception.Message
    if ($scanErr -match 'Value does not fall within the expected range') {
      continue
    }
    throw
  }
  foreach ($b in $siteBs) {
    if ($null -eq $b) { continue }
    $parts = Get-BindingParts ([string]$b.bindingInformation)
    if ($null -eq $parts) { continue }
    $flags = 0
    # #632 review: track a hostile-family sslFlags getter failure per
    # entry instead of fabricating ssl_flags=0 (same Value-range /
    # Input-format detection as Get-BindingData's $flagsHostile). The
    # default only feeds conflict detection for OTHER entries; Update
    # refuses to derive the re-add flags from a hostile $mine (see below).
    # #690 review loop 2: ANY getter throw additionally raises the
    # *_threw provenance marker, so the Update keep logic can tell a
    # proven value from the defaulted one beside it.
    $scFlagsHostile = $false
    $scFlagsThrew = $false
    try { $flags = [int]$b.sslFlags } catch {
      $scFlagsThrew = $true
      if ([string]$_.Exception.Message -match 'Value does not fall within the expected range|Input string was not in a correct format') { $scFlagsHostile = $true }
    }
    # F12/F13: the certificate property getters can throw Value-range on
    # hostile bindings (same .NET family as the enumeration throw); default
    # to '' exactly like Get-BindingData so one hostile entry neither kills
    # the scan nor forges a conflict verdict (a real clash still fails loud
    # inside the write itself). The hash getter failure is likewise tracked
    # ($scCertHostile, mirroring $certHostile) so Update never restores or
    # detach-clears from a fabricated ''. Names are scan-scoped ($sc*):
    # PowerShell variables are case-insensitive, so $store would clobber
    # the script's $Store (the desired certificate store set by
    # bindingScriptVars). #690 review loop 2: every getter that throws
    # additionally raises its *_threw provenance marker (see the flags
    # getter above), so the Update keep logic can tell a proven value
    # from the defaulted one beside it (a defaulted flags 0 or hash ''
    # must never drive migration, pure-skip or the fail-loud gate).
    $scHash = ''
    $scCertHostile = $false
    $scHashThrew = $false
    try { $scHash = [string]$b.certificateHash } catch {
      $scHashThrew = $true
      if ([string]$_.Exception.Message -match 'Value does not fall within the expected range|Input string was not in a correct format') { $scCertHostile = $true }
    }
    $scStore = ''
    $scStoreThrew = $false
    try { $scStore = [string]$b.certificateStoreName } catch { $scStoreThrew = $true }
    $allBound += [ordered]@{
      site                = [string]$sn
      protocol            = [string]$b.protocol
      binding_information = [string]$b.bindingInformation
      ssl_flags           = $flags
      cert_hash           = $scHash
      cert_store          = $scStore
      ssl_flags_hostile   = $scFlagsHostile
      cert_hash_hostile   = $scCertHostile
      ssl_flags_threw     = $scFlagsThrew
      cert_hash_threw     = $scHashThrew
      cert_store_threw    = $scStoreThrew
      ip                  = [string]$parts.ip
      port                = [int]$parts.port
      host_header         = [string]$parts.host_header
    }
  }
}
# F14 heartbeat (2026-12-12, campagne 2612120534): the scan is the 'get'
# phase of the binding create/update scripts (best-effort, file-only,
# never stdout; Write-Heartbeat comes from the iisHeartbeatPrelude the
# envelope runner prepends).
try { Write-Heartbeat 'get' } catch {}
`

// iisBindingSSLCheckFragment emits the HTTP.sys SSL ownership pre-checks
// for an https binding that will carry a certificate ($EffBind: bind mode,
// or keep mode with an SNI-bit flip re-binding the observed old pair under
// the new sslcert key, #690 review loop 1). Pure-skip keep and detach
// modes carry no new certificate, so they skip the clash checks entirely.
// The check runs over the $allBound enumeration plus a direct
// IIS:\SslBindings lookup (IPAddress/Port/Thumbprint only — the stable
// properties) so a stale sslcert with no live binding still conflicts
// instead of failing later inside AddSslCertificate. $BindingInfo,
// $WantedIP, $WantedHost and $EffThumb are script variables set by the
// caller; $ExcludeSelf skips the caller's own binding on the Update path.
const iisBindingSSLCheckFragment = `
if ($EffBind) {
  $sniWanted = (($SslFlags -band 1) -ne 0)
  foreach ($e in $allBound) {
    if ([string]$e.protocol -ne 'https') { continue }
    if ([int]$e.port -ne $Port) { continue }
    if ([string]$e.ip -ne $WantedIP) { continue }
    if ($ExcludeSelf -and [string]$e.site -eq $Name -and [string]$e.protocol -eq $Protocol -and [string]$e.ip -eq $WantedIP -and [int]$e.port -eq $Port -and [string]$e.host_header -eq $WantedHost) { continue }
    $eSni = (([int]$e.ssl_flags -band 1) -ne 0)
    if ($sniWanted -and $eSni) {
      if ([string]$e.host_header -eq $WantedHost -and [string]$e.cert_hash -ne '' -and [string]$e.cert_hash -ne $EffThumb) {
        Emit-Err 'ssl_binding_conflict' ('Another SNI binding for host ''' + $WantedHost + ''' on ' + $WantedIP + ':' + $Port + ' already uses a different certificate. Use the same certificate or a different host/port.') @{ site_name = $Name; binding_information = $BindingInfo }
        return
      }
      continue
    }
    if ([string]$e.cert_hash -ne '' -and [string]$e.cert_hash -ne $EffThumb) {
      Emit-Err 'ssl_binding_conflict' ('The SSL binding for ' + $WantedIP + ':' + $Port + ' already carries a different certificate (used by site ''' + [string]$e.site + '''). Use the same certificate or a different IP/port.') @{ site_name = $Name; binding_information = $BindingInfo; conflicting_site = [string]$e.site }
      return
    }
  }
  foreach ($s in @(Get-ChildItem 'IIS:\SslBindings' -ErrorAction SilentlyContinue)) {
    if ($null -eq $s) { continue }
    try { $sPort = [int]$s.Port } catch { continue }
    if ($sPort -ne $Port) { continue }
    $sIP = [string]$s.IPAddress
    $ipMatch = ($sIP -eq $WantedIP) -or (($WantedIP -eq '*' -or $WantedIP -eq '') -and ($sIP -eq '*' -or $sIP -eq '0.0.0.0'))
    if (-not $ipMatch) { continue }
    $sThumb = ''
    try { $sThumb = [string]$s.Thumbprint } catch {}
    if ($sThumb -ne '' -and $sThumb -ne $EffThumb) {
      Emit-Err 'ssl_binding_conflict' ('The SSL binding for ' + $WantedIP + ':' + $Port + ' already carries a different certificate. Use the same certificate or a different IP/port.') @{ site_name = $Name; binding_information = $BindingInfo }
      return
    }
  }
}
`

// iisBindingCertCheckFragment verifies the effective certificate exists
// in Cert:\LocalMachine\<store> and carries a private key. Certificates
// are managed by windows_certificate and are never created implicitly.
// The check runs only on an effective bind ($EffBind: bind mode, or keep
// mode with an SNI-bit flip verifying the observed old pair before it is
// re-bound under the new sslcert key, #690 review loop 1): pure-skip keep
// verifies nothing (no certificate change) and detach mode removes rather
// than binds (#690). Comparisons and messages use $EffThumb/$EffStore so
// the migration path checks the old pair, not the empty keep $Thumb.
const iisBindingCertCheckFragment = `
if ($EffBind) {
  $certPath = ('Cert:\LocalMachine\' + $EffStore)
  $cert = Get-ChildItem $certPath -ErrorAction Stop | Where-Object { $_.Thumbprint -eq $EffThumb }
  if (-not $cert) {
    Emit-Err 'certificate_not_found' ('Certificate ' + $EffThumb + ' was not found in ' + $certPath + ' (manage it with the windows_certificate resource; it is never created implicitly).') @{ site_name = $Name; thumbprint = $EffThumb; store = $EffStore }
    return
  }
  if (-not $cert.HasPrivateKey) {
    Emit-Err 'certificate_no_private_key' ('Certificate ' + $EffThumb + ' in ' + $certPath + ' has no private key: HTTP.sys cannot serve TLS without one.') @{ site_name = $Name; thumbprint = $EffThumb; store = $EffStore }
    return
  }
}
`

// iisBindingXMLFallbackFragment renders the applicationHost.config
// direct-edit fallback shared by the Delete and Update paths. Callers set
// $removeErr to the Remove-WebBinding failure text before expanding it; it
// sets $fallbackRemoved ($true only when an element was removed AND the
// file saved). Remove-WebBinding resolves its own -HostHeader match
// internally and cannot match some literal headers (F06: backtick U+0060
// reports "Cannot find binding"; F11: '$()' subexpressions report "Value
// does not fall within the expected range" and '${}' braces report "Input
// string was not in a correct format"), even though the target was just
// resolved via the parsed-tuple Test-BindingIdentity match — the native
// -BindingInformation form fails identically, so the <binding> element is
// removed from applicationHost.config directly instead, matching the same
// parsed tuple literally. When nothing is removed the caller falls through
// to its normal error path. The Save retries the transient file-lock
// signature (F08: concurrent writers on applicationHost.config) with
// backoff; a persistent lock throws into the caller's catch (loud, never
// a silent success).
func iisBindingXMLFallbackFragment(step string) string {
	return fmt.Sprintf(`
  $fallbackRemoved = $false
  if ($removeErr -match 'Cannot find binding|was not found|Cannot find path|Value does not fall within the expected range|Input string was not in a correct format') {
    try {
      $cfgPath = (Join-Path $env:WINDIR 'System32\inetsrv\config\applicationHost.config')
      [xml]$cfgXml = Get-Content -Path $cfgPath -Raw -ErrorAction Stop
      $siteNode = @($cfgXml.configuration.'system.applicationHost'.sites.site | Where-Object { $_.name -eq $Name }) | Select-Object -First 1
      if ($siteNode -and $siteNode.bindings -and $siteNode.bindings.binding) {
        foreach ($be in @($siteNode.bindings.binding)) {
          $beParts = Get-BindingParts ([string]$be.bindingInformation)
          if ($null -eq $beParts) { continue }
          if ([string]$be.protocol -ne $Protocol) { continue }
          if ([string]$beParts.ip -ne [string]$wantedBI.ip) { continue }
          if ([int]$beParts.port -ne [int]$wantedBI.port) { continue }
          if ([string]$beParts.host_header -ne [string]$wantedBI.host_header) { continue }
          [void]$siteNode.bindings.RemoveChild($be)
          $fallbackRemoved = $true
          break
        }
        if ($fallbackRemoved) {
          $saveAttempts = 0
          $saved = $false
          while (-not $saved) {
            $saveAttempts += 1
            try {
              # F14 heartbeat (2026-12-12, campagne 2612120534): the direct
              # config edit is the 'save' phase (best-effort, file-only).
              try { Write-Heartbeat 'save' } catch {}
              $cfgXml.Save($cfgPath)
              $saved = $true
            } catch {
              $saveAttemptErr = [string]$_.Exception.Message
              # F08: transient file lock under parallel same-site deletes
              # (concurrent WebAdministration writers + fallback XML Save
              # racing on applicationHost.config). Bounded retries with
              # linear backoff; a persistent lock throws into the caller's
              # catch (loud, never a silent success). Serialised same-site
              # deletes (Go per-site lock) shrink the window; the retries
              # cover the residual race.
              if ($saveAttemptErr -match 'being used by another process|process cannot access the file' -and $saveAttempts -lt 5) {
                Start-Sleep -Milliseconds (500 * $saveAttempts)
              } else {
                throw
              }
            }
          }
        }
      }
    } catch {
      $saveErr = [string]$_.Exception.Message
      $fallbackRemoved = $false
      Emit-Err (Classify-Binding $saveErr) $saveErr @{ site_name = $Name; protocol = $Protocol; binding_information = $BindingInfo; step = %s }
      return
    }
  }
`, psQuote(step))
}

// ---------------------------------------------------------------------------
// Envelope runners
// ---------------------------------------------------------------------------

// mapIISBindingKind translates the PS-side kind string to a typed
// IISBindingErrorKind.
func mapIISBindingKind(kind, _ string) IISBindingErrorKind {
	switch IISBindingErrorKind(kind) {
	case IISBindingErrorNotFound,
		IISBindingErrorSiteNotFound,
		IISBindingErrorAlreadyExists,
		IISBindingErrorConflict,
		IISBindingErrorSSLBindingConflict,
		IISBindingErrorCertificateNotFound,
		IISBindingErrorCertificateNoPrivateKey,
		IISBindingErrorWouldLockOut,
		IISBindingErrorIISNotInstalled,
		IISBindingErrorAccessDenied:
		return IISBindingErrorKind(kind)
	default:
		return IISBindingErrorUnknown
	}
}

// runBindingEnvelope executes script (prefixed with psIISHeader plus the
// binding fragments) and parses the JSON envelope through the shared
// runEnvelope helper. Transport and parsing failures become
// IISBindingErrorUnknown; timeouts keep their operation-scoped message.
//
// F14 heartbeat (2026-12-12, campagne acc-cycles 2612120534): the runner
// prepends the iisHeartbeatPrelude ('header' phase, per-op file in
// $env:TEMP) and appends the iisHeartbeatTrailer ('envelope' phase +
// best-effort file deletion, so completed operations leave no residue).
// Intermediate phases (get/mutate/save/verify) are one-liner markers at
// the real script steps. After an EnvelopeStageTimeout ONLY, one separate
// read-only probe of the phase file enriches the error context with
// `last_phase` (+ `phase_ts`); the probe never retries the mutation and
// never changes stage/message/cause (probe failure/timeout surfaces as
// last_phase=unreadable). NO retry-after-timeout: the timed-out outcome
// stays unknown and the caller must not replay it.
func (b *IISBindingClient) runBindingEnvelope(ctx context.Context, op, site, script string) (*psResponse, error) {
	// Idle-byte watchdog (F01/F02): IIS one-shot calls only — this ctx
	// value is what arms it in runOneShot (see iisOneShotIdleTimeout).
	ctx = withOneShotIdleTimeout(ctx, iisOneShotIdleTimeout)
	// F14 (2026-12-12): timeout errors already carry the WHERE via the
	// shared runEnvelope context (remote_output none/partial plus
	// stdout_bytes/stderr_bytes and excerpts), which flows into the typed
	// error below — no transport change needed. The next F14 occurrence
	// therefore distinguishes "no remote byte" (transport/pre-output stall)
	// from "partial output then silence" (script stalled mid-run).
	hbPrelude, hbFile := iisHeartbeatPrelude(op, site)
	baseContext := map[string]string{"site_name": site, "host": b.c.cfg.Host}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runIISPowerShell(ctx, b.c, full, stdin)
		},
		op, psIISHeader+"\n"+hbPrelude+"\n"+iisBindingWildcardEscape+iisBindingReadFragment+"\n"+script+"\n"+iisHeartbeatTrailer(), "", baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage != EnvelopeStageRemote {
		if eerr.Stage == EnvelopeStageTimeout {
			iisHeartbeatProbeAndAttach(ctx, b.c, hbFile, eerr.Context)
		}
		return nil, NewIISBindingError(IISBindingErrorUnknown, eerr.Message, eerr.Cause, eerr.Context)
	}
	return resp, NewIISBindingError(mapIISBindingKind(eerr.RemoteKind, eerr.Message), eerr.Message, nil, eerr.Context)
}

// isBindingScanEnumFlake reports whether msg is the transient
// Get-WebBinding enumeration Value-range flake (F13): concurrent backtick
// creates race the global Create/Update scan and the enumeration throws
// "Value does not fall within the expected range" on a partially written
// hostile sibling. Only this signature retries, and only on the create
// path via runBindingWrite (unknown kind required, same guard as the
// NullReference flake), so deterministic cmdlet-match failures (F06/F11/
// F12, which carry the same text on the Remove/re-add path) are never
// retried as flakes there -- Update/Delete keep failing fast and loud.
// Deterministic post-write/read verification throws are excluded even
// though they quote the same .NET phrase: they carry the hostile-header
// limitation marker (Get-BindingData read limitation, Create $boundOkCreate
// / Update detach/re-add verification), so they fail fast instead of
// wasting one retry that would hit $mine->already_exists and surface the
// original error anyway.
func isBindingScanEnumFlake(msg string) bool {
	lower := strings.ToLower(msg)
	if !strings.Contains(lower, "value does not fall within the expected range") {
		return false
	}
	return !strings.Contains(lower, "hostile-header")
}

// iisBindingSiteLocks serialises same-site binding deletes (F10/F08): the
// cmdlet Remove-WebBinding and the XML fallback Save are read-modify-write
// on one site's section of applicationHost.config, so parallel deletes on
// the same site lost-update each other (F10 silent orphan) or collide on
// the file lock (F08). One *sync.Mutex per normalised site name; the map
// itself is a sync.Map so lock lookup needs no additional guard. No
// codebase-wide precedent exists (app_pool/feature rely on writer retries
// only); Create/Update share the same key space and can join later.
var iisBindingSiteLocks sync.Map // normalised site name -> *sync.Mutex

// iisBindingSiteMutex returns the canonical mutex for site (case-insensitive:
// IIS site names compare case-insensitively host-side).
func iisBindingSiteMutex(site string) *sync.Mutex {
	key := strings.ToLower(strings.TrimSpace(site))
	m := &sync.Mutex{}
	actual, _ := iisBindingSiteLocks.LoadOrStore(key, m)
	if mu, ok := actual.(*sync.Mutex); ok {
		return mu
	}
	return m
}

// iisBindingLockSite acquires the per-site delete mutex with bounded,
// ctx-aware waiting: TryLock polling so a cancelled Terraform operation
// never blocks past its deadline. The caller must call the returned unlock
// func (defer unlock()).
func iisBindingLockSite(ctx context.Context, site string) (func(), error) {
	mu := iisBindingSiteMutex(site)
	for {
		if mu.TryLock() {
			return mu.Unlock, nil
		}
		select {
		case <-ctx.Done():
			return nil, NewIISBindingError(IISBindingErrorUnknown,
				`operation "delete" timed out or was cancelled while waiting for the site lock`,
				ctx.Err(), map[string]string{"site_name": site})
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// isBindingWriteFlake reports whether err is a transient
// concurrent-writer flake worth retrying: the file-has-changed-on-disk
// signature (any kind), or the WebAdministration NullReference which the
// shared Classify-IIS leaves as unknown. The NullReference match
// additionally requires the unknown kind so a binding literally named like
// the phrase (already_exists with the name interpolated into the message)
// is never mis-retried.
func isBindingWriteFlake(ae *IISBindingError) bool {
	if IISConfigChangedOnDisk(ae.Message) {
		return true
	}
	return ae.Kind == IISBindingErrorUnknown && IISConcurrentWriteNullReference(ae.Message)
}

// runBindingWrite executes a mutating script with the concurrent-writer
// retry: the file-has-changed-on-disk flake and the transient
// WebAdministration NullReference flake (concurrent one-shot 5.1 writers
// racing on applicationHost.config: "Object reference not set to an
// instance of an object") are retried (up to iisWriteMaxAttempts attempts
// with backoff); transport errors and every other remote failure surface
// immediately. The NullReference match additionally requires the unknown
// kind (a binding literally named like the phrase surfaces as
// already_exists with the name interpolated, never as unknown), and only
// write paths go through this runner, so a genuine read-side null-ref
// keeps surfacing as unknown via Read. The backoff sleep honours ctx
// cancellation so a timed-out operation never sleeps past its deadline.
//
// Serialisation (F16): holds the host's global IIS write mutex for the
// whole operation (retries included), so parallel binding and site writers
// cannot race on applicationHost.config/ServerManager (already_exists
// TOCTOU, NullReference, disposed ServerManager share that one root
// cause). The delete path additionally holds the per-site mutex (F10)
// INSIDE this runner, acquired strictly AFTER the global (global, then
// per-site, never the reverse — see iis_common.go). Reads never take these
// locks. This runner is the only place that acquires both, and no write
// path calls another write path while holding a lock (each
// Create/Update/Delete calls this runner once; the runner calls only the
// lock-free runBindingEnvelope), so the order is cycle-free. The
// pre-write ManagementPath probe (ensureIISBindingPortSafe) runs before
// this runner, outside the critical section.
//
// F14 heartbeat worst case (2026-12-12): on an op timeout the envelope
// runner issues one read-only phase-file probe (<=30 s on the same
// transport) BEFORE this runner releases the locks, so a hung write can
// retain the global (+ per-site, delete path) mutex up to the execution
// deadline + ~30 s; retained, never leaked (deferred unlocks always run).
// Since F01/F02 the execution deadline is the fresh execCtx budget and a
// silent envelope is cut by the idle watchdog well before it, so the
// retained time is watchdog-bounded in practice.
func (b *IISBindingClient) runBindingWrite(
	ctx context.Context, op, site, script string,
) (*psResponse, error) {
	host := ""
	if b != nil && b.c != nil {
		host = b.c.cfg.Host
	}
	// F01/F02 budgeting: execCtx carries a fresh copy of the budget
	// captured at lock entry, so time queued behind other writers does not
	// consume the execution budget (see iisLockGlobalWrite). The per-site
	// delete lock below is waited on execCtx (global-then-per-site order
	// unchanged), so its wait is bounded by the same fresh budget.
	unlockGlobal, execCtx, lockErr := iisLockGlobalWrite(ctx, host)
	if lockErr != nil {
		return nil, NewIISBindingError(IISBindingErrorUnknown,
			fmt.Sprintf("operation %q timed out or was cancelled while waiting for the global IIS write lock (IIS writes are serialised process-wide; retry with -parallelism=1 or raise the operation timeout via a timeouts = { create/update/delete } block)", op),
			lockErr, map[string]string{"site_name": site, "host": host})
	}
	defer unlockGlobal()
	if op == "delete" {
		unlockSite, siteErr := iisBindingLockSite(execCtx, site)
		if siteErr != nil {
			return nil, siteErr
		}
		defer unlockSite()
	}
	var flakeErr *IISBindingError

	// On the create path only, the transient scan-enumeration Value-range flake
	// (F13: Get-WebBinding throwing "Value does not fall within the expected
	// range" while concurrent backtick siblings are mid-write) is also retried
	// under the same unknown-kind guard. Update/Delete keep failing fast on the
	// same text: there it marks the deterministic cmdlet-match failure
	// (F06/F11/F12) that the XML fallback already handles script-side, and a
	// Go-side retry would only replay Remove/re-add mutations.
	//
	// Create is not idempotent across retries: a first attempt may pass
	// New-WebBinding and then fail on the read-back with the flake, so the
	// retry hits the $mine guard and returns already_exists instead of the
	// flake. When op is "create" and already_exists follows an observed flake,
	// the original flake error is returned instead of the misleading
	// already_exists.
	for attempt := 1; ; attempt++ {
		resp, err := b.runBindingEnvelope(execCtx, op, site, script)
		if err == nil {
			return resp, nil
		}
		var ae *IISBindingError
		if !errors.As(err, &ae) {
			return nil, err
		}
		retryable := isBindingWriteFlake(ae)
		if !retryable && op == "create" && ae.Kind == IISBindingErrorUnknown && isBindingScanEnumFlake(ae.Message) {
			retryable = true
		}
		if !retryable {
			if op == "create" && flakeErr != nil && ae.Kind == IISBindingErrorAlreadyExists {
				return nil, flakeErr
			}
			return nil, err
		}
		if flakeErr == nil {
			flakeCopy := *ae
			flakeErr = &flakeCopy
		}
		if attempt >= iisWriteMaxAttempts {
			return nil, err
		}
		select {
		case <-execCtx.Done():
			return nil, err
		case <-time.After(iisRetryBackoff(attempt)):
		}
	}
}

// iisReadMaxAttempts bounds the read retry loop (F15): one initial
// attempt plus one retry on a transient read timeout.
const iisReadMaxAttempts = 2

// isBindingReadTimeout reports whether err is a read timeout with budget
// left on ctx. Only the timeout stage retries: remote (Emit-Err) failures
// are the host's answer and surface immediately, and an expired outer
// context fails fast with the original error instead of pointlessly
// reissuing the call.
func isBindingReadTimeout(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}

// runBindingRead executes a read script with one bounded retry on
// transient timeouts (F15: parallel-refresh reads stall past the read
// deadline under post-apply IIS contention, then converge on retry with
// the host state honest throughout). Reads are side-effect-free, so
// retrying a timeout is safe — unlike writes, where the outcome of a
// timed-out call is unknown (envelope.EnvelopeStageTimeout) and a retry
// could double-apply. At most iisReadMaxAttempts attempts run, the backoff
// sleep honours ctx cancellation, and every non-timeout failure (remote
// kinds, transport, envelope parse) surfaces immediately on the first
// attempt.
func (b *IISBindingClient) runBindingRead(
	ctx context.Context, op, site, script string,
) (*psResponse, error) {
	for attempt := 1; ; attempt++ {
		resp, err := b.runBindingEnvelope(ctx, op, site, script)
		if err == nil {
			return resp, nil
		}
		if !isBindingReadTimeout(ctx, err) || attempt >= iisReadMaxAttempts {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(iisRetryBackoff(attempt)):
		}
	}
}

// ---------------------------------------------------------------------------
// SSH-port lockout guard (Go side of the would_lock_out refusal)
// ---------------------------------------------------------------------------

// ensureIISBindingPortSafe refuses Create when the binding port equals the
// SSH management port: the provider-configured port first (no probe
// needed), then the probed ManagementPath ServerPort (which observes the
// server-side port, NAT-correct). An undeterminable path fails closed —
// binding HTTP.sys to the management port risks cutting the very session
// applying the change, so guessing is worse than refusing. Nothing is
// applied when this returns an error.
func (b *IISBindingClient) ensureIISBindingPortSafe(ctx context.Context, op string, in IISBindingInput) error {
	base := map[string]string{
		"host": b.c.cfg.Host, "operation": op,
		"site_name": in.SiteName, "port": fmt.Sprintf("%d", in.Port),
	}
	if IISBindingWouldLockOut(in.Port, sshProviderPort(b.c.cfg.Port)) {
		return NewIISBindingError(IISBindingErrorWouldLockOut,
			fmt.Sprintf("refusing %s of IIS binding %s on port %d: it is the SSH port this provider session dials (provider port %d). Binding HTTP.sys to the management port risks cutting the provider connection. Choose a different port.",
				op, BuildIISBindingInformation(in.IPAddress, in.Port, in.HostHeader), in.Port, sshProviderPort(b.c.cfg.Port)),
			nil, base)
	}
	mp, err := iisBindingManagementPath(ctx, b.c)
	if err != nil {
		var mpe *ManagementPathError
		cause := err.Error()
		if errors.As(err, &mpe) {
			cause = mpe.Message
		}
		return NewIISBindingError(IISBindingErrorWouldLockOut,
			fmt.Sprintf("cannot determine the management path for this SSH session, refusing %s of IIS binding %s on port %d fail-closed. Cause: %s",
				op, BuildIISBindingInformation(in.IPAddress, in.Port, in.HostHeader), in.Port, cause),
			nil, base)
	}
	if IISBindingWouldLockOut(in.Port, mp.ServerPort) {
		return NewIISBindingError(IISBindingErrorWouldLockOut,
			fmt.Sprintf("refusing %s of IIS binding %s on port %d: it is the SSH server port this session arrived on (SSH_CONNECTION server port %d via %s). Binding HTTP.sys to the management port risks cutting the provider connection. Choose a different port.",
				op, BuildIISBindingInformation(in.IPAddress, in.Port, in.HostHeader), in.Port, mp.ServerPort, mp.Source),
			nil, base)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Payload parsing
// ---------------------------------------------------------------------------

// iisBindingJSON mirrors the JSON object returned by Get-BindingData.
type iisBindingJSON struct {
	Protocol              string  `json:"protocol"`
	BindingInformation    string  `json:"binding_information"`
	IPAddress             string  `json:"ip_address"`
	Port                  int64   `json:"port"`
	HostHeader            string  `json:"host_header"`
	SslFlags              int64   `json:"ssl_flags"`
	RequireSNI            bool    `json:"require_sni"`
	CertificateThumbprint string  `json:"certificate_thumbprint"`
	CertificateStoreName  string  `json:"certificate_store_name"`
	SiteStartFailed       bool    `json:"site_start_failed"`
	SiteStartError        *string `json:"site_start_error"`
}

// parseIISBindingState converts the envelope data into an IISBindingState.
// A JSON null data means "binding absent" and yields (nil, nil). The IP,
// host and (when present) thumbprint are re-canonicalised Go-side so state
// never depends on host casing or spacing.
func parseIISBindingState(op, site string, data json.RawMessage) (*IISBindingState, error) {
	if len(data) == 0 || string(data) == "null" {
		return nil, nil
	}
	var j iisBindingJSON
	if err := json.Unmarshal(data, &j); err != nil {
		return nil, NewIISBindingError(IISBindingErrorUnknown,
			fmt.Sprintf("failed to parse IIS binding JSON from %q", op), err,
			map[string]string{"site_name": site})
	}
	ip, err := NormalizeIISBindingIPAddress(j.IPAddress)
	if err != nil {
		ip = strings.TrimSpace(j.IPAddress)
		if ip == "" {
			ip = "*"
		}
	}
	thumb := ""
	if strings.TrimSpace(j.CertificateThumbprint) != "" {
		if norm, nerr := NormalizeIISBindingThumbprint(j.CertificateThumbprint); nerr == nil {
			thumb = norm
		} else {
			thumb = strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(j.CertificateThumbprint), " ", ""))
		}
	}
	store := ""
	if thumb != "" {
		if canon, serr := CanonicalizeIISBindingStoreName(j.CertificateStoreName); serr == nil {
			store = canon
		} else {
			store = strings.TrimSpace(j.CertificateStoreName)
		}
	}
	// F41: the host stores IPv6 binding_information unbracketed
	// (e.g. "::1:19061:...") while the schema promises the canonical
	// bracketed form ("[::1]:19061:..."). Canonicalise Go-side through
	// the existing Parse+Build helpers so every Read path (resource and
	// data source share this helper) returns the bracketed spelling.
	// Unparsable spellings fall back to the trimmed host spelling so a
	// good read-back never fails on the rendering alone.
	rawBI := strings.TrimSpace(j.BindingInformation)
	canonBI := rawBI
	if cip, cport, chost, perr := ParseIISBindingInformation(rawBI); perr == nil {
		canonBI = BuildIISBindingInformation(cip, cport, chost)
	}
	return &IISBindingState{
		SiteName:              site,
		Protocol:              strings.ToLower(strings.TrimSpace(j.Protocol)),
		IPAddress:             ip,
		Port:                  j.Port,
		HostHeader:            NormalizeIISBindingHostHeader(j.HostHeader),
		RequireSNI:            IISBindingRequireSNIFromSslFlags(j.SslFlags) || j.RequireSNI,
		CertificateThumbprint: thumb,
		CertificateStoreName:  store,
		BindingInformation:    canonBI,
		SslFlags:              j.SslFlags,
		SiteStartFailed:       j.SiteStartFailed,
		SiteStartError:        j.SiteStartError,
	}, nil
}

// iisBindingSslFlagsUnmanaged is the script-side sentinel
// bindingScriptVars renders as $SslFlags = -1 when RequireSNI is nil on
// a path that permits it (Update only, #632): the Update script keeps
// the observed $OldFlags bit-for-bit on https (on http the derivation
// writes exactly the managed bit instead, nil -> 0) rather than writing
// the sentinel itself. It must never reach New-WebBinding — Create has
// no observed flags to preserve and always writes exactly 0/1.
const iisBindingSslFlagsUnmanaged int64 = -1

// Script-side $ThumbMode values for the certificate tri-state (#690):
// keep leaves any bound certificate untouched, detach removes it, and
// bind (re-)binds the configured thumbprint. The mode travels alongside
// $Thumb so the scripts never have to guess whether an empty $Thumb means
// "keep" or "detach".
const (
	iisBindingThumbModeKeep   = "keep"
	iisBindingThumbModeDetach = "detach"
	iisBindingThumbModeBind   = "bind"
)

// iisBindingThumbMode derives the script $ThumbMode from the input
// thumbprint pointer: nil resolves to nilMode (the caller's nil contract),
// a pointer to "" (or whitespace only) is a genuine detach, and a pointer
// to a non-empty thumbprint is a bind.
func iisBindingThumbMode(in IISBindingInput, nilMode string) string {
	if in.CertificateThumbprint == nil {
		return nilMode
	}
	if strings.TrimSpace(*in.CertificateThumbprint) == "" {
		return iisBindingThumbModeDetach
	}
	return iisBindingThumbModeBind
}

// bindingScriptVars renders the shared $Name/$Protocol/$BindingInfo/
// $WantedIP/$WantedHost/$Port/$SslFlags/$Thumb/$ThumbMode/$Store
// assignments for the mutating scripts. Thumb is "" when no certificate is
// to be bound; Store defaults to My then. nilThumbMode is the caller's
// explicit nil contract (#690): Update passes keep (nil means "no
// certificate change"), while Create passes detach (a fresh binding has
// no certificate to keep, and detach on Create binds nothing — the same
// script outcome as before the tri-state was threaded). The template also
// seeds the effective-bind variables the shared fragments gate on:
// $EffThumb/$EffStore default to $Thumb/$Store, $EffBind is true exactly
// in bind mode, and $KeepMigrate starts false — the Update script flips
// all three when a keep-mode SNI flip must re-bind the observed old pair
// under the new sslcert key (#690 review loop 1). $SslFlags carries only
// the managed SNI bit (0/1), except when allowUnmanaged is set (Update)
// and RequireSNI is nil: then it carries the iisBindingSslFlagsUnmanaged
// sentinel and the Update script keeps $OldFlags verbatim on https
// (http writes the managed bit only, nil -> 0; #632). Create passes
// allowUnmanaged=false, so a nil RequireSNI there maps to 0 and new
// bindings still get exactly 0/1. The provider always forwards a
// non-nil RequireSNI for a known plan value, so the sentinel only
// reaches the host for an unknown-at-plan SNI (or a direct client
// caller honouring the documented nil contract).
func bindingScriptVars(in IISBindingInput, excludeSelf bool, nilThumbMode string, allowUnmanaged bool) string {
	thumb := ""
	if in.CertificateThumbprint != nil {
		if norm, err := NormalizeIISBindingThumbprint(*in.CertificateThumbprint); err == nil {
			thumb = norm
		}
	}
	thumbMode := iisBindingThumbMode(in, nilThumbMode)
	store := IISBindingStoreMy
	if in.CertificateStoreName != "" {
		if canon, err := CanonicalizeIISBindingStoreName(in.CertificateStoreName); err == nil {
			store = canon
		}
	}
	sslFlags := int64(0)
	switch {
	case in.RequireSNI != nil:
		sslFlags = IISBindingSslFlags(*in.RequireSNI)
	case allowUnmanaged:
		sslFlags = iisBindingSslFlagsUnmanaged
	}
	ip, _ := NormalizeIISBindingIPAddress(in.IPAddress)
	protocol, _ := CanonicalizeIISBindingProtocol(in.Protocol)
	host := NormalizeIISBindingHostHeader(in.HostHeader)
	return fmt.Sprintf(`
$Name = %s
$Protocol = %s
$BindingInfo = %s
$WantedIP = %s
$WantedHost = %s
$Port = %d
$SslFlags = %d
$Thumb = %s
$ThumbMode = %s
$Store = %s
$EffThumb = $Thumb
$EffStore = $Store
$EffBind = ($ThumbMode -eq 'bind')
$KeepMigrate = $false
$ExcludeSelf = %s
`,
		psQuote(in.SiteName),
		psQuote(protocol),
		psQuote(BuildIISBindingInformation(ip, in.Port, host)),
		psQuote(ip),
		psQuote(host),
		in.Port,
		sslFlags,
		psQuote(thumb),
		psQuote(thumbMode),
		psQuote(store),
		psBoolLiteral(excludeSelf),
	)
}

// checkIISBindingHTTPSCertificate enforces the https-needs-a-certificate
// rule (#571 for Create, #661 for Update) before any script runs. The sole
// exception is the certless hostile-SNI shape (require_sni = true with a
// hostile host header), whose hostname cannot carry a certificate (F20).
// rejectNilThumbprint distinguishes the two callers' nil contracts: Create
// rejects a nil thumbprint (there is no prior certificate to keep), while
// Update keeps the Go-layer nil legality ("no certificate change") and only
// rejects an explicit pointer to "" (a deliberate detach of the last
// certificate from an https binding). The tri-state is threaded into the
// scripts as $ThumbMode (#690): Update dispatches nil as keep (the script
// leaves any bound certificate untouched) and "" as detach (refused here
// on https), while Create dispatches nil as detach (bind nothing on a
// fresh binding — see bindingScriptVars).
func checkIISBindingHTTPSCertificate(in IISBindingInput, rejectNilThumbprint bool) error {
	protocol, _ := CanonicalizeIISBindingProtocol(in.Protocol)
	if protocol != IISBindingProtocolHTTPS {
		return nil
	}
	if in.CertificateThumbprint == nil {
		if !rejectNilThumbprint {
			return nil
		}
	} else if strings.TrimSpace(*in.CertificateThumbprint) != "" {
		return nil
	}
	hostileSNI := in.RequireSNI != nil && *in.RequireSNI && IsIISBindingHostileHeader(in.HostHeader)
	if hostileSNI {
		return nil
	}
	return NewIISBindingError(IISBindingErrorUnknown,
		"certificate_thumbprint is required for protocol https: https bindings require a certificate thumbprint (omit it only for http bindings; certless hostile-SNI bindings are the sole exception)",
		nil, map[string]string{"site_name": in.SiteName})
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

// Create adds the binding (New-WebBinding -SslFlags), binds the
// certificate when configured (AddSslCertificate with binding rollback on
// failure), auto-starts the site when its serverAutoStart asks for it, and
// returns the read-back state. The SSH-port guard runs before anything is
// applied; a duplicate on the same site yields already_exists (with an
// import hint), on another site conflict (naming it), a missing site
// yields site_not_found, and certificate problems yield
// certificate_not_found / certificate_no_private_key /
// ssl_binding_conflict. The post-write phase tolerates hostile headers
// (F20): the $fresh lookup retries once; when no MWA object is obtainable
// — or the MWA AddSslCertificate bind itself throws the hostile family
// (SNI+backtick) — the certificate is bound via netsh and verified through
// a netsh http show sslcert text scrape (no MWA enumeration), the read-back
// falls back
// to the XML-verified known-good values, and any failure rolls the
// just-created binding back (cmdlet removal, else the XML fallback) — a
// survivor is disclosed with its import hint, never stranded silently.
//
// Dimensioning note (F14/F15 family): every Go-side retry on this path is
// bounded and ctx-aware (runBindingWrite attempts, XML Save retries, the
// per-site delete mutex), so a single remote operation stalling under
// parallel contention surfaces at the operation deadline fail-closed with
// honest state — observed once as a ~10m create hang on an http backtick
// binding while siblings succeeded (no error signature, hence no retry),
// and once as a single read exceeding an explicit 2m read deadline during a
// 10-way parallel refresh (reprobe green). Both are IIS-side slowness under
// hostile parallel load, not a provider retry loop: keep scenario deadlines
// explicit and do not mask it by inflating timeouts.
func (b *IISBindingClient) Create(ctx context.Context, in IISBindingInput) (*IISBindingState, error) {
	if err := ValidateIISBindingInput(in); err != nil {
		return nil, err
	}
	// #571 defence-in-depth: https needs a certificate (see
	// checkIISBindingHTTPSCertificate); a nil thumbprint is rejected here
	// because Create has no prior certificate to keep. The provider
	// validator enforces the same rule at plan time; this guard keeps
	// direct client callers from creating a certless https binding.
	if err := checkIISBindingHTTPSCertificate(in, true); err != nil {
		return nil, err
	}
	if err := b.ensureIISBindingPortSafe(ctx, "create", in); err != nil {
		return nil, err
	}
	// NOTE: $siteNames/$allBound come from the scan fragment, which must
	// NOTE: $siteNames/$allBound come from the scan fragment, which must
	// run after Ensure-IIS (it needs the WebAdministration drive). Create
	// passes nilThumbMode=detach (#690): a fresh binding has no certificate
	// to keep, and detach on Create binds nothing (there is no detach-clear
	// phase on this path, so a stale HTTP.sys entry is never cleared
	// implicitly). allowUnmanaged=false (#632): a nil RequireSNI maps to 0
	// here, so new bindings still get exactly 0/1.
	script := bindingScriptVars(in, false, iisBindingThumbModeDetach, false) + `
if (-not (Ensure-IIS)) { return }
` + iisBindingScanFragment + `
if (-not ($siteNames -contains $Name)) {
  Emit-Err 'site_not_found' ('IIS site ''' + $Name + ''' was not found on this host (manage it with the windows_iis_site resource; it is never created implicitly).') @{ site_name = $Name }
  return
}
$mine = $allBound | Where-Object { $_.site -eq $Name -and $_.protocol -eq $Protocol -and $_.ip -eq $WantedIP -and [int]$_.port -eq $Port -and $_.host_header -eq $WantedHost }
if ($mine) {
  Emit-Err 'already_exists' ('IIS binding ''' + $BindingInfo + ''' (' + $Protocol + ') already exists on site ''' + $Name + ''' on this host (use ''terraform import'' to bring it under management instead of creating a duplicate).') @{ site_name = $Name; protocol = $Protocol; binding_information = $BindingInfo }
  return
}
$other = $allBound | Where-Object { $_.site -ne $Name -and $_.protocol -eq $Protocol -and $_.ip -eq $WantedIP -and [int]$_.port -eq $Port -and $_.host_header -eq $WantedHost } | Select-Object -First 1
if ($other) {
  Emit-Err 'conflict' ('IIS binding ''' + $BindingInfo + ''' (' + $Protocol + ') already exists on site ''' + [string]$other.site + ''' on this host: one listener cannot serve two sites. Use a different IP, port or host header.') @{ site_name = $Name; protocol = $Protocol; binding_information = $BindingInfo; conflicting_site = [string]$other.site }
  return
}
` + iisBindingCertCheckFragment + "\n" + iisBindingSSLCheckFragment + fmt.Sprintf(`
$wantedBI = Get-BindingParts $BindingInfo
# F20: track whether New-WebBinding already mutated the host. Any failure
# below rolls the just-created binding back (cmdlet removal, else the XML
# fallback on the hostile trigger set) and discloses a surviving orphan
# with its import hint — a partial create is never stranded silently
# outside state.
$createdBinding = $false
$sslAdded = $false
$sslHostPort = ''
$sslIpPort = ''
# F20 phase tag: the single post-write catch below covers three sub-steps
# ($fresh lookup, certificate bind, read-back) that all throw the same
# hostile Value-range family. The tag names the throwing phase in the
# step string without changing any trigger, classification or retry: the
# Go writer still keys on op plus the hostile-header marker, never on step.
$createPhase = 'fresh'
try {
  # F14 heartbeat (2026-12-12, campagne 2612120534): New-WebBinding is the
  # 'mutate' phase of create (best-effort, file-only).
  try { Write-Heartbeat 'mutate' } catch {}
  New-WebBinding -Name %s -Protocol $Protocol -IPAddress $WantedIP -Port $Port -HostHeader $WantedHost -SslFlags $SslFlags -ErrorAction Stop
  $createdBinding = $true
  try {
    if ($ThumbMode -eq 'bind') {
      # Tolerant $fresh resolution (F20, mirror of the update hostile-path):
      # the enumeration throws the hostile Value-range/Input-format family
      # on some headers even though New-WebBinding just succeeded. One
      # bounded settle retry; a persistently hostile enumeration binds the
      # certificate without any MWA object method (netsh, verified via a
      # netsh http show sslcert text scrape — no MWA enumeration).
      $fresh = $null
      $freshHostile = $false
      try {
        $fresh = Get-WebBinding -Name %s -ErrorAction Stop | Where-Object { Test-BindingIdentity $_ $Protocol $wantedBI }
      } catch {
        $freshErr = [string]$_.Exception.Message
        if ($freshErr -match 'Value does not fall within the expected range|Input string was not in a correct format') {
          $freshHostile = $true
          Start-Sleep -Milliseconds 500
          try {
            $fresh = Get-WebBinding -Name %s -ErrorAction Stop | Where-Object { Test-BindingIdentity $_ $Protocol $wantedBI }
          } catch {
            $freshErr2 = [string]$_.Exception.Message
            if ($freshErr2 -match 'Value does not fall within the expected range|Input string was not in a correct format') {
              $fresh = $null
              $freshHostile = $true
            } else {
              throw
            }
          }
        } else {
          throw
        }
      }
      $createPhase = 'bind'
      if ($fresh) {
        try {
          $fresh.AddSslCertificate($Thumb, $Store)
        } catch {
          $mwaBindErr = [string]$_.Exception.Message
          if ($mwaBindErr -match 'Value does not fall within the expected range|Input string was not in a correct format') {
            # (a): the MWA AddSslCertificate call itself throws the hostile
            # family on SNI+backtick even though $fresh resolved (the
            # enumeration only touches protocol/bindingInformation while the
            # SNI cert bind parses the hostname internally — same
            # cmdlet-internal-match class as F06/F11/F12). Drop the unusable
            # MWA object and take the MWA-object-free netsh bind below
            # instead of failing the good create; any other error rethrows
            # immediately, and anything unproven still throws loud into the
            # rollback.
            $fresh = $null
            $freshHostile = $true
          } else {
            throw
          }
        }
        # F632-3 (Create mirror): AddSslCertificate can manufacture
        # SslFlags bit 0 from the host header after New-WebBinding already
        # wrote the exact managed flags, so re-assert $SslFlags (exactly
        # 0/1 on Create, never a derived-flags variable) as the last mutation
        # before read-back, via the same parsed-tuple
        # applicationHost.config SetAttribute pattern as Update. Guarded
        # on $fresh still standing: a hostile-throwing bind drops $fresh
        # and takes the netsh path below instead, which never touches the
        # IIS sslFlags config.
        if ($fresh) {
          $pbCfgPath = (Join-Path $env:WINDIR 'System32\inetsrv\config\applicationHost.config')
          [xml]$pbCfgXml = Get-Content -Path $pbCfgPath -Raw -ErrorAction Stop
          $pbSite = @($pbCfgXml.configuration.'system.applicationHost'.sites.site | Where-Object { $_.name -eq $Name }) | Select-Object -First 1
          if (-not $pbSite) { throw 'the site could not be located in applicationHost.config while re-asserting sslFlags after the certificate bind (phase create-bind, post-bind flag re-assertion)' }
          $pbFound = $false
          if ($pbSite.bindings -and $pbSite.bindings.binding) {
            foreach ($pbBe in @($pbSite.bindings.binding)) {
              $pbParts = Get-BindingParts ([string]$pbBe.bindingInformation)
              if ($null -eq $pbParts) { continue }
              if ([string]$pbBe.protocol -eq $Protocol -and [string]$pbParts.ip -eq [string]$wantedBI.ip -and [int]$pbParts.port -eq [int]$wantedBI.port -and [string]$pbParts.host_header -eq [string]$wantedBI.host_header) {
                $pbBe.SetAttribute('sslFlags', "$SslFlags")
                $pbFound = $true
                break
              }
            }
          }
          if (-not $pbFound) { throw 'the new binding could not be located in applicationHost.config while re-asserting its sslFlags after the certificate bind (phase create-bind, post-bind flag re-assertion)' }
          $pbSaveAttempts = 0
          $pbSaved = $false
          while (-not $pbSaved) {
            $pbSaveAttempts += 1
            try {
              try { Write-Heartbeat 'save' } catch {}
              $pbCfgXml.Save($pbCfgPath)
              $pbSaved = $true
            } catch {
              $pbSaveErr = [string]$_.Exception.Message
              if ($pbSaveErr -match 'being used by another process|process cannot access the file' -and $pbSaveAttempts -lt 5) {
                Start-Sleep -Milliseconds (500 * $pbSaveAttempts)
              } else {
                throw
              }
            }
          }
        }
      }
      if ($freshHostile) {
        # No MWA object is obtainable for this header (or the MWA bind
        # itself threw hostile), so bind the certificate through netsh
        # (hostnameport for SNI, ipport otherwise; values travel via
        # variables, never re-parsed, so hostile spellings stay verbatim)
        # and verify through a netsh http show sslcert text scrape (no MWA
        # enumeration: the IIS:\SslBindings drive walks the same
        # WebAdministration objects — same IP/port/thumbprint/host rules as
        # the update B1 gate). Anything unproven throws loud into the
        # rollback below.
        $sniWantedCreate = (([int]$SslFlags -band 1) -ne 0)
        $sslIp = $WantedIP
        if ($sslIp -eq '' -or $sslIp -eq '*') { $sslIp = '0.0.0.0' }
        elseif ($sslIp.Contains(':')) { $sslIp = '[' + $sslIp + ']' }
        if ($sniWantedCreate) { $sslHostPort = ($WantedHost + ':' + $Port) } else { $sslIpPort = ($sslIp + ':' + $Port) }
        # Fixed provider application ID for the HTTP.sys mappings this
        # resource owns (no application owns these bindings).
        $sslAppId = '{a7b8c9d0-e1f2-4a5b-8c9d-0e1f2a3b4c5d}'
        if ($sniWantedCreate) {
          netsh http add sslcert hostnameport=$sslHostPort certhash=$Thumb appid=$sslAppId certstorename=$Store | Out-Null
        } else {
          netsh http add sslcert ipport=$sslIpPort certhash=$Thumb appid=$sslAppId certstorename=$Store | Out-Null
        }
        if ($LASTEXITCODE -ne 0) { throw ('netsh http add sslcert exited with code ' + $LASTEXITCODE + ' for binding ''' + $BindingInfo + '''') }
        # Confirm the mapping through 'netsh http show sslcert' (plain-text
        # scrape, no MWA enumeration): the IIS:\SslBindings drive walks the
        # same WebAdministration objects whose getters throw the hostile
        # family on these headers (F13 class), so it cannot confirm this
        # entry. Labels are locale-dependent but the endpoint value
        # (hostname:port or IP:port at end of line) and the thumbprint hex
        # are not, so match those literally and case-insensitively within a
        # single mapping block.
        $boundOkCreate = $false
        $verifyEp = $sslHostPort
        if ($verifyEp -eq '') { $verifyEp = $sslIpPort }
        $verifyEpRe = [regex]::Escape($verifyEp)
        $showText = ''
        try { $showText = (netsh http show sslcert | Out-String) } catch {}
        foreach ($showBlock in ([string]$showText -split '\r?\n\s*\r?\n')) {
          if ($showBlock -notmatch ('(?m):\s*' + $verifyEpRe + '\s*$')) { continue }
          if (([string]$showBlock -replace '\s', '') -match $Thumb) { $boundOkCreate = $true; break }
        }
        if (-not $boundOkCreate) { throw ('the new binding ''' + $BindingInfo + ''' (' + $Protocol + ') was created but its certificate could not be confirmed through netsh http show sslcert for this host header (hostile-header limitation: the WebAdministration enumeration cannot resolve this header); the certificate state is unknown') }
        $sslAdded = $true
      } elseif (-not $fresh) {
        throw 'the new binding was not found after New-WebBinding'
      }
    }
    $createPhase = 'readback'
    # F14 heartbeat (2026-12-12, campagne 2612120534): the read-back is the
    # 'verify' phase of create (best-effort, file-only).
    try { Write-Heartbeat 'verify' } catch {}
    # #571: a failed auto-start must not be swallowed — record it and
    # thread it into the success payload below (the tolerant catch stays:
    # the binding was created, so a start failure never rolls it back).
    $siteStartFailed = $false
    $siteStartError = $null
    try {
      $siteProps = Get-ItemProperty ('IIS:\Sites\' + $Name) -ErrorAction Stop
      if ($siteProps.serverAutoStart) { Start-Website -Name %s -ErrorAction Stop }
    } catch {
      $siteStartFailed = $true
      $siteStartError = [string]$_.Exception.Message
    }
    # Tolerant read-back (F20, mirror of the update hostile-path): the
    # Get-BindingData getters throw the same hostile limitation on https
    # bindings even though the write above succeeded. Fall back to the
    # XML-verified known-good values instead of failing the good create.
    $readBack = $null
    try {
      $readBack = Get-BindingData $Name $Protocol $BindingInfo
      # #571: thread the auto-start result into the normal read-back
      # payload (the XML-verified fallback below carries the same fields).
      # Guarded: a $null read-back (binding absent) must fall through to
      # the XML-verified fallback below, not throw on a null index.
      if ($null -ne $readBack) {
        $readBack['site_start_failed'] = $siteStartFailed
        $readBack['site_start_error'] = $siteStartError
      }
    } catch {
      $readErr = [string]$_.Exception.Message
      if ($readErr -notmatch 'Value does not fall within the expected range|Input string was not in a correct format') { throw }
      $readBack = $null
    }
    if ($null -eq $readBack) {
      $vCfgPath = (Join-Path $env:WINDIR 'System32\inetsrv\config\applicationHost.config')
      [xml]$vCfgXml = Get-Content -Path $vCfgPath -Raw -ErrorAction Stop
      $vSite = @($vCfgXml.configuration.'system.applicationHost'.sites.site | Where-Object { $_.name -eq $Name }) | Select-Object -First 1
      $vFound = $false
      $vFlags = $SslFlags
      if ($vSite -and $vSite.bindings -and $vSite.bindings.binding) {
        foreach ($vBe in @($vSite.bindings.binding)) {
          $vParts = Get-BindingParts ([string]$vBe.bindingInformation)
          if ($null -eq $vParts) { continue }
          if ([string]$vBe.protocol -eq $Protocol -and [string]$vParts.ip -eq [string]$wantedBI.ip -and [int]$vParts.port -eq [int]$wantedBI.port -and [string]$vParts.host_header -eq [string]$wantedBI.host_header) {
            $vFound = $true
            try { $vFlags = [int]$vBe.sslFlags } catch {}
            break
          }
        }
      }
      if (-not $vFound) { throw 'the new binding was not found after New-WebBinding' }
      $vSni = $false
      if (($vFlags -band 1) -ne 0) { $vSni = $true }
      $vThumbOut = ''
      $vStoreOut = ''
      if ($ThumbMode -eq 'bind') { $vThumbOut = $Thumb; $vStoreOut = $Store }
      $readBack = [ordered]@{
        protocol = $Protocol
        binding_information = $BindingInfo
        ip_address = [string]$wantedBI.ip
        port = [int]$wantedBI.port
        host_header = [string]$wantedBI.host_header
        ssl_flags = $vFlags
        require_sni = $vSni
        certificate_thumbprint = $vThumbOut
        certificate_store_name = $vStoreOut
        site_start_failed = $siteStartFailed
        site_start_error = $siteStartError
      }
    }
    # F632-3 (Create mirror): the verified read-back must equal the exact
    # managed $SslFlags (0/1) bit-for-bit; a mismatch means the certificate
    # bind manufactured a bit the re-assertion could not correct. Throw
    # into the rollback catch below (step create-readback, classified from
    # the message) instead of Emit-OKing wrong flags, so the partial
    # create is rolled back or disclosed, never stranded silently.
    if ([int]$readBack['ssl_flags'] -ne [int]$SslFlags) {
      throw ('the new binding ''' + $BindingInfo + ''' (' + $Protocol + ') on site ''' + $Name + ''' verified ssl_flags=' + [int]$readBack['ssl_flags'] + ' after the certificate bind, which does not equal the effective flags ' + [int]$SslFlags + ' (phase create-readback, post-bind flag verification)')
    }
    Emit-OK ($readBack)
  } catch {
    $createErr = [string]$_.Exception.Message
    $createKind = Classify-Binding $createErr
    # Roll the just-created binding back: the cmdlet removal cannot match
    # hostile headers internally, so fall back to the XML removal on the
    # hostile trigger set (same fragment as Delete/Update). Absence is
    # verified through applicationHost.config (Get-BindingData itself
    # throws on hostile headers): only a verifiably absent binding counts
    # as rolled back, otherwise the survivor is disclosed with its import
    # hint. The step string below carries the phase tag
    # (create-fresh/create-bind/create-readback) so the next live failure
    # names the throwing sub-step. NOTE: the appended notes must NOT quote
    # the .NET Value-range/Input-format phrases: on the create path the Go
    # writer retries unknown-kind errors carrying them as the transient F13
    # scan flake, and a deterministic post-write failure must fail fast.
    $rolledBack = $false
    $discloseOrphan = $false
    if ($createdBinding) {
      try {
        if ($sslAdded) {
          try {
            if ($sslHostPort -ne '') { netsh http delete sslcert hostnameport=$sslHostPort | Out-Null } else { netsh http delete sslcert ipport=$sslIpPort | Out-Null }
          } catch {}
        }
        try {
          Remove-WebBinding -Name %s -Protocol $Protocol -IPAddress $WantedIP -Port $Port -HostHeader $WantedHost -ErrorAction Stop | Out-Null
          $rolledBack = $true
        } catch {
          $removeErr = [string]$_.Exception.Message
`+iisBindingXMLFallbackFragment("create")+`
          $rolledBack = $fallbackRemoved
        }
      } catch {
        $rolledBack = $false
      }
      try {
        $rbCfgPath = (Join-Path $env:WINDIR 'System32\inetsrv\config\applicationHost.config')
        [xml]$rbCfgXml = Get-Content -Path $rbCfgPath -Raw -ErrorAction Stop
        $rbSite = @($rbCfgXml.configuration.'system.applicationHost'.sites.site | Where-Object { $_.name -eq $Name }) | Select-Object -First 1
        $rbFound = $false
        if ($rbSite -and $rbSite.bindings -and $rbSite.bindings.binding) {
          foreach ($rbBe in @($rbSite.bindings.binding)) {
            $rbParts = Get-BindingParts ([string]$rbBe.bindingInformation)
            if ($null -eq $rbParts) { continue }
            if ([string]$rbBe.protocol -eq $Protocol -and [string]$rbParts.ip -eq [string]$wantedBI.ip -and [int]$rbParts.port -eq [int]$wantedBI.port -and [string]$rbParts.host_header -eq [string]$wantedBI.host_header) { $rbFound = $true; break }
          }
        }
        $discloseOrphan = $rbFound
      } catch {
        $discloseOrphan = -not $rolledBack
      }
    }
    if ($discloseOrphan) {
      $createErr = $createErr + ' (the partially created binding ''' + $BindingInfo + ''' (' + $Protocol + ') on site ''' + $Name + ''' could NOT be rolled back automatically and may still exist on the host outside Terraform state; adopt it with ''terraform import'' (ID ''' + $Name + '|' + $Protocol + '|' + $BindingInfo + ''') or remove it out-of-band before retrying)'
    } elseif ($createdBinding) {
      $createErr = $createErr + ' (the partially created binding was rolled back)'
    }
    Emit-Err $createKind $createErr @{ site_name = $Name; protocol = $Protocol; binding_information = $BindingInfo; step = ('create-' + $createPhase) }
  }
} catch {
  Emit-Err (Classify-Binding ([string]$_.Exception.Message)) ([string]$_.Exception.Message) @{ site_name = $Name; protocol = $Protocol; binding_information = $BindingInfo; step = 'create' }
}
`,
		psQuote(psEscapeWildcard(in.SiteName)),
		psQuote(psEscapeWildcard(in.SiteName)),
		psQuote(psEscapeWildcard(in.SiteName)),
		psQuote(psEscapeWildcard(in.SiteName)),
		psQuote(psEscapeWildcard(in.SiteName)),
	)

	resp, err := b.runBindingWrite(ctx, "create", in.SiteName, script)
	if err != nil {
		return nil, err
	}
	return parseIISBindingState("create", in.SiteName, resp.Data)
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

// Read returns the exact binding match (site plus protocol plus
// bindingInformation), or (nil, nil) when the site or the binding does not
// exist (drift detection). Transient read timeouts under parallel-refresh
// contention get one bounded retry (runBindingRead); every other failure
// surfaces single-shot.
func (b *IISBindingClient) Read(ctx context.Context, site, protocol, bindingInformation string) (*IISBindingState, error) {
	if err := ValidateIISSiteName(site); err != nil {
		return nil, NewIISBindingError(IISBindingErrorUnknown, err.Error(), nil, map[string]string{"site_name": site})
	}
	canonProto, err := CanonicalizeIISBindingProtocol(protocol)
	if err != nil {
		return nil, NewIISBindingError(IISBindingErrorUnknown, err.Error(), nil, map[string]string{"site_name": site})
	}
	ip, port, host, err := ParseIISBindingInformation(bindingInformation)
	if err != nil {
		return nil, NewIISBindingError(IISBindingErrorUnknown, err.Error(), nil, map[string]string{"site_name": site})
	}
	canonBI := BuildIISBindingInformation(ip, port, host)
	script := fmt.Sprintf(`
$Name = %s
$Protocol = %s
$BindingInfo = %s
if (-not (Ensure-IIS)) { return }
try {
  $found = Get-ChildItem 'IIS:\Sites' -ErrorAction Stop | Where-Object { $_.Name -eq $Name }
  if (-not $found) {
    Emit-OK $null
    return
  }
  Emit-OK (Get-BindingData $Name $Protocol $BindingInfo)
} catch {
  Emit-Err (Classify-Binding ([string]$_.Exception.Message)) ([string]$_.Exception.Message) @{ site_name = $Name; protocol = $Protocol; binding_information = $BindingInfo; step = 'read' }
}
`, psQuote(site), psQuote(canonProto), psQuote(canonBI))

	resp, err := b.runBindingRead(ctx, "read", site, script)
	if err != nil {
		if IsIISBindingError(err, IISBindingErrorNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return parseIISBindingState("read", site, resp.Data)
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

// Update applies only the in-place fields (RequireSNI plus the certificate
// pair) by removing and re-adding the binding with the new SslFlags and
// certificate in one script; identity fields (site, protocol, IP, port,
// host) are ForceNew and are never changed here. A nil
// CertificateThumbprint leaves the certificate untouched; a pointer to ""
// removes it; a pointer to a thumbprint (re-)binds it. The tri-state is
// threaded into the script as $ThumbMode alongside $Thumb (#690): keep
// (nil) skips the detach-clear and stays pure-skip while the SNI bit is
// unchanged — the remove plus re-add leaves the HTTP.sys entry intact and
// the re-added binding re-inherits the bound certificate, and the
// read-back reports the observed old thumbprint/store. An SNI flip
// changes the sslcert key (ipport <-> hostnameport), so pure-skip would
// strand the entry under the old key while the re-added binding sits
// certless under the new one: keep with a non-empty observed old
// thumbprint whose SNI bit flips therefore re-binds the old pair under
// the new key through the bind machinery ($EffBind/$EffThumb/$EffStore:
// cert check, SSL ownership check, bind block and its B1 hostile gate),
// and the final read-back fails loud (unknown, naming update-readback)
// when https keep had a bound certificate yet verifies empty — it never
// succeeds certless (#690 review loop 1). On the hostile read-back path
// a scan-defaulted empty old thumbprint is never projected as observed
// on https: the bound pair is verified through a netsh http show sslcert
// scrape (Create-style, endpoint-aware) or the update fails loud.
// Scan-defaulted values never drive that logic (#690 review loop 2): the
// scan records a getter-threw marker per field, and before any mutation
// an https keep whose flip detection is unreliable (the sslFlags getter
// threw, so the old SNI bit is the defaulted 0) or whose planned flip has
// no proven thumbprint (the certificateHash getter threw) resolves the
// old pair under the OLD endpoint shape — a netsh http show sslcert
// scrape keyed by both possible old keys (ipport and hostnameport), with
// the store adopted only from a B1-key-checked SslBindings entry or the
// resolved block. Exactly one old key with an entry proves that key's
// thumbprint and SNI shape; entries under both keys (or conflicting
// evidence against a proven scan value) fail loud; no entry under either
// key in a complete scrape proves the certless shape and proceeds
// pure-skip; an incomplete scrape fails loud (unknown,
// keep-old-pair-resolution). A hostile-header keep with an SNI flip whose
// old pair cannot be verified therefore fails loud BEFORE any mutation —
// acceptable by design: such flips go through replacement (delete plus
// create), and no netsh new-key bind parity is attempted for them.
// Detach (pointer to "", including whitespace-only) clears the
// SslBinding before the removal exactly as before; bind (re-)binds the
// configured thumbprint. #661: on
// https an explicit "" detach is refused before dispatch unless the
// certless hostile-SNI shape applies — https needs a certificate, so
// detaching the last one would leave a certless https binding. A detach clears the
// HTTP.sys SslBinding before the removal (Delete already does this
// ordering): Remove-WebBinding alone leaves the entry behind, so the
// re-added binding would otherwise silently re-inherit the old certificate.
// A missing site or binding yields site_not_found/not_found. The removal
// falls back to a direct applicationHost.config edit when the cmdlet cannot
// match the header itself (same fallback as Delete, extended to the re-add
// insert on the same trigger signatures; once a hostile signature is observed
// in the script the final read-back skips the throwing WebAdministration
// getters entirely and reports the XML-verified known-good values instead,
// while a persistently unresolvable fresh object verifies the inherited
// HTTP.sys SSL binding via the stable IIS:\SslBindings lookup (gated on
// non-SNI or a hostname match) before skipping
// the cmdlet bind — so a good re-add on a hostile header reports success
// instead of a Value-range failure, and a read that cannot determine the
// certificate state fails loud instead of projecting an empty thumbprint).
// #632: on https the re-add SslFlags derive from the observed $OldFlags
// captured by the scan — ($OldFlags -band (-bnot 1)) -bor managed bit —
// in the cmdlet re-add, the XML fallback insert and the verification
// default alike, so unmanaged bits above bit 0 (e.g. the central
// certificate store bit) survive a certificate/SNI update; a nil
// RequireSNI (sentinel $SslFlags = -1 via bindingScriptVars) keeps
// $OldFlags bit-for-bit. Preservation is https-only: on http the
// derivation writes exactly the managed bit (nil -> 0). When the scan
// could not read $mine's sslFlags/certificateHash getters (hostile
// Value-range family) the update fails loud before mutating, mirroring
// Get-BindingData, instead of deriving from fabricated 0/”. When the
// sslFlags getter threw a non-hostile-family error (scan value
// defaulted to 0) the observed flags are first recovered from
// applicationHost.config by parsed tuple, failing loud pre-mutation
// when that read cannot prove them, so the derivation never consumes
// the fabricated default either. The
// failed-re-add restore already re-writes $OldFlags verbatim and is
// unchanged.
// When the re-add fails
// the previous binding is restored best-effort and the original error is
// returned.
func (b *IISBindingClient) Update(ctx context.Context, in IISBindingInput) (*IISBindingState, error) {
	if err := ValidateIISBindingInput(in); err != nil {
		return nil, err
	}
	// #661: an explicit "" detach on https is refused before dispatch
	// (nil stays legal — see the doc comment); Create passes reject=nil.
	if err := checkIISBindingHTTPSCertificate(in, false); err != nil {
		return nil, err
	}
	ip, _ := NormalizeIISBindingIPAddress(in.IPAddress)
	host := NormalizeIISBindingHostHeader(in.HostHeader)
	canonBI := BuildIISBindingInformation(ip, in.Port, host)
	// NOTE: Ensure-IIS must run before the scan fragment (the scan needs
	// the WebAdministration drive). The one-shot PowerShell 5.1 process
	// starts without the module imported, so scanning first fails with
	// "Cannot find drive. A drive with the name 'IIS' does not exist"
	// (aggressive CLI campaign, 2026-11-17: every binding update issued
	// as the first IIS call of a provider process failed this way).
	script := bindingScriptVars(in, true, iisBindingThumbModeKeep, true) + `
if (-not (Ensure-IIS)) { return }
` + iisBindingScanFragment + `
if (-not ($siteNames -contains $Name)) {
  Emit-Err 'site_not_found' ('IIS site ''' + $Name + ''' was not found on this host.') @{ site_name = $Name }
  return
}
$mine = $allBound | Where-Object { $_.site -eq $Name -and $_.protocol -eq $Protocol -and $_.ip -eq $WantedIP -and [int]$_.port -eq $Port -and $_.host_header -eq $WantedHost }
if (-not $mine) {
  Emit-Err 'not_found' ('IIS binding ''' + $BindingInfo + ''' (' + $Protocol + ') was not found on site ''' + $Name + ''' on this host.') @{ site_name = $Name; protocol = $Protocol; binding_information = $BindingInfo }
  return
}
# #632 review: never derive $NewFlags (or restore $OldThumb) from a
# scan entry whose sslFlags/certificateHash getters threw the hostile
# Value-range family — the scan defaults those to 0/'' and deriving
# from them would silently rewrite the re-add (and any failed-re-add
# restore) with fabricated values, losing unmanaged bits and possibly
# bit 0 itself. Mirror Get-BindingData (iisBindingReadFragment): fail
# loud for an https $mine before any mutation instead of guessing.
# http keeps the silent defaults (no certificate/flags meaning here;
# the derivation below writes exactly the managed bit for http).
if ($Protocol -eq 'https' -and ([bool]$mine.ssl_flags_hostile -or [bool]$mine.cert_hash_hostile)) {
  Emit-Err 'unknown' ('The certificate properties of IIS binding ''' + $BindingInfo + ''' on site ''' + $Name + ''' cannot be read through WebAdministration for this host header (hostile-header read limitation; Value does not fall within the expected range). The binding was found but its certificate/SslFlags state is unknown, so the update was aborted before any change; inspect the site before retrying.') @{ site_name = $Name; protocol = $Protocol; binding_information = $BindingInfo }
  return
}
$OldFlags = [int]$mine.ssl_flags
$OldThumb = [string]$mine.cert_hash
$OldStore = [string]$mine.cert_store
if ($OldStore -eq '') { $OldStore = 'My' }
$OldSni = (([int]$OldFlags -band 1) -ne 0)
$NewSni = (([int]$SslFlags -band 1) -ne 0)
# Merged #632/#690: a nil RequireSNI rides the $SslFlags = -1 sentinel,
# whose bit 0 reads as 1 above; nil means "keep the observed bit", so
# correct $NewSni to $OldSni. Re-applied after the resolution block
# below, which may itself correct $OldSni from the scrape.
if ($SslFlags -lt 0) { $NewSni = $OldSni }
# #690 review loop 2 (scan provenance): the scan getters throw on hostile
# headers and the values above are then DEFAULTED (flags 0, hash ''), not
# observed. A defaulted flags 0 hides a real old SNI bit (an SNI flip reads
# as no-flip) and a defaulted hash '' hides a bound certificate ($KeepMigrate
# stays false, the new-key read-back scrape "proves" '' under the new key
# while the cert lives under the old key, and the fail-loud gate at the
# read-back passes off) — so migration, pure-skip and that gate must never
# decide from defaulted values. The *_threw markers from the scan say which
# old values are proven; $OldPairProven starts true only when both the flags
# and the hash getters succeeded, and $KeepFlipPlanned is the planned flip
# against the PROVEN old SNI bit (false while the flags getter threw, when
# no flip verdict exists yet).
$OldFlagsThrew = [bool]$mine.ssl_flags_threw
$OldHashThrew = [bool]$mine.cert_hash_threw
$OldStoreThrew = [bool]$mine.cert_store_threw
$OldFlagsThrewOrig = $OldFlagsThrew
# #632 (threw-provenance completion): when the sslFlags getter threw a
# NON-hostile-family error (the hostile family already aborted above),
# the scan value beside $OldFlagsThrew is the fabricated default 0, and
# deriving $NewFlags from it would silently drop every unmanaged bit
# above bit 0 (and, for a nil RequireSNI, rewrite the flags outright).
# Recover the observed flags pre-mutation from applicationHost.config
# instead — the same parsed-tuple match the XML fallbacks use, with a
# missing sslFlags attribute reading as the IIS default 0 — and fail
# loud when that read cannot prove them. A recovered value re-seeds
# $OldSni (and the nil-SNI correction) and clears $OldFlagsThrew, so
# the proven seeds below, the conflict checks inside the keep
# old-pair resolution and the $NewFlags derivation run on the
# recovered (observed) values in every thumb mode. The PRE-recovery
# marker is preserved separately in $OldFlagsThrewOrig for the
# $ResolveOldPair trigger ONLY (#632 review F1): on main an
# sslFlags-threw https keep always ran that resolution, which also
# proves the thumbprint (hash-threw) and adopts the certificate
# store (store-threw); clearing the marker for the seeds must not
# suppress that provenance (a store-threw flip would otherwise
# re-bind under the fabricated 'My' default, and a flags+hash-threw
# no-flip keep would read back certless off the fabricated '').
if ($Protocol -eq 'https' -and $OldFlagsThrew) {
  $ofFound = $false
  $ofValue = 0
  $ofErr = ''
  try {
    $ofCfgPath = (Join-Path $env:WINDIR 'System32\inetsrv\config\applicationHost.config')
    [xml]$ofCfgXml = Get-Content -Path $ofCfgPath -Raw -ErrorAction Stop
    $ofSite = @($ofCfgXml.configuration.'system.applicationHost'.sites.site | Where-Object { $_.name -eq $Name }) | Select-Object -First 1
    $ofWanted = Get-BindingParts $BindingInfo
    if ($ofSite -and $ofSite.bindings -and $ofSite.bindings.binding -and $null -ne $ofWanted) {
      foreach ($ofBe in @($ofSite.bindings.binding)) {
        $ofParts = Get-BindingParts ([string]$ofBe.bindingInformation)
        if ($null -eq $ofParts) { continue }
        if ([string]$ofBe.protocol -ne $Protocol) { continue }
        if ([string]$ofParts.ip -ne [string]$ofWanted.ip) { continue }
        if ([int]$ofParts.port -ne [int]$ofWanted.port) { continue }
        if ([string]$ofParts.host_header -ne [string]$ofWanted.host_header) { continue }
        $ofFound = $true
        $ofAttr = [string]$ofBe.sslFlags
        if ($ofAttr -ne '') { $ofValue = [int]$ofAttr }
        break
      }
    }
  } catch {
    $ofErr = [string]$_.Exception.Message
  }
  if ($ofErr -ne '' -or -not $ofFound) {
    $ofDetail = 'no matching binding element was found in applicationHost.config'
    if ($ofErr -ne '') { $ofDetail = $ofErr }
    Emit-Err 'unknown' ('the update for binding ''' + $BindingInfo + ''' (' + $Protocol + ') on site ''' + $Name + ''' could not determine the observed SslFlags before any change: the WebAdministration sslFlags getter threw, so the scan value is defaulted and unproven, and the applicationHost.config read needed to recover the observed flags failed (' + $ofDetail + '); no change was made — inspect the site before retrying (phase update-old-flags-resolution)') @{ site_name = $Name; protocol = $Protocol; binding_information = $BindingInfo; step = 'update-old-flags-resolution' }
    return
  }
  $OldFlags = [int]$ofValue
  $OldSni = (([int]$OldFlags -band 1) -ne 0)
  if ($SslFlags -lt 0) { $NewSni = $OldSni }
  $OldFlagsThrew = $false
}
$OldPairProven = (-not $OldFlagsThrew -and -not $OldHashThrew)
$KeepFlipPlanned = ($ThumbMode -eq 'keep' -and $Protocol -eq 'https' -and (-not $OldFlagsThrew) -and ($OldSni -ne $NewSni))
# Pre-mutation old-pair resolution (#690 review loop 2): on https keep, when
# flip detection was unreliable at scan time (flags getter threw, so the
# old SNI bit was a default — tested via the PRE-recovery $OldFlagsThrewOrig
# marker, so the XML recovery above does not suppress the resolution main
# always ran for sslFlags-threw keeps), or a proven flip is planned while
# the hash getter threw (the thumbprint to migrate is a default), or a
# proven flip is planned while the store getter threw (the store to
# re-bind under is the fabricated 'My' default), resolve the old pair
# under the OLD endpoint shape BEFORE anything mutates (this block still precedes the
# cert/SSL checks, the remove phase and the $KeepMigrate computation below,
# which then runs on the resolved values in both flip directions). A proven
# no-flip keep with only the hash getter thrown needs no resolution: pure-skip
# re-inherits under the same key and the read-back scrape verifies the pair
# under that key. Resolution scrapes netsh http show sslcert for BOTH possible
# old keys (ipport and hostnameport): an entry under exactly one old key
# proves that key's thumbprint and its shape gives the old SNI bit; entries
# under both keys (or conflicting/duplicated blocks, or an endpoint block
# with no readable thumbprint) are ambiguous and fail loud; no entry under
# either key in a complete scrape proves the certless shape ($OldThumb ''
# proven, pure-skip proceeds); an incomplete scrape (empty output or a
# netsh failure) fails loud. Anything conflicting with a PROVEN scan value
# (flags bit or non-empty hash) also fails loud. All failures Emit-Err
# 'unknown' tagged keep-old-pair-resolution and return before any mutation:
# a hostile-header keep with an SNI flip whose old pair cannot be verified
# fails loud here by design (such flips go through replacement).
$ResolveOldPair = ($ThumbMode -eq 'keep' -and $Protocol -eq 'https' -and ($OldFlagsThrewOrig -or ($OldHashThrew -and $KeepFlipPlanned) -or ($OldStoreThrew -and $KeepFlipPlanned)))
if ($ResolveOldPair) {
  $rpSslIp = $WantedIP
  if ($rpSslIp -eq '' -or $rpSslIp -eq '*') { $rpSslIp = '0.0.0.0' }
  elseif ($rpSslIp.Contains(':')) { $rpSslIp = '[' + $rpSslIp + ']' }
  $rpIpPortEp = ($rpSslIp + ':' + $Port)
  $rpIpPortRe = [regex]::Escape($rpIpPortEp)
  $rpHostPortEp = ''
  if ($WantedHost -ne '') { $rpHostPortEp = ($WantedHost + ':' + $Port) }
  $rpHostPortRe = ''
  if ($rpHostPortEp -ne '') { $rpHostPortRe = [regex]::Escape($rpHostPortEp) }
  $rpShowText = ''
  $rpShowOk = $true
  try {
    $rpShowText = (netsh http show sslcert | Out-String)
    if ($LASTEXITCODE -ne 0) { $rpShowOk = $false }
  } catch { $rpShowOk = $false }
  if (-not $rpShowOk -or [string]::IsNullOrWhiteSpace([string]$rpShowText)) {
    Emit-Err 'unknown' ('the keep-mode update for binding ''' + $BindingInfo + ''' (' + $Protocol + ') on site ''' + $Name + ''' could not resolve the previously bound certificate pair before any change: the WebAdministration getters for this host header threw (hostile-header limitation), so the scan values are defaulted and unproven, and the netsh http show sslcert scrape needed to resolve the old pair under the old endpoint is unavailable or incomplete (phase keep-old-pair-resolution); no change was made — inspect the HTTP.sys sslcert entry before retrying, or replace the binding (delete plus create) for this flip') @{ site_name = $Name; protocol = $Protocol; binding_information = $BindingInfo; step = 'keep-old-pair-resolution' }
    return
  }
  $rpIpportThumbs = @()
  $rpHostThumbs = @()
  $rpIpportBlocks = 0
  $rpHostBlocks = 0
  $rpUnprovenBlock = $false
  $rpBothMatch = $false
  $rpResolvedBlock = ''
  foreach ($rpBlock in ([string]$rpShowText -split '\r?\n\s*\r?\n')) {
    $rpIsIp = ($rpBlock -match ('(?m):\s*' + $rpIpPortRe + '\s*$'))
    $rpIsHost = $false
    if ($rpHostPortRe -ne '') { $rpIsHost = ($rpBlock -match ('(?m):\s*' + $rpHostPortRe + '\s*$')) }
    if ($rpIsIp -and $rpIsHost) { $rpBothMatch = $true; continue }
    if (-not $rpIsIp -and -not $rpIsHost) { continue }
    $rpCompact = ([string]$rpBlock -replace '\s', '')
    $rpThumbMatch = [regex]::Match($rpCompact, '[0-9A-Fa-f]{40}')
    if (-not $rpThumbMatch.Success) { $rpUnprovenBlock = $true; continue }
    $rpThumb = $rpThumbMatch.Value.ToUpper()
    if ($rpIsIp) {
      $rpIpportBlocks += 1
      if ($rpIpportThumbs -notcontains $rpThumb) { $rpIpportThumbs += $rpThumb }
      $rpResolvedBlock = $rpBlock
    } else {
      $rpHostBlocks += 1
      if ($rpHostThumbs -notcontains $rpThumb) { $rpHostThumbs += $rpThumb }
      $rpResolvedBlock = $rpBlock
    }
  }
  if ($rpBothMatch -or $rpUnprovenBlock -or $rpIpportThumbs.Count -gt 1 -or $rpHostThumbs.Count -gt 1 -or ($rpIpportBlocks -gt 0 -and $rpHostBlocks -gt 0)) {
    Emit-Err 'unknown' ('the keep-mode update for binding ''' + $BindingInfo + ''' (' + $Protocol + ') on site ''' + $Name + ''' could not resolve the previously bound certificate pair before any change: the netsh http show sslcert scrape shows HTTP.sys sslcert entries under both old endpoint keys (or conflicting entries), so the pair belonging to this binding cannot be attributed (phase keep-old-pair-resolution); no change was made — inspect the HTTP.sys sslcert entries before retrying, or replace the binding (delete plus create) for this flip') @{ site_name = $Name; protocol = $Protocol; binding_information = $BindingInfo; step = 'keep-old-pair-resolution' }
    return
  }
  if ($rpIpportBlocks -eq 0 -and $rpHostBlocks -eq 0) {
    # Complete scrape with no entry under either old key: the old pair is
    # proven certless (the certless hostile-SNI shape). Pure-skip keep
    # proceeds; there is no pair to migrate in either flip direction.
    $OldThumb = ''
    $OldPairProven = $true
    $KeepFlipPlanned = $false
  } else {
    $rpResolvedSni = ($rpHostBlocks -gt 0)
    $rpResolvedThumb = ''
    if ($rpResolvedSni) { $rpResolvedThumb = $rpHostThumbs[0] } else { $rpResolvedThumb = $rpIpportThumbs[0] }
    $rpConflict = $false
    if ((-not $OldFlagsThrew) -and ($rpResolvedSni -ne $OldSni)) { $rpConflict = $true }
    if (-not $OldHashThrew) {
      $rpScanThumb = [string]$OldThumb
      $rpScanThumb = ($rpScanThumb -replace '\s', '')
      $rpScanThumb = $rpScanThumb.ToUpper()
      if ($rpScanThumb -ne $rpResolvedThumb) { $rpConflict = $true }
    }
    if ($rpConflict) {
      Emit-Err 'unknown' ('the keep-mode update for binding ''' + $BindingInfo + ''' (' + $Protocol + ') on site ''' + $Name + ''' could not resolve the previously bound certificate pair before any change: the pair resolved from netsh http show sslcert under the old endpoint conflicts with the values the scan proved for the existing binding (phase keep-old-pair-resolution); no change was made — inspect the HTTP.sys sslcert entry before retrying, or replace the binding (delete plus create) for this flip') @{ site_name = $Name; protocol = $Protocol; binding_information = $BindingInfo; step = 'keep-old-pair-resolution' }
      return
    }
    $OldThumb = $rpResolvedThumb
    $OldSni = $rpResolvedSni
    if ($rpResolvedSni) { $OldFlags = ($OldFlags -band (-bnot 1)) -bor 1 } else { $OldFlags = ($OldFlags -band (-bnot 1)) }
    # Store provenance: a proven scan store wins; otherwise adopt the store
    # spelling from an IIS:\SslBindings entry only when it passes the same
    # B1 key checks (ip/port match plus the hostname verdict for the
    # RESOLVED old key shape) for this thumbprint; otherwise an exact
    # My/WebHosting value line in the resolved netsh block; otherwise the
    # pre-existing 'My' default stands.
    $rpStore = ''
    if ((-not $OldStoreThrew) -and $OldStore -ne '') { $rpStore = $OldStore }
    if ($rpStore -eq '') {
      try {
        foreach ($rpS in @(Get-ChildItem 'IIS:\SslBindings' -ErrorAction SilentlyContinue)) {
          if ($null -eq $rpS) { continue }
          try { $rpSPort = [int]$rpS.Port } catch { continue }
          if ($rpSPort -ne $Port) { continue }
          $rpSIP = ''
          try { $rpSIP = [string]$rpS.IPAddress } catch { continue }
          $rpIpMatch = ($rpSIP -eq $WantedIP) -or (($WantedIP -eq '*' -or $WantedIP -eq '') -and ($rpSIP -eq '*' -or $rpSIP -eq '0.0.0.0'))
          if (-not $rpIpMatch) { continue }
          $rpSThumb = ''
          try { $rpSThumb = ([string]$rpS.Thumbprint -replace '\s', '') } catch { continue }
          if ($rpSThumb -eq '' -or $rpSThumb -ne $rpResolvedThumb) { continue }
          $rpSHost = ''
          try {
            $rpSPropNames = @($rpS.PSObject.Properties | ForEach-Object { $_.Name })
            foreach ($rpHn in @('Host', 'Hostname', 'HostName', 'hostname')) {
              if ($rpSPropNames -contains $rpHn) { $rpHv = [string]$rpS.$rpHn; if ($rpHv -ne '') { $rpSHost = $rpHv; break } }
            }
          } catch {}
          if ($rpResolvedSni) {
            if ($rpSHost -eq '' -or $rpSHost -ne $WantedHost) { continue }
          } elseif ($rpSHost -ne '') { continue }
          $rpSPropNames = @($rpS.PSObject.Properties | ForEach-Object { $_.Name })
          foreach ($rpSn in @('CertificateStoreName', 'StoreName', 'CertStoreName', 'Store')) {
            if ($rpSPropNames -contains $rpSn) { $rpSv = [string]$rpS.$rpSn; if ($rpSv -ne '') { $rpStore = $rpSv; break } }
          }
          break
        }
      } catch {}
    }
    if ($rpStore -eq '') {
      foreach ($rpLine in ([string]$rpResolvedBlock -split '\r?\n')) {
        $rpSep = $rpLine.IndexOf(':')
        if ($rpSep -lt 0) { continue }
        $rpVal = $rpLine.Substring($rpSep + 1).Trim()
        if ($rpVal -ieq 'WebHosting') { $rpStore = 'WebHosting'; break }
        if ($rpVal -ieq 'My') { $rpStore = 'My'; break }
      }
    }
    if ($rpStore -ne '') { $OldStore = $rpStore }
    $OldPairProven = $true
    $KeepFlipPlanned = ($OldSni -ne $NewSni)
  }
}
# Merged #632/#690: re-apply the nil-SNI correction on the (possibly
# resolution-corrected) $OldSni, then derive the effective re-add flags
# from the observed/resolved $OldFlags exactly as bind/detach do — the
# derivation sits after the #632 hostile-getter guard above and after
# the keep old-pair resolution, so it never consumes a defaulted value
# the resolution was meant to prove, and $KeepMigrate below compares
# the final $OldSni against this effective new bit.
if ($SslFlags -lt 0) { $NewSni = $OldSni }
# #632: sslFlags is a bitfield and this resource manages only bit 0
# (require_sni). On https, derive the re-add flags from the observed
# $OldFlags so unmanaged bits above bit 0 (e.g. the central certificate
# store bit) survive an in-place certificate/SNI update: a managed
# update replaces only bit 0, a nil RequireSNI (script sentinel
# $SslFlags = -1) keeps $OldFlags bit-for-bit. On http, SslFlags has
# no managed meaning here (require_sni is https-only): write exactly
# the managed bit instead — nil maps to 0 — so out-of-band http bits
# are never preserved into the re-add and a nil RequireSNI cannot
# smuggle bit 0 past the https-only validation. $NewFlags feeds the
# cmdlet re-add, the XML fallback insert and the verification default
# below; folding it back into $SslFlags keeps the shared pre-check
# fragments (which read $SslFlags) on the effective value.
if ($Protocol -ne 'https') {
  if ($SslFlags -lt 0) { $NewFlags = 0 } else { $NewFlags = $SslFlags }
} elseif ($SslFlags -lt 0) {
  $NewFlags = $OldFlags
} else {
  $NewFlags = ($OldFlags -band (-bnot 1)) -bor $SslFlags
}
$SslFlags = $NewFlags
# #690 review loop 1 (Finding 1): keep is pure-skip only while the SNI bit
# is unchanged. A flip changes the HTTP.sys sslcert key (ipport to
# hostnameport or back), so the untouched entry would stay under the old
# key and the re-added binding would sit certless under the new key.
# Re-bind the observed old pair under the NEW key through the bind
# machinery: flipping $EffThumb/$EffStore/$EffBind here (before the
# cert-check and SSL-check fragments run) parameterises those fragments
# and the bind block below on the old pair, B1 hostile gate included.
$KeepMigrate = ($ThumbMode -eq 'keep' -and $OldThumb -ne '' -and ($OldSni -ne $NewSni))
if ($KeepMigrate) { $EffThumb = $OldThumb; $EffStore = $OldStore; $EffBind = $true }
# F20/F12 phase tag (update): the two catches below share one step shape
# across detach-clear, remove and re-add. The tag names the throwing phase
# in the step string without changing any trigger, classification or retry:
# the Go writer still keys on op plus the hostile-header marker, never on
# step. 'pre' covers the scan/pre-checks before the first phase assignment.
$updatePhase = 'pre'
`
	// NOTE: the certificate tri-state is threaded script-side as $ThumbMode
	// alongside $Thumb (#690): nil dispatches as keep (empty $Thumb, no
	// detach-clear, read-back reports $OldThumb/$OldStore; an SNI-bit flip
	// with a bound old pair additionally flips $EffBind so the old pair is
	// re-bound under the new key — see $KeepMigrate above), a pointer to ""
	// (or whitespace) as detach (empty $Thumb, detach-clear runs), and a
	// thumbprint as bind (non-empty $Thumb, bind block runs). An empty
	// $Thumb alone therefore no longer decides anything on this path —
	// $ThumbMode (and, for the migration, $KeepMigrate) does. The Go layer
	// still decides whether the certificate pair participates by comparing
	// plan against prior state and only calling Update when it does.
	script += iisBindingCertCheckFragment + "\n" + iisBindingSSLCheckFragment + fmt.Sprintf(`
$wantedBI = Get-BindingParts $BindingInfo
$escSite = Escape-BindingWildcard $Name
$hostilePath = $false
try {
  # F09: when the old binding carries a certificate, clear the HTTP.sys
  # SslBinding first (Delete already does this ordering): Remove-WebBinding
  # alone leaves the entry behind, so a genuine detach ($ThumbMode
  # 'detach') would let the re-added binding silently re-inherit the old
  # certificate. Keep mode ($ThumbMode 'keep', #690) skips this clear
  # entirely in every keep shape: the entry stays intact (an SNI-flip
  # migration re-binds the old pair under the new key after the re-add
  # instead of clearing here), and without a flip the re-added binding
  # re-inherits the still-bound certificate on purpose. Best-effort on
  # the resolvable path: never fails the update itself. On a hostile
  # enumeration (the binding object cannot be resolved, so the clear above
  # never ran) the entry is removed directly via IIS:\SslBindings instead;
  # SNI entries only match on hostname when the property is present, and an
  # unproven clear throws loud into the restore path rather than reporting
  # a detached '' that re-inherits (B2).
  # F17 bounded detach-clear (2026-12-12, 4th live reproduction run
  # 2612120235 01-DETACH#1: detach-null in place on a plain host hung 190s
  # to the 3m update deadline with zero provider output and provably no
  # server-side effect, then converged on retry in ~7s; 3 prior occurrences
  # at 189-191s, cycles 4/6/7). Hang point: the Get-WebBinding enumeration
  # or the best-effort RemoveSslCertificate() call, whose catch{} can never
  # report a hang. Both now run inside a bounded background job (Start-Job
  # + Wait-Job -Timeout): a hang surfaces as a loud unknown Emit-Err naming
  # the stalled phase (detach-clear-get vs detach-clear-remove, from the
  # in-job progress marker received before the timeout) instead of a silent
  # 3m/10m stall. Bound 60s: a legitimate detach converges in 7-13s live,
  # so 60s is wide headroom while staying far below the update deadlines
  # (3m/10m). ERRORS keep the exact previous best-effort semantics (hostile
  # get error takes the B2 direct SslBindings removal below, every other
  # error is swallowed, the update never fails here); only the HANG is
  # bounded. NO retry after a timeout: the outcome is unknown (the stopped
  # job may still have mutated the host), so the update fails loud and the
  # operator retries — retry-after-timeout with unknown outcome stays
  # forbidden (F14 rule). RemoveSslCertificate() idempotence is unproven
  # live, hence no in-script replay either.
  $updatePhase = 'detach'
  if ($Protocol -eq 'https' -and $ThumbMode -eq 'detach' -and $OldThumb -ne '') {
    try {
      # Self-contained job body: jobs do not inherit the parent functions,
      # so the lookup re-implements the parsed-tuple match on scalar args
      # only (right-split parse like Get-BindingParts, brackets stripped).
      $detachJobBody = {
        param($djName, $djProtocol, $djIP, $djPort, $djHost)
        Import-Module WebAdministration -ErrorAction Stop
        $djTarget = $null
        foreach ($djB in @(Get-WebBinding -Name $djName -ErrorAction Stop)) {
          if ([string]$djB.protocol -ne $djProtocol) { continue }
          $djBI = [string]$djB.bindingInformation
          $djH = $djBI.LastIndexOf(':')
          if ($djH -lt 0) { continue }
          $djHostGot = $djBI.Substring($djH + 1)
          $djHead = $djBI.Substring(0, $djH)
          $djP = $djHead.LastIndexOf(':')
          if ($djP -lt 0) { continue }
          $djIPGot = $djHead.Substring(0, $djP)
          if ($djIPGot.StartsWith('[')) {
            $djEnd = $djIPGot.IndexOf(']')
            if ($djEnd -gt 0) { $djIPGot = $djIPGot.Substring(1, $djEnd - 1) }
          }
          $djPortGot = 0
          if (-not [int]::TryParse($djHead.Substring($djP + 1), [ref]$djPortGot)) { continue }
          if ([string]$djIPGot -ne $djIP) { continue }
          if ([int]$djPortGot -ne [int]$djPort) { continue }
          if ([string]$djHostGot -ne $djHost) { continue }
          $djTarget = $djB
          break
        }
        if ($djTarget) {
          Write-Output 'detach-clear:get-done'
          $djTarget.RemoveSslCertificate()
          Write-Output 'detach-clear:remove-done'
        } else {
          Write-Output 'detach-clear:target-absent'
        }
      }
      $detachErr = ''
      $detachRemovePhase = $false
      $detachPlumbed = $false
      $detachJob = Start-Job -ScriptBlock $detachJobBody -ArgumentList $escSite, $Protocol, $WantedIP, $Port, $WantedHost
      $detachPlumbed = $true
      $detachWaited = Wait-Job $detachJob -Timeout 60
      $detachJobOut = ''
      try { $detachJobOut = ((Receive-Job $detachJob -ErrorAction SilentlyContinue) | Out-String) } catch {}
      $detachJobFailed = ($detachJob.State -eq 'Failed')
      if ($detachJobFailed) {
        try { $detachErr = [string]$detachJob.ChildJobs[0].JobStateInfo.Reason.Message } catch {}
        $detachRemovePhase = ($detachJobOut -match 'detach-clear:get-done')
      }
      if (-not $detachWaited) {
        try { Stop-Job $detachJob -ErrorAction SilentlyContinue } catch {}
        try { Remove-Job $detachJob -Force -ErrorAction SilentlyContinue } catch {}
        $detachHungPhase = 'detach-clear-get'
        if ($detachJobOut -match 'detach-clear:get-done') { $detachHungPhase = 'detach-clear-remove' }
        $updatePhase = $detachHungPhase
        Emit-Err 'unknown' ('the IIS binding detach-clear step hung with no progress for 60s in phase ''' + $detachHungPhase + ''' (the Get-WebBinding enumeration or RemoveSslCertificate call stalled; a legitimate detach converges in seconds). The certificate state is unknown: retry the operation before assuming the binding is detached.') @{ site_name = $Name; protocol = $Protocol; binding_information = $BindingInfo; step = ('update-' + $detachHungPhase) }
        return
      }
      try { Remove-Job $detachJob -Force -ErrorAction SilentlyContinue } catch {}
    } catch {
      # Only reachable when the job plumbing itself throws (Start-Job /
      # Wait-Job): brand-new failure mode, fail loud into the update catch
      # below instead of silently skipping the detach.
      if (-not $detachPlumbed) { throw }
      $detachErr = [string]$_.Exception.Message
      $detachRemovePhase = $false
    }
    if (($detachErr -ne '') -and (-not $detachRemovePhase)) {
      if ($detachErr -match 'Value does not fall within the expected range|Input string was not in a correct format') {
        $hostilePath = $true
        $detachSni = (([int]$OldFlags -band 1) -ne 0) -or (([int]$SslFlags -band 1) -ne 0)
        $detachCleared = $false
        try {
          foreach ($ds in @(Get-ChildItem 'IIS:\SslBindings' -ErrorAction Stop)) {
            if ($null -eq $ds) { continue }
            try { $dsPort = [int]$ds.Port } catch { continue }
            if ($dsPort -ne $Port) { continue }
            $dsIP = ''
            try { $dsIP = [string]$ds.IPAddress } catch { continue }
            $dsIpMatch = ($dsIP -eq $WantedIP) -or (($WantedIP -eq '*' -or $WantedIP -eq '') -and ($dsIP -eq '*' -or $dsIP -eq '0.0.0.0'))
            if (-not $dsIpMatch) { continue }
            if ($detachSni) {
              $dsHost = ''
              try {
                $dsPropNames = @($ds.PSObject.Properties | ForEach-Object { $_.Name })
                foreach ($dsHn in @('Host','Hostname','HostName','hostname')) {
                  if ($dsPropNames -contains $dsHn) { $dsHv = [string]$ds.$dsHn; if ($dsHv -ne '') { $dsHost = $dsHv; break } }
                }
              } catch {}
              if ($dsHost -ne '' -and $dsHost -ne $WantedHost) { continue }
              if ($dsHost -eq '') { throw ('the detached binding cannot be resolved through WebAdministration for this host header (hostile-header limitation; Value does not fall within the expected range) and its HTTP.sys SSL entry has no matchable hostname for ''' + $WantedHost + ''' on ' + $WantedIP + ':' + $Port) }
            }
            $ds | Remove-Item -Force -ErrorAction Stop
            $detachCleared = $true
            break
          }
        } catch {
          throw
        }
        if (-not $detachCleared) { throw ('the detached binding cannot be resolved through WebAdministration for this host header (hostile-header limitation; Value does not fall within the expected range) and no matching HTTP.sys SSL binding was found for ' + $WantedIP + ':' + $Port) }
      }
    }
  }
  $updatePhase = 'remove'
  # F14 heartbeat (2026-12-12, campagne 2612120534): the removal is the
  # 'mutate' phase of update (best-effort, file-only).
  try { Write-Heartbeat 'mutate' } catch {}
  try {
    Remove-WebBinding -Name %s -Protocol $Protocol -IPAddress $WantedIP -Port $Port -HostHeader $WantedHost -ErrorAction Stop
  } catch {
    # F12: same XML fallback as Delete (F06/F11): the cmdlet cannot match
    # some literal headers internally even though $mine was resolved via
    # the parsed-tuple match. On success flow continues to the re-add
    # below; otherwise the original error is rethrown and the old binding
    # is untouched (non-destructive).
    $removeErr = [string]$_.Exception.Message
`+iisBindingXMLFallbackFragment("update")+`
    if (-not $fallbackRemoved) { throw }
    $hostilePath = $true
  }
  $updatePhase = 'readd'
  try {
    # F12 (re-add): the native New-WebBinding / $fresh enumeration /
    # AddSslCertificate / Get-BindingData read-back cannot match some literal
    # headers internally (same cmdlet-internal-match class as F06/F11 on the
    # Remove path: backtick U+0060, '$()' and '${}' surface Value-range /
    # Input-format errors) even though $mine was resolved via the
    # parsed-tuple match. On those trigger signatures the binding is inserted
    # via a direct applicationHost.config edit (same parsed tuple, same
    # $NewFlags — #632); otherwise the original error is rethrown and the existing
    # $OldFlags/$OldThumb restore below keeps the non-destructive guarantee
    # (old binding intact if the re-add fails).
    try {
      New-WebBinding -Name %s -Protocol $Protocol -IPAddress $WantedIP -Port $Port -HostHeader $WantedHost -SslFlags $NewFlags -ErrorAction Stop
    } catch {
      $reAddErr = [string]$_.Exception.Message
      if ($reAddErr -match 'Cannot find binding|was not found|Cannot find path|Value does not fall within the expected range|Input string was not in a correct format') {
        $hostilePath = $true
        try {
          $reCfgPath = (Join-Path $env:WINDIR 'System32\inetsrv\config\applicationHost.config')
          [xml]$reCfgXml = Get-Content -Path $reCfgPath -Raw -ErrorAction Stop
          $reSite = @($reCfgXml.configuration.'system.applicationHost'.sites.site | Where-Object { $_.name -eq $Name }) | Select-Object -First 1
          if (-not $reSite) { throw $reAddErr }
          if (-not $reSite.bindings) { [void]$reSite.AppendChild($reCfgXml.CreateElement('bindings')) }
          $reExists = $false
          foreach ($reBe in @($reSite.bindings.binding)) {
            $reParts = Get-BindingParts ([string]$reBe.bindingInformation)
            if ($null -eq $reParts) { continue }
            if ([string]$reBe.protocol -eq $Protocol -and [string]$reParts.ip -eq [string]$wantedBI.ip -and [int]$reParts.port -eq [int]$wantedBI.port -and [string]$reParts.host_header -eq [string]$wantedBI.host_header) { $reExists = $true; break }
          }
          if (-not $reExists) {
            $newBe = $reCfgXml.CreateElement('binding')
            $newBe.SetAttribute('protocol', $Protocol)
            $newBe.SetAttribute('bindingInformation', $BindingInfo)
            $newBe.SetAttribute('sslFlags', "$NewFlags")
            [void]$reSite.bindings.AppendChild($newBe)
            $reSaveAttempts = 0
            $reSaved = $false
            while (-not $reSaved) {
              $reSaveAttempts += 1
              try {
                # F14 heartbeat (2026-12-12, campagne 2612120534): the
                # re-add config insert is the 'save' phase of update
                # (best-effort, file-only).
                try { Write-Heartbeat 'save' } catch {}
                $reCfgXml.Save($reCfgPath)
                $reSaved = $true
              } catch {
                $reSaveErr = [string]$_.Exception.Message
                if ($reSaveErr -match 'being used by another process|process cannot access the file' -and $reSaveAttempts -lt 5) {
                  Start-Sleep -Milliseconds (500 * $reSaveAttempts)
                } else {
                  throw
                }
              }
            }
          }
        } catch {
          # Surface the XML read/insert/save failure itself (e.g. a
          # persistent file lock): it reaches the outer catch, which runs
          # the existing $OldFlags/$OldThumb restore and reports loud.
          throw
        }
      } else {
        throw
      }
    }
    $updatePhase = 'bind'
    # $EffBind covers bind mode and the keep-mode SNI migration (#690
    # review loop 1): both bind $EffThumb/$EffStore under the NEW flags
    # key through this one block, B1 hostile gate included.
    if ($EffBind) {
      # Tolerant fresh resolution: the enumeration itself throws Value-range
      # on hostile siblings (F12/F13 family). One bounded retry after a short
      # settle keeps a transient enumeration from failing an otherwise good
      # re-add. A persistently hostile enumeration (the binding object cannot
      # be obtained at all, so AddSslCertificate has no target) falls back to
      # the stable IIS:\SslBindings lookup before skipping the cmdlet bind:
      # conclusive on non-SNI only (one HTTP.sys entry per IP:port). Two SNI
      # bindings share *:443 with different hostnames, so an IP/port-only
      # match could see a sibling's identical thumbprint and skip the bind
      # while this host has no entry (B1): SNI requires a hostname match when
      # the SslBindings entry exposes one, and anything unproven throws into
      # the restore path below (loud, non-destructive).
      $fresh = $null
      $freshHostile = $false
      try {
        $fresh = Get-WebBinding -Name %s -ErrorAction Stop | Where-Object { Test-BindingIdentity $_ $Protocol $wantedBI }
      } catch {
        $freshErr = [string]$_.Exception.Message
        if ($freshErr -match 'Value does not fall within the expected range|Input string was not in a correct format') {
          $hostilePath = $true
          Start-Sleep -Milliseconds 500
          try {
            $fresh = Get-WebBinding -Name %s -ErrorAction Stop | Where-Object { Test-BindingIdentity $_ $Protocol $wantedBI }
          } catch {
            $freshErr2 = [string]$_.Exception.Message
            if ($freshErr2 -match 'Value does not fall within the expected range|Input string was not in a correct format') {
              $fresh = $null
              $freshHostile = $true
            } else {
              throw
            }
          }
        } else {
          throw
        }
      }
      if ($fresh) {
        $fresh.AddSslCertificate($EffThumb, $EffStore)
        # F632-3: AddSslCertificate can manufacture SslFlags bit 0 (observed
        # 2 -> host 3 live): the MWA bind derives the SNI bit from the host
        # header when binding the certificate to the fresh object, after
        # the re-add above already wrote $NewFlags. Re-assert the effective
        # flags on the binding now, as the last mutation before read-back,
        # so the correction covers both candidate orderings (a flip at the
        # cmdlet re-add or at this bind). An object-property commit is not
        # verifiable offline, so reuse the proven parsed-tuple
        # applicationHost.config SetAttribute pattern from the re-add XML
        # fallback above, with the same bounded lock-tolerant Save.
        $pbCfgPath = (Join-Path $env:WINDIR 'System32\inetsrv\config\applicationHost.config')
        [xml]$pbCfgXml = Get-Content -Path $pbCfgPath -Raw -ErrorAction Stop
        $pbSite = @($pbCfgXml.configuration.'system.applicationHost'.sites.site | Where-Object { $_.name -eq $Name }) | Select-Object -First 1
        if (-not $pbSite) { throw 'the site could not be located in applicationHost.config while re-asserting sslFlags after the certificate bind (phase update-bind, post-bind flag re-assertion)' }
        $pbFound = $false
        if ($pbSite.bindings -and $pbSite.bindings.binding) {
          foreach ($pbBe in @($pbSite.bindings.binding)) {
            $pbParts = Get-BindingParts ([string]$pbBe.bindingInformation)
            if ($null -eq $pbParts) { continue }
            if ([string]$pbBe.protocol -eq $Protocol -and [string]$pbParts.ip -eq [string]$wantedBI.ip -and [int]$pbParts.port -eq [int]$wantedBI.port -and [string]$pbParts.host_header -eq [string]$wantedBI.host_header) {
              $pbBe.SetAttribute('sslFlags', "$NewFlags")
              $pbFound = $true
              break
            }
          }
        }
        if (-not $pbFound) { throw 'the re-added binding could not be located in applicationHost.config while re-asserting its sslFlags after the certificate bind (phase update-bind, post-bind flag re-assertion)' }
        $pbSaveAttempts = 0
        $pbSaved = $false
        while (-not $pbSaved) {
          $pbSaveAttempts += 1
          try {
            try { Write-Heartbeat 'save' } catch {}
            $pbCfgXml.Save($pbCfgPath)
            $pbSaved = $true
          } catch {
            $pbSaveErr = [string]$_.Exception.Message
            if ($pbSaveErr -match 'being used by another process|process cannot access the file' -and $pbSaveAttempts -lt 5) {
              Start-Sleep -Milliseconds (500 * $pbSaveAttempts)
            } else {
              throw
            }
          }
        }
      } elseif ($freshHostile) {
        # B1: gate the skip on non-SNI, or on an SNI hostname match when the
        # SslBindings entry exposes one; otherwise fail loud (see above).
        $sniWantedUpdate = (([int]$NewFlags -band 1) -ne 0)
        $boundOk = $false
        foreach ($s in @(Get-ChildItem 'IIS:\SslBindings' -ErrorAction SilentlyContinue)) {
          if ($null -eq $s) { continue }
          try { $sPort = [int]$s.Port } catch { continue }
          if ($sPort -ne $Port) { continue }
          $sIP = [string]$s.IPAddress
          $ipMatch = ($sIP -eq $WantedIP) -or (($WantedIP -eq '*' -or $WantedIP -eq '') -and ($sIP -eq '*' -or $sIP -eq '0.0.0.0'))
          if (-not $ipMatch) { continue }
          $sThumb = ''
          try { $sThumb = [string]$s.Thumbprint } catch { continue }
          if ($sThumb -eq '' -or $sThumb -ne $EffThumb) { continue }
          $sHost = ''
          try {
            $sPropNames = @($s.PSObject.Properties | ForEach-Object { $_.Name })
            foreach ($sHn in @('Host','Hostname','HostName','hostname')) {
              if ($sPropNames -contains $sHn) { $sHv = [string]$s.$sHn; if ($sHv -ne '') { $sHost = $sHv; break } }
            }
          } catch {}
          # Key-aware gate (#690 review loop 1): a hostnameport entry (host
          # exposed) must not prove the non-SNI ipport key — that is exactly
          # the SNI-to-non-SNI keep migration, where only the old hostname
          # entry exists. An ipport entry exposes no host, so $sHost -eq ''
          # keeps the previous non-SNI verdict; SNI still requires the
          # hostname match below.
          if (-not $sniWantedUpdate) { if ($sHost -eq '') { $boundOk = $true; break } else { continue } }
          if ($sHost -ne '' -and $sHost -eq $WantedHost) { $boundOk = $true; break }
        }
        if (-not $boundOk) { throw ('the re-added binding cannot be resolved through WebAdministration for this host header (hostile-header limitation; Value does not fall within the expected range) and no matching HTTP.sys SSL binding was found for ' + $WantedIP + ':' + $Port) }
      } else {
        throw 'the re-added binding was not found after New-WebBinding'
      }
    }
    $updatePhase = 'readback'
    # F14 heartbeat (2026-12-12, campagne 2612120534): the read-back is the
    # 'verify' phase of update (best-effort, file-only).
    try { Write-Heartbeat 'verify' } catch {}
    # Tolerant read-back (F12): the final Get-BindingData enumeration throws
    # the same Value-range on backtick bindings even though the re-add above
    # succeeded (live: SNI bit flipped, cert still bound). On the hostile
    # path (a hostile signature already observed in this update) the throwing
    # getter is avoided entirely: the result is built from the just-written
    # values verified against applicationHost.config. Otherwise the live
    # object is read first and the same XML-verified fallback applies on the
    # hostile signatures. A binding verifiably absent still throws into the
    # restore path.
    $readBack = $null
    if (-not $hostilePath) {
      try {
        $readBack = Get-BindingData $Name $Protocol $BindingInfo
      } catch {
        $readErr = [string]$_.Exception.Message
        if ($readErr -notmatch 'Value does not fall within the expected range|Input string was not in a correct format') { throw }
        $readBack = $null
      }
    }
    # F632-2: under the central certificate store bit (SslFlags bit 1) IIS
    # legitimately reports certificateHash as empty for the binding, so a
    # bind-mode live read-back thumbprint of '' is unobservable-by-design,
    # not "no certificate". Treating it as unavailable sends the read-back
    # through the XML-verified fallback below, whose bind-mode projection
    # reports the just-bound pair. Scoped to bind mode only: keep mode has
    # no just-bound pair to project, and its correctness comes from the
    # provider-layer CCS echo plus the keep gate below, which is
    # deliberately not widened for CCS emptiness.
    if ($null -ne $readBack -and $Protocol -eq 'https' -and $ThumbMode -eq 'bind' -and (([int]$NewFlags -band 2) -ne 0) -and [string]$readBack['certificate_thumbprint'] -eq '') {
      $readBack = $null
    }
    if ($null -eq $readBack) {
      $vCfgPath = (Join-Path $env:WINDIR 'System32\inetsrv\config\applicationHost.config')
      [xml]$vCfgXml = Get-Content -Path $vCfgPath -Raw -ErrorAction Stop
      $vSite = @($vCfgXml.configuration.'system.applicationHost'.sites.site | Where-Object { $_.name -eq $Name }) | Select-Object -First 1
      $vFound = $false
      $vFlags = $NewFlags
      if ($vSite -and $vSite.bindings -and $vSite.bindings.binding) {
        foreach ($vBe in @($vSite.bindings.binding)) {
          $vParts = Get-BindingParts ([string]$vBe.bindingInformation)
          if ($null -eq $vParts) { continue }
          if ([string]$vBe.protocol -eq $Protocol -and [string]$vParts.ip -eq [string]$wantedBI.ip -and [int]$vParts.port -eq [int]$wantedBI.port -and [string]$vParts.host_header -eq [string]$wantedBI.host_header) {
            $vFound = $true
            try { $vFlags = [int]$vBe.sslFlags } catch {}
            break
          }
        }
      }
      if (-not $vFound) { throw 'the re-added binding was not found after New-WebBinding' }
      $vSni = $false
      if (($vFlags -band 1) -ne 0) { $vSni = $true }
      $vThumbOut = ''
      $vStoreOut = ''
      # #690: bind reports the just-bound pair, keep reports the observed
      # old pair (the SslBinding entry was left intact and re-inherited, or
      # re-bound under the new key by the migration), detach reports ''.
      if ($ThumbMode -eq 'bind') { $vThumbOut = $Thumb; $vStoreOut = $Store }
      elseif ($ThumbMode -eq 'keep') {
        $vThumbOut = $OldThumb; $vStoreOut = $OldStore
        # #690 review loop 1 (Finding 3): on hostile https bindings the
        # scan certificate getter throws and defaults to '', so an empty
        # $OldThumb here may be a scan-defaulted lie while a certificate
        # is still bound. Never project that '' as observed: verify the
        # bound pair through a Create-style netsh http show sslcert scrape
        # (endpoint-aware for the NEW key, labels locale-dependent but the
        # endpoint value and the 40-hex thumbprint are not), or fail loud
        # when the scrape is unavailable. A nonempty scrape with no
        # endpoint block proves '' through the scrape itself (the certless
        # hostile-SNI shape). Scoped to https keep on this fallback path:
        # a nonempty $OldThumb came from a successful scan getter or from
        # the pre-mutation old-pair resolution (#690 review loop 2: every
        # flip-affecting unproven shape was resolved or failed loud before
        # mutation, so this branch now proves only the proven-no-flip
        # hash-threw and proven-certless shapes), and the live read-back
        # above stays authoritative when it succeeded.
        if ($Protocol -eq 'https' -and $OldThumb -eq '') {
          $keepSniOut = (([int]$vFlags -band 1) -ne 0)
          $keepSslIp = $WantedIP
          if ($keepSslIp -eq '' -or $keepSslIp -eq '*') { $keepSslIp = '0.0.0.0' }
          elseif ($keepSslIp.Contains(':')) { $keepSslIp = '[' + $keepSslIp + ']' }
          $keepEp = ''
          if ($keepSniOut) { $keepEp = ($WantedHost + ':' + $Port) } else { $keepEp = ($keepSslIp + ':' + $Port) }
          $keepEpRe = [regex]::Escape($keepEp)
          $keepShowText = ''
          try { $keepShowText = (netsh http show sslcert | Out-String) } catch {}
          if ([string]::IsNullOrWhiteSpace([string]$keepShowText)) {
            Emit-Err 'unknown' ('the keep-mode update-readback for binding ''' + $BindingInfo + ''' (' + $Protocol + ') on site ''' + $Name + ''' could not verify the bound certificate: the live WebAdministration read-back is unavailable for this host header (hostile-header limitation) and the netsh http show sslcert scrape returned no output, so the certificate state is unproven (phase update-readback, keep hostile verification); inspect the HTTP.sys sslcert entry before retrying') @{ site_name = $Name; protocol = $Protocol; binding_information = $BindingInfo; step = 'update-readback' }
            return
          }
          $keepFoundThumb = ''
          foreach ($keepBlock in ([string]$keepShowText -split '\r?\n\s*\r?\n')) {
            if ($keepBlock -notmatch ('(?m):\s*' + $keepEpRe + '\s*$')) { continue }
            $keepCompact = ([string]$keepBlock -replace '\s', '')
            $keepThumbMatch = [regex]::Match($keepCompact, '[0-9A-Fa-f]{40}')
            if ($keepThumbMatch.Success) { $keepFoundThumb = $keepThumbMatch.Value.ToUpper(); break }
          }
          if ($keepFoundThumb -ne '') {
            $vThumbOut = $keepFoundThumb
            # Store: adopt the SslBindings store spelling only from an entry
            # that passes the same B1 endpoint/key checks as the bind gate
            # (ip/port match plus the hostname verdict for the NEW key shape
            # $keepSniOut) for this thumbprint (#690 review loop 2: a
            # thumbprint-only match could adopt a sibling entry's store);
            # otherwise keep $OldStore (the scan default) rather than
            # guessing beyond it.
            try {
              foreach ($ks in @(Get-ChildItem 'IIS:\SslBindings' -ErrorAction SilentlyContinue)) {
                if ($null -eq $ks) { continue }
                try { $ksPort = [int]$ks.Port } catch { continue }
                if ($ksPort -ne $Port) { continue }
                $ksIP = ''
                try { $ksIP = [string]$ks.IPAddress } catch { continue }
                $ksIpMatch = ($ksIP -eq $WantedIP) -or (($WantedIP -eq '*' -or $WantedIP -eq '') -and ($ksIP -eq '*' -or $ksIP -eq '0.0.0.0'))
                if (-not $ksIpMatch) { continue }
                $ksThumb = ''
                try { $ksThumb = ([string]$ks.Thumbprint -replace '\s','') } catch { continue }
                if ($ksThumb -eq '' -or $ksThumb -ne $keepFoundThumb) { continue }
                $ksHost = ''
                try {
                  $ksPropNames = @($ks.PSObject.Properties | ForEach-Object { $_.Name })
                  foreach ($ksHn2 in @('Host','Hostname','HostName','hostname')) {
                    if ($ksPropNames -contains $ksHn2) { $ksHv = [string]$ks.$ksHn2; if ($ksHv -ne '') { $ksHost = $ksHv; break } }
                  }
                } catch {}
                if ($keepSniOut) {
                  if ($ksHost -eq '' -or $ksHost -ne $WantedHost) { continue }
                } elseif ($ksHost -ne '') { continue }
                $ksPropNames = @($ks.PSObject.Properties | ForEach-Object { $_.Name })
                foreach ($ksHn in @('CertificateStoreName','StoreName','CertStoreName','Store')) {
                  if ($ksPropNames -contains $ksHn) { $ksStoreV = [string]$ks.$ksHn; if ($ksStoreV -ne '') { $vStoreOut = $ksStoreV; break } }
                }
                break
              }
            } catch {}
          }
        }
      }
      $readBack = [ordered]@{
        protocol = $Protocol
        binding_information = $BindingInfo
        ip_address = [string]$wantedBI.ip
        port = [int]$wantedBI.port
        host_header = [string]$wantedBI.host_header
        ssl_flags = $vFlags
        require_sni = $vSni
        certificate_thumbprint = $vThumbOut
        certificate_store_name = $vStoreOut
      }
    }
    # #690 review loop 1 (Finding 1): fail loud instead of succeeding
    # certless. On https keep with a previously bound certificate (or a
    # keep-migration rebind), an empty final verified thumbprint means the
    # re-added binding sits under a key with no entry (SNI flip) or the
    # entry vanished under it: Emit-Err unknown naming the update-readback
    # phase. Bind mode keeps its hostile fallback behaviour above
    # untouched (its projection is the just-bound pair, and a failed bind
    # already threw into the restore path).
    # #690 review loop 2 (gate extension): scan-defaulted values must never
    # decide this gate either — a defaulted '' $OldThumb with $KeepMigrate
    # false used to pass here while the cert sat under the old key. Flip
    # shapes are now resolved BEFORE mutation (keep-old-pair-resolution,
    # which either proves the pair or fails loud pre-mutation), and the
    # ($KeepFlipPlanned -and -not $OldPairProven) clause keeps the gate
    # fail-loud for any https keep+flip whose old pair reaches this point
    # unverified, in both flip directions.
    if ($Protocol -eq 'https' -and $ThumbMode -eq 'keep' -and ($OldThumb -ne '' -or $KeepMigrate -or ($KeepFlipPlanned -and -not $OldPairProven)) -and [string]$readBack['certificate_thumbprint'] -eq '') {
      Emit-Err 'unknown' ('the keep-mode update-readback for binding ''' + $BindingInfo + ''' (' + $Protocol + ') on site ''' + $Name + ''' verified no certificate thumbprint although a certificate was bound before the update (phase update-readback, keep verification): the re-added binding may be serving TLS without its certificate under the new SNI key; inspect the HTTP.sys sslcert entry before retrying') @{ site_name = $Name; protocol = $Protocol; binding_information = $BindingInfo; step = 'update-readback' }
      return
    }
    # F632-3: fail loud instead of Emit-OKing wrong flags. The post-bind
    # re-assertion above is the last flags mutation, so the verified
    # read-back (live object, or the XML-verified fallback flags) must now
    # equal the effective $NewFlags bit-for-bit; a mismatch means the bind
    # manufactured a bit the re-assertion could not correct, and reporting
    # success would silently persist it.
    if ([int]$readBack['ssl_flags'] -ne [int]$NewFlags) {
      Emit-Err 'unknown' ('the update-readback for binding ''' + $BindingInfo + ''' (' + $Protocol + ') on site ''' + $Name + ''' verified ssl_flags=' + [int]$readBack['ssl_flags'] + ' which does not equal the effective flags ' + [int]$NewFlags + ' (phase update-readback, post-bind flag verification); inspect the binding before retrying') @{ site_name = $Name; protocol = $Protocol; binding_information = $BindingInfo; step = 'update-readback' }
      return
    }
    Emit-OK ($readBack)
  } catch {
    $addErr = [string]$_.Exception.Message
    $addKind = Classify-Binding $addErr
    $restoreFailed = $false
    try {
      New-WebBinding -Name %s -Protocol $Protocol -IPAddress $WantedIP -Port $Port -HostHeader $WantedHost -SslFlags $OldFlags -ErrorAction SilentlyContinue | Out-Null
      if ($OldThumb -ne '') {
        $restored = Get-WebBinding -Name %s -ErrorAction SilentlyContinue | Where-Object { Test-BindingIdentity $_ $Protocol $wantedBI }
        if ($restored) { try { $restored.AddSslCertificate($OldThumb, $OldStore) } catch {} }
      }
      # M1: the cmdlet restore above cannot match hostile headers internally
      # (same F06/F11 class as the Remove/Re-add fallbacks) and its failure
      # is swallowed by SilentlyContinue, so verify the parsed tuple in
      # applicationHost.config and insert the old binding when absent (same
      # tuple check + insert + tolerant Save shape as the re-add fallback
      # above). Any persistent failure marks the restore as failed so the
      # error below states it loud instead of suggesting a safe retry.
      try {
        $rsCfgPath = (Join-Path $env:WINDIR 'System32\inetsrv\config\applicationHost.config')
        [xml]$rsCfgXml = Get-Content -Path $rsCfgPath -Raw -ErrorAction Stop
        $rsSite = @($rsCfgXml.configuration.'system.applicationHost'.sites.site | Where-Object { $_.name -eq $Name }) | Select-Object -First 1
        if (-not $rsSite) { throw 'the site was not found in applicationHost.config while restoring the old binding' }
        $rsExists = $false
        if ($rsSite.bindings -and $rsSite.bindings.binding) {
          foreach ($rsBe in @($rsSite.bindings.binding)) {
            $rsParts = Get-BindingParts ([string]$rsBe.bindingInformation)
            if ($null -eq $rsParts) { continue }
            if ([string]$rsBe.protocol -eq $Protocol -and [string]$rsParts.ip -eq [string]$wantedBI.ip -and [int]$rsParts.port -eq [int]$wantedBI.port -and [string]$rsParts.host_header -eq [string]$wantedBI.host_header) { $rsExists = $true; break }
          }
        }
        if (-not $rsExists) {
          if (-not $rsSite.bindings) { [void]$rsSite.AppendChild($rsCfgXml.CreateElement('bindings')) }
          $rsNewBe = $rsCfgXml.CreateElement('binding')
          $rsNewBe.SetAttribute('protocol', $Protocol)
          $rsNewBe.SetAttribute('bindingInformation', $BindingInfo)
          $rsNewBe.SetAttribute('sslFlags', "$OldFlags")
          [void]$rsSite.bindings.AppendChild($rsNewBe)
          $rsSaveAttempts = 0
          $rsSaved = $false
          while (-not $rsSaved) {
            $rsSaveAttempts += 1
            try {
              $rsCfgXml.Save($rsCfgPath)
              $rsSaved = $true
            } catch {
              $rsSaveErr = [string]$_.Exception.Message
              if ($rsSaveErr -match 'being used by another process|process cannot access the file' -and $rsSaveAttempts -lt 5) {
                Start-Sleep -Milliseconds (500 * $rsSaveAttempts)
              } else {
                throw
              }
            }
          }
          if ($OldThumb -ne '') {
            $rsRestored = Get-WebBinding -Name $escSite -ErrorAction Stop | Where-Object { Test-BindingIdentity $_ $Protocol $wantedBI }
            if ($rsRestored) {
              try {
                $rsRestored.AddSslCertificate($OldThumb, $OldStore)
              } catch {
                # #690 review loop 1 (Finding 4): AddSslCertificate throws
                # when the entry was never cleared (keep mode never clears;
                # a failed migration rebind leaves the old-key entry), so
                # the throw alone does not prove the restore failed — the
                # restored old binding may already carry its certificate.
                # Tolerate only a verified already-bound entry under the
                # OLD key (SslBindings ip/port/thumb plus the key shape:
                # hostname match for an SNI old entry, no exposed host for
                # an ipport old entry, B1 semantics); anything unproven
                # rethrows into $restoreFailed so a genuinely failed
                # restore still discloses loud below.
                $rsAddVerified = $false
                $rsOldSni = (([int]$OldFlags -band 1) -ne 0)
                try {
                  foreach ($rsS in @(Get-ChildItem 'IIS:\SslBindings' -ErrorAction SilentlyContinue)) {
                    if ($null -eq $rsS) { continue }
                    try { $rsSPort = [int]$rsS.Port } catch { continue }
                    if ($rsSPort -ne $Port) { continue }
                    $rsSIP = [string]$rsS.IPAddress
                    $rsIpMatch = ($rsSIP -eq $WantedIP) -or (($WantedIP -eq '*' -or $WantedIP -eq '') -and ($rsSIP -eq '*' -or $rsSIP -eq '0.0.0.0'))
                    if (-not $rsIpMatch) { continue }
                    $rsSThumb = ''
                    try { $rsSThumb = ([string]$rsS.Thumbprint -replace '\s','') } catch { continue }
                    if ($rsSThumb -eq '' -or $rsSThumb -ne $OldThumb) { continue }
                    $rsSHost = ''
                    try {
                      $rsPropNames = @($rsS.PSObject.Properties | ForEach-Object { $_.Name })
                      foreach ($rsHn in @('Host','Hostname','HostName','hostname')) {
                        if ($rsPropNames -contains $rsHn) { $rsHv = [string]$rsS.$rsHn; if ($rsHv -ne '') { $rsSHost = $rsHv; break } }
                      }
                    } catch {}
                    if ($rsOldSni) {
                      if ($rsSHost -ne '' -and $rsSHost -eq $WantedHost) { $rsAddVerified = $true; break }
                    } elseif ($rsSHost -eq '') { $rsAddVerified = $true; break }
                  }
                } catch {}
                if (-not $rsAddVerified) { throw }
              }
            } else { throw 'the restored binding was not found for certificate re-bind' }
          }
        }
      } catch {
        $restoreFailed = $true
      }
    } catch {
      $restoreFailed = $true
    }
    if ($restoreFailed) { $addErr = $addErr + ' (the original binding may NOT have been restored; restore was attempted but did not verify — inspect the site before retrying)' }
    Emit-Err $addKind $addErr @{ site_name = $Name; protocol = $Protocol; binding_information = $BindingInfo; step = ('update-' + $updatePhase) }
  }
} catch {
  Emit-Err (Classify-Binding ([string]$_.Exception.Message)) ([string]$_.Exception.Message) @{ site_name = $Name; protocol = $Protocol; binding_information = $BindingInfo; step = ('update-' + $updatePhase) }
}
`,
		psQuote(psEscapeWildcard(in.SiteName)),
		psQuote(psEscapeWildcard(in.SiteName)),
		psQuote(psEscapeWildcard(in.SiteName)),
		psQuote(psEscapeWildcard(in.SiteName)),
		psQuote(psEscapeWildcard(in.SiteName)),
		psQuote(psEscapeWildcard(in.SiteName)),
	)

	_ = canonBI
	resp, err := b.runBindingWrite(ctx, "update", in.SiteName, script)
	if err != nil {
		return nil, err
	}
	return parseIISBindingState("update", in.SiteName, resp.Data)
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

// Delete removes the SSL certificate binding first (when https) and then
// the binding itself. A missing site or binding is already absent
// (Emit-OK, nil error). Certificate removal is best-effort: the binding
// removal is authoritative. When Remove-WebBinding reports not-found while
// the target was resolved via the parsed-tuple match (e.g. a backtick in
// the host header, or '$()'/'${}' sequences that surface raw .NET format
// errors — all cases where the cmdlet cannot match the header internally),
// the binding element is removed from applicationHost.config directly
// instead (lock-tolerant Save). Serialisation (F16): runBindingWrite holds
// the host's global IIS write mutex for the whole delete, then the per-site
// mutex (F10) inside the runner — global, then per-site, never the reverse
// — so concurrent writers cannot lost-update each other into a silent
// orphan (F10) nor race across sites/host config (F16); the script-side
// verify-after-delete stays as the point-in-time check inside the critical
// section. A successful removal is verified by re-resolving the binding
// with bounded retries: a concurrent-writer lost update that kept the
// binding fails loud instead of orphaning silently.
func (b *IISBindingClient) Delete(ctx context.Context, site, protocol, bindingInformation string) error {
	if err := ValidateIISSiteName(site); err != nil {
		return NewIISBindingError(IISBindingErrorUnknown, err.Error(), nil, map[string]string{"site_name": site})
	}
	canonProto, err := CanonicalizeIISBindingProtocol(protocol)
	if err != nil {
		return NewIISBindingError(IISBindingErrorUnknown, err.Error(), nil, map[string]string{"site_name": site})
	}
	ip, port, host, err := ParseIISBindingInformation(bindingInformation)
	if err != nil {
		return NewIISBindingError(IISBindingErrorUnknown, err.Error(), nil, map[string]string{"site_name": site})
	}
	canonBI := BuildIISBindingInformation(ip, port, host)
	script := fmt.Sprintf(`
$Name = %s
$Protocol = %s
$BindingInfo = %s
if (-not (Ensure-IIS)) { return }
$found = Get-ChildItem 'IIS:\Sites' -ErrorAction Stop | Where-Object { $_.Name -eq $Name }
if (-not $found) {
  Emit-OK ([ordered]@{ deleted = $true; note = 'already_absent' })
  return
}
try {
  $escSite = Escape-BindingWildcard $Name
  $wantedBI = Get-BindingParts $BindingInfo
  $target = @(Get-WebBinding -Name $escSite -ErrorAction Stop) | Where-Object { Test-BindingIdentity $_ $Protocol $wantedBI } | Select-Object -First 1
  if (-not $target) {
    Emit-OK ([ordered]@{ deleted = $true; note = 'already_absent' })
    return
  }
  # F14 heartbeat (2026-12-12, campagne 2612120534): the target resolution
  # above is the 'get' phase of delete (best-effort, file-only).
  try { Write-Heartbeat 'get' } catch {}
  if ($Protocol -eq 'https') {
    try { $target.RemoveSslCertificate() } catch {}
  }
  # F14 heartbeat (2026-12-12, campagne 2612120534): the removal is the
  # 'mutate' phase of delete (best-effort, file-only).
  try { Write-Heartbeat 'mutate' } catch {}
  Remove-WebBinding -Name %s -Protocol $Protocol -IPAddress %s -Port %d -HostHeader %s -ErrorAction Stop
  # F10 verify-after-delete: a concurrent writer can overwrite this removal
  # (lost update) after the cmdlet succeeds, which previously reported
  # success while the host kept the binding. Re-resolve bounded times and
  # retry the removal while the binding is still present; a binding that
  # survives fails loud instead of reporting a silent success.
  $removeErr = ''
  $delAttempts = 0
  # F14 heartbeat (2026-12-12, campagne 2612120534): the re-resolution is
  # the 'verify' phase of delete (best-effort, file-only).
  try { Write-Heartbeat 'verify' } catch {}
  $stillDel = @(Get-WebBinding -Name $escSite -ErrorAction Stop) | Where-Object { Test-BindingIdentity $_ $Protocol $wantedBI } | Select-Object -First 1
  while ($stillDel -and $delAttempts -lt 3) {
    $delAttempts += 1
    Start-Sleep -Milliseconds (200 * $delAttempts)
    try {
      if ($Protocol -eq 'https') {
        $retryTarget = @(Get-WebBinding -Name $escSite -ErrorAction Stop) | Where-Object { Test-BindingIdentity $_ $Protocol $wantedBI } | Select-Object -First 1
        if ($retryTarget) { try { $retryTarget.RemoveSslCertificate() } catch {} }
      }
      Remove-WebBinding -Name $escSite -Protocol $Protocol -IPAddress ([string]$wantedBI.ip) -Port ([int]$wantedBI.port) -HostHeader ([string]$wantedBI.host_header) -ErrorAction Stop
    } catch {
      $removeErr = [string]$_.Exception.Message
      break
    }
    $stillDel = @(Get-WebBinding -Name $escSite -ErrorAction Stop) | Where-Object { Test-BindingIdentity $_ $Protocol $wantedBI } | Select-Object -First 1
  }
  if ($stillDel) {
    if ($removeErr -eq '') { $removeErr = 'the IIS binding is still present after removal: concurrent writers on applicationHost.config overwrote the delete, retry the destroy' }
    throw $removeErr
  }
  Emit-OK ([ordered]@{ deleted = $true })
} catch {
  $removeErr = [string]$_.Exception.Message
  # F06/F11 XML fallback: Remove-WebBinding resolves its own -HostHeader
  # match internally and cannot match some literal headers even though
  # $target was just resolved via the parsed-tuple Test-BindingIdentity
  # match (Refresh proves the binding exists). The native
  # -BindingInformation form fails identically, so retrying the cmdlet
  # cannot help: the shared fragment below removes the <binding> element
  # from applicationHost.config directly instead, matching the same parsed
  # tuple literally. When nothing is removed the normal error path below
  # still runs.
`+iisBindingXMLFallbackFragment("delete")+`
  if ($fallbackRemoved) {
    try {
      $escVerify = Escape-BindingWildcard $Name
      $wantedVerify = Get-BindingParts $BindingInfo
      $stillAfter = @(Get-WebBinding -Name $escVerify -ErrorAction Stop) | Where-Object { Test-BindingIdentity $_ $Protocol $wantedVerify } | Select-Object -First 1
      if (-not $stillAfter) {
        Emit-OK ([ordered]@{ deleted = $true })
        return
      }
    } catch {}
  }
  # A concurrent destroy (Remove-Website tearing the site down while this
  # binding is removed — e.g. no dependency edge when names are literals,
  # as in import-adopted configurations) can fail the removal even though
  # the target is already gone. Re-check before failing: only a verifiably
  # absent target converges to success here (aggressive CLI campaign,
  # 2026-11-17: concurrent terraform destroy of an adopted site plus
  # binding surfaced a NullReferenceException from the dying site).
  try {
    $siteGone = -not (Get-ChildItem 'IIS:\Sites' -ErrorAction Stop | Where-Object { $_.Name -eq $Name })
    $bindingGone = $true
    if (-not $siteGone) {
      $still = @(Get-WebBinding -Name $escSite -ErrorAction Stop) | Where-Object { Test-BindingIdentity $_ $Protocol $wantedBI } | Select-Object -First 1
      if ($still) { $bindingGone = $false }
    }
    if ($siteGone -or $bindingGone) {
      Emit-OK ([ordered]@{ deleted = $true; note = 'already_absent' })
      return
    }
  } catch {}
  Emit-Err (Classify-Binding $removeErr) $removeErr @{ site_name = $Name; protocol = $Protocol; binding_information = $BindingInfo; step = 'delete' }
}
`, psQuote(site), psQuote(canonProto), psQuote(canonBI),
		psQuote(psEscapeWildcard(site)), psQuote(ip), port, psQuote(host))

	_, err = b.runBindingWrite(ctx, "delete", site, script)
	return err
}
