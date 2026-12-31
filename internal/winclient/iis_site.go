// Package winclient: IIS site CRUD over SSH.
//
// This file implements WindowsIISSiteClient, the concrete client used by
// the windows_iis_site Terraform resource and data source. All operations
// execute PowerShell scripts (WebAdministration module) wrapped in a JSON
// envelope (Emit-OK/Emit-Err) so stdout is machine-parseable regardless of
// Windows locale.
//
// Bindings are deliberately NOT managed here: the site is booted with the
// inert default *:80: (New-Item requires a binding) and the boot binding is
// removed immediately, so the site carries zero bindings and no transient
// *:80:http listener conflict. The bindings attribute is a read-only view
// (protocol plus binding_information) owned by the
// windows_iis_binding resource (issue #285).
//
// Security invariants:
//   - Site names, paths and every other user-supplied string are
//     interpolated only through psQuote (single-quoted PS literal).
//     Lookups filter with Where-Object { $_.Name -eq $Name } (literal
//     comparison, same rule as windows_net_ip_address); -Name parameters
//     that accept wildcards additionally receive the wildcard-escaped
//     spelling (psEscapeWildcard) — site names cannot contain * ? [ ]
//     characters (ValidateIISSiteName), but a legal backtick must be
//     doubled so it is not consumed as an escape character (#555). The
//     XPath [@name="..."] filters use double-quoted literals; both " and
//     ' are forbidden by ValidateIISSiteName (" would terminate the
//     literal, and ' breaks the query even doubled: the MWA provider
//     re-emits the predicate single-quoted via compare-string-ordinal,
//     where an apostrophe terminates the literal and fails every read and
//     write with "Expected an operator name" (F02). Single-quote doubling
//     is invalid in XPath 1.0, so rejection (here and at plan time) is the
//     fix — never string-concatenated escaping in the filter.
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
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Compile-time assertion: IISSiteClient satisfies WindowsIISSiteClient.
var _ WindowsIISSiteClient = (*IISSiteClient)(nil)

// IISSiteClient is the PowerShell/SSH-backed WindowsIISSiteClient.
type IISSiteClient struct {
	c *Client
}

// NewIISSiteClient constructs an IISSiteClient wrapping the given SSH Client.
func NewIISSiteClient(c *Client) *IISSiteClient { return &IISSiteClient{c: c} }

// ---------------------------------------------------------------------------
// PowerShell fragments
// ---------------------------------------------------------------------------

// iisSiteReadFragment defines Get-SiteData, which returns the site as an
// ordered hashtable (or $null when absent). Site attributes come from the
// IIS: provider (serverAutoStart, logFile.*, limits.*); the root
// application attributes (applicationPool, enabledProtocols,
// preloadEnabled) and the root virtual directory physicalPath come from
// the configuration system so the read works even for sites whose
// provider view is partial. limits.connectionTimeout is converted to
// whole seconds server-side to avoid locale formatting. Bindings are
// projected from live server config (Get-WebBinding: protocol plus
// binding_information) — a literal enumeration, never a raw/unescaped
// -Name lookup (a legal backtick is doubled at the -Name selection,
// #555) — and stay empty for the zero-binding sites this resource
// creates. ($site.Bindings must not be used: the IIS: drive caches the
// Site object and replays removed bindings.)
const iisSiteReadFragment = `
function Get-SiteData([string]$Name) {
  $site = Get-ChildItem 'IIS:\Sites' -ErrorAction Stop | Where-Object { $_.Name -eq $Name }
  if (-not $site) { return $null }
  $appFilter = ('system.applicationHost/sites/site[@name="' + $Name + '"]/application[@path=''/'']')
  $vdirFilter = ($appFilter + "/virtualDirectory[@path='/']")
  $pool = (Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter $appFilter -Name 'applicationPool' -ErrorAction Stop).Value
  $phys = (Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter $vdirFilter -Name 'physicalPath' -ErrorAction Stop).Value
  $protocols = (Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter $appFilter -Name 'enabledProtocols' -ErrorAction Stop).Value
  $preload = (Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter $appFilter -Name 'preloadEnabled' -ErrorAction Stop).Value
  $sitePath = ('IIS:\Sites\' + $Name)
  $p = Get-ItemProperty $sitePath -ErrorAction Stop
  $bindings = @()
  # NOTE: read bindings via Get-WebBinding (live server config), never via
  # $site.Bindings: the IIS: drive caches the Site object, so $site.Bindings
  # still lists bindings removed earlier in the same session (aggressive CLI
  # campaign, 2026-11-17 — a removed *:80: boot binding reappeared here and
  # broke site creation downstream).
  # Get-WebBinding -Name accepts wildcards, so pass the escaped spelling:
  # [char]96 is the backtick (it cannot appear literally in this Go raw
  # string), joining * ? [ ] in the class so a legal backtick in the site
  # name is doubled instead of escaping the next character (#555). $Name
  # itself stays raw for the XPath/provider-path uses above.
  $escName = ($Name -replace ('([*?\[\]' + [char]96 + '])'), (([string][char]96) + '$1'))
  $wb = Get-WebBinding -Name $escName -ErrorAction Stop
  if ($null -ne $wb) {
    foreach ($b in @($wb)) {
      if ($null -eq $b) { continue }
      $bindings += [ordered]@{ protocol = [string]$b.Protocol; binding_information = [string]$b.BindingInformation }
    }
  }
  $state = 'Stopped'
  try { if ([string]$site.State -eq 'Started') { $state = 'Started' } } catch {}
  return [ordered]@{
    name                       = [string]$site.Name
    site_id                    = [int64]$site.ID
    physical_path              = [string]$phys
    application_pool           = [string]$pool
    auto_start                 = [bool]$p.serverAutoStart
    preload_enabled            = [bool]$preload
    enabled_protocols          = [string]$protocols
    log_enabled                = [bool]$p.logFile.enabled
    log_directory              = [string]$p.logFile.directory
    log_format                 = [string]$p.logFile.logFormat
    connection_timeout_seconds = [int64]$p.limits.connectionTimeout.TotalSeconds
    max_connections            = [int64]$p.limits.maxConnections
    bindings                   = [array]$bindings
    state                      = $state
  }
}

function Classify-Site([string]$Msg) {
  $shared = Classify-IIS $Msg
  if ($shared -ne 'unknown') { return $shared }
  return 'unknown'
}
`

// ---------------------------------------------------------------------------
// Set-statement builder (partial management: only configured attrs emitted)
// ---------------------------------------------------------------------------

// buildIISSiteSetStatements renders the configuration writes covering ONLY
// the configured settings. $sitePath, $appFilter and $vdirFilter are script
// variables set by the caller preamble; $PhysicalPath / $AppPool carry the
// configured values when (and only when) they are managed.
func buildIISSiteSetStatements(s IISSiteSettings) string {
	var sb strings.Builder
	if s.PhysicalPath != nil {
		sb.WriteString("  Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter $vdirFilter -Name 'physicalPath' -Value $PhysicalPath -ErrorAction Stop\n")
	}
	if s.ApplicationPool != nil {
		sb.WriteString("  Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter $appFilter -Name 'applicationPool' -Value $AppPool -ErrorAction Stop\n")
	}
	if s.EnabledProtocols != nil {
		fmt.Fprintf(&sb, "  Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter $appFilter -Name 'enabledProtocols' -Value %s -ErrorAction Stop\n", psQuote(*s.EnabledProtocols))
	}
	if s.PreloadEnabled != nil {
		fmt.Fprintf(&sb, "  Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter $appFilter -Name 'preloadEnabled' -Value %s -ErrorAction Stop\n", psBoolLiteral(*s.PreloadEnabled))
	}
	if s.AutoStart != nil {
		fmt.Fprintf(&sb, "  Set-ItemProperty $sitePath -Name serverAutoStart -Value %s -ErrorAction Stop\n", psBoolLiteral(*s.AutoStart))
	}
	if s.LogEnabled != nil {
		fmt.Fprintf(&sb, "  Set-ItemProperty $sitePath -Name logFile.enabled -Value %s -ErrorAction Stop\n", psBoolLiteral(*s.LogEnabled))
	}
	if s.LogDirectory != nil {
		fmt.Fprintf(&sb, "  Set-ItemProperty $sitePath -Name logFile.directory -Value %s -ErrorAction Stop\n", psQuote(*s.LogDirectory))
	}
	if s.LogFormat != nil {
		fmt.Fprintf(&sb, "  Set-ItemProperty $sitePath -Name logFile.logFormat -Value %s -ErrorAction Stop\n", psQuote(*s.LogFormat))
	}
	if s.ConnectionTimeoutSeconds != nil {
		// Assign-then-use: an inline (New-TimeSpan ...) -Value throws
		// InvalidCastException on some hosts (see the app-pool
		// processModel.idleTimeout note, aggressive CLI campaign
		// 2026-11-17) while the same TimeSpan through a variable applies
		// cleanly.
		fmt.Fprintf(&sb, "  $connectionTimeoutValue = New-TimeSpan -Seconds %d\n", *s.ConnectionTimeoutSeconds)
		sb.WriteString("  Set-ItemProperty $sitePath -Name limits.connectionTimeout -Value $connectionTimeoutValue -ErrorAction Stop\n")
	}
	if s.MaxConnections != nil {
		fmt.Fprintf(&sb, "  Set-ItemProperty $sitePath -Name limits.maxConnections -Value %d -ErrorAction Stop\n", *s.MaxConnections)
	}
	return sb.String()
}

// buildIISSiteStateStatement renders the runtime-state enforcement lines.
// A nil state emits nothing: the site keeps whatever state the host
// reports. Enforcement is skipped entirely when the site has no bindings:
// IIS cannot run an unbound site, so Start-Website fails with 0x800710D8 —
// and so does Stop-Website on a never-started site. The binding count is
// read live via Get-WebBinding (the IIS: drive caches removed bindings on
// the Site object) so the guard observes the post-write reality. A Started
// site left Stopped for lack of bindings is reported by the provider layer,
// which warns instead of failing.
func buildIISSiteStateStatement(state *string, escapedName string) string {
	if state == nil {
		return ""
	}
	if *state == "Started" {
		// Count live bindings via Get-WebBinding, not the cached
		// $site.Bindings property (see Get-SiteData note): a stale count
		// attempts Start-Website on an unbound site, which fails with
		// 0x800710D8 (aggressive CLI campaign, 2026-11-17).
		return "  $wbCheck = Get-WebBinding -Name " + escapedName + " -ErrorAction Stop\n" +
			"  $bindCount = 0\n" +
			"  if ($null -ne $wbCheck) { $bindCount = @($wbCheck).Count }\n" +
			"  if ($bindCount -gt 0) { Start-Website -Name " + escapedName + " -ErrorAction Stop }\n"
	}
	// Stopped is enforced only when bindings exist: Stop-Website on a
	// never-started (always unbound) site fails with the same 0x800710D8,
	// and stopping an unbound site is meaningless anyway.
	return "  $wbCheck = Get-WebBinding -Name " + escapedName + " -ErrorAction Stop\n" +
		"  $bindCount = 0\n" +
		"  if ($null -ne $wbCheck) { $bindCount = @($wbCheck).Count }\n" +
		"  if ($bindCount -gt 0) { Stop-Website -Name " + escapedName + " -ErrorAction Stop }\n"
}

// iisSitePreamble sets the script variables shared by every mutating
// script: the escaped XPath filters plus the optional $PhysicalPath /
// $AppPool / $SiteId inputs ($null when unmanaged).
func iisSitePreamble() string {
	return `
$appFilter = ('system.applicationHost/sites/site[@name="' + $Name + '"]/application[@path=''/'']')
$vdirFilter = ($appFilter + "/virtualDirectory[@path='/']")
`
}

// iisSiteGuardFragment emits the Create/Update pre-flight checks: the
// application pool must exist (app_pool_not_found) and the physical path
// must exist (path_not_found, host-side environment expansion with a
// literal Test-Path, never mkdir). Each check only runs when the
// corresponding value is configured ($null means unmanaged).
const iisSiteGuardFragment = `
if ($null -ne $AppPool) {
  $poolFound = Get-ChildItem 'IIS:\AppPools' -ErrorAction Stop | Where-Object { $_.Name -eq $AppPool }
  if (-not $poolFound) {
    Emit-Err 'app_pool_not_found' ('IIS application pool ''' + $AppPool + ''' does not exist on this host (manage it with the windows_iis_app_pool resource).') @{ name = $Name; application_pool = $AppPool }
    return
  }
}
if ($null -ne $PhysicalPath) {
  $expandedPath = [System.Environment]::ExpandEnvironmentVariables($PhysicalPath)
  if (-not (Test-Path -LiteralPath $expandedPath)) {
    Emit-Err 'path_not_found' ('Physical path ''' + $PhysicalPath + ''' does not exist on this host (manage it with the windows_directory resource; it is never created implicitly).') @{ name = $Name; physical_path = $PhysicalPath }
    return
  }
}
`

// ---------------------------------------------------------------------------
// Envelope runners
// ---------------------------------------------------------------------------

// mapIISSiteKind translates the PS-side kind string to a typed
// IISSiteErrorKind.
func mapIISSiteKind(kind, _ string) IISSiteErrorKind {
	switch IISSiteErrorKind(kind) {
	case IISSiteErrorNotFound,
		IISSiteErrorAlreadyExists,
		IISSiteErrorIDConflict,
		IISSiteErrorIDMismatch,
		IISSiteErrorAppPoolNotFound,
		IISSiteErrorPathNotFound,
		IISSiteErrorIISNotInstalled,
		IISSiteErrorStartRefused,
		IISSiteErrorAccessDenied:
		return IISSiteErrorKind(kind)
	default:
		return IISSiteErrorUnknown
	}
}

// runSiteEnvelope executes script (prefixed with psIISHeader) and parses
// the JSON envelope through the shared runEnvelope helper. Transport and
// parsing failures become IISSiteErrorUnknown; timeouts keep their
// operation-scoped message.
//
// F14 heartbeat (2026-12-12, campagne acc-cycles 2612120534): same shared
// mechanism as runBindingEnvelope (see iis_heartbeat.go) — the runner
// prepends the iisHeartbeatPrelude ('header' phase, per-op file in
// $env:TEMP) and appends the iisHeartbeatTrailer ('envelope' phase +
// best-effort file deletion). Site writes have no direct
// applicationHost.config Save step, so they emit header/get/mutate/
// verify/envelope. After an EnvelopeStageTimeout ONLY, one separate
// read-only probe enriches the error context with `last_phase` (+
// `phase_ts`); never a retry, never a stage/message/cause change.
func (a *IISSiteClient) runSiteEnvelope(ctx context.Context, op, name, script string) (*psResponse, error) {
	// Idle-byte watchdog (F01/F02): IIS one-shot calls only — this ctx
	// value is what arms it in runOneShot (see iisOneShotIdleTimeout).
	ctx = withOneShotIdleTimeout(ctx, iisOneShotIdleTimeout)
	hbPrelude, hbFile := iisHeartbeatPrelude(op, name)
	baseContext := map[string]string{"name": name, "host": a.c.cfg.Host}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runIISPowerShell(ctx, a.c, full, stdin)
		},
		op, psIISHeader+"\n"+hbPrelude+"\n"+iisSiteReadFragment+"\n"+script+"\n"+iisHeartbeatTrailer(), "", baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage != EnvelopeStageRemote {
		if eerr.Stage == EnvelopeStageTimeout {
			iisHeartbeatProbeAndAttach(ctx, a.c, hbFile, eerr.Context)
		}
		return nil, NewIISSiteError(IISSiteErrorUnknown, eerr.Message, eerr.Cause, eerr.Context)
	}
	return resp, NewIISSiteError(mapIISSiteKind(eerr.RemoteKind, eerr.Message), eerr.Message, nil, eerr.Context)
}

// isSiteWriteFlake reports whether err is a transient concurrent-writer
// flake worth retrying (F16): the file-has-changed-on-disk signature (any
// kind), or the WebAdministration NullReference which the shared
// Classify-IIS leaves as unknown. The NullReference match additionally
// requires the unknown kind so a site literally named like the phrase
// (already_exists with the name interpolated into the message) is never
// mis-retried. Only write paths consult this predicate, so a genuine
// read-side null-ref keeps surfacing as unknown via Read.
func isSiteWriteFlake(ae *IISSiteError) bool {
	if IISConfigChangedOnDisk(ae.Message) {
		return true
	}
	return ae.Kind == IISSiteErrorUnknown && IISConcurrentWriteNullReference(ae.Message)
}

// runSiteWrite executes a mutating script with the concurrent-writer
// retry: the file-has-changed-on-disk flake and the transient
// WebAdministration NullReference flake (concurrent writers racing on
// applicationHost.config: "Object reference not set to an instance of an
// object") are retried (up to iisWriteMaxAttempts attempts with backoff);
// transport errors and every other remote failure surface immediately.
// When a flake persists past retries it surfaces with its original message
// (sites have no config_locked kind: like every other non-flake error it
// surfaces as unknown). The backoff sleep honours ctx cancellation
// so a timed-out operation never sleeps past its deadline.
//
// Serialisation (F16): holds the host's global IIS write mutex for the
// whole operation (retries included), so parallel creates/updates/deletes
// of DISTINCT sites cannot race on applicationHost.config (NullReference,
// already_exists TOCTOU, disposed ServerManager share the one root cause:
// concurrent writers). Reads never take this lock. Lock ordering: global
// only here (no per-site lock on the site path), so no inversion is
// possible; see iis_common.go for the global-then-per-site rule.
//
// F14 heartbeat worst case (2026-12-12): on an op timeout the envelope
// runner issues one read-only phase-file probe (<=30 s on the same
// transport) BEFORE this runner releases the lock, so a hung write can
// retain the global mutex up to the execution deadline + ~30 s; retained,
// never leaked (the deferred unlock always runs). Since F01/F02 the
// execution deadline is the fresh execCtx budget and a silent envelope is
// cut by the idle watchdog well before it, so the retained time is
// watchdog-bounded in practice.
//
// Create is not idempotent across retries: a first attempt may pass
// New-Item and then fail on a Set with the flake while the best-effort
// Remove-Website cleanup also fails, so the retry hits the $found guard
// and returns already_exists instead of the flake. When op is "create"
// and already_exists follows an observed flake, the original flake error
// is returned instead of the misleading already_exists.
func (a *IISSiteClient) runSiteWrite(
	ctx context.Context, op, name, script string,
) (*psResponse, error) {
	host := ""
	if a != nil && a.c != nil {
		host = a.c.cfg.Host
	}
	// F01/F02 budgeting: execCtx carries a fresh copy of the budget
	// captured at lock entry, so time queued behind other writers does not
	// consume the execution budget (see iisLockGlobalWrite).
	unlock, execCtx, lockErr := iisLockGlobalWrite(ctx, host)
	if lockErr != nil {
		return nil, NewIISSiteError(IISSiteErrorUnknown,
			fmt.Sprintf("operation %q timed out or was cancelled while waiting for the global IIS write lock (IIS writes are serialised process-wide; retry with -parallelism=1 or raise the operation timeout via a timeouts = { create/update/delete } block)", op),
			lockErr, map[string]string{"name": name, "host": host})
	}
	defer unlock()
	var flakeErr *IISSiteError
	for attempt := 1; ; attempt++ {
		resp, err := a.runSiteEnvelope(execCtx, op, name, script)
		if err == nil {
			return resp, nil
		}
		var ae *IISSiteError
		if !errors.As(err, &ae) {
			return nil, err
		}
		if !isSiteWriteFlake(ae) {
			if op == "create" && flakeErr != nil && ae.Kind == IISSiteErrorAlreadyExists {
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

// ---------------------------------------------------------------------------
// Payload parsing
// ---------------------------------------------------------------------------

// iisSiteBindingJSON mirrors one entry of the bindings view.
type iisSiteBindingJSON struct {
	Protocol           string `json:"protocol"`
	BindingInformation string `json:"binding_information"`
}

// iisSiteJSON mirrors the JSON object returned by Get-SiteData.
type iisSiteJSON struct {
	Name                     string               `json:"name"`
	SiteID                   int64                `json:"site_id"`
	PhysicalPath             string               `json:"physical_path"`
	ApplicationPool          string               `json:"application_pool"`
	AutoStart                bool                 `json:"auto_start"`
	PreloadEnabled           bool                 `json:"preload_enabled"`
	EnabledProtocols         string               `json:"enabled_protocols"`
	LogEnabled               bool                 `json:"log_enabled"`
	LogDirectory             string               `json:"log_directory"`
	LogFormat                string               `json:"log_format"`
	ConnectionTimeoutSeconds int64                `json:"connection_timeout_seconds"`
	MaxConnections           int64                `json:"max_connections"`
	Bindings                 []iisSiteBindingJSON `json:"bindings"`
	State                    string               `json:"state"`
}

// parseIISSiteState converts the envelope data into an IISSiteState.
// A JSON null data means "site absent" and yields (nil, nil).
func parseIISSiteState(op, name string, data json.RawMessage) (*IISSiteState, error) {
	if len(data) == 0 || string(data) == "null" {
		return nil, nil
	}
	var j iisSiteJSON
	if err := json.Unmarshal(data, &j); err != nil {
		return nil, NewIISSiteError(IISSiteErrorUnknown,
			fmt.Sprintf("failed to parse IIS site JSON from %q", op), err,
			map[string]string{"name": name})
	}
	siteName := j.Name
	if siteName == "" {
		siteName = name
	}
	bindings := make([]IISSiteBinding, 0, len(j.Bindings))
	for _, b := range j.Bindings {
		bindings = append(bindings, IISSiteBinding(b))
	}
	return &IISSiteState{
		Name:                     siteName,
		SiteID:                   j.SiteID,
		PhysicalPath:             j.PhysicalPath,
		ApplicationPool:          j.ApplicationPool,
		AutoStart:                j.AutoStart,
		PreloadEnabled:           j.PreloadEnabled,
		EnabledProtocols:         j.EnabledProtocols,
		LogEnabled:               j.LogEnabled,
		LogDirectory:             j.LogDirectory,
		LogFormat:                j.LogFormat,
		ConnectionTimeoutSeconds: j.ConnectionTimeoutSeconds,
		MaxConnections:           j.MaxConnections,
		Bindings:                 bindings,
		State:                    j.State,
	}, nil
}

// validateIISSiteInput rejects invalid names (never sent to the host) and
// out-of-range site IDs before any script runs.
func validateIISSiteInput(in IISSiteInput, allowSiteID bool) error {
	if err := ValidateIISSiteName(in.Name); err != nil {
		return NewIISSiteError(IISSiteErrorUnknown, err.Error(), nil, map[string]string{"name": in.Name})
	}
	if in.Settings.SiteID != nil {
		if !allowSiteID {
			return NewIISSiteError(IISSiteErrorUnknown,
				fmt.Sprintf("site_id is ForceNew and cannot be changed for IIS site %q", in.Name),
				nil, map[string]string{"name": in.Name})
		}
		if err := ValidateIISSiteID(*in.Settings.SiteID); err != nil {
			return NewIISSiteError(IISSiteErrorUnknown, err.Error(), nil, map[string]string{"name": in.Name})
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

// Create creates the site with zero bindings, applies the configured
// settings in a single script, enforces the configured runtime state
// (Started with zero bindings leaves the site Stopped without failing),
// and returns the read-back state. An existing site yields already_exists
// with an import hint; a colliding site_id yields id_conflict; a site_id
// IIS silently refuses to honour yields id_mismatch (the half-created site
// is removed best-effort, F01); a missing pool or path yields
// app_pool_not_found / path_not_found. On partial failure the half-created
// site is deleted best-effort (script-side) and the original error is
// returned.
func (a *IISSiteClient) Create(ctx context.Context, in IISSiteInput) (*IISSiteState, error) {
	if err := validateIISSiteInput(in, true); err != nil {
		return nil, err
	}
	// A brand-new site has no bindings and IIS cannot run an unbound
	// site (Start-Website fails with 0x800710D8). Refuse Started up
	// front: recording Stopped instead would trip "inconsistent result
	// after apply", and the framework forbids planning a value that
	// disagrees with a non-null config without prior state — so the
	// plan cannot be coerced either. Create Stopped (or omit state),
	// add windows_iis_binding resources, then set state Started.
	if in.Settings.State != nil && *in.Settings.State == "Started" {
		return nil, NewIISSiteError(IISSiteErrorStartRefused,
			fmt.Sprintf("IIS site %q cannot be created Started: a new site has no bindings and IIS cannot run an unbound site. Create with state = \"Stopped\" (or omit state), add windows_iis_binding resources, then set state = \"Started\".", in.Name),
			nil, map[string]string{"name": in.Name})
	}
	script := fmt.Sprintf(`
$Name = %s
$sitePath = ('IIS:\Sites\' + $Name)
$SiteId = %s
$PhysicalPath = %s
$AppPool = %s
if (-not (Ensure-IIS)) { return }
$found = Get-ChildItem 'IIS:\Sites' -ErrorAction Stop | Where-Object { $_.Name -eq $Name }
if ($found) {
  Emit-Err 'already_exists' ('IIS site ''' + $found.Name + ''' already exists on this host (use ''terraform import'' to bring it under management instead of creating a duplicate).') @{ name = $found.Name }
  return
}
# F14 heartbeat (2026-12-12, campagne 2612120534): the existence check
# above is the 'get' phase of site create (best-effort, file-only).
try { Write-Heartbeat 'get' } catch {}
if ($null -ne $SiteId) {
  $idClash = Get-ChildItem 'IIS:\Sites' -ErrorAction Stop | Where-Object { $_.ID -eq $SiteId }
  if ($idClash) {
    Emit-Err 'id_conflict' ('IIS site ID ' + $SiteId + ' is already used by site ''' + $idClash.Name + ''' on this host.') @{ name = $Name; conflicting_site = $idClash.Name }
    return
  }
}
%s
%s
try {
  # New-Item requires at least one binding (-Bindings @() is rejected by
  # parameter validation), so the site is booted with the inert default
  # *:80: and the boot binding is removed immediately: the provider manages
  # bindings exclusively through windows_iis_binding, and a site with zero
  # bindings can never transiently steal *:80:http from another site.
  $newParams = @{ physicalPath = $PhysicalPath; bindings = @{protocol="http";bindingInformation="*:80:"}; ErrorAction = 'Stop' }
  if ($null -ne $SiteId) { $newParams.id = $SiteId }
  # F14 heartbeat (2026-12-12, campagne 2612120534): New-Item is the
  # 'mutate' phase of site create (best-effort, file-only).
  try { Write-Heartbeat 'mutate' } catch {}
  New-Item $sitePath @newParams | Out-Null
  if ($null -ne $SiteId) {
    # IIS silently ignores some configured IDs it cannot honour
    # (observed: 4294967295 allocated the lowest free ID instead of
    # failing, F01): fail fast with a structured diagnostic rather than
    # returning a state that disagrees with the plan ("inconsistent
    # result after apply"). The half-created site is removed
    # best-effort, like every other Create failure below.
    $actualId = (Get-ChildItem 'IIS:\Sites' -ErrorAction Stop | Where-Object { $_.Name -eq $Name }).ID
    if ($actualId -ne $SiteId) {
      try { Remove-Website -Name %s -ErrorAction SilentlyContinue } catch {}
      $wantedId = [string]$SiteId
      $gotId = [string]$actualId
      Emit-Err 'id_mismatch' ('IIS site ''' + $Name + ''' was created with site ID ' + $gotId + ' instead of the configured site_id ' + $wantedId + ' (IIS did not honour the configured ID).') @{ name = $Name; site_id = $wantedId; actual_site_id = $gotId }
      return
    }
  }
  Remove-WebBinding -Name %s -BindingInformation '*:80:' -ErrorAction Stop
  try {
%s
%s
    # F14 heartbeat (2026-12-12, campagne 2612120534): the read-back is the
    # 'verify' phase of site create (best-effort, file-only).
    try { Write-Heartbeat 'verify' } catch {}
    Emit-OK (Get-SiteData $Name)
  } catch {
    try { Remove-Website -Name %s -ErrorAction SilentlyContinue } catch {}
    throw
  }
} catch {
  $createErr = [string]$_.Exception.Message
  # A concurrent create (duplicate resource, parallel apply) can pass the
  # $found pre-flight above and then fail inside New-Item with an opaque
  # error (e.g. NullReferenceException from the racing provider) even
  # though the site now exists. Re-check before classifying: an existing
  # site is already_exists with the import hint, never unknown (aggressive
  # CLI campaign, 2026-11-17: parallel duplicate apply surfaced NRE).
  # A failed cleanup of our own partial site surfaces the same way, which
  # is accurate: something exists and the hint tells how to adopt it.
  try {
    $nowFound = Get-ChildItem 'IIS:\Sites' -ErrorAction Stop | Where-Object { $_.Name -eq $Name }
    if ($nowFound) {
      Emit-Err 'already_exists' ('IIS site ''' + $nowFound.Name + ''' already exists on this host (use ''terraform import'' to bring it under management instead of creating a duplicate).') @{ name = $nowFound.Name }
      return
    }
    if ($null -ne $SiteId) {
      # The $idClash pre-flight above is TOCTOU: parallel creates can both
      # pass it and lose the ID race inside New-Item (raw provider error,
      # e.g. NullReferenceException, F03). Re-check the ID so the loser
      # reports id_conflict with the conflicting site instead of unknown.
      # Our own name is excluded: an existing own site was already handled
      # above, so falling through to Classify-Site preserves the old
      # behaviour for that corner. Never pattern-match the raw message
      # here: NullReference is too generic and would mask other failures.
      $idHolder = Get-ChildItem 'IIS:\Sites' -ErrorAction Stop | Where-Object { $_.ID -eq $SiteId } | Where-Object { $_.Name -ne $Name } | Select-Object -First 1
      if ($idHolder) {
        Emit-Err 'id_conflict' ('IIS site ID ' + $SiteId + ' is already used by site ''' + $idHolder.Name + ''' on this host.') @{ name = $Name; conflicting_site = $idHolder.Name }
        return
      }
    }
  } catch {}
  Emit-Err (Classify-Site $createErr) $createErr @{ name = $Name; step = 'create' }
}
`,
		psQuote(in.Name),
		psSiteIDLiteral(in.Settings.SiteID),
		psSiteOptionalLiteral(in.Settings.PhysicalPath),
		psSiteOptionalLiteral(in.Settings.ApplicationPool),
		iisSitePreamble(),
		iisSiteGuardFragment,
		psQuote(psEscapeWildcard(in.Name)),
		psQuote(psEscapeWildcard(in.Name)),
		buildIISSiteSetStatements(in.Settings),
		buildIISSiteStateStatement(in.Settings.State, psQuote(psEscapeWildcard(in.Name))),
		psQuote(psEscapeWildcard(in.Name)),
	)

	resp, err := a.runSiteWrite(ctx, "create", in.Name, script)
	if err != nil {
		return nil, err
	}
	return parseIISSiteState("create", in.Name, resp.Data)
}

// psSiteIDLiteral renders the $SiteId assignment: the bare number when
// configured, $null when IIS allocates the lowest free ID itself.
func psSiteIDLiteral(id *int64) string {
	if id == nil {
		return "$null"
	}
	return fmt.Sprintf("%d", *id)
}

// psSiteOptionalLiteral renders an optional string assignment: the
// psQuote'd value when configured, $null when unmanaged.
func psSiteOptionalLiteral(v *string) string {
	if v == nil {
		return "$null"
	}
	return psQuote(*v)
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

// Read returns the current state of the named site, or (nil, nil) when
// the site does not exist (drift detection).
func (a *IISSiteClient) Read(ctx context.Context, name string) (*IISSiteState, error) {
	if err := ValidateIISSiteName(name); err != nil {
		return nil, NewIISSiteError(IISSiteErrorUnknown, err.Error(), nil, map[string]string{"name": name})
	}
	script := fmt.Sprintf(`
$Name = %s
if (-not (Ensure-IIS)) { return }
try {
  Emit-OK (Get-SiteData $Name)
} catch {
  Emit-Err (Classify-Site $_.Exception.Message) ([string]$_.Exception.Message) @{ name = $Name; step = 'read' }
}
`, psQuote(name))

	resp, err := a.runSiteEnvelope(ctx, "read", name, script)
	if err != nil {
		if IsIISSiteError(err, IISSiteErrorNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return parseIISSiteState("read", name, resp.Data)
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

// Update applies only the configured settings to the named site (site_id
// is create-only and never re-sent), enforces the configured state
// (Started with zero bindings leaves the site Stopped without failing),
// and returns the read-back state. A missing site yields not_found.
func (a *IISSiteClient) Update(ctx context.Context, in IISSiteInput) (*IISSiteState, error) {
	if err := validateIISSiteInput(in, false); err != nil {
		return nil, err
	}
	script := fmt.Sprintf(`
$Name = %s
$sitePath = ('IIS:\Sites\' + $Name)
$PhysicalPath = %s
$AppPool = %s
if (-not (Ensure-IIS)) { return }
$found = Get-ChildItem 'IIS:\Sites' -ErrorAction Stop | Where-Object { $_.Name -eq $Name }
if (-not $found) {
  Emit-Err 'not_found' ('IIS site ''' + $Name + ''' was not found on this host.') @{ name = $Name }
  return
}
# F14 heartbeat (2026-12-12, campagne 2612120534): the existence check
# above is the 'get' phase of site update (best-effort, file-only).
try { Write-Heartbeat 'get' } catch {}
%s
%s
try {
  # F14 heartbeat (2026-12-12, campagne 2612120534): the Set-*/state block
  # below is the 'mutate' phase of site update, the read-back its 'verify'
  # phase (best-effort, file-only; site writes have no direct
  # applicationHost.config Save step).
  try { Write-Heartbeat 'mutate' } catch {}
%s
%s
  try { Write-Heartbeat 'verify' } catch {}
  Emit-OK (Get-SiteData $Name)
} catch {
  Emit-Err (Classify-Site $_.Exception.Message) ([string]$_.Exception.Message) @{ name = $Name; step = 'update' }
}
`,
		psQuote(in.Name),
		psSiteOptionalLiteral(in.Settings.PhysicalPath),
		psSiteOptionalLiteral(in.Settings.ApplicationPool),
		iisSitePreamble(),
		iisSiteGuardFragment,
		buildIISSiteSetStatements(in.Settings),
		buildIISSiteStateStatement(in.Settings.State, psQuote(psEscapeWildcard(in.Name))),
	)

	resp, err := a.runSiteWrite(ctx, "update", in.Name, script)
	if err != nil {
		return nil, err
	}
	return parseIISSiteState("update", in.Name, resp.Data)
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

// Delete removes the named site (Remove-Website). A missing site is
// already absent (Emit-OK, nil error).
func (a *IISSiteClient) Delete(ctx context.Context, name string) error {
	if err := ValidateIISSiteName(name); err != nil {
		return NewIISSiteError(IISSiteErrorUnknown, err.Error(), nil, map[string]string{"name": name})
	}
	script := fmt.Sprintf(`
$Name = %s
if (-not (Ensure-IIS)) { return }
$found = Get-ChildItem 'IIS:\Sites' -ErrorAction Stop | Where-Object { $_.Name -eq $Name }
if (-not $found) {
  Emit-OK ([ordered]@{ deleted = $true; note = 'already_absent' })
  return
}
# F14 heartbeat (2026-12-12, campagne 2612120534): the existence check
# above is the 'get' phase of site delete, Remove-Website its 'mutate'
# phase (best-effort, file-only; no verify step on this path).
try { Write-Heartbeat 'get' } catch {}
try {
  try { Write-Heartbeat 'mutate' } catch {}
  Remove-Website -Name %s -ErrorAction Stop
  Emit-OK ([ordered]@{ deleted = $true })
} catch {
  Emit-Err (Classify-Site $_.Exception.Message) ([string]$_.Exception.Message) @{ name = $Name; step = 'delete' }
}
`, psQuote(name), psQuote(psEscapeWildcard(name)))

	_, err := a.runSiteWrite(ctx, "delete", name, script)
	return err
}
