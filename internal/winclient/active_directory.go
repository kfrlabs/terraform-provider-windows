// Package winclient: shared Active Directory execution foundation
// (issue #531, ADR-0015).
//
// Every AD cmdlet runs through the prelude assembled here:
//
//   - Windows PowerShell 5.1, one-shot (RunPowerShell5WithInput): the
//     RSAT ActiveDirectory module is a 5.1 module, and LAB-AD-01
//     (verification host) has no pwsh.exe at all. The persistent
//     pwsh 7 session is therefore bypassed, exactly like the DSC
//     engine (RunPowerShell5WithInput precedent). The cost — a cold
//     powershell.exe plus module import per call — is accepted and
//     recorded in ADR-0015.
//   - Module check: a missing ActiveDirectory module fails with the
//     typed module_missing kind instead of an opaque command error.
//   - Second-hop credential: when a username is configured, the
//     password is streamed on stdin and read with
//     [Console]::In.ReadLine() into a PSCredential. The plaintext is
//     never interpolated into the script, the encoded command, an
//     error message or a log line.
//   - -Server pinning: every operation of one resource must hit the
//     same domain controller (replication-lag false drifts). The
//     configured server and credential are exposed to resource
//     scripts as the $__AdCommon splat hashtable; resource bodies
//     call cmdlets as `Get-ADUser @__AdCommon -Identity ...`.
//   - Lookups use -Identity or an escaped -LDAPFilter, never user
//     input interpolated into -Filter (ADR-0015). User-supplied
//     values reach scripts only through psQuote.
package winclient

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// Compile-time assertion: ActiveDirectoryClientImpl satisfies
// ActiveDirectoryClient.
var _ ActiveDirectoryClient = (*ActiveDirectoryClientImpl)(nil)

// ActiveDirectoryClientImpl is the PowerShell/SSH-backed
// ActiveDirectoryClient. It wraps the shared *Client and snapshots
// its ActiveDirectory configuration.
type ActiveDirectoryClientImpl struct {
	c   *Client
	cfg ActiveDirectoryConfig
}

// NewActiveDirectoryClient constructs an ActiveDirectoryClientImpl
// wrapping the given SSH Client.
func NewActiveDirectoryClient(c *Client) *ActiveDirectoryClientImpl {
	impl := &ActiveDirectoryClientImpl{c: c}
	if c != nil {
		impl.cfg = c.cfg.ActiveDirectory
	}
	return impl
}

// runActiveDirectoryPowerShell is the package-level hook for test
// substitution. Production runs go through the one-shot PS 5.1
// transport (see package comment).
var runActiveDirectoryPowerShell = func(ctx context.Context, c *Client, script, stdin string) (string, string, error) {
	return c.RunPowerShell5WithInput(ctx, script, stdin)
}

// adModuleMissingMarker is thrown by the prelude when the
// ActiveDirectory module is absent. Classify-ActiveDirectory maps
// its first row (this marker) to module_missing before any other
// pattern can claim the message.
const adModuleMissingMarker = "__AD_MODULE_MISSING__"

// psActiveDirectoryClassify is the shared string classifier for AD
// cmdlets, backed by Classify-ByPatterns (first match wins, so row
// order is load-bearing):
//
//   - module_missing first: the prelude's own marker must win over
//     any pattern the marker text could trip.
//   - authentication_failed before not_found: a rejected credential
//     can surface with "not found"-adjacent wording.
//   - server_unreachable before not_found: "domain controller not
//     found" / ERROR_NO_SUCH_DOMAIN (1355) describe an unreachable
//     DC, not a missing object.
//   - invalid_input last of the specific kinds: generic invalid /
//     cannot / parameter wording must not shadow the AD-specific
//     kinds above. The AD "acceptable range" rangeUpper rejection
//     ("A value for the attribute was not in the acceptable range
//     of values", F10) lives in this row for the same reason: it
//     is generic ADMS text and must not claim a message that an
//     earlier, more specific row already describes.
//   - Numeric Win32 codes are boundary-anchored (#630): `\b1326\b`
//     (mirroring domain_membership.go) matches only a standalone
//     1326 token — "Win32 error 1326", "error 1326" and "(1326)"
//     still match, but 1326 embedded in a longer digit string
//     (13260, 21326), an identity (CN=svc-13260) or a host name
//     (dc1326) must not shadow not_found / server_unreachable.
//     Likewise `error 1355\b` / `error 1753\b` require a trailing
//     boundary so 13550 / 17530 do not claim server_unreachable.
//     The 0x8007052e hex form is kept verbatim.
const psActiveDirectoryClassify = `function Classify-ActiveDirectory([string]$Msg) {
  return (Classify-ByPatterns $Msg @(
    @('__AD_MODULE_MISSING__', 'module_missing'),
    @('logon failure|bad password|invalid password|password.*(incorrect|invalid|expired)|credentials?.*(invalid|incorrect)|rejected the client credentials|account.*(disabled|locked)|\b1326\b|0x8007052e', 'authentication_failed'),
    @('server is not operational|not operational|unable to contact|RPC server is unavailable|no such host|network path was not found|domain controller.*not.*found|cannot find.*domain controller|server.*unreachable|name resolution|0x8007054b|error 1355\b|error 1753\b', 'server_unreachable'),
    @('already exists|already in use|duplicate', 'already_exists'),
    @('access is denied|access denied|not authorized|insufficient.*(permission|rights)|permission denied|Win32 error 5\b|error 5\b', 'permission_denied'),
    @('cannot find an object|does not exist|not found|unable to find|no such object|object.*not.*(found|exist)', 'not_found'),
    @('invalid|parameter.*(null|empty|cannot)|syntax|too long|acceptable range', 'invalid_input')
  ))
}
`

// buildActiveDirectoryHeader renders the shared AD prelude for cfg:
// envelope + classifier, the $__AdServer / $__AdCredential variables
// and the $__AdCommon splat hashtable every cmdlet call consumes.
// The server and username reach the script only through psQuote;
// the password is never rendered (it arrives on stdin).
func buildActiveDirectoryHeader(cfg ActiveDirectoryConfig) string {
	var b strings.Builder
	b.WriteString(psEnvelopePrelude)
	b.WriteString(psClassifyPrelude)
	b.WriteString(psActiveDirectoryClassify)

	serverLit := "$null"
	if cfg.Server != "" {
		serverLit = psQuote(cfg.Server)
	}
	fmt.Fprintf(&b, "$__AdServer = %s\n", serverLit)

	if cfg.Username != "" {
		// The password arrives as the first stdin line. It is
		// converted immediately and the plaintext variable removed;
		// it never appears in the script text.
		b.WriteString("$__adPlainPassword = [Console]::In.ReadLine()\n")
		b.WriteString("if ($null -eq $__adPlainPassword) { $__adPlainPassword = '' }\n")
		b.WriteString("$__adSecurePassword = ConvertTo-SecureString $__adPlainPassword -AsPlainText -Force\n")
		b.WriteString("Remove-Variable __adPlainPassword\n")
		fmt.Fprintf(&b, "$__AdCredential = New-Object System.Management.Automation.PSCredential(%s, $__adSecurePassword)\n", psQuote(cfg.Username))
	} else {
		b.WriteString("$__AdCredential = $null\n")
	}

	b.WriteString("$__AdCommon = @{}\n")
	b.WriteString("if ($__AdServer) { $__AdCommon['Server'] = $__AdServer }\n")
	b.WriteString("if ($__AdCredential) { $__AdCommon['Credential'] = $__AdCredential }\n")
	return b.String()
}

// buildActiveDirectoryScript assembles a complete AD script: the
// shared header, the module check + import, then the caller body
// inside a try/catch that classifies any failure through
// Classify-ActiveDirectory. Bodies emit their own envelope on
// success (Emit-OK) and must call cmdlets with @__AdCommon.
func buildActiveDirectoryScript(cfg ActiveDirectoryConfig, body string) string {
	var b strings.Builder
	b.WriteString(buildActiveDirectoryHeader(cfg))
	b.WriteString("try {\n")
	b.WriteString("if (-not (Get-Module -ListAvailable -Name 'ActiveDirectory')) { throw '" + adModuleMissingMarker + ": the ActiveDirectory PowerShell module (RSAT-AD-PowerShell) is not installed on this host; install RSAT-AD-PowerShell or target a domain controller' }\n")
	b.WriteString("Import-Module ActiveDirectory -ErrorAction Stop\n")
	b.WriteString(body)
	b.WriteString("\n} catch { Emit-Err (Classify-ActiveDirectory $_.Exception.Message) $_.Exception.Message @{} }\n")
	return b.String()
}

// psActiveDirectoryPingBody is the Ping probe body: Get-ADDomain
// under the common splat.
const psActiveDirectoryPingBody = `$_adDomain = Get-ADDomain @__AdCommon -ErrorAction Stop
Emit-OK ([ordered]@{
  domain_name        = [string]$_adDomain.Name
  dns_root           = [string]$_adDomain.DNSRoot
  distinguished_name = [string]$_adDomain.DistinguishedName
  netbios_name       = [string]$_adDomain.NetBIOSName
  forest             = [string]$_adDomain.Forest
  pdc_emulator       = [string]$_adDomain.PDCEmulator
})`

// activeDirectoryDomainPayload is the data shape emitted by the
// Ping probe body.
type activeDirectoryDomainPayload struct {
	DomainName        string `json:"domain_name"`
	DNSRoot           string `json:"dns_root"`
	DistinguishedName string `json:"distinguished_name"`
	NetBIOSName       string `json:"netbios_name"`
	Forest            string `json:"forest"`
	PDCEmulator       string `json:"pdc_emulator"`
}

// runActiveDirectoryEnvelope executes body under the shared AD
// prelude through runEnvelope and maps the result onto the typed
// ActiveDirectoryError. Transport/timeout failures stay unknown:
// an SSH failure says nothing about the domain controller.
func (a *ActiveDirectoryClientImpl) runActiveDirectoryEnvelope(ctx context.Context, op, body string) (*Envelope, *ActiveDirectoryError) {
	script := buildActiveDirectoryScript(a.cfg, body)
	stdin := ""
	if a.cfg.Username != "" {
		stdin = a.cfg.Password
	}
	baseContext := map[string]string{
		"host":      a.c.cfg.Host,
		"port":      fmt.Sprintf("%d", a.c.cfg.Port),
		"transport": "ssh",
	}
	if a.cfg.Server != "" {
		baseContext["ad_server"] = a.cfg.Server
	}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runActiveDirectoryPowerShell(ctx, a.c, full, stdin)
		},
		op, script, stdin, baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage != EnvelopeStageRemote {
		return resp, NewActiveDirectoryError(ActiveDirectoryErrorUnknown, eerr.Message, eerr.Cause, eerr.Context)
	}
	return resp, NewActiveDirectoryError(mapActiveDirectoryKind(eerr.RemoteKind), eerr.Message, nil, eerr.Context)
}

// mapActiveDirectoryKind translates a PS-side "kind" string to a
// typed ActiveDirectoryErrorKind. Unknown values fall through to
// ActiveDirectoryErrorUnknown.
func mapActiveDirectoryKind(k string) ActiveDirectoryErrorKind {
	switch k {
	case string(ActiveDirectoryErrorNotFound),
		string(ActiveDirectoryErrorAlreadyExists),
		string(ActiveDirectoryErrorPermission),
		string(ActiveDirectoryErrorServerUnreachable),
		string(ActiveDirectoryErrorAuthentication),
		string(ActiveDirectoryErrorInvalidInput),
		string(ActiveDirectoryErrorModuleMissing):
		return ActiveDirectoryErrorKind(k)
	default:
		return ActiveDirectoryErrorUnknown
	}
}

// Ping implements ActiveDirectoryClient.
func (a *ActiveDirectoryClientImpl) Ping(ctx context.Context) (*ActiveDirectoryDomainInfo, error) {
	resp, aerr := a.runActiveDirectoryEnvelope(ctx, "ping", psActiveDirectoryPingBody)
	if aerr != nil {
		return nil, aerr
	}
	var payload activeDirectoryDomainPayload
	if err := json.Unmarshal(resp.Data, &payload); err != nil {
		return nil, NewActiveDirectoryError(ActiveDirectoryErrorUnknown,
			fmt.Sprintf("decode Active Directory ping response: %v", err), err, nil)
	}
	return &ActiveDirectoryDomainInfo{
		DomainName:        payload.DomainName,
		DNSRoot:           payload.DNSRoot,
		DistinguishedName: payload.DistinguishedName,
		NetBIOSName:       payload.NetBIOSName,
		Forest:            payload.Forest,
		PDCEmulator:       payload.PDCEmulator,
	}, nil
}
