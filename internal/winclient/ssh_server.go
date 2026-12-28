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
//     The envelope carries detached_action=restart|stop|none and the Go
//     layer verifies the detached action actually landed (bounded,
//     ctx-aware poll in ssh_server_verify.go, F23a) before reporting
//     success — an OK envelope alone is never proof sshd returned.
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
	"sort"
	"strconv"
	"strings"
	"time"
)

// SSHServerClientImpl is the PowerShell/SSH-backed SSHServerClient.
type SSHServerClientImpl struct {
	c *Client

	// Post-detached-action verification seams (F23a; see
	// ssh_server_verify.go). Production defaults are set by
	// NewSSHServerClient; unit tests override them with tiny durations
	// and fake probes so no test sleeps real seconds. A zero duration
	// or nil func falls back to the production default at verify time,
	// so a directly-constructed impl (no New) still verifies with the
	// production bounds.
	verifyFuse         time.Duration
	verifyTimeout      time.Duration
	verifyStopTimeout  time.Duration
	verifyInterval     time.Duration
	verifyProbeTimeout time.Duration
	verifyReadTimeout  time.Duration
	verifyNow          func() time.Time
	verifySleep        func(ctx context.Context, d time.Duration) error
	verifyRead         func(ctx context.Context) (*SSHServerState, error)
	verifyBannerProbe  func(ctx context.Context, addr string, timeout time.Duration) (sshServerBannerProbeResult, error)
	verifyDrainIdle    func()
}

// NewSSHServerClient constructs an SSHServerClientImpl wrapping the given SSH Client.
func NewSSHServerClient(c *Client) *SSHServerClientImpl {
	return &SSHServerClientImpl{
		c:                  c,
		verifyFuse:         sshServerVerifyFuseDefault,
		verifyTimeout:      sshServerVerifyTimeoutDefault,
		verifyStopTimeout:  sshServerVerifyStopTimeoutDefault,
		verifyInterval:     sshServerVerifyIntervalDefault,
		verifyProbeTimeout: sshServerVerifyProbeTimeoutDefault,
		verifyReadTimeout:  sshServerVerifyReadTimeoutDefault,
	}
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

// sshServerSubsystemJSON mirrors one subsystem entry in the PS JSON
// payload.
type sshServerSubsystemJSON struct {
	Name    string `json:"name"`
	Command string `json:"command"`
}

// sshServerMatchBlockJSON mirrors one Match block in the PS JSON payload
// (manager view: match_blocks; datasource view: all_match_blocks).
type sshServerMatchBlockJSON struct {
	Criteria   string            `json:"criteria"`
	Directives map[string]string `json:"directives"`
}

// sshServerHostKeyJSON mirrors one discovered host key in the PS JSON
// payload.
type sshServerHostKeyJSON struct {
	Type        string `json:"type"`
	Bits        int64  `json:"bits"`
	Path        string `json:"path"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"public_key"`
}

// sshServerLegacyFirewallRuleRemovedJSON mirrors one removed-legacy-rule
// descriptor in the PS JSON payload (issue #654).
type sshServerLegacyFirewallRuleRemovedJSON struct {
	Name          string `json:"name"`
	Profile       string `json:"profile"`
	LocalAddress  string `json:"local_address"`
	RemoteAddress string `json:"remote_address"`
}

// sshServerData mirrors the JSON object returned by the read/apply/delete
// PowerShell scripts. The PS parse/render emits the full delivered #515
// fields plus the enhanced #520 fields (effective gap-4 directives,
// subsystems, managed/all Match blocks, host keys, paths); absent/null
// enhanced fields yield the documented effective defaults / empty
// collections so older payloads still parse.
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
	// DetachedAction is the explicit detached grandchild intent emitted
	// by the apply script (F23a): "restart", "stop" or "none". The
	// legacy Restarted bool is retained for payload compatibility and
	// used only as a fallback when DetachedAction is absent/unknown.
	DetachedAction string `json:"detached_action"`

	// Enhanced fields (issue #520 gaps 2-5). PS emits effective scalar
	// values always (sshd default when the directive is absent) and
	// token lists in file order (empty/absent when no directive line).
	KexAlgorithms         []string                  `json:"kex_algorithms"`
	Ciphers               []string                  `json:"ciphers"`
	MACs                  []string                  `json:"macs"`
	HostKeyAlgorithms     []string                  `json:"host_key_algorithms"`
	AuthenticationMethods []string                  `json:"authentication_methods"`
	ListenAddresses       []string                  `json:"listen_addresses"`
	AddressFamily         string                    `json:"address_family"`
	Protocol              string                    `json:"protocol"`
	LogLevel              string                    `json:"log_level"`
	SyslogFacility        string                    `json:"syslog_facility"`
	MaxAuthTries          int64                     `json:"max_auth_tries"`
	MaxSessions           int64                     `json:"max_sessions"`
	MaxStartups           string                    `json:"max_startups"`
	LoginGraceTime        int64                     `json:"login_grace_time"`
	ClientAliveInterval   int64                     `json:"client_alive_interval"`
	ClientAliveCountMax   int64                     `json:"client_alive_count_max"`
	Subsystems            []sshServerSubsystemJSON  `json:"subsystems"`
	ExtraConfigLines      []string                  `json:"extra_config_lines"`
	MatchBlocks           []sshServerMatchBlockJSON `json:"match_blocks"`
	AllMatchBlocks        []sshServerMatchBlockJSON `json:"all_match_blocks"`
	GlobalDirectives      map[string]string         `json:"global_directives"`
	EffectiveConfig       string                    `json:"effective_config"`
	HostKeys              []sshServerHostKeyJSON    `json:"host_keys"`
	HostPublicKeys        []string                  `json:"host_public_keys"`
	HostKeyPaths          []string                  `json:"host_key_paths"`
	AuthorizedKeysPaths   map[string]string         `json:"authorized_keys_paths"`

	// LegacyFirewallRemoved carries the issue-#654 migration descriptors
	// (apply/delete envelopes only; absent on Read).
	LegacyFirewallRemoved []sshServerLegacyFirewallRuleRemovedJSON `json:"legacy_firewall_removed"`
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

// Canonical_hash_v2 separators (issue #520): field separator \x1f,
// list-element separator \x1e, key/value separator \x1d. User values are
// validated printable-ASCII without control characters, so they can
// never contain these bytes.
const (
	sshServerCanonFieldSep = "\x1f"
	sshServerCanonListSep  = "\x1e"
	sshServerCanonKV       = "\x1d"
	sshServerCanonAbsent   = "<absent>"
)

// sshServerCanonicalV2 builds the canonical_hash_v2 string: effective
// legacy-five and scalar gap-4 values always present, list fields
// carrying "<absent>" when no directive line is present, HostKey paths
// in rendered order, subsystems/extra lines/managed Match blocks in
// target order. The PowerShell Get-CanonicalHash builds the identical
// string for restart gating; keep the two formats byte-identical.
func sshServerCanonicalV2(st *SSHServerState, hostKeyPaths []string) string {
	csvAbsent := func(list []string) string {
		if len(list) == 0 {
			return sshServerCanonAbsent
		}
		return strings.Join(list, ",")
	}
	joinAbsent := func(list []string, sep string) string {
		if len(list) == 0 {
			return sshServerCanonAbsent
		}
		return strings.Join(list, sep)
	}
	subParts := make([]string, 0, len(st.Subsystems))
	for _, s := range st.Subsystems {
		subParts = append(subParts, s.Name+sshServerCanonKV+s.Command)
	}
	blockParts := make([]string, 0, len(st.MatchBlocks))
	for _, b := range st.MatchBlocks {
		keys := make([]string, 0, len(b.Directives))
		for k := range b.Directives {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		pairs := make([]string, 0, len(keys))
		for _, k := range keys {
			pairs = append(pairs, k+"="+b.Directives[k])
		}
		blockParts = append(blockParts, b.Criteria+sshServerCanonKV+strings.Join(pairs, sshServerCanonListSep))
	}
	fields := []string{
		"Port=" + strconv.FormatInt(st.Port, 10),
		"PasswordAuthentication=" + sshServerYesNo(st.PasswordAuthentication),
		"PubkeyAuthentication=" + sshServerYesNo(st.PubkeyAuthentication),
		"PermitEmptyPasswords=" + sshServerYesNo(st.PermitEmptyPasswords),
		"StrictModes=" + sshServerYesNo(st.StrictModes),
		"ListenAddress=" + csvAbsent(st.ListenAddresses),
		"AddressFamily=" + sshServerStringOrDefault(st.AddressFamily, SSHServerDefaultAddressFamily),
		"Protocol=" + sshServerStringOrDefault(st.Protocol, SSHServerDefaultProtocol),
		"KexAlgorithms=" + csvAbsent(st.KexAlgorithms),
		"Ciphers=" + csvAbsent(st.Ciphers),
		"MACs=" + csvAbsent(st.MACs),
		"HostKeyAlgorithms=" + csvAbsent(st.HostKeyAlgorithms),
		"HostKey=" + csvAbsent(hostKeyPaths),
		"AuthenticationMethods=" + joinAbsent(st.AuthenticationMethods, " "),
		"LogLevel=" + sshServerStringOrDefault(st.LogLevel, SSHServerDefaultLogLevel),
		"SyslogFacility=" + sshServerStringOrDefault(st.SyslogFacility, SSHServerDefaultSyslogFacility),
		"MaxAuthTries=" + strconv.FormatInt(st.MaxAuthTries, 10),
		"MaxSessions=" + strconv.FormatInt(st.MaxSessions, 10),
		"MaxStartups=" + sshServerStringOrDefault(st.MaxStartups, SSHServerDefaultMaxStartups),
		"LoginGraceTime=" + strconv.FormatInt(st.LoginGraceTime, 10),
		"ClientAliveInterval=" + strconv.FormatInt(st.ClientAliveInterval, 10),
		"ClientAliveCountMax=" + strconv.FormatInt(st.ClientAliveCountMax, 10),
		"Subsystem=" + joinAbsent(subParts, sshServerCanonListSep),
		"ExtraConfigLines=" + joinAbsent(st.ExtraConfigLines, sshServerCanonListSep),
		"ManagedMatchBlocks=" + joinAbsent(blockParts, sshServerCanonListSep),
	}
	return strings.Join(fields, sshServerCanonFieldSep)
}

// sshServerStateConfigHash returns the hex SHA256 of the canonical_hash_v2
// string for an observed state plus its rendered HostKey paths.
func sshServerStateConfigHash(st *SSHServerState, hostKeyPaths []string) string {
	sum := sha256.Sum256([]byte(sshServerCanonicalV2(st, hostKeyPaths)))
	return hex.EncodeToString(sum[:])
}

// sshServerCanonical builds the v2 canonical string for a legacy-only
// effective state (gap-4 scalars at sshd defaults, lists absent). Kept
// for the delivered test surface; production hashing goes through
// sshServerStateConfigHash.
func sshServerCanonical(port int64, pw, pub, permit, strict bool) string {
	st := &SSHServerState{
		Port:                   port,
		PasswordAuthentication: pw,
		PubkeyAuthentication:   pub,
		PermitEmptyPasswords:   permit,
		StrictModes:            strict,
		AddressFamily:          SSHServerDefaultAddressFamily,
		Protocol:               SSHServerDefaultProtocol,
		LogLevel:               SSHServerDefaultLogLevel,
		SyslogFacility:         SSHServerDefaultSyslogFacility,
		MaxAuthTries:           SSHServerDefaultMaxAuthTries,
		MaxSessions:            SSHServerDefaultMaxSessions,
		MaxStartups:            SSHServerDefaultMaxStartups,
		LoginGraceTime:         SSHServerDefaultLoginGraceTime,
		ClientAliveInterval:    SSHServerDefaultClientAliveInterval,
		ClientAliveCountMax:    SSHServerDefaultClientAliveCountMax,
	}
	return sshServerCanonicalV2(st, nil)
}

// sshServerConfigHash returns the hex SHA256 of the canonical v2 string
// for a legacy-only effective state (see sshServerCanonical).
func sshServerConfigHash(port int64, pw, pub, permit, strict bool) string {
	sum := sha256.Sum256([]byte(sshServerCanonical(port, pw, pub, permit, strict)))
	return hex.EncodeToString(sum[:])
}

// stateFromData converts parsed script output into an SSHServerState,
// recomputing ConfigHash in Go so it is stable across calls.
//
// Enhanced fields: string scalars default-fill from the sshd built-in
// when the PS payload omits them (empty string). Int scalars pass
// through as emitted (Phase 3 PS always emits effective values; 0 is a
// legitimate effective value for several of them, e.g.
// ClientAliveInterval and an explicit LoginGraceTime of 0, so Go must
// not invent defaults on 0). Lists/maps normalize nil -> empty so the
// provider projection sees a stable "absent" shape and applies its
// null-vs-[] hint rules on top.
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
	st.KexAlgorithms = sshServerStringListOrEmpty(d.KexAlgorithms)
	st.Ciphers = sshServerStringListOrEmpty(d.Ciphers)
	st.MACs = sshServerStringListOrEmpty(d.MACs)
	st.HostKeyAlgorithms = sshServerStringListOrEmpty(d.HostKeyAlgorithms)
	st.AuthenticationMethods = sshServerStringListOrEmpty(d.AuthenticationMethods)
	st.ListenAddresses = sshServerStringListOrEmpty(d.ListenAddresses)
	st.AddressFamily = sshServerStringOrDefault(d.AddressFamily, SSHServerDefaultAddressFamily)
	st.Protocol = sshServerStringOrDefault(d.Protocol, SSHServerDefaultProtocol)
	st.LogLevel = sshServerStringOrDefault(d.LogLevel, SSHServerDefaultLogLevel)
	st.SyslogFacility = sshServerStringOrDefault(d.SyslogFacility, SSHServerDefaultSyslogFacility)
	st.MaxAuthTries = d.MaxAuthTries
	st.MaxSessions = d.MaxSessions
	st.MaxStartups = sshServerStringOrDefault(d.MaxStartups, SSHServerDefaultMaxStartups)
	st.LoginGraceTime = d.LoginGraceTime
	st.ClientAliveInterval = d.ClientAliveInterval
	st.ClientAliveCountMax = d.ClientAliveCountMax
	for _, s := range d.Subsystems {
		st.Subsystems = append(st.Subsystems, SSHServerSubsystem(s))
	}
	if st.Subsystems == nil {
		st.Subsystems = []SSHServerSubsystem{}
	}
	st.ExtraConfigLines = sshServerStringListOrEmpty(d.ExtraConfigLines)
	st.MatchBlocks = sshServerMatchBlocksFromJSON(d.MatchBlocks)
	st.AllMatchBlocks = sshServerMatchBlocksFromJSON(d.AllMatchBlocks)
	if d.GlobalDirectives == nil {
		st.GlobalDirectives = map[string]string{}
	} else {
		st.GlobalDirectives = d.GlobalDirectives
	}
	st.EffectiveConfig = d.EffectiveConfig
	for _, k := range d.HostKeys {
		st.HostKeys = append(st.HostKeys, SSHServerHostKey(k))
	}
	if st.HostKeys == nil {
		st.HostKeys = []SSHServerHostKey{}
	}
	st.HostPublicKeys = sshServerStringListOrEmpty(d.HostPublicKeys)
	if d.AuthorizedKeysPaths == nil {
		st.AuthorizedKeysPaths = map[string]string{}
	} else {
		st.AuthorizedKeysPaths = d.AuthorizedKeysPaths
	}
	// HostKeyPaths is the rendered HostKey directive list exactly as
	// emitted (payload-absent and payload-empty both normalize to a
	// non-nil empty list); discovered default key files are never
	// folded in, so the Go hash matches the PowerShell twin, which
	// emits "<absent>" when no HostKey line is present.
	st.HostKeyPaths = sshServerStringListOrEmpty(d.HostKeyPaths)
	st.LegacyFirewallRemoved = sshServerLegacyRemovedFromJSON(d.LegacyFirewallRemoved)
	st.ConfigHash = sshServerStateConfigHash(st, st.HostKeyPaths)
	return st
}

// sshServerLegacyRemovedFromJSON converts PS migration descriptors to
// the exported shape, normalizing nil (Read payloads, no sweep) to a
// non-nil empty list like every other observed list.
func sshServerLegacyRemovedFromJSON(in []sshServerLegacyFirewallRuleRemovedJSON) []SSHServerLegacyFirewallRuleRemoved {
	out := make([]SSHServerLegacyFirewallRuleRemoved, 0, len(in))
	for _, r := range in {
		out = append(out, SSHServerLegacyFirewallRuleRemoved(r))
	}
	return out
}

// sshServerStringListOrEmpty normalizes a nil list to a non-nil empty
// slice (the observed-absent shape; providers apply hint rules above it).
func sshServerStringListOrEmpty(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

// sshServerStringOrDefault returns def when v is empty (directive absent
// in the PS payload), else v.
func sshServerStringOrDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// sshServerMatchBlocksFromJSON converts PS Match-block entries, ensuring
// each directives map is non-nil.
func sshServerMatchBlocksFromJSON(in []sshServerMatchBlockJSON) []SSHServerMatchBlock {
	out := []SSHServerMatchBlock{}
	for _, b := range in {
		dir := b.Directives
		if dir == nil {
			dir = map[string]string{}
		}
		out = append(out, SSHServerMatchBlock{Criteria: b.Criteria, Directives: dir})
	}
	return out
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
	if err := validateSSHServerEnhancedInput(input); err != nil {
		return err
	}
	return nil
}

// Enhanced-spec pre-flight patterns (issue #520). sshd -t remains the
// final arbiter for values; these reject shapes that can never validate
// or that would corrupt the marker/parse invariants, before any remote
// call.
var (
	sshServerAlgoTokenRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._\-+@]*$`)
	sshServerAuthMethodRe      = regexp.MustCompile(`^[a-z][a-z0-9\-]*(,[a-z][a-z0-9\-]*)*$`)
	sshServerListenTokenRe     = regexp.MustCompile(`^\[?[A-Za-z0-9.:_\-]+\]?(:[0-9]+)?$`)
	sshServerMaxStartupsRe     = regexp.MustCompile(`^[0-9]+(:[0-9]+(:[0-9]+)?)?$`)
	sshServerSubsystemNameRe   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
	sshServerHostKeyPathRe     = regexp.MustCompile(`^[A-Za-z]:\\[^\s*?"<>|]+[^\\\s*?"<>|]$`)
	sshServerExtraMatchLineRe  = regexp.MustCompile(`(?i)^\s*Match\b`)
	sshServerExtraMarkerLineRe = regexp.MustCompile(`(?i)^\s*#\s+(BEGIN|END)\s+terraform\s+windows_ssh_server\b`)
)

// sshServerHostKeyTypeAlgorithms maps a declared host-key type to the
// HostKeyAlgorithms tokens that satisfy it (cross-check table).
var sshServerHostKeyTypeAlgorithms = map[string][]string{
	SSHServerHostKeyTypeRSA:     {"ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"},
	SSHServerHostKeyTypeECDSA:   {"ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"},
	SSHServerHostKeyTypeED25519: {"ssh-ed25519"},
}

// sshServerInvalidConfig builds an invalid_config SSHServerError.
func sshServerInvalidConfig(format string, args ...any) error {
	return NewSSHServerError(SSHServerErrorInvalidConfig, fmt.Sprintf(format, args...), nil, nil)
}

// sshServerPrintableLine reports whether s is a single printable-ASCII
// line (0x20-0x7e, tab when allowTab). CR/LF fail.
func sshServerPrintableLine(s string, allowTab bool) bool {
	for _, r := range s {
		if r == '\t' && allowTab {
			continue
		}
		if r < 0x20 || r > 0x7e {
			return false
		}
	}
	return true
}

// validateSSHServerEnhancedInput applies the issue-#520 pre-flight rules
// for the gap-2/3/4 input surface. Nil slices/pointers (untouched) skip
// validation; authoritative values must be well-formed.
func validateSSHServerEnhancedInput(input SSHServerInput) error {
	// Scalar enums.
	if input.AddressFamily != nil {
		switch *input.AddressFamily {
		case SSHServerAddressFamilyAny, SSHServerAddressFamilyInet, SSHServerAddressFamilyInet6:
		default:
			return sshServerInvalidConfig("address_family must be any, inet or inet6, got %q", *input.AddressFamily)
		}
	}
	if input.Protocol != nil && *input.Protocol != SSHServerProtocol2 {
		return sshServerInvalidConfig("protocol must be \"2\" (the only Win32-OpenSSH protocol), got %q", *input.Protocol)
	}
	if input.LogLevel != nil {
		switch *input.LogLevel {
		case SSHServerLogLevelQuiet, SSHServerLogLevelFatal, SSHServerLogLevelError,
			SSHServerLogLevelInfo, SSHServerLogLevelVerbose, SSHServerLogLevelDebug,
			SSHServerLogLevelDebug1, SSHServerLogLevelDebug2, SSHServerLogLevelDebug3:
		default:
			return sshServerInvalidConfig("log_level must be one of QUIET|FATAL|ERROR|INFO|VERBOSE|DEBUG|DEBUG1|DEBUG2|DEBUG3, got %q", *input.LogLevel)
		}
	}
	if input.SyslogFacility != nil {
		switch *input.SyslogFacility {
		case SSHServerSyslogFacilityAuth, SSHServerSyslogFacilityDaemon, SSHServerSyslogFacilityUser,
			SSHServerSyslogFacilityLocal0, SSHServerSyslogFacilityLocal1, SSHServerSyslogFacilityLocal2,
			SSHServerSyslogFacilityLocal3, SSHServerSyslogFacilityLocal4, SSHServerSyslogFacilityLocal5,
			SSHServerSyslogFacilityLocal6, SSHServerSyslogFacilityLocal7:
		default:
			return sshServerInvalidConfig("syslog_facility must be one of AUTH|DAEMON|USER|LOCAL0|LOCAL1|LOCAL2|LOCAL3|LOCAL4|LOCAL5|LOCAL6|LOCAL7, got %q", *input.SyslogFacility)
		}
	}
	// Scalar ranges.
	if input.MaxAuthTries != nil && (*input.MaxAuthTries < 1 || *input.MaxAuthTries > 1000) {
		return sshServerInvalidConfig("max_auth_tries must be between 1 and 1000, got %d", *input.MaxAuthTries)
	}
	if input.MaxSessions != nil && (*input.MaxSessions < 1 || *input.MaxSessions > 1000) {
		return sshServerInvalidConfig("max_sessions must be between 1 and 1000, got %d", *input.MaxSessions)
	}
	if input.MaxStartups != nil && !sshServerMaxStartupsRe.MatchString(*input.MaxStartups) {
		return sshServerInvalidConfig("max_startups must match \"<start>:<rate>:<full>\" or a single number, got %q", *input.MaxStartups)
	}
	if input.LoginGraceTime != nil && (*input.LoginGraceTime < 0 || *input.LoginGraceTime > 86400) {
		return sshServerInvalidConfig("login_grace_time must be between 0 and 86400, got %d", *input.LoginGraceTime)
	}
	if input.ClientAliveInterval != nil && (*input.ClientAliveInterval < 0 || *input.ClientAliveInterval > 86400) {
		return sshServerInvalidConfig("client_alive_interval must be between 0 and 86400, got %d", *input.ClientAliveInterval)
	}
	if input.ClientAliveCountMax != nil && (*input.ClientAliveCountMax < 0 || *input.ClientAliveCountMax > 1000) {
		return sshServerInvalidConfig("client_alive_count_max must be between 0 and 1000, got %d", *input.ClientAliveCountMax)
	}
	// Algorithm token lists.
	for _, tc := range []struct {
		name string
		list []string
	}{
		{"kex_algorithms", input.KexAlgorithms},
		{"ciphers", input.Ciphers},
		{"macs", input.MACs},
		{"host_key_algorithms", input.HostKeyAlgorithms},
	} {
		if err := validateSSHServerTokenList(tc.name, tc.list, sshServerAlgoTokenRe, true); err != nil {
			return err
		}
	}
	if err := validateSSHServerTokenList("authentication_methods", input.AuthenticationMethods, sshServerAuthMethodRe, false); err != nil {
		return err
	}
	if err := validateSSHServerTokenList("listen_addresses", input.ListenAddresses, sshServerListenTokenRe, false); err != nil {
		return err
	}
	// Subsystems.
	if input.Subsystems != nil {
		seen := map[string]bool{}
		for i, s := range input.Subsystems {
			if !sshServerSubsystemNameRe.MatchString(s.Name) {
				return sshServerInvalidConfig("subsystems[%d].name %q is invalid (must match ^[A-Za-z0-9_][A-Za-z0-9_.-]*$)", i, s.Name)
			}
			if seen[s.Name] {
				return sshServerInvalidConfig("subsystems contains duplicate name %q", s.Name)
			}
			seen[s.Name] = true
			if strings.TrimSpace(s.Command) == "" || !sshServerPrintableLine(s.Command, true) {
				return sshServerInvalidConfig("subsystems[%d].command must be a non-empty printable-ASCII single line", i)
			}
			if s.Command != strings.TrimSpace(s.Command) {
				return sshServerInvalidConfig("subsystems[%d].command must not have leading or trailing whitespace (the rendered line is trimmed on read-back)", i)
			}
		}
	}
	// Extra config lines.
	if input.ExtraConfigLines != nil {
		managed := sshServerManagedKeywordSet()
		for i, ln := range input.ExtraConfigLines {
			if strings.TrimSpace(ln) == "" {
				return sshServerInvalidConfig("extra_config_lines[%d] must not be blank", i)
			}
			if strings.ContainsAny(ln, "\r\n") || !sshServerPrintableLine(ln, true) {
				return sshServerInvalidConfig("extra_config_lines[%d] must be a single printable-ASCII line", i)
			}
			if sshServerExtraMatchLineRe.MatchString(ln) {
				return sshServerInvalidConfig("extra_config_lines[%d] must not be a Match line %q (use match_blocks)", i, ln)
			}
			if sshServerExtraMarkerLineRe.MatchString(ln) {
				return sshServerInvalidConfig("extra_config_lines[%d] must not be marker-shaped %q", i, ln)
			}
			if kw := sshServerLineKeyword(ln); kw != "" && managed[kw] {
				return sshServerInvalidConfig("extra_config_lines[%d] starts with managed keyword %q (use the typed attribute instead)", i, ln)
			}
		}
	}
	// Match blocks.
	if input.MatchBlocks != nil {
		seen := map[string]bool{}
		for i, b := range input.MatchBlocks {
			if strings.TrimSpace(b.Criteria) == "" || strings.ContainsAny(b.Criteria, "\r\n") || !sshServerPrintableLine(b.Criteria, true) {
				return sshServerInvalidConfig("match_blocks[%d].criteria must be a non-blank printable-ASCII single line", i)
			}
			if b.Criteria != strings.TrimSpace(b.Criteria) {
				return sshServerInvalidConfig("match_blocks[%d].criteria must not have leading or trailing whitespace (the rendered Match line is trimmed on read-back)", i)
			}
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(b.Criteria)), "match") {
				fields := strings.Fields(b.Criteria)
				if len(fields) > 0 && strings.EqualFold(fields[0], "Match") {
					return sshServerInvalidConfig("match_blocks[%d].criteria must not start with \"Match\" (the provider renders the keyword)", i)
				}
			}
			norm := strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(b.Criteria))), " ")
			if seen[norm] {
				return sshServerInvalidConfig("match_blocks contains duplicate criteria %q (normalized)", b.Criteria)
			}
			seen[norm] = true
			if len(b.Directives) == 0 {
				return sshServerInvalidConfig("match_blocks[%d].directives must be non-empty (a Match block that sets nothing is invalid)", i)
			}
			for k, v := range b.Directives {
				if _, ok := SSHServerMatchDirectiveNames[k]; !ok {
					return sshServerInvalidConfig("match_blocks[%d].directives key %q is not an allowed Match directive (see match_directive_names allowlist)", i, k)
				}
				if strings.TrimSpace(v) == "" || strings.ContainsAny(v, "\r\n") || !sshServerPrintableLine(v, true) {
					return sshServerInvalidConfig("match_blocks[%d].directives[%q] must be a non-empty printable-ASCII single line", i, k)
				}
				if v != strings.TrimSpace(v) {
					return sshServerInvalidConfig("match_blocks[%d].directives[%q] must not have leading or trailing whitespace (the rendered directive value is trimmed on read-back)", i, k)
				}
			}
		}
	}
	// Host keys.
	if input.HostKeys != nil {
		if err := validateSSHServerHostKeys(input); err != nil {
			return err
		}
	}
	// Rotation token (provider-side; carried for validation/logging).
	if t := input.HostKeyRegenerateOnChange; t != "" {
		if len(t) > 128 {
			return sshServerInvalidConfig("host_key_regenerate_on_change must be at most 128 characters, got %d", len(t))
		}
		if !sshServerPrintableLine(t, false) {
			return sshServerInvalidConfig("host_key_regenerate_on_change must be printable ASCII without control characters")
		}
	}
	return nil
}

// validateSSHServerTokenList checks each element against re and rejects
// duplicates (case-insensitively when ciDupes is true). Nil and empty
// lists pass (untouched / strip semantics decided by the caller).
func validateSSHServerTokenList(name string, list []string, re *regexp.Regexp, ciDupes bool) error {
	if list == nil {
		return nil
	}
	seen := map[string]bool{}
	for _, tok := range list {
		if len(tok) > 64 {
			return sshServerInvalidConfig("%s element %q exceeds 64 characters", name, tok)
		}
		if !re.MatchString(tok) {
			return sshServerInvalidConfig("%s element %q is invalid", name, tok)
		}
		key := tok
		if ciDupes {
			key = strings.ToLower(tok)
		}
		if seen[key] {
			return sshServerInvalidConfig("%s contains duplicate element %q", name, tok)
		}
		seen[key] = true
	}
	return nil
}

// sshServerManagedKeywordSet returns the lowercase managed sshd keywords
// (values of SSHServerManagedGlobalDirectives).
func sshServerManagedKeywordSet() map[string]bool {
	set := make(map[string]bool, len(SSHServerManagedGlobalDirectives))
	for _, kw := range SSHServerManagedGlobalDirectives {
		set[strings.ToLower(kw)] = true
	}
	return set
}

// sshServerLineKeyword extracts the leading directive keyword (lowercase)
// from a config line, stopping at whitespace or '='. Returns "" for
// blank/comment lines.
func sshServerLineKeyword(ln string) string {
	t := strings.TrimSpace(ln)
	if t == "" || strings.HasPrefix(t, "#") {
		return ""
	}
	end := len(t)
	for i, r := range t {
		if r == ' ' || r == '\t' || r == '=' {
			end = i
			break
		}
	}
	return strings.ToLower(t[:end])
}

// sshServerDefaultHostKeyPath is the provider-default private-key
// path for a declared type with no explicit path (the standard
// %ProgramData%\ssh location the apply script resolves against its
// actual SSH directory; the script re-checks resolved duplicates
// against the real directory before ensuring any key).
func sshServerDefaultHostKeyPath(typ string) string {
	return `C:\ProgramData\ssh\ssh_host_` + typ + `_key`
}

// validateSSHServerHostKeys applies the host-key pre-flight rules:
// type enum, duplicate type/path (including an explicit path that
// collides with another entry's implicit default path), bits matrix
// (ed25519 must be unset), absolute-path shape, plus the
// HostKeyAlgorithms cross-check.
func validateSSHServerHostKeys(input SSHServerInput) error {
	seenTypes := map[string]bool{}
	// resolvedPathKey (lowercase) -> index of the entry that resolved
	// to it, plus whether that entry used the implicit default path.
	type resolvedSeen struct {
		index    int
		implicit bool
	}
	seenResolved := map[string]resolvedSeen{}
	for i, k := range input.HostKeys {
		switch k.Type {
		case SSHServerHostKeyTypeRSA, SSHServerHostKeyTypeECDSA, SSHServerHostKeyTypeED25519:
		default:
			return sshServerInvalidConfig("host_keys[%d].type must be rsa, ecdsa or ed25519, got %q", i, k.Type)
		}
		if seenTypes[k.Type] {
			return sshServerInvalidConfig("host_keys contains duplicate type %q", k.Type)
		}
		seenTypes[k.Type] = true
		if k.Bits != nil {
			switch k.Type {
			case SSHServerHostKeyTypeED25519:
				return sshServerInvalidConfig("host_keys[%d].bits must be unset for ed25519 (key size is fixed)", i)
			case SSHServerHostKeyTypeRSA:
				if *k.Bits < 2048 || *k.Bits > 16384 {
					return sshServerInvalidConfig("host_keys[%d].bits for rsa must be between 2048 and 16384, got %d", i, *k.Bits)
				}
			case SSHServerHostKeyTypeECDSA:
				switch *k.Bits {
				case 256, 384, 521:
				default:
					return sshServerInvalidConfig("host_keys[%d].bits for ecdsa must be 256, 384 or 521, got %d", i, *k.Bits)
				}
			}
		}
		if k.Path != "" {
			if !sshServerHostKeyPathRe.MatchString(k.Path) {
				return sshServerInvalidConfig("host_keys[%d].path %q must be an absolute Windows path (e.g. C:\\ProgramData\\ssh\\ssh_host_rsa_key)", i, k.Path)
			}
			if strings.HasSuffix(strings.ToLower(k.Path), ".pub") {
				return sshServerInvalidConfig("host_keys[%d].path %q must be the private-key path (must not end in .pub)", i, k.Path)
			}
			for _, seg := range strings.Split(k.Path, `\`) {
				if seg == ".." {
					return sshServerInvalidConfig("host_keys[%d].path %q must not contain a \"..\" segment", i, k.Path)
				}
			}
		}
		// Duplicate resolved paths (case-insensitive): an empty path
		// resolves to the type's default ssh_host_<type>_key file, so
		// an explicit path equal to another entry's implicit default
		// (or to any other entry's resolved path) would ensure two
		// declared keys at one file — the perpetual type-flip/churn
		// the pre-flight must reject before any ensure/rotation.
		resolvedPath := k.Path
		implicit := resolvedPath == ""
		if implicit {
			resolvedPath = sshServerDefaultHostKeyPath(k.Type)
		}
		resolvedKey := strings.ToLower(resolvedPath)
		if prev, dup := seenResolved[resolvedKey]; dup {
			if !implicit && !prev.implicit {
				return sshServerInvalidConfig("host_keys contains duplicate path %q", resolvedPath)
			}
			return sshServerInvalidConfig("host_keys contains duplicate resolved path %q (host_keys[%d] resolves to the same file as host_keys[%d])", resolvedPath, i, prev.index)
		}
		seenResolved[resolvedKey] = resolvedSeen{index: i, implicit: implicit}
	}
	// host_key_algorithms x host_keys cross-check.
	if len(input.HostKeyAlgorithms) > 0 && len(input.HostKeys) > 0 {
		offered := map[string]bool{}
		for _, a := range input.HostKeyAlgorithms {
			offered[strings.ToLower(a)] = true
		}
		for _, k := range input.HostKeys {
			ok := false
			for _, want := range sshServerHostKeyTypeAlgorithms[k.Type] {
				if offered[want] {
					ok = true
					break
				}
			}
			if !ok {
				return sshServerInvalidConfig("host_key_algorithms does not include any algorithm for declared host key type %q (required: %s)", k.Type, strings.Join(sshServerHostKeyTypeAlgorithms[k.Type], ", "))
			}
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

// Firewall rule identity for windows_ssh_server (#558). The managed rule is
// addressed exclusively by its deterministic unique Name
// (sshServerFirewallRuleName); the human-readable DisplayName is kept for
// continuity with rules created before #558. Legacy rules carry only the
// shared DisplayName plus a host-generated GUID Name and are migrated away
// (see Get-FwLegacyManagedRules in psSSHServerRemainder). The PS-quoted
// forms are the single source interpolated into the Read/Apply/Delete
// script consts; both plain values contain no single quote, so the quoted
// form is a plain single-quoted literal.
const (
	sshServerFirewallDisplayName   = "Terraform windows_ssh_server sshd"
	sshServerFirewallRuleName      = "Terraform.windows_ssh_server.sshd"
	sshServerFirewallDisplayNamePS = "'" + sshServerFirewallDisplayName + "'"
	sshServerFirewallRuleNamePS    = "'" + sshServerFirewallRuleName + "'"
)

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
    @('Bad configuration|Invalid configuration|Directive.*bad|Missing privilege|sshd -t.*timed out|sshd -t|validation timed out|validation failed|port.*between|startup.*Automatic|state.*running', 'invalid_config')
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

function Invoke-SshdValidate([string]$Exe, [string]$Arguments, [string]$Label, [int]$TimeoutSeconds = 30) {
  # Bounded sshd -t validation (F36): a hostile candidate can make
  # sshd.exe block forever at ~0 CPU inside this persistent session,
  # and a bare native invocation has no kill path — Go-side ctx
  # expiry only drops the SSH session and orphans the remote pwsh +
  # sshd children. Run the validation as a child process with a hard
  # wait bound (Process.WaitForExit with a timeout, which works in
  # both Windows PowerShell 5.1 and PowerShell 7; Start-Process
  # -Timeout is 7-only). On expiry kill the process tree (taskkill
  # /T /F first, then Process.Kill) and throw naming the timeout, so
  # the caller catch removes the temp candidate and the outer
  # classifier surfaces invalid_config ('sshd -t' pattern row). The
  # bound is a parameter (default 30) so script-pin tests can assert
  # it without sleeping. Stdout/stderr are drained asynchronously
  # and discarded, matching the former Out-Null behavior without
  # risking a pipe-fill deadlock. Returns the validation exit code.
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = $Exe
  $psi.Arguments = $Arguments
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $proc = New-Object System.Diagnostics.Process
  $proc.StartInfo = $psi
  $null = $proc.Start()
  $outTask = $proc.StandardOutput.ReadToEndAsync()
  $errTask = $proc.StandardError.ReadToEndAsync()
  $exited = $proc.WaitForExit($TimeoutSeconds * 1000)
  if (-not $exited) {
    $pidValue = $proc.Id
    try { & taskkill.exe /PID $pidValue /T /F 2>&1 | Out-Null } catch {}
    try { if (-not $proc.HasExited) { $proc.Kill() } } catch {}
    try { $null = $proc.WaitForExit(5000) } catch {}
    try { $proc.Dispose() } catch {}
    throw ('sshd -t validation timed out after ' + $TimeoutSeconds + ' seconds (' + $Label + '); validation process killed.')
  }
  $code = $proc.ExitCode
  try { $null = $outTask.Result; $null = $errTask.Result } catch {}
  try { $proc.Dispose() } catch {}
  return $code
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

function Split-ConfigLine([string]$Line) {
  # Parses one config line into Keyword/Lower/Value, tolerating both the
  # space separator and the key=value separator. Returns $null for blank
  # and comment lines.
  if ($null -eq $Line) { return $null }
  $t = $Line.Trim()
  if ($t -eq '' -or $t.StartsWith('#')) { return $null }
  if ($t -match '^([A-Za-z][A-Za-z0-9]*)\s*(?:=\s*|\s+)(.*)$') {
    $kw = $Matches[1]
    $val = $Matches[2]
    return @{ Keyword = $kw; Lower = $kw.ToLower(); Value = $val.Trim() }
  }
  return $null
}

function Get-MatchDirectiveMaps {
  # snake_case terraform key <-> canonical sshd keyword for the
  # match_blocks allowlist (mirrors SSHServerMatchDirectiveNames).
  $p2s = @{
    'passwordauthentication' = 'password_authentication'
    'pubkeyauthentication' = 'pubkey_authentication'
    'permitemptypasswords' = 'permit_empty_passwords'
    'kbdinteractiveauthentication' = 'kbd_interactive_authentication'
    'hostbasedauthentication' = 'hostbased_authentication'
    'gssapiauthentication' = 'gssapi_authentication'
    'ignorerhosts' = 'ignore_rhosts'
    'authenticationmethods' = 'authentication_methods'
    'authorizedkeysfile' = 'authorized_keys_file'
    'authorizedprincipalsfile' = 'authorized_principals_file'
    'banner' = 'banner'
    'chrootdirectory' = 'chroot_directory'
    'forcecommand' = 'force_command'
    'gatewayports' = 'gateway_ports'
    'loglevel' = 'log_level'
    'maxauthtries' = 'max_auth_tries'
    'maxsessions' = 'max_sessions'
    'permitrootlogin' = 'permit_root_login'
    'permittunnel' = 'permit_tunnel'
    'permitopen' = 'permit_open'
    'permitlisten' = 'permit_listen'
    'permittty' = 'permit_tty'
    'allowagentforwarding' = 'allow_agent_forwarding'
    'allowtcpforwarding' = 'allow_tcp_forwarding'
    'allowstreamlocalforwarding' = 'allow_stream_local_forwarding'
    'x11forwarding' = 'x11_forwarding'
    'x11displayoffset' = 'x11_display_offset'
    'x11uselocalhost' = 'x11_use_localhost'
    'acceptenv' = 'accept_env'
    'ipqos' = 'ip_qos'
    'permituserrc' = 'permit_user_rc'
    'streamlocalbindmask' = 'stream_local_bind_mask'
    'streamlocalbindunmask' = 'stream_local_bind_unmask'
  }
  $s2p = @{}
  foreach ($k in @($p2s.Keys)) {
    $sn = $p2s[$k]
    $pc = ''
    switch ($sn) {
      'password_authentication' { $pc = 'PasswordAuthentication' }
      'pubkey_authentication' { $pc = 'PubkeyAuthentication' }
      'permit_empty_passwords' { $pc = 'PermitEmptyPasswords' }
      'kbd_interactive_authentication' { $pc = 'KbdInteractiveAuthentication' }
      'hostbased_authentication' { $pc = 'HostbasedAuthentication' }
      'gssapi_authentication' { $pc = 'GSSAPIAuthentication' }
      'ignore_rhosts' { $pc = 'IgnoreRhosts' }
      'authentication_methods' { $pc = 'AuthenticationMethods' }
      'authorized_keys_file' { $pc = 'AuthorizedKeysFile' }
      'authorized_principals_file' { $pc = 'AuthorizedPrincipalsFile' }
      'banner' { $pc = 'Banner' }
      'chroot_directory' { $pc = 'ChrootDirectory' }
      'force_command' { $pc = 'ForceCommand' }
      'gateway_ports' { $pc = 'GatewayPorts' }
      'log_level' { $pc = 'LogLevel' }
      'max_auth_tries' { $pc = 'MaxAuthTries' }
      'max_sessions' { $pc = 'MaxSessions' }
      'permit_root_login' { $pc = 'PermitRootLogin' }
      'permit_tunnel' { $pc = 'PermitTunnel' }
      'permit_open' { $pc = 'PermitOpen' }
      'permit_listen' { $pc = 'PermitListen' }
      'permit_tty' { $pc = 'PermitTTY' }
      'allow_agent_forwarding' { $pc = 'AllowAgentForwarding' }
      'allow_tcp_forwarding' { $pc = 'AllowTcpForwarding' }
      'allow_stream_local_forwarding' { $pc = 'AllowStreamLocalForwarding' }
      'x11_forwarding' { $pc = 'X11Forwarding' }
      'x11_display_offset' { $pc = 'X11DisplayOffset' }
      'x11_use_localhost' { $pc = 'X11UseLocalhost' }
      'accept_env' { $pc = 'AcceptEnv' }
      'ip_qos' { $pc = 'IPQoS' }
      'permit_user_rc' { $pc = 'PermitUserRC' }
      'stream_local_bind_mask' { $pc = 'StreamLocalBindMask' }
      'stream_local_bind_unmask' { $pc = 'StreamLocalBindUnmask' }
    }
    if ($pc -ne '') { $s2p[$sn] = $pc }
  }
  return @{ PascalToSnake = $p2s; SnakeToPascal = $s2p }
}

function Get-FirstToken([string]$Value) {
  if ([string]::IsNullOrWhiteSpace($Value)) { return '' }
  $parts = @($Value.Trim() -split '\s+')
  if ($parts.Count -eq 0) { return '' }
  return [string]$parts[0]
}

function ConvertTo-IntOrDefault([string]$Value, [int]$Default) {
  $tok = Get-FirstToken $Value
  $n = 0
  $ok = [int]::TryParse($tok, [ref]$n)
  if ($ok) { return $n }
  return $Default
}

function ConvertTo-TimeSeconds([string]$Value, [int]$Default) {
  # Converts sshd time formats (bare seconds, s/m/h/d/w suffixes and
  # composites like 2m or 1h30m) to seconds. Unparsable reads default.
  $tok = Get-FirstToken $Value
  if ($tok -eq '') { return $Default }
  $n = 0
  $ok = [int]::TryParse($tok, [ref]$n)
  if ($ok) { return $n }
  if ($tok -match '^(\d+[smhdw])+$') {
    $total = 0
    foreach ($mm in [regex]::Matches($tok, '(\d+)([smhdw])')) {
      $num = [int]$mm.Groups[1].Value
      switch ($mm.Groups[2].Value) {
        's' { $total += $num }
        'm' { $total += $num * 60 }
        'h' { $total += $num * 3600 }
        'd' { $total += $num * 86400 }
        'w' { $total += $num * 604800 }
      }
    }
    return $total
  }
  return $Default
}

function Normalize-Criteria([string]$Criteria) {
  if ([string]::IsNullOrWhiteSpace($Criteria)) { return '' }
  $low = $Criteria.Trim().ToLower()
  return ($low -replace '\s+', ' ')
}

function Get-ExtraMarkerLines([string[]]$GlobalLines) {
  $out = @()
  $inBlock = $false
  foreach ($ln in $GlobalLines) {
    $t = $ln.Trim()
    if ($t -match '^# BEGIN terraform windows_ssh_server extra_config$') { $inBlock = $true; continue }
    if ($t -match '^# END terraform windows_ssh_server extra_config$') { $inBlock = $false; continue }
    if ($inBlock) { $out += $ln }
  }
  return @($out)
}

function Parse-MatchBlocks([string[]]$TailLines) {
  # Parses every Match block in the tail. Marker-wrapped blocks are
  # managed. Directives keep known allowlist keywords only (first wins,
  # snake_case keys); other non-blank lines are kept as UnknownLines so
  # a re-render of the managed segment preserves out-of-band edits.
  $blocks = @()
  $cur = $null
  $pendingManaged = $false
  $inSeg = $false
  $maps = Get-MatchDirectiveMaps
  $p2s = $maps.PascalToSnake
  foreach ($ln in $TailLines) {
    $t = $ln.Trim()
    if ($t -match '^# BEGIN terraform windows_ssh_server match$') { $pendingManaged = $true; $inSeg = $true; continue }
    if ($t -match '^# END terraform windows_ssh_server match$') {
      if ($cur) { if ($inSeg) { $cur.Managed = $true }; $blocks += $cur; $cur = $null }
      $pendingManaged = $false
      $inSeg = $false
      continue
    }
    if ($t -match '^Match\b') {
      if ($cur) { $blocks += $cur }
      $sp = Split-ConfigLine $ln
      $crit = ''
      if ($sp) { $crit = $sp.Value }
      $cur = @{ Criteria = $crit; Directives = @{}; UnknownLines = @(); Managed = $pendingManaged }
      continue
    }
    if ($cur) {
      $sp = Split-ConfigLine $ln
      if ($sp -and $p2s.ContainsKey($sp.Lower)) {
        $sk = $p2s[$sp.Lower]
        if (-not $cur.Directives.ContainsKey($sk)) { $cur.Directives[$sk] = $sp.Value }
      } elseif ($t -ne '') {
        $cur.UnknownLines += $ln
      }
    }
  }
  if ($cur) { $blocks += $cur }
  return @($blocks)
}

function Get-UnmanagedTailLines([string[]]$TailLines) {
  # The tail minus every marker-wrapped managed Match segment, verbatim.
  $out = @()
  $inSeg = $false
  foreach ($ln in $TailLines) {
    $t = $ln.Trim()
    if ($t -match '^# BEGIN terraform windows_ssh_server match$') { $inSeg = $true; continue }
    if ($t -match '^# END terraform windows_ssh_server match$') { $inSeg = $false; continue }
    if (-not $inSeg) { $out += $ln }
  }
  return @($out)
}

function Get-SSHGlobals([string]$CfgPath) {
  $raw = Get-Content -Path $CfgPath -Raw -ErrorAction Stop
  if ($null -eq $raw) { $raw = '' }
  $lines = @($raw -split "\r?\n")
  $matchIdx = -1
  for ($i = 0; $i -lt $lines.Count; $i++) {
    # F35: the globals/tail boundary is the first Match line OR the
    # first managed-match BEGIN marker, whichever comes first. The
    # BEGIN precedes segment 1's Match line, so splitting at Match
    # alone stranded segment 1's BEGIN in Globals and its Match line
    # parsed as unmanaged (block 1 dropped from read-back, orphans
    # accumulated per rewrite). The extra_config BEGIN is NOT a
    # boundary: it stays in Globals for Get-ExtraMarkerLines.
    if ($lines[$i] -match '^\s*Match\b' -or $lines[$i] -match '^\s*# BEGIN terraform windows_ssh_server match\s*$') { $matchIdx = $i; break }
  }
  if ($matchIdx -lt 0) { $matchIdx = $lines.Count }
  $globals = @($lines | Select-Object -First $matchIdx)
  $tail = @()
  if ($matchIdx -lt $lines.Count) { $tail = @($lines | Select-Object -Skip $matchIdx) }
  # First occurrence wins for singleton directives; every occurrence is
  # collected for multi-value directives (Port, ListenAddress, HostKey,
  # Subsystem).
  $vals = @{}
  $multi = @{}
  $orig = @{}
  foreach ($ln in $globals) {
    $sp = Split-ConfigLine $ln
    if (-not $sp) { continue }
    $lw = $sp.Lower
    if (-not $vals.ContainsKey($lw)) { $vals[$lw] = $sp.Value; $orig[$lw] = $sp.Keyword }
    if (-not $multi.ContainsKey($lw)) { $multi[$lw] = @() }
    $multi[$lw] += $sp.Value
  }
  $allBlocks = @(Parse-MatchBlocks @($tail))
  $managedBlocks = @($allBlocks | Where-Object { $_.Managed })
  $unmanagedTail = @(Get-UnmanagedTailLines @($tail))
  $extra = @(Get-ExtraMarkerLines @($globals))
  $effText = $raw.Replace(([string][char]13 + [string][char]10), [string][char]10).Replace([string][char]13, [string][char]10).TrimEnd([char]10)
  return @{ Values = $vals; Multi = $multi; OrigCase = $orig; Globals = $globals; Tail = $tail; MatchBlocks = $allBlocks; ManagedMatchBlocks = $managedBlocks; UnmanagedTail = $unmanagedTail; ExtraConfigLines = $extra; EffectiveConfig = $effText }
}

function Get-EffectiveDirectives([hashtable]$Parsed) {
  $vals = @{}
  $multi = @{}
  if ($Parsed.ContainsKey('Values')) {
    $vals = $Parsed.Values
    if ($Parsed.ContainsKey('Multi')) { $multi = $Parsed.Multi }
  } else {
    $vals = $Parsed
  }
  $firstVal = { param($k) if ($vals.ContainsKey($k)) { [string]$vals[$k] } else { '' } }
  $multiVal = { param($k) if ($multi.ContainsKey($k)) { @($multi[$k] | ForEach-Object { [string]$_ }) } else { @() } }
  $yesVal = { param($v, $dflt) $t = (Get-FirstToken $v).ToLower(); if ($t -eq '') { return $dflt }; return ($t -eq 'yes' -or $t -eq 'true' -or $t -eq '1') }
  $csvVal = { param($v) if ([string]::IsNullOrWhiteSpace($v)) { return @() }; return @($v -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }) }
  $port = 22
  $portList = @(& $multiVal 'port')
  if ($portList.Count -gt 0) { $port = ConvertTo-IntOrDefault ([string]$portList[0]) 22 }
  elseif ($vals.ContainsKey('port')) { $port = ConvertTo-IntOrDefault ([string]$vals['port']) 22 }
  $addrFam = (Get-FirstToken (& $firstVal 'addressfamily')).ToLower()
  if ($addrFam -eq '') { $addrFam = 'any' }
  $proto = Get-FirstToken (& $firstVal 'protocol')
  if ($proto -eq '') { $proto = '2' }
  $logLvl = (Get-FirstToken (& $firstVal 'loglevel')).ToUpper()
  if ($logLvl -eq '') { $logLvl = 'INFO' }
  $syslog = (Get-FirstToken (& $firstVal 'syslogfacility')).ToUpper()
  if ($syslog -eq '') { $syslog = 'AUTH' }
  $maxStartups = Get-FirstToken (& $firstVal 'maxstartups')
  if ($maxStartups -eq '') { $maxStartups = '10:30:100' }
  $authRaw = & $firstVal 'authenticationmethods'
  $authList = @()
  if (-not [string]::IsNullOrWhiteSpace($authRaw)) { $authList = @($authRaw.Trim() -split '\s+' | Where-Object { $_ -ne '' }) }
  $subs = @()
  foreach ($sv in @(& $multiVal 'subsystem')) {
    $nm = ''
    $cmd = ''
    if ($sv -match '^(\S+)\s+(.*)$') { $nm = $Matches[1]; $cmd = $Matches[2].Trim() }
    elseif ($sv.Trim() -ne '') { $nm = $sv.Trim() }
    if ($nm -ne '') { $subs += @{ Name = $nm; Command = $cmd } }
  }
  $presence = @{}
  foreach ($k in @($vals.Keys)) { $presence[$k] = $true }
  $extra = @()
  if ($Parsed.ContainsKey('ExtraConfigLines')) { $extra = @($Parsed.ExtraConfigLines) }
  $mBlocks = @()
  if ($Parsed.ContainsKey('ManagedMatchBlocks')) { $mBlocks = @($Parsed.ManagedMatchBlocks) }
  $aBlocks = @()
  if ($Parsed.ContainsKey('MatchBlocks')) { $aBlocks = @($Parsed.MatchBlocks) }
  return @{
    Port = $port
    PasswordAuthentication = (& $yesVal (& $firstVal 'passwordauthentication') $true)
    PubkeyAuthentication = (& $yesVal (& $firstVal 'pubkeyauthentication') $true)
    PermitEmptyPasswords = (& $yesVal (& $firstVal 'permitemptypasswords') $false)
    StrictModes = (& $yesVal (& $firstVal 'strictmodes') $true)
    ListenAddresses = @(& $multiVal 'listenaddress')
    AddressFamily = $addrFam
    Protocol = $proto
    KexAlgorithms = @(& $csvVal (& $firstVal 'kexalgorithms'))
    Ciphers = @(& $csvVal (& $firstVal 'ciphers'))
    MACs = @(& $csvVal (& $firstVal 'macs'))
    HostKeyAlgorithms = @(& $csvVal (& $firstVal 'hostkeyalgorithms'))
    HostKeys = @(& $multiVal 'hostkey')
    AuthenticationMethods = @($authList)
    LogLevel = $logLvl
    SyslogFacility = $syslog
    MaxAuthTries = (ConvertTo-IntOrDefault (& $firstVal 'maxauthtries') 6)
    MaxSessions = (ConvertTo-IntOrDefault (& $firstVal 'maxsessions') 10)
    MaxStartups = $maxStartups
    LoginGraceTime = (ConvertTo-TimeSeconds (& $firstVal 'logingracetime') 120)
    ClientAliveInterval = (ConvertTo-TimeSeconds (& $firstVal 'clientaliveinterval') 0)
    ClientAliveCountMax = (ConvertTo-IntOrDefault (& $firstVal 'clientalivecountmax') 3)
    Subsystems = @($subs)
    ExtraConfigLines = @($extra)
    MatchBlocks = @($mBlocks)
    AllMatchBlocks = @($aBlocks)
    Presence = $presence
  }
}

function Get-CanonicalHash([hashtable]$Eff) {
  # Canonical_hash_v2: field separator char 31, list separator char 30,
  # key/value separator char 29. Byte-identical to the Go builder.
  $fs = [string][char]31
  $rs = [string][char]30
  $us = [string][char]29
  $yn = { param($b) if ($b) { 'yes' } else { 'no' } }
  $csv = { param($l) $a = @($l); if ($a.Count -eq 0) { return '<absent>' }; return (($a | ForEach-Object { [string]$_ }) -join ',') }
  $spaced = { param($l) $a = @($l); if ($a.Count -eq 0) { return '<absent>' }; return (($a | ForEach-Object { [string]$_ }) -join ' ') }
  $subCanon = '<absent>'
  if (@($Eff.Subsystems).Count -gt 0) {
    $subCanon = ((@($Eff.Subsystems) | ForEach-Object { $_.Name + $us + $_.Command }) -join $rs)
  }
  $extraCanon = '<absent>'
  if (@($Eff.ExtraConfigLines).Count -gt 0) {
    $extraCanon = ((@($Eff.ExtraConfigLines) | ForEach-Object { [string]$_ }) -join $rs)
  }
  $matchCanon = '<absent>'
  if (@($Eff.MatchBlocks).Count -gt 0) {
    $bstrs = @()
    foreach ($b in @($Eff.MatchBlocks)) {
      $pairs = @()
      foreach ($k in (@($b.Directives.Keys) | Sort-Object)) { $pairs += ([string]$k + '=' + [string]$b.Directives[$k]) }
      $bstrs += ([string]$b.Criteria + $us + ($pairs -join $rs))
    }
    $matchCanon = ($bstrs -join $rs)
  }
  $fields = @(
    ('Port=' + $Eff.Port),
    ('PasswordAuthentication=' + (& $yn $Eff.PasswordAuthentication)),
    ('PubkeyAuthentication=' + (& $yn $Eff.PubkeyAuthentication)),
    ('PermitEmptyPasswords=' + (& $yn $Eff.PermitEmptyPasswords)),
    ('StrictModes=' + (& $yn $Eff.StrictModes)),
    ('ListenAddress=' + (& $csv $Eff.ListenAddresses)),
    ('AddressFamily=' + $Eff.AddressFamily),
    ('Protocol=' + $Eff.Protocol),
    ('KexAlgorithms=' + (& $csv $Eff.KexAlgorithms)),
    ('Ciphers=' + (& $csv $Eff.Ciphers)),
    ('MACs=' + (& $csv $Eff.MACs)),
    ('HostKeyAlgorithms=' + (& $csv $Eff.HostKeyAlgorithms)),
    ('HostKey=' + (& $csv $Eff.HostKeys)),
    ('AuthenticationMethods=' + (& $spaced $Eff.AuthenticationMethods)),
    ('LogLevel=' + $Eff.LogLevel),
    ('SyslogFacility=' + $Eff.SyslogFacility),
    ('MaxAuthTries=' + $Eff.MaxAuthTries),
    ('MaxSessions=' + $Eff.MaxSessions),
    ('MaxStartups=' + $Eff.MaxStartups),
    ('LoginGraceTime=' + $Eff.LoginGraceTime),
    ('ClientAliveInterval=' + $Eff.ClientAliveInterval),
    ('ClientAliveCountMax=' + $Eff.ClientAliveCountMax),
    ('Subsystem=' + $subCanon),
    ('ExtraConfigLines=' + $extraCanon),
    ('ManagedMatchBlocks=' + $matchCanon)
  )
  $canon = ($fields -join $fs)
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

function Test-FwRuleNotFound([string]$Msg) {
  # Not-found detection for NetFirewallRule lookups (#558), mirroring the
  # firewall_rule.go Classify-FR 'not_found' message pattern
  # ('No MSFT_NetFirewallRule|ObjectNotFound|ItemNotFoundException|not
  # exist') extended with 'specified name|not found'. -match is
  # case-insensitive in PowerShell. Locale reliance: on a localized host
  # whose error text matches none of these fragments a legitimately
  # absent rule is NOT treated as absent — the lookup throws and the
  # outer script catch emits Emit-Err (fail loud), never a silently
  # wrong present/absent verdict.
  return ($Msg -match 'No MSFT_NetFirewallRule|No NetFirewallRule|ObjectNotFound|ItemNotFoundException|not exist|specified name|not found')
}

function Get-FwRuleByName([string]$RuleName) {
  # Returns the single rule addressed by its unique -Name, or $null when
  # provably absent (not-found message pattern above). Any other error
  # throws into the caller's catch (Emit-Err).
  try {
    return (Get-NetFirewallRule -Name $RuleName -ErrorAction Stop)
  } catch {
    if (Test-FwRuleNotFound ([string]$_.Exception.Message)) { return $null }
    throw
  }
}

function Test-FwRuleShape($Rule, [int]$Port, [bool]$RequireEnabled) {
  # Strict convergence shape shared by Get-FirewallPresent (issue #654):
  # Enabled (only when $RequireEnabled) + Direction Inbound + Action
  # Allow + Profile exactly Any + EdgeTraversalPolicy Block + exactly
  # one port filter (TCP, LocalPort exactly [$Port], RemotePort Any) +
  # address/program/service/interfaceType filters all Any + exactly one
  # interface-alias filter pinned to [Any] + exactly one security
  # filter pinned to the unscoped plain-creation defaults (issue #688:
  # authentication/encryption NotRequired, OverrideBlockRules False,
  # LocalUser/RemoteUser/RemoteMachine principals all Any). Enum fields
  # are compared by int value (locale-safe, windows_firewall_rule.go
  # precedent: Direction Inbound=1, Action Allow=2, EdgeTraversalPolicy
  # Block=0, InterfaceType Any=0); ''/'*' normalise to 'Any' for the
  # string filters (firewall_rule.go frReadBody style). Every filter
  # getter uses -ErrorAction Stop: errors throw into the caller's catch
  # (Emit-Err), never a swallowed $false. Group/Description are neither
  # checked nor set anywhere (issue #654 Q5).
  if ($RequireEnabled) {
    $enabled = ($Rule.Enabled -eq $true -or [string]$Rule.Enabled -eq 'True')
    if (-not $enabled) { return $false }
  }
  if ([int]$Rule.Direction -ne 1) { return $false }
  if ([int]$Rule.Action -ne 2) { return $false }
  if ([int]$Rule.EdgeTraversalPolicy -ne 0) { return $false }
  if ([string]$Rule.Profile -ne 'Any') { return $false }
  $pfs = @($Rule | Get-NetFirewallPortFilter -ErrorAction Stop)
  if ($pfs.Count -ne 1) { return $false }
  $pf = $pfs[0]
  if ([string]$pf.Protocol -ne 'TCP') { return $false }
  $lps = @($pf.LocalPort)
  if ($lps.Count -ne 1 -or [string]$lps[0] -ne [string]$Port) { return $false }
  $rps = @($pf.RemotePort)
  $remotePort = [string]$rps[0]
  if ($remotePort -eq '' -or $remotePort -eq '*') { $remotePort = 'Any' }
  if ($rps.Count -ne 1 -or $remotePort -ne 'Any') { return $false }
  $afs = @($Rule | Get-NetFirewallAddressFilter -ErrorAction Stop)
  if ($afs.Count -ne 1) { return $false }
  $las = @($afs[0].LocalAddress)
  $localAddr = [string]$las[0]
  if ($localAddr -eq '' -or $localAddr -eq '*') { $localAddr = 'Any' }
  if ($las.Count -ne 1 -or $localAddr -ne 'Any') { return $false }
  $ras = @($afs[0].RemoteAddress)
  $remoteAddr = [string]$ras[0]
  if ($remoteAddr -eq '' -or $remoteAddr -eq '*') { $remoteAddr = 'Any' }
  if ($ras.Count -ne 1 -or $remoteAddr -ne 'Any') { return $false }
  $apfs = @($Rule | Get-NetFirewallApplicationFilter -ErrorAction Stop)
  if ($apfs.Count -ne 1) { return $false }
  $prog = [string]$apfs[0].Program
  if ($prog -eq '' -or $prog -eq '*') { $prog = 'Any' }
  if ($prog -ne 'Any') { return $false }
  $sfs = @($Rule | Get-NetFirewallServiceFilter -ErrorAction Stop)
  if ($sfs.Count -ne 1) { return $false }
  $svc = [string]$sfs[0].Service
  if ($svc -eq '' -or $svc -eq '*') { $svc = 'Any' }
  if ($svc -ne 'Any') { return $false }
  $itfs = @($Rule | Get-NetFirewallInterfaceTypeFilter -ErrorAction Stop)
  if ($itfs.Count -ne 1) { return $false }
  if ([int]$itfs[0].InterfaceType -ne 0) { return $false }
  # Interface-alias filter (issue #688): exactly one filter whose
  # InterfaceAlias is exactly [Any] (''/'*' normalise to 'Any'). A rule
  # scoped to a specific interface (e.g. Ethernet 2) deviates: for the
  # managed unique rule that is drift the apply repair widens back;
  # for a legacy-sweep candidate it is foreign and never swept.
  $iffs = @($Rule | Get-NetFirewallInterfaceFilter -ErrorAction Stop)
  if ($iffs.Count -ne 1) { return $false }
  $aliases = @($iffs[0].InterfaceAlias)
  if ($aliases.Count -ne 1) { return $false }
  $alias = [string]$aliases[0]
  if ($alias -eq '' -or $alias -eq '*') { $alias = 'Any' }
  if ($alias -ne 'Any') { return $false }
  # Security filter (issue #688): exactly one filter at the unscoped
  # plain-creation defaults — Authentication and Encryption
  # NotRequired (CIM uint16 0; the CDXML object surfaces
  # the enum name, accept both representations), OverrideBlockRules
  # False, and LocalUser/RemoteUser/RemoteMachine principals all Any
  # (''/'*' normalise to 'Any'; a non-empty SDDL principal list is a
  # user/computer scope deviation). Same drift/foreign split as above.
  $secfs = @($Rule | Get-NetFirewallSecurityFilter -ErrorAction Stop)
  if ($secfs.Count -ne 1) { return $false }
  $sec = $secfs[0]
  $auth = [string]$sec.Authentication
  if ($auth -ne 'NotRequired' -and $auth -ne '0') { return $false }
  $enc = [string]$sec.Encryption
  if ($enc -ne 'NotRequired' -and $enc -ne '0') { return $false }
  $obr = $sec.OverrideBlockRules
  if ($obr -eq $true -or [string]$obr -eq 'True' -or [string]$obr -eq '1') { return $false }
  foreach ($principal in @($sec.LocalUser, $sec.RemoteUser, $sec.RemoteMachine)) {
    foreach ($p in @($principal)) {
      $pv = [string]$p
      if ($pv -eq '' -or $pv -eq '*') { $pv = 'Any' }
      if ($pv -ne 'Any') { return $false }
    }
  }
  return $true
}

function Test-FwLegacyManagedShape($Rule, [int]$Port) {
  # Exact pre-#581 creation fingerprint (issue #654, lab-verified on
  # Server 2025): braced-GUID Name + empty Group/Description + the
  # strict convergence shape WITHOUT the Enabled check — disabled
  # legacy duplicates are still sweepable, deliberately. Every other
  # functional field must match byte-for-byte: a rule anyone scoped,
  # profiled, programmed or port-widened after creation is foreign and
  # is never touched by the migration sweep. That includes the
  # interface-alias and security filters added to the shared shape by
  # issue #688: a same-DisplayName rule scoped to one interface (e.g.
  # Ethernet 2) or to specific users/computers survives the sweep. The
  # port term is the EFFECTIVE sshd port at sweep time: a legacy rule
  # left on a previous port deliberately never matches and is never
  # swept (decided in #688; remove such a rule manually).
  if ([string]$Rule.Name -notmatch '^\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}$') { return $false }
  if ([string]$Rule.Group -ne '') { return $false }
  if ([string]$Rule.Description -ne '') { return $false }
  return (Test-FwRuleShape $Rule $Port $false)
}

function Get-FwLegacyManagedRules([string]$FwName, [string]$FwRuleName, [int]$Port) {
  # Legacy (pre-#558) duplicates matching the tightened #654 fingerprint.
  # The unique rule (Name = $FwRuleName) is excluded — it is addressed
  # by -Name elsewhere and must never be removed by the migration. A
  # not-found enumeration means nothing to migrate; any other
  # enumeration error throws. Returns descriptor hashtables (Name,
  # Profile, LocalAddress, RemoteAddress scope strings captured BEFORE
  # any removal, for the provider's apply-time warning); .Name is the
  # only identity callers may remove by.
  $out = @()
  try {
    $rules = @(Get-NetFirewallRule -DisplayName $FwName -ErrorAction Stop)
  } catch {
    if (Test-FwRuleNotFound ([string]$_.Exception.Message)) { return @() }
    throw
  }
  foreach ($r in $rules) {
    if ([string]$r.Name -eq $FwRuleName) { continue }
    if (Test-FwLegacyManagedShape $r $Port) {
      $addrFilter = @($r | Get-NetFirewallAddressFilter -ErrorAction Stop)[0]
      $out += @{ name = [string]$r.Name; profile = [string]$r.Profile; local_address = (@($addrFilter.LocalAddress) -join ','); remote_address = (@($addrFilter.RemoteAddress) -join ',') }
    }
  }
  return @($out)
}

function Get-FirewallPresent([string]$FwRuleName, [int]$Port) {
  # #558/#654: presence is judged on the unique rule addressed by -Name
  # only, and requires the FULL strict convergence shape (Enabled +
  # Inbound + Allow + Profile Any + EdgeTraversalPolicy Block + the
  # single-port TCP filter + Any/Any addresses + Any program/service/
  # interfaceType/interfaceAlias + the unscoped security filter
  # (NotRequired authentication/encryption, Any principals; #688)) —
  # identical to the set the apply repair converges, so
  # a repaired rule reads present and the next plan is empty (no loop).
  # A same-DisplayName duplicate (legacy or foreign) can no longer make
  # this true while the managed rule is absent or drifted. Not-found
  # yields $false; any other lookup/filter error throws into the
  # caller's catch (Emit-Err) instead of collapsing to $false.
  $rule = Get-FwRuleByName $FwRuleName
  if ($null -eq $rule) { return $false }
  return (Test-FwRuleShape $rule $Port $true)
}

function Get-HostKeyFingerprints([string]$SSHDir, [string]$Keygen) {
  # F37: project the SHA256 token only (parts[1], same parse as
  # Get-HostKeyInfo) instead of the whole ssh-keygen -l line. The
  # whole line carries the .pub comment, which is not key material:
  # comment-only drift churned host_key_fingerprints on both twins
  # while host_keys[].fingerprint (already a token) stayed stable.
  # Unparseable lines (fewer than 2 fields) are skipped, matching
  # the Get-HostKeyInfo parts>=2 guard.
  $out = @()
  if (-not $Keygen) { return $out }
  $pubs = @(Get-ChildItem -Path $SSHDir -Filter 'ssh_host_*_key.pub' -ErrorAction SilentlyContinue)
  foreach ($p in $pubs) {
    try {
      $line = (& $Keygen -l -f $p.FullName 2>$null | Out-String).Trim()
      if ($line -ne '') {
        $parts = @($line -split '\s+' | Where-Object { $_ -ne '' })
        if ($parts.Count -ge 2) { $out += [string]$parts[1] }
      }
    } catch {}
  }
  return $out
}

function Get-HostKeyInfo([string]$Priv, [string]$Keygen) {
  if (-not (Test-Path $Priv)) { return $null }
  $pubPath = $Priv + '.pub'
  $type = ''
  $bits = 0
  $fp = ''
  $target = $Priv
  if (Test-Path $pubPath) { $target = $pubPath }
  try {
    $line = (& $Keygen -l -f $target 2>$null | Out-String).Trim()
    if ($line -ne '') {
      $parts = @($line -split '\s+' | Where-Object { $_ -ne '' })
      if ($parts.Count -ge 2) {
        $n = 0
        $ok = [int]::TryParse([string]$parts[0], [ref]$n)
        if ($ok) { $bits = $n }
        $fp = [string]$parts[1]
      }
      if ($line -match '\(([^)]+)\)\s*$') {
        $rawType = $Matches[1]
        $type = $rawType.ToLower()
      }
    }
  } catch {}
  if ($type -eq '') {
    if ($Priv -match 'ed25519') { $type = 'ed25519' }
    elseif ($Priv -match 'ecdsa') { $type = 'ecdsa' }
    elseif ($Priv -match 'rsa') { $type = 'rsa' }
  }
  $pub = ''
  if (Test-Path $pubPath) {
    try {
      $rawPub = (Get-Content -Path $pubPath -Raw -ErrorAction Stop)
      if ($null -eq $rawPub) { $rawPub = '' }
      $pubLines = @($rawPub.Trim() -split '\r?\n')
      if ($pubLines.Count -gt 0) { $pub = ([string]$pubLines[0]).Trim() }
    } catch {}
  }
  return @{ Type = $type; Bits = $bits; Path = $Priv; Fingerprint = $fp; PublicKey = $pub }
}

function Get-HostKeyInfos([string]$SSHDir, [string]$Keygen, [string[]]$HostKeyPaths) {
  $infos = @()
  if (-not $Keygen) { return @($infos) }
  $paths = @()
  if ($HostKeyPaths -and @($HostKeyPaths).Count -gt 0) {
    $paths = @($HostKeyPaths)
  } else {
    foreach ($nm in @('ssh_host_ecdsa_key', 'ssh_host_ed25519_key', 'ssh_host_rsa_key')) {
      $p = Join-Path $SSHDir $nm
      if (Test-Path $p) { $paths += $p }
    }
  }
  foreach ($p in $paths) {
    $info = Get-HostKeyInfo $p $Keygen
    if ($info) { $infos += $info }
  }
  return @($infos)
}

function Get-AuthorizedKeysPaths([string]$SSHDir, [hashtable]$Keys) {
  $out = @{}
  foreach ($u in @($Keys.Keys)) {
    if (Test-IsAdminUser $u) {
      $out[$u] = Join-Path $SSHDir 'administrators_authorized_keys'
    } else {
      $out[$u] = Join-Path (Join-Path (Get-UserProfileDir $u) '.ssh') 'authorized_keys'
    }
  }
  return $out
}

function ConvertTo-MatchPayload([object[]]$Blocks) {
  $out = @()
  foreach ($b in $Blocks) {
    $out += @{ criteria = $b.Criteria; directives = $b.Directives }
  }
  return @($out)
}

function Get-ObservedData([hashtable]$Parsed, [string]$SSHDir, [string]$Keygen, [string]$AdminKeys, [string]$FwRuleName) {
  $eff = Get-EffectiveDirectives $Parsed
  $info = Get-ServiceInfo
  $fw = $false
  if ($info) { $fw = Get-FirewallPresent $FwRuleName $eff.Port }
  $keys = Read-ManagedKeys $SSHDir $AdminKeys
  $paths = Get-AuthorizedKeysPaths $SSHDir $keys
  $fps = @(Get-HostKeyFingerprints $SSHDir $Keygen)
  $hostKeyInfos = @(Get-HostKeyInfos $SSHDir $Keygen @($eff.HostKeys))
  $pubs = @()
  $hkPayload = @()
  foreach ($hk in $hostKeyInfos) {
    $pubs += [string]$hk.PublicKey
    $hkPayload += @{ type = $hk.Type; bits = $hk.Bits; path = $hk.Path; fingerprint = $hk.Fingerprint; public_key = $hk.PublicKey }
  }
  $subs = @()
  foreach ($s in @($eff.Subsystems)) { $subs += @{ name = $s.Name; command = $s.Command } }
  $gd = @{}
  if ($Parsed.ContainsKey('Values')) {
    foreach ($k in @($Parsed.Values.Keys)) {
      if ($k -eq 'subsystem') { continue }
      $disp = $k
      if ($Parsed.ContainsKey('OrigCase') -and $Parsed.OrigCase.ContainsKey($k)) { $disp = [string]$Parsed.OrigCase[$k] }
      if ($k -eq 'port' -or $k -eq 'listenaddress' -or $k -eq 'hostkey') {
        $gd[$disp] = ((@($Parsed.Multi[$k]) | ForEach-Object { [string]$_ }) -join ',')
      } else {
        $gd[$disp] = [string]$Parsed.Values[$k]
      }
    }
  }
  $effText = ''
  if ($Parsed.ContainsKey('EffectiveConfig')) { $effText = [string]$Parsed.EffectiveConfig }
  $startup = ''
  $svcState = 'stopped'
  if ($info) { $startup = $info.Startup; $svcState = $info.State }
  return @{
    found = $true
    port = $eff.Port
    password_authentication = $eff.PasswordAuthentication
    pubkey_authentication = $eff.PubkeyAuthentication
    permit_empty_passwords = $eff.PermitEmptyPasswords
    strict_modes = $eff.StrictModes
    service_startup = $startup
    service_state = $svcState
    firewall_enabled = $fw
    authorized_keys = $keys
    host_key_fingerprints = @($fps)
    restarted = $false
    kex_algorithms = @($eff.KexAlgorithms)
    ciphers = @($eff.Ciphers)
    macs = @($eff.MACs)
    host_key_algorithms = @($eff.HostKeyAlgorithms)
    authentication_methods = @($eff.AuthenticationMethods)
    listen_addresses = @($eff.ListenAddresses)
    address_family = $eff.AddressFamily
    protocol = $eff.Protocol
    log_level = $eff.LogLevel
    syslog_facility = $eff.SyslogFacility
    max_auth_tries = $eff.MaxAuthTries
    max_sessions = $eff.MaxSessions
    max_startups = $eff.MaxStartups
    login_grace_time = $eff.LoginGraceTime
    client_alive_interval = $eff.ClientAliveInterval
    client_alive_count_max = $eff.ClientAliveCountMax
    subsystems = @($subs)
    extra_config_lines = @($eff.ExtraConfigLines)
    match_blocks = @(ConvertTo-MatchPayload @($eff.MatchBlocks))
    all_match_blocks = @(ConvertTo-MatchPayload @($eff.AllMatchBlocks))
    global_directives = $gd
    effective_config = $effText
    host_keys = @($hkPayload)
    host_public_keys = @($pubs)
    host_key_paths = @($eff.HostKeys)
    authorized_keys_paths = $paths
  }
}

function Get-KeptGlobalLines([string[]]$GlobalLines) {
  # Kept globals: lines that are not managed keywords and not inside the
  # prior extra_config marker block, in original relative order.
  $managed = @('port', 'passwordauthentication', 'pubkeyauthentication', 'permitemptypasswords', 'strictmodes', 'listenaddress', 'addressfamily', 'protocol', 'kexalgorithms', 'ciphers', 'macs', 'hostkeyalgorithms', 'hostkey', 'authenticationmethods', 'loglevel', 'syslogfacility', 'maxauthtries', 'maxsessions', 'maxstartups', 'logingracetime', 'clientaliveinterval', 'clientalivecountmax', 'subsystem')
  $out = @()
  $inExtra = $false
  $inMatch = $false
  foreach ($ln in $GlobalLines) {
    $t = $ln.Trim()
    if ($t -match '^# BEGIN terraform windows_ssh_server extra_config$') { $inExtra = $true; continue }
    if ($t -match '^# END terraform windows_ssh_server extra_config$') { $inExtra = $false; continue }
    if ($inExtra) { continue }
    # F35 defense-in-depth: never carry managed Match markers — or any
    # line inside a managed Match segment — into kept globals, so a
    # rewrite/Delete can never re-emit stray BEGIN lines. A stray END
    # with no open segment is likewise stripped.
    if ($t -match '^# BEGIN terraform windows_ssh_server match$') { $inMatch = $true; continue }
    if ($t -match '^# END terraform windows_ssh_server match$') { $inMatch = $false; continue }
    if ($inMatch) { continue }
    $sp = Split-ConfigLine $ln
    if ($sp -and ($managed -contains $sp.Lower)) { continue }
    $out += $ln
  }
  return @($out)
}

function Build-ManagedGlobalLines([hashtable]$Eff, [hashtable]$Presence) {
  $yn = { param($b) if ($b) { 'yes' } else { 'no' } }
  $lines = @(
    ('Port ' + $Eff.Port),
    ('PasswordAuthentication ' + (& $yn $Eff.PasswordAuthentication)),
    ('PubkeyAuthentication ' + (& $yn $Eff.PubkeyAuthentication)),
    ('PermitEmptyPasswords ' + (& $yn $Eff.PermitEmptyPasswords)),
    ('StrictModes ' + (& $yn $Eff.StrictModes))
  )
  foreach ($la in @($Eff.ListenAddresses)) { $lines += ('ListenAddress ' + [string]$la) }
  if ($Presence.ContainsKey('addressfamily')) { $lines += ('AddressFamily ' + $Eff.AddressFamily) }
  if ($Presence.ContainsKey('protocol')) { $lines += ('Protocol ' + $Eff.Protocol) }
  if (@($Eff.KexAlgorithms).Count -gt 0) { $lines += ('KexAlgorithms ' + ((@($Eff.KexAlgorithms) | ForEach-Object { [string]$_ }) -join ',')) }
  if (@($Eff.Ciphers).Count -gt 0) { $lines += ('Ciphers ' + ((@($Eff.Ciphers) | ForEach-Object { [string]$_ }) -join ',')) }
  if (@($Eff.MACs).Count -gt 0) { $lines += ('MACs ' + ((@($Eff.MACs) | ForEach-Object { [string]$_ }) -join ',')) }
  if (@($Eff.HostKeyAlgorithms).Count -gt 0) { $lines += ('HostKeyAlgorithms ' + ((@($Eff.HostKeyAlgorithms) | ForEach-Object { [string]$_ }) -join ',')) }
  foreach ($hk in @($Eff.HostKeys)) { $lines += ('HostKey ' + [string]$hk) }
  if (@($Eff.AuthenticationMethods).Count -gt 0) { $lines += ('AuthenticationMethods ' + ((@($Eff.AuthenticationMethods) | ForEach-Object { [string]$_ }) -join ' ')) }
  if ($Presence.ContainsKey('loglevel')) { $lines += ('LogLevel ' + $Eff.LogLevel) }
  if ($Presence.ContainsKey('syslogfacility')) { $lines += ('SyslogFacility ' + $Eff.SyslogFacility) }
  if ($Presence.ContainsKey('maxauthtries')) { $lines += ('MaxAuthTries ' + $Eff.MaxAuthTries) }
  if ($Presence.ContainsKey('maxsessions')) { $lines += ('MaxSessions ' + $Eff.MaxSessions) }
  if ($Presence.ContainsKey('maxstartups')) { $lines += ('MaxStartups ' + $Eff.MaxStartups) }
  if ($Presence.ContainsKey('logingracetime')) { $lines += ('LoginGraceTime ' + $Eff.LoginGraceTime) }
  if ($Presence.ContainsKey('clientaliveinterval')) { $lines += ('ClientAliveInterval ' + $Eff.ClientAliveInterval) }
  if ($Presence.ContainsKey('clientalivecountmax')) { $lines += ('ClientAliveCountMax ' + $Eff.ClientAliveCountMax) }
  foreach ($s in @($Eff.Subsystems)) { $lines += ('Subsystem ' + $s.Name + ' ' + $s.Command) }
  return @($lines)
}

function Render-ManagedMatchLines([object[]]$DesiredBlocks, [object[]]$ExistingManaged) {
  $maps = Get-MatchDirectiveMaps
  $s2p = $maps.SnakeToPascal
  $p2s = $maps.PascalToSnake
  $lines = @()
  foreach ($b in $DesiredBlocks) {
    $lines += '# BEGIN terraform windows_ssh_server match'
    $lines += ('Match ' + [string]$b.Criteria)
    $pascales = @()
    foreach ($sk in @($b.Directives.Keys)) {
      if ($s2p.ContainsKey($sk)) { $pascales += [string]$s2p[$sk] }
    }
    foreach ($pc in ($pascales | Sort-Object)) {
      $sk2 = $p2s[$pc.ToLower()]
      $lines += ($pc + ' ' + [string]$b.Directives[$sk2])
    }
    $norm = Normalize-Criteria ([string]$b.Criteria)
    foreach ($ex in $ExistingManaged) {
      if ((Normalize-Criteria ([string]$ex.Criteria)) -eq $norm) {
        foreach ($ul in @($ex.UnknownLines)) { $lines += $ul }
        break
      }
    }
    $lines += '# END terraform windows_ssh_server match'
  }
  return @($lines)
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

function Set-StrictKeyAcl([string]$Path, [string[]]$ExtraUsers, [switch]$ThrowOnFailure) {
  # Default form stays tolerant (discards the icacls exit code): the
  # per-user extra grants for authorized_keys files may legitimately
  # fail for a not-yet-resolvable user without failing the apply.
  # -ThrowOnFailure is the loud strict variant used for host-key
  # repair: the grant output is captured and a non-zero exit throws
  # (mirroring the sshd_config ACL repair), so a loose host key can
  # never swap in silently. Host-key callers pass no extra users.
  if ($ThrowOnFailure) {
    $aclOut = & icacls.exe $Path /inheritance:r /grant:r 'SYSTEM:(F)' /grant:r 'Administrators:(F)' 2>&1
    if ($LASTEXITCODE -ne 0) { throw ('icacls strict ACL repair failed for ' + $Path + ' (exit ' + $LASTEXITCODE + '): ' + (($aclOut | Out-String).Trim() -replace '\s+', ' ')) }
  } else {
    & icacls.exe $Path /inheritance:r /grant:r 'SYSTEM:(F)' /grant:r 'Administrators:(F)' 2>&1 | Out-Null
  }
  foreach ($u in $ExtraUsers) {
    & icacls.exe $Path /grant:r ($u + ':(R,W)') 2>&1 | Out-Null
  }
}

function Repair-HostKeyAcls([string]$SSHDir) {
  # Tolerant legacy bulk repair (F23b secondary note): best-effort only.
  # It stays tolerant deliberately because its call sites are the legacy
  # null/empty host_keys safeguard (ssh-keygen -A just generated the
  # keys) and Delete teardown, where a loud failure on a pre-existing
  # key sshd already refuses/skips must not block teardown. The strict
  # verified path is Repair-OneHostKeyAcl (purge-then-verify by SID),
  # used for every managed generation/rotation/ensure/restore site;
  # the bulk path never runs on the mono-rotation path. icacls exit
  # codes are discarded here by design (legacy behavior preserved).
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
// The envelope carries the detached intent explicitly as
// detached_action=restart|stop|none (F23a; the legacy restarted bool is
// still emitted), and the Go layer CONSUMES it: after an OK envelope
// with detached_action=restart (or stop), Create/Update/Delete verify
// in ssh_server_verify.go that sshd actually returned (T1 fresh
// authenticated post-restart read, T2 capture-only banner/host-key
// fingerprint tier) — or, for stop, that it no longer answers — before
// reporting success. A verification failure is a loud SSHServerError
// and no state is persisted, instead of the pre-F23 false success that
// returned the same-script pre-restart read-back (which reflects the
// validated on-disk config regardless of whether the detached action
// later succeeds). The grandchild appends one line per run to the
// ABSOLUTE log path
// %SystemRoot%\Temp\terraform-windows_ssh_server-sshd-restart.log
// (Join-Path $env:SystemRoot 'Temp\...') recording success or the failure
// message; unhandled grandchild errors (escaping the inner try/catch)
// go to the matching .err file. SystemRoot\Temp is valid in both user
// and SYSTEM contexts, unlike $env:TEMP which is context-dependent.
// That log remains the operator diagnostic pointer named in the loud
// verification error.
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

// psSSHServerHostKeyHelpers defines the managed host-key generation
// helpers used only by the apply body (never the read path, which must
// carry no write verbs): temp generation in the destination directory,
// strict SYSTEM ACL repair on the temp private key BEFORE any swap,
// backup/swap/verify rotation with restore-all-on-failure. ssh-keygen
// is never pointed at a live path.
const psSSHServerHostKeyHelpers = `
function Repair-OneHostKeyAcl([string]$Priv) {
  if (-not (Test-Path $Priv)) { return }
  $ownOut = & icacls.exe $Priv /setowner 'SYSTEM' 2>&1
  if ($LASTEXITCODE -ne 0) { throw ('icacls /setowner SYSTEM failed for host key ' + $Priv + ' (exit ' + $LASTEXITCODE + '): ' + (($ownOut | Out-String).Trim() -replace '\s+', ' ')) }
  Set-StrictKeyAcl $Priv @() -ThrowOnFailure
  # F23b purge-then-verify: /inheritance:r + /grant:r replace only the
  # two named principals and do NOT purge an explicit ACE of another
  # principal (e.g. a creator-owner ACE materialized on the temp key),
  # and an icacls exit code of 0 therefore never proved the final ACL
  # was strict — sshd refused the rotated RSA key on the wire while
  # every repair exited 0. Enumerate the final ACL by SID, purge every
  # non-allowlisted ACE (/remove:g, /remove:d for Deny), then re-read
  # and VERIFY: owner SYSTEM (S-1-5-18) and Allow FullControl ACEs for
  # SYSTEM (S-1-5-18) + Administrators (S-1-5-32-544) only, nothing
  # inherited. Any residue throws naming path + offending SID + rights
  # BEFORE any swap/restart can see the key (rotation catch restores
  # backups; the old sshd keeps running on the old keys).
  $allowed = @{'S-1-5-18' = $true; 'S-1-5-32-544' = $true}
  $aclNow = Get-Acl -Path $Priv
  $purged = @{}
  foreach ($ace in @($aclNow.Access)) {
    $sid = ''
    try { $sid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $sid = [string]$ace.IdentityReference.Value }
    $isDeny = ([string]$ace.AccessControlType -eq 'Deny')
    if ($allowed.ContainsKey($sid) -and -not $isDeny) { continue }
    $purgeKey = $sid + '|' + [string]$ace.AccessControlType
    if ($purged.ContainsKey($purgeKey)) { continue }
    $purged[$purgeKey] = $true
    $opt = '/remove:g'
    if ($isDeny) { $opt = '/remove:d' }
    $purgeArg = $sid
    if ($sid -like 'S-1-*') { $purgeArg = '*' + $sid }
    $purgeOut = & icacls.exe $Priv $opt $purgeArg 2>&1
    if ($LASTEXITCODE -ne 0) { throw ('icacls ' + $opt + ' for non-allowlisted host key ACE failed for ' + $Priv + ' (SID ' + $sid + '): ' + (($purgeOut | Out-String).Trim() -replace '\s+', ' ')) }
  }
  $aclFinal = Get-Acl -Path $Priv
  $ownerSid = ''
  try { $ownerSid = ([System.Security.Principal.NTAccount]$aclFinal.Owner).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $ownerSid = [string]$aclFinal.Owner }
  if ($ownerSid -ne 'S-1-5-18') { throw ('host key ACL verification failed for ' + $Priv + ': owner ' + $ownerSid + ' is not SYSTEM (S-1-5-18)') }
  $seenSystem = $false
  $seenAdmins = $false
  $bad = @()
  foreach ($ace in @($aclFinal.Access)) {
    $sid = ''
    try { $sid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $sid = [string]$ace.IdentityReference.Value }
    if ($sid -eq 'S-1-5-18') { $seenSystem = $true }
    if ($sid -eq 'S-1-5-32-544') { $seenAdmins = $true }
    if ((-not $allowed.ContainsKey($sid)) -or ([string]$ace.AccessControlType -ne 'Allow') -or ([string]$ace.FileSystemRights -ne 'FullControl') -or $ace.IsInherited) {
      $bad += ($sid + ':' + [string]$ace.AccessControlType + ':' + [string]$ace.FileSystemRights)
    }
  }
  if ($bad.Count -gt 0) { throw ('host key ACL verification failed for ' + $Priv + ': non-allowlisted ACE(s) remain after purge: ' + ($bad -join '; ') + ' (allowed: SYSTEM S-1-5-18 and Administrators S-1-5-32-544 with FullControl only)') }
  if (-not $seenSystem -or -not $seenAdmins) { throw ('host key ACL verification failed for ' + $Priv + ': missing required SYSTEM (S-1-5-18) and/or Administrators (S-1-5-32-544) FullControl ACE') }
}

function Invoke-HostKeyGenerate([string]$Keygen, [string]$Priv, [string]$Type, [object]$Bits) {
  $parent = Split-Path $Priv
  if (-not (Test-Path $parent)) {
    New-Item -Path $parent -ItemType Directory -Force -ErrorAction Stop | Out-Null
    Set-StrictKeyAcl $parent @()
  }
  $tmpPriv = $Priv + '.tfgen-' + [System.Guid]::NewGuid().ToString('N')
  $kgArgs = @('-t', $Type)
  if ($Type -ne 'ed25519') {
    $useBits = 0
    if ($null -ne $Bits) { $useBits = [int]$Bits }
    elseif ($Type -eq 'rsa') { $useBits = 3072 }
    else { $useBits = 256 }
    $kgArgs += @('-b', [string]$useBits)
  }
  $kgArgs += @('-f', $tmpPriv, '-N', '', '-C', '')
  $genOut = & $Keygen @kgArgs 2>&1
  if ($LASTEXITCODE -ne 0) {
    if (Test-Path $tmpPriv) { Remove-Item -Path $tmpPriv -Force -ErrorAction SilentlyContinue }
    throw ('ssh-keygen generation failed for host key type ' + $Type + ' (exit ' + $LASTEXITCODE + '): ' + (($genOut | Out-String).Trim() -replace '\s+', ' '))
  }
  Repair-OneHostKeyAcl $tmpPriv
  return $tmpPriv
}

function Ensure-HostKeyFile([string]$Keygen, [string]$Priv, [string]$Type, [object]$Bits) {
  if (Test-Path $Priv) {
    Repair-OneHostKeyAcl $Priv
    if (-not (Test-Path ($Priv + '.pub'))) {
      try {
        $pubLine = (& $Keygen -y -f $Priv 2>$null | Out-String).Trim()
        if ($pubLine -ne '') { Set-Content -Path ($Priv + '.pub') -Value $pubLine -Encoding ascii -Force -ErrorAction Stop }
      } catch {}
    }
    return $false
  }
  $tmpPriv = Invoke-HostKeyGenerate $Keygen $Priv $Type $Bits
  $tmpPub = $tmpPriv + '.pub'
  Move-Item -Path $tmpPriv -Destination $Priv -Force -ErrorAction Stop
  Move-Item -Path $tmpPub -Destination ($Priv + '.pub') -Force -ErrorAction Stop
  Repair-OneHostKeyAcl $Priv
  return $true
}

function Invoke-HostKeyRegenerate([string]$Keygen, [string]$Priv, [string]$Type, [object]$Bits, [System.Collections.ArrayList]$Backups) {
  $tmpPriv = Invoke-HostKeyGenerate $Keygen $Priv $Type $Bits
  $tmpPub = $tmpPriv + '.pub'
  $bkPriv = $Priv + '.tfbak-' + [System.Guid]::NewGuid().ToString('N')
  $bkPub = $bkPriv + '.pub'
  $existed = Test-Path $Priv
  if ($existed) {
    Copy-Item -Path $Priv -Destination $bkPriv -Force -ErrorAction Stop
    # Repair the backup's ownership/ACLs immediately: the copy
    # inherits the ssh directory ACLs (e.g. Authenticated Users RX),
    # and a .tfbak- private-key copy must never sit loose on disk
    # while the swap proceeds — nor may a failed repair let the
    # swap happen with an unrepairable backup in place.
    Repair-OneHostKeyAcl $bkPriv
    if (Test-Path ($Priv + '.pub')) { Copy-Item -Path ($Priv + '.pub') -Destination $bkPub -Force -ErrorAction Stop }
  }
  $rec = @{ Priv = $Priv; Pub = ($Priv + '.pub'); BackupPriv = $bkPriv; BackupPub = $bkPub; Existed = $existed; TmpPriv = $tmpPriv; TmpPub = $tmpPub }
  [void]$Backups.Add($rec)
  Move-Item -Path $tmpPriv -Destination $Priv -Force -ErrorAction Stop
  Move-Item -Path $tmpPub -Destination ($Priv + '.pub') -Force -ErrorAction Stop
  Repair-OneHostKeyAcl $Priv
  $verifyOut = & $Keygen -l -f ($Priv + '.pub') 2>&1
  if ($LASTEXITCODE -ne 0) {
    throw ('ssh-keygen -l verification failed for regenerated host key ' + $Priv + ' (exit ' + $LASTEXITCODE + '): ' + (($verifyOut | Out-String).Trim() -replace '\s+', ' '))
  }
  return $rec
}

function Restore-HostKeyBackups([System.Collections.ArrayList]$Backups) {
  # A backup is deleted ONLY after its restore copy + ACL repair
  # succeeded; per-record failures are collected (every record is
  # still attempted) and thrown together at the end so the caller
  # surfaces them instead of silently losing the only copy of an
  # old private key. Backups of failed restores stay in place for
  # manual recovery; temp (.tfgen-) files are never installed key
  # material, so they are cleaned up regardless of restore outcome.
  $failures = @()
  foreach ($rec in @($Backups)) {
    $restored = $false
    try {
      if ($rec.Existed) {
        if (Test-Path $rec.BackupPriv) { Copy-Item -Path $rec.BackupPriv -Destination $rec.Priv -Force -ErrorAction Stop } else { throw ('host key backup missing for ' + $rec.Priv + ' (expected at ' + $rec.BackupPriv + ')') }
        if (Test-Path $rec.BackupPub) { Copy-Item -Path $rec.BackupPub -Destination $rec.Pub -Force -ErrorAction Stop }
        Repair-OneHostKeyAcl $rec.Priv
      } else {
        if (Test-Path $rec.Priv) { Remove-Item -Path $rec.Priv -Force -ErrorAction Stop }
        if (Test-Path $rec.Pub) { Remove-Item -Path $rec.Pub -Force -ErrorAction Stop }
        if ((Test-Path $rec.Priv) -or (Test-Path $rec.Pub)) { throw ('failed to remove regenerated host key at ' + $rec.Priv) }
      }
      $restored = $true
    } catch {
      $failures += ('restore failed for ' + $rec.Priv + ': ' + $_.Exception.Message)
    }
    if ($restored) {
      foreach ($bp in @($rec.BackupPriv, $rec.BackupPub)) {
        try {
          if ($bp -and (Test-Path $bp)) { Remove-Item -Path $bp -Force -ErrorAction Stop }
          if ($bp -and (Test-Path $bp)) { throw ('backup file still exists after removal: ' + $bp) }
        } catch { $failures += ('backup cleanup failed for ' + $rec.Priv + ': ' + $_.Exception.Message) }
      }
    }
    foreach ($tp in @($rec.TmpPriv, $rec.TmpPub)) {
      try {
        if ($tp -and (Test-Path $tp)) { Remove-Item -Path $tp -Force -ErrorAction Stop }
        if ($tp -and (Test-Path $tp)) { throw ('temp host key file still exists after removal: ' + $tp) }
      } catch { $failures += ('temp host key cleanup failed for ' + $rec.Priv + ': ' + $_.Exception.Message) }
    }
  }
  if ($failures.Count -gt 0) { throw ('failed to restore host key backups: ' + ($failures -join '; ') + '; backups for failed restores were left in place for manual recovery') }
}

function Clear-HostKeyBackups([System.Collections.ArrayList]$Backups) {
  # Loud removal: a .tfbak- private-key copy must never be left
  # behind silently. Removal errors (and files that still exist
  # afterwards) throw into the caller's outer catch.
  foreach ($rec in @($Backups)) {
    foreach ($bp in @($rec.BackupPriv, $rec.BackupPub, $rec.TmpPriv, $rec.TmpPub)) {
      if ($bp -and (Test-Path $bp)) {
        Remove-Item -Path $bp -Force -ErrorAction Stop
        if (Test-Path $bp) { throw ('failed to remove host key backup file: ' + $bp) }
      }
    }
  }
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
    $FwName = ` + sshServerFirewallDisplayNamePS + `
    $FwRuleName = ` + sshServerFirewallRuleNamePS + `
    $svc = Get-Service -Name sshd -ErrorAction SilentlyContinue
    if ((-not $svc) -or (-not (Test-Path $CfgPath))) {
      Emit-OK @{ found = $false }
      return
    }
    $parsed = Get-SSHGlobals $CfgPath
    $info = Get-ServiceInfo
    if (-not $info) { Emit-OK @{ found = $false }; return }
    $data = Get-ObservedData $parsed $SSHDir (Get-KeygenExePath) $AdminKeys $FwRuleName
    Emit-OK $data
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
// @@FW@@ ($true/$false/$null), @@FWSWEEP@@ ($true/$false, issue #654
// legacy-sweep gate; nil input renders $false), @@KEYS@@ (PS hashtable
// literal or $null),
// @@KEX@@/@@CIPHERS@@/@@MACS@@/@@HKA@@/@@AUTHMETHODS@@/@@LISTEN@@ (PS string
// array literal or $null; empty array strips), @@ADDRFAM@@/@@PROTO@@/
// @@LOGLEVEL@@/@@SYSLOG@@/@@MAXSTARTUPS@@ (PS-quoted or $null),
// @@MAXAUTHTRIES@@/@@MAXSESSIONS@@/@@LOGINGRACE@@/@@CAI@@/@@CACM@@ (int or
// $null), @@SUBSYSTEMS@@/@@EXTRA@@/@@MATCHBLOCKS@@/@@HOSTKEYS@@ (PS array of
// hashtables / strings or $null), @@ROTATE@@ ($true/$false).
const psSSHServerApplyBody = `
& {
  try {
    $CfgPath = Join-Path $env:ProgramData 'ssh\sshd_config'
    $SSHDir = Split-Path $CfgPath
    $AdminKeys = Join-Path $SSHDir 'administrators_authorized_keys'
    $FwName = ` + sshServerFirewallDisplayNamePS + `
    $FwRuleName = ` + sshServerFirewallRuleNamePS + `
    $DesiredPort = @@PORT@@
    $DesiredPW = @@PW@@
    $DesiredPub = @@PUB@@
    $DesiredPermit = @@PERMIT@@
    $DesiredStrict = @@STRICT@@
    $DesiredStartup = @@STARTUP@@
    $DesiredState = @@STATE@@
    $DesiredFW = @@FW@@
    $SweepLegacy = @@FWSWEEP@@
    $DesiredKeys = @@KEYS@@
    $DesiredKexAlgorithms = @@KEX@@
    $DesiredCiphers = @@CIPHERS@@
    $DesiredMACs = @@MACS@@
    $DesiredHostKeyAlgorithms = @@HKA@@
    $DesiredAuthenticationMethods = @@AUTHMETHODS@@
    $DesiredListenAddresses = @@LISTEN@@
    $DesiredAddressFamily = @@ADDRFAM@@
    $DesiredProtocol = @@PROTO@@
    $DesiredLogLevel = @@LOGLEVEL@@
    $DesiredSyslogFacility = @@SYSLOG@@
    $DesiredMaxAuthTries = @@MAXAUTHTRIES@@
    $DesiredMaxSessions = @@MAXSESSIONS@@
    $DesiredMaxStartups = @@MAXSTARTUPS@@
    $DesiredLoginGraceTime = @@LOGINGRACE@@
    $DesiredClientAliveInterval = @@CAI@@
    $DesiredClientAliveCountMax = @@CACM@@
    $DesiredSubsystems = @@SUBSYSTEMS@@
    $DesiredExtraConfigLines = @@EXTRA@@
    $DesiredMatchBlocks = @@MATCHBLOCKS@@
    $DesiredHostKeys = @@HOSTKEYS@@
    $DesiredRotateHostKeys = @@ROTATE@@

    $Sshd = Get-SshdExePath
    if (-not $Sshd) { Emit-Err 'not_found' 'OpenSSH Server (sshd.exe) is not installed on the target host. Install OpenSSH Server first (e.g. via windows_capability OpenSSH.Server~~~~0.0.1.0); windows_ssh_server never installs or uninstalls OpenSSH.' @{}; return }
    $svc = Get-Service -Name sshd -ErrorAction SilentlyContinue
    if (-not $svc) { Emit-Err 'not_found' 'OpenSSH Server (sshd service) is not installed on the target host. Install OpenSSH Server first (e.g. via windows_capability OpenSSH.Server~~~~0.0.1.0); windows_ssh_server never installs or uninstalls OpenSSH.' @{}; return }
    if (-not (Test-Path $CfgPath)) { Emit-Err 'not_found' ('sshd_config not found at ' + $CfgPath) @{}; return }

    $parsed = Get-SSHGlobals $CfgPath
    $curEff = Get-EffectiveDirectives $parsed
    $eff = @{}
    foreach ($k in @($curEff.Keys)) { $eff[$k] = $curEff[$k] }
    $presence = @{}
    foreach ($k in @($curEff.Presence.Keys)) { $presence[$k] = $curEff.Presence[$k] }
    if ($null -ne $DesiredPort) { $eff.Port = $DesiredPort }
    if ($null -ne $DesiredPW) { $eff.PasswordAuthentication = ($DesiredPW -eq 'yes') }
    if ($null -ne $DesiredPub) { $eff.PubkeyAuthentication = ($DesiredPub -eq 'yes') }
    if ($null -ne $DesiredPermit) { $eff.PermitEmptyPasswords = ($DesiredPermit -eq 'yes') }
    if ($null -ne $DesiredStrict) { $eff.StrictModes = ($DesiredStrict -eq 'yes') }
    if ($null -ne $DesiredListenAddresses) { $eff.ListenAddresses = @($DesiredListenAddresses) }
    if ($null -ne $DesiredAddressFamily) { $eff.AddressFamily = $DesiredAddressFamily; $presence['addressfamily'] = $true }
    if ($null -ne $DesiredProtocol) { $eff.Protocol = $DesiredProtocol; $presence['protocol'] = $true }
    if ($null -ne $DesiredKexAlgorithms) { $eff.KexAlgorithms = @($DesiredKexAlgorithms) }
    if ($null -ne $DesiredCiphers) { $eff.Ciphers = @($DesiredCiphers) }
    if ($null -ne $DesiredMACs) { $eff.MACs = @($DesiredMACs) }
    if ($null -ne $DesiredHostKeyAlgorithms) { $eff.HostKeyAlgorithms = @($DesiredHostKeyAlgorithms) }
    if ($null -ne $DesiredAuthenticationMethods) { $eff.AuthenticationMethods = @($DesiredAuthenticationMethods) }
    if ($null -ne $DesiredLogLevel) { $eff.LogLevel = $DesiredLogLevel; $presence['loglevel'] = $true }
    if ($null -ne $DesiredSyslogFacility) { $eff.SyslogFacility = $DesiredSyslogFacility; $presence['syslogfacility'] = $true }
    if ($null -ne $DesiredMaxAuthTries) { $eff.MaxAuthTries = $DesiredMaxAuthTries; $presence['maxauthtries'] = $true }
    if ($null -ne $DesiredMaxSessions) { $eff.MaxSessions = $DesiredMaxSessions; $presence['maxsessions'] = $true }
    if ($null -ne $DesiredMaxStartups) { $eff.MaxStartups = $DesiredMaxStartups; $presence['maxstartups'] = $true }
    if ($null -ne $DesiredLoginGraceTime) { $eff.LoginGraceTime = $DesiredLoginGraceTime; $presence['logingracetime'] = $true }
    if ($null -ne $DesiredClientAliveInterval) { $eff.ClientAliveInterval = $DesiredClientAliveInterval; $presence['clientaliveinterval'] = $true }
    if ($null -ne $DesiredClientAliveCountMax) { $eff.ClientAliveCountMax = $DesiredClientAliveCountMax; $presence['clientalivecountmax'] = $true }
    if ($null -ne $DesiredSubsystems) {
      $subs = @()
      foreach ($ds in @($DesiredSubsystems)) { $subs += @{ Name = ([string]$ds.name).Trim(); Command = ([string]$ds.command).Trim() } }
      $eff.Subsystems = @($subs)
    }
    $targetExtra = @($curEff.ExtraConfigLines)
    if ($null -ne $DesiredExtraConfigLines) { $targetExtra = @($DesiredExtraConfigLines) }
    $eff.ExtraConfigLines = @($targetExtra)
    $targetMatch = @($curEff.MatchBlocks)
    if ($null -ne $DesiredMatchBlocks) {
      $tm = @()
      foreach ($db in @($DesiredMatchBlocks)) {
        $dd = @{}
        foreach ($dk2 in @($db.directives.Keys)) { $dd[$dk2] = ([string]$db.directives[$dk2]).Trim() }
        $tm += @{ Criteria = ([string]$db.criteria).Trim(); Directives = $dd }
      }
      $targetMatch = @($tm)
    }
    $eff.MatchBlocks = @($targetMatch)
    $resolvedHostKeys = @()
    if ($null -ne $DesiredHostKeys) {
      foreach ($dk in @($DesiredHostKeys)) {
        $pp = [string]$dk.path
        if ($pp -eq '') { $pp = Join-Path $SSHDir ('ssh_host_' + [string]$dk.type + '_key') }
        $resolvedHostKeys += @{ Type = [string]$dk.type; Bits = $dk.bits; Path = $pp }
      }
      # Duplicate resolved paths (case-insensitive, incl. an explicit
      # path colliding with another entry's implicit default) fail
      # invalid_config here, before any key ensure/rotation: two
      # declared keys at one file would flip type on every apply.
      $seenResolvedPaths = @{}
      foreach ($rk in @($resolvedHostKeys)) {
        $rkKey = ([string]$rk.Path).ToLower()
        if ($seenResolvedPaths.ContainsKey($rkKey)) { Emit-Err 'invalid_config' ('host_keys contains duplicate resolved path ' + [string]$rk.Path + ' (validation failed)') @{}; return }
        $seenResolvedPaths[$rkKey] = $true
      }
      $eff.HostKeys = @($resolvedHostKeys | ForEach-Object { $_.Path })
    } else {
      $eff.HostKeys = @($curEff.HostKeys)
    }

    $oldHash = Get-CanonicalHash $curEff
    $newHash = Get-CanonicalHash $eff
    $configChanged = ($oldHash -ne $newHash)
    $restarted = $false

    # Host keys BEFORE the config write: declared keys are ensured at
    # their paths (temp-generate + strict repair before any swap), the
    # empty-list case keeps the missing-default-key safeguard so the
    # candidate still validates, and the null case keeps the legacy
    # ssh-keygen -A behavior. Rotation itself runs after the write.
    $Keygen = Get-KeygenExePath
    $fpBefore = ''
    if ($Keygen) {
      $fpParts = @()
      foreach ($rk in @($resolvedHostKeys)) {
        $inf = Get-HostKeyInfo $rk.Path $Keygen
        if ($inf) { $fpParts += ($rk.Path + '=' + $inf.Fingerprint) } else { $fpParts += ($rk.Path + '=missing') }
      }
      $fpParts += @((Get-HostKeyFingerprints $SSHDir $Keygen) | ForEach-Object { [string]$_ })
      $fpBefore = (($fpParts | Sort-Object) -join ',')
      if ($null -eq $DesiredHostKeys) {
        if ($DesiredRotateHostKeys) {
          foreach ($ht in @('rsa', 'ecdsa', 'ed25519')) {
            $null = Ensure-HostKeyFile $Keygen (Join-Path $SSHDir ('ssh_host_' + $ht + '_key')) $ht $null
          }
        } else {
          $have = @(Get-ChildItem -Path $SSHDir -Filter 'ssh_host_*_key' -ErrorAction SilentlyContinue | Where-Object { -not $_.Name.EndsWith('.pub') })
          if ($have.Count -eq 0) {
            & $Keygen -A 2>&1 | Out-Null
          }
          Repair-HostKeyAcls $SSHDir
        }
      } elseif (@($resolvedHostKeys).Count -eq 0) {
        $have = @(Get-ChildItem -Path $SSHDir -Filter 'ssh_host_*_key' -ErrorAction SilentlyContinue | Where-Object { -not $_.Name.EndsWith('.pub') })
        if ($have.Count -eq 0) {
          & $Keygen -A 2>&1 | Out-Null
        }
        Repair-HostKeyAcls $SSHDir
      } else {
        foreach ($rk in @($resolvedHostKeys)) {
          $null = Ensure-HostKeyFile $Keygen $rk.Path $rk.Type $rk.Bits
        }
      }
    }

    if ($configChanged) {
      $kept = @(Get-KeptGlobalLines @($parsed.Globals))
      $managed = @(Build-ManagedGlobalLines $eff $presence)
      $newLines = @($kept + $managed)
      if (@($targetExtra).Count -gt 0) {
        $newLines += '# BEGIN terraform windows_ssh_server extra_config'
        $newLines += @($targetExtra)
        $newLines += '# END terraform windows_ssh_server extra_config'
      }
      $finalTail = @($parsed.Tail)
      if ($null -ne $DesiredMatchBlocks) {
        $matchLines = @(Render-ManagedMatchLines @($targetMatch) @($parsed.ManagedMatchBlocks))
        if (@($matchLines).Count -gt 0) { $newLines += @($matchLines) }
        $finalTail = @($parsed.UnmanagedTail)
      }
      if ($parsed.Tail.Count -gt 0) { $newLines = @($newLines + $finalTail) }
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
        # F36: bounded validation — a hostile candidate must fail
        # loudly (invalid_config, temp removed by the catch below,
        # live config untouched) instead of hanging the session.
        $valCode = Invoke-SshdValidate $Sshd ('-t -f "' + $tmp + '"') 'candidate validation; live config untouched'
        if ($valCode -ne 0) {
          Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue
          Emit-Err 'invalid_config' ('sshd -t rejected the new sshd_config (exit ' + $valCode + '); live config untouched.') @{}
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
      $valCode = Invoke-SshdValidate $Sshd '-t' 'live recheck after write'
      if ($valCode -ne 0) {
        Emit-Err 'invalid_config' ('sshd -t rejects the live sshd_config after write (exit ' + $valCode + ').') @{}
        return
      }
    }

    # Rotation / bits+type regeneration after the config write, so a
    # rejected candidate never rotates keys. Every swap backs up the
    # live pair first; any failure restores ALL swaps of this apply.
    $hostKeyBackups = New-Object System.Collections.ArrayList
    $hostKeyChanged = $false
    if ($Keygen) {
      try {
        $regenList = @()
        if ($DesiredRotateHostKeys) {
          if ($null -ne $DesiredHostKeys) {
            if (@($resolvedHostKeys).Count -gt 0) { $regenList = @($resolvedHostKeys) }
          } else {
            foreach ($ht in @('rsa', 'ecdsa', 'ed25519')) {
              $regenList += @{ Type = $ht; Bits = $null; Path = (Join-Path $SSHDir ('ssh_host_' + $ht + '_key')) }
            }
          }
        }
        if ($null -ne $DesiredHostKeys) {
          foreach ($rk in @($resolvedHostKeys)) {
            $already = $false
            foreach ($rg in @($regenList)) { if ($rg.Path -eq $rk.Path) { $already = $true } }
            if ($already) { continue }
            $inf = Get-HostKeyInfo $rk.Path $Keygen
            $need = $false
            if ($inf) {
              if ($inf.Type -ne '' -and $inf.Type -ne $rk.Type) { $need = $true }
              if ($null -ne $rk.Bits -and $inf.Bits -gt 0 -and [int]$rk.Bits -ne $inf.Bits) { $need = $true }
            }
            if ($need) { $regenList += $rk }
          }
        }
        foreach ($rg in @($regenList)) {
          $bitsToUse = $rg.Bits
          if ($null -eq $bitsToUse) {
            $inf0 = Get-HostKeyInfo $rg.Path $Keygen
            if ($inf0 -and $inf0.Bits -gt 0) { $bitsToUse = $inf0.Bits }
          }
          $null = Invoke-HostKeyRegenerate $Keygen $rg.Path $rg.Type $bitsToUse $hostKeyBackups
        }
        if ($hostKeyBackups.Count -gt 0) {
          $valCode = Invoke-SshdValidate $Sshd '-t' 'live recheck after host key regeneration'
          if ($valCode -ne 0) { throw ('sshd -t rejects the live sshd_config after host key regeneration (exit ' + $valCode + ')') }
        }
      } catch {
        Restore-HostKeyBackups $hostKeyBackups
        throw
      }
      Clear-HostKeyBackups $hostKeyBackups
      if ($null -eq $DesiredHostKeys) { Repair-HostKeyAcls $SSHDir }
      $fpParts2 = @()
      foreach ($rk in @($resolvedHostKeys)) {
        $inf2 = Get-HostKeyInfo $rk.Path $Keygen
        if ($inf2) { $fpParts2 += ($rk.Path + '=' + $inf2.Fingerprint) } else { $fpParts2 += ($rk.Path + '=missing') }
      }
      $fpParts2 += @((Get-HostKeyFingerprints $SSHDir $Keygen) | ForEach-Object { [string]$_ })
      $fpAfter = (($fpParts2 | Sort-Object) -join ',')
      $hostKeyChanged = ($fpBefore -ne $fpAfter)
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

    $legacyFwRemoved = @()
    if ($null -ne $DesiredFW) {
      # #558/#654: the managed rule is addressed by its unique -Name
      # only, so same-DisplayName duplicates are never modified or
      # removed by the ensure/remove below (the one-time tightened
      # legacy migration is the one exception, gated by $SweepLegacy,
      # and it removes each fingerprint-matching legacy rule by its
      # own .Name). Lookup errors other than not-found, and removal
      # failures, throw into the outer catch (Emit-Err) instead of
      # being swallowed.
      if ($DesiredFW) {
        $uniqueFw = Get-FwRuleByName $FwRuleName
        if ($null -eq $uniqueFw) {
          New-NetFirewallRule -Name $FwRuleName -DisplayName $FwName -Direction Inbound -Protocol TCP -LocalPort $eff.Port -Action Allow -ErrorAction Stop | Out-Null
        } else {
          # Repair IN PLACE only (never remove+recreate): converge
          # every functional field of the existing unique rule to the
          # desired managed shape (issue #654). Main Set first
          # (widening: DisplayName, direction, action, profile, enabled,
          # edge traversal, local port), then the seven filter resets on
          # the re-fetched rule. Creation defaults (Any/Any) are the
          # desired shape: out-of-band narrowing of the unique rule is
          # widened back here. Group/Description are left untouched.
          # Filter resets pipe the FILTER object (rule | Get-*Filter |
          # Set-*Filter): piping the rule object itself does not bind
          # to the Set-*Filter cmdlets (lab-verified on Server 2025 —
          # "input object cannot be bound"). Binding failure is a
          # non-terminating pipeline error despite -ErrorAction Stop,
          # so the read-back convergence throw below is the backstop.
          Set-NetFirewallRule -Name $FwRuleName -NewDisplayName $FwName -Direction Inbound -Action Allow -Profile Any -Enabled True -EdgeTraversalPolicy Block -LocalPort $eff.Port -ErrorAction Stop | Out-Null
          $repairedFw = Get-FwRuleByName $FwRuleName
          if ($null -eq $repairedFw) { throw ('firewall rule vanished during repair: ' + $FwRuleName) }
          $repairedFw | Get-NetFirewallPortFilter | Set-NetFirewallPortFilter -Protocol TCP -LocalPort $eff.Port -RemotePort Any -ErrorAction Stop | Out-Null
          $repairedFw | Get-NetFirewallAddressFilter | Set-NetFirewallAddressFilter -LocalAddress Any -RemoteAddress Any -ErrorAction Stop | Out-Null
          $repairedFw | Get-NetFirewallApplicationFilter | Set-NetFirewallApplicationFilter -Program Any -ErrorAction Stop | Out-Null
          $repairedFw | Get-NetFirewallServiceFilter | Set-NetFirewallServiceFilter -Service Any -ErrorAction Stop | Out-Null
          $repairedFw | Get-NetFirewallInterfaceTypeFilter | Set-NetFirewallInterfaceTypeFilter -InterfaceType Any -ErrorAction Stop | Out-Null
          # Interface-alias + security resets (issue #688): widen an
          # out-of-band alias scope (e.g. Ethernet 2 only) or
          # user/computer security scope back to the unscoped creation
          # defaults, in the same repair-in-place pass. The read-back
          # convergence throw below is the backstop if a reset is
          # silently ineffective, exactly as for the filters above.
          $repairedFw | Get-NetFirewallInterfaceFilter | Set-NetFirewallInterfaceFilter -InterfaceAlias Any -ErrorAction Stop | Out-Null
          $repairedFw | Get-NetFirewallSecurityFilter | Set-NetFirewallSecurityFilter -Authentication NotRequired -Encryption NotRequired -OverrideBlockRules $false -LocalUser Any -RemoteUser Any -RemoteMachine Any -ErrorAction Stop | Out-Null
        }
        # Fail-loud convergence BEFORE the legacy sweep (review F2,
        # issue #688): if a filter reset above was silently ineffective
        # (or a freshly created rule deviates from the strict shape),
        # throw now — before any legacy rule is removed — so the sweep
        # stays armed and its removal descriptors/warnings are not lost
        # in Emit-Err on a retry. The read-back verify after the
        # service handling below remains as the final check.
        if (-not (Get-FirewallPresent $FwRuleName $eff.Port)) { throw ('firewall rule did not converge to the desired managed shape after repair: ' + $FwRuleName) }
        if ($SweepLegacy) {
          # One-time tightened legacy migration (#654): ONLY after the
          # unique rule exists in converged shape (create-before-remove
          # avoids any SSH gap) remove each fingerprint-matching legacy
          # rule individually by its .Name, capturing its descriptor
          # BEFORE removal for the apply warning, and verify it is
          # gone. Foreign same-DisplayName rules (any fingerprint
          # deviation, e.g. a scoped RemoteAddress, a Private profile,
          # a non-Any interface alias or a user/computer-scoped
          # security filter — issue #688) are untouched. A
          # still-present legacy rule throws into the
          # outer catch (Emit-Err).
          $legacyFwRules = @(Get-FwLegacyManagedRules $FwName $FwRuleName $eff.Port)
          foreach ($legacyFw in $legacyFwRules) {
            $legacyFwRemoved += $legacyFw
            Remove-NetFirewallRule -Name $legacyFw.Name -ErrorAction Stop
            if ($null -ne (Get-FwRuleByName $legacyFw.Name)) { throw ('legacy firewall rule still present after removal: ' + [string]$legacyFw.Name) }
          }
        }
      } else {
        $uniqueFw = Get-FwRuleByName $FwRuleName
        if ($null -ne $uniqueFw) {
          Remove-NetFirewallRule -Name $FwRuleName -ErrorAction Stop
          if ($null -ne (Get-FwRuleByName $FwRuleName)) { throw ('firewall rule still present after removal: ' + $FwRuleName) }
        }
        if ($SweepLegacy) {
          # #654 false-path legacy sweep: a pre-#581 deployment whose
          # first post-upgrade apply sets firewall_enabled=false must
          # not keep a fingerprint-matching legacy GUID rule opening
          # the port indefinitely while presence (judged by -Name only)
          # already reads false. Remove each fingerprint-matching rule
          # by its own .Name and verify absence, mirroring the
          # DesiredFW=true migration above.
          $legacyFwRules = @(Get-FwLegacyManagedRules $FwName $FwRuleName $eff.Port)
          foreach ($legacyFw in $legacyFwRules) {
            $legacyFwRemoved += $legacyFw
            Remove-NetFirewallRule -Name $legacyFw.Name -ErrorAction Stop
            if ($null -ne (Get-FwRuleByName $legacyFw.Name)) { throw ('legacy firewall rule still present after removal: ' + [string]$legacyFw.Name) }
          }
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
        # observes 'running' (pre-stop read-back). That is no longer
        # silently persisted: the envelope carries detached_action=stop
        # and the Go layer verifies the stop landed (bounded inverse
        # poll, F23a) before returning success, then reports stopped.
        # Never Stop-Service inline here — always via the detached helper.
        $pendingStop = $true
        $stopScheduled = $true
      }
    }
    if (($configChanged -or $hostKeyChanged) -and -not $stopScheduled) {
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
    $eff2 = Get-EffectiveDirectives $parsed2
    $info = Get-ServiceInfo
    $fw = Get-FirewallPresent $FwRuleName $eff2.Port
    # #654 fail-loud convergence: DesiredFW=true demands the FULL strict
    # shape on the unique rule (identical set to Get-FirewallPresent and
    # to the in-place repair above). If the rule still does not converge
    # (e.g. a filter reset was silently ineffective), throw into the
    # outer catch (Emit-Err) BEFORE the detached dispatch below, so the
    # provider persists no state claiming firewall_enabled=true over a
    # drifted rule.
    if ($DesiredFW -and -not $fw) { throw ('firewall rule did not converge to the desired managed shape after repair: ' + $FwRuleName) }
    $keys = Read-ManagedKeys $SSHDir $AdminKeys
    $fps = @(Get-HostKeyFingerprints $SSHDir $Keygen)
    $data = Get-ObservedData $parsed2 $SSHDir $Keygen $AdminKeys $FwRuleName
    $data['restarted'] = $restarted
    # F23a: surface the detached intent explicitly (stop was previously
    # indistinguishable from none: $restarted stays $false for a stop).
    # The Go layer consumes detached_action and verifies the detached
    # restart/stop actually landed before reporting success.
    $detachedAction = 'none'
    if ($pendingStop) { $detachedAction = 'stop' } elseif ($pendingRestart) { $detachedAction = 'restart' }
    $data['detached_action'] = $detachedAction
    # #654: migration descriptors captured before removal (empty when
    # the sweep did not run or matched nothing); the Go layer surfaces
    # them on the returned state for the provider's apply-time warning.
    $data['legacy_firewall_removed'] = @($legacyFwRemoved)
    # Dispatch the detached stop/restart only now (R2): launching here,
    # immediately before Emit-OK, starts the 5 s delay at envelope flush.
    # Stop wins over restart: pendingRestart is only set when no stop is
    # scheduled, and -Stop is bound to pendingStop. A launch failure
    # throws (-ErrorAction Stop in the helper) into the outer catch and
    # surfaces as Emit-Err instead of failing silently (R1).
    if ($pendingStop -or $pendingRestart) {
      Invoke-DetachedSshdRestart -Stop:$pendingStop
    }
    Emit-OK $data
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
    $FwName = ` + sshServerFirewallDisplayNamePS + `
    $FwRuleName = ` + sshServerFirewallRuleNamePS + `
    $SweepLegacy = @@FWSWEEP@@
    $legacyFwRemoved = @()
    $pendingRestart = $false
    $Sshd = Get-SshdExePath
    if (-not $Sshd) { Emit-Err 'not_found' 'OpenSSH Server (sshd.exe) is not installed on the target host. Install OpenSSH Server first (e.g. via windows_capability OpenSSH.Server~~~~0.0.1.0); windows_ssh_server never installs or uninstalls OpenSSH.' @{}; return }
    $svc = Get-Service -Name sshd -ErrorAction SilentlyContinue
    if (-not $svc) { Emit-Err 'not_found' 'OpenSSH Server (sshd service) is not installed on the target host. Install OpenSSH Server first (e.g. via windows_capability OpenSSH.Server~~~~0.0.1.0); windows_ssh_server never installs or uninstalls OpenSSH.' @{}; return }

    if (Test-Path $CfgPath) {
      # Safeguard BEFORE the candidate validates: stripping every
      # HostKey line must still leave default key files for sshd -t.
      $DelKeygen = Get-KeygenExePath
      if ($DelKeygen) {
        $haveKeys = @(Get-ChildItem -Path $SSHDir -Filter 'ssh_host_*_key' -ErrorAction SilentlyContinue | Where-Object { -not $_.Name.EndsWith('.pub') })
        if ($haveKeys.Count -eq 0) {
          & $DelKeygen -A 2>&1 | Out-Null
        }
        Repair-HostKeyAcls $SSHDir
      }
      $parsed = Get-SSHGlobals $CfgPath
      $curEff = Get-EffectiveDirectives $parsed
      $eff = @{}
      foreach ($k in @($curEff.Keys)) { $eff[$k] = $curEff[$k] }
      $eff.Port = 22
      $eff.PasswordAuthentication = $true
      $eff.PubkeyAuthentication = $true
      $eff.PermitEmptyPasswords = $false
      $eff.StrictModes = $true
      $eff.ListenAddresses = @()
      $eff.AddressFamily = 'any'
      $eff.Protocol = '2'
      $eff.KexAlgorithms = @()
      $eff.Ciphers = @()
      $eff.MACs = @()
      $eff.HostKeyAlgorithms = @()
      $eff.HostKeys = @()
      $eff.AuthenticationMethods = @()
      $eff.LogLevel = 'INFO'
      $eff.SyslogFacility = 'AUTH'
      $eff.MaxAuthTries = 6
      $eff.MaxSessions = 10
      $eff.MaxStartups = '10:30:100'
      $eff.LoginGraceTime = 120
      $eff.ClientAliveInterval = 0
      $eff.ClientAliveCountMax = 3
      $eff.Subsystems = @()
      $eff.ExtraConfigLines = @()
      $eff.MatchBlocks = @()
      $oldHash = Get-CanonicalHash $curEff
      $newHash = Get-CanonicalHash $eff
      if ($oldHash -ne $newHash) {
        $managed = @('Port 22', 'PasswordAuthentication yes', 'PubkeyAuthentication yes', 'PermitEmptyPasswords no', 'StrictModes yes')
        $kept = @(Get-KeptGlobalLines @($parsed.Globals))
        $newLines = @($kept + $managed)
        $finalTail = @($parsed.UnmanagedTail)
        if ($parsed.Tail.Count -gt 0) { $newLines = @($newLines + $finalTail) }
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
          # F36: bounded validation (Delete twin of the apply site).
          $valCode = Invoke-SshdValidate $Sshd ('-t -f "' + $tmp + '"') 'candidate validation of restored config; live config untouched'
          if ($valCode -ne 0) {
            Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue
            Emit-Err 'invalid_config' ('sshd -t rejected the restored sshd_config (exit ' + $valCode + ').') @{}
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

    # Firewall teardown (#558/#654): remove only rules addressed by
    # their own -Name — the deterministic unique rule, then (only when
    # $SweepLegacy, the provider-computed one-time migration gate) any
    # tightened-fingerprint legacy duplicates (pre-#581 deployments that
    # never applied with the once-marker consumed) individually by
    # .Name, capturing each descriptor BEFORE removal for the destroy
    # warning. Removal failures throw into the outer catch (Emit-Err)
    # and absence is re-verified by -Name; foreign same-DisplayName
    # rules with any fingerprint deviation are untouched. The shape
    # port is the effective port from the live config ($curEff, captured
    # before the restore above), defaulting to 22 when no config was
    # present. This stays at the historical firewall-removal position
    # (R2 ordering preserved).
    $legacyFwPort = 22
    if ($null -ne $curEff) { $legacyFwPort = $curEff.Port }
    $uniqueFw = Get-FwRuleByName $FwRuleName
    if ($null -ne $uniqueFw) {
      Remove-NetFirewallRule -Name $FwRuleName -ErrorAction Stop
      if ($null -ne (Get-FwRuleByName $FwRuleName)) { throw ('firewall rule still present after removal: ' + $FwRuleName) }
    }
    if ($SweepLegacy) {
      $legacyFwRules = @(Get-FwLegacyManagedRules $FwName $FwRuleName $legacyFwPort)
      foreach ($legacyFw in $legacyFwRules) {
        $legacyFwRemoved += $legacyFw
        Remove-NetFirewallRule -Name $legacyFw.Name -ErrorAction Stop
        if ($null -ne (Get-FwRuleByName $legacyFw.Name)) { throw ('legacy firewall rule still present after removal: ' + [string]$legacyFw.Name) }
      }
    }

    $cur = Get-Service -Name sshd -ErrorAction SilentlyContinue
    if ($cur -and $cur.Status -ne 'Running') { Start-Service -Name sshd -ErrorAction Stop }

    # F23a: surface the detached intent in the envelope (delete
    # previously emitted only @{deleted=$true}); the Go layer consumes
    # detached_action and verifies the restart landed before success.
    # Computed before the dispatch so only the closing brace stands
    # between the invocation and Emit-OK (R2 schedule pin).
    $detachedAction = 'none'
    if ($pendingRestart) { $detachedAction = 'restart' }
    # Dispatch the detached restart only now (R2): launching here,
    # immediately before Emit-OK, starts the 5 s delay at envelope flush.
    # A launch failure throws (-ErrorAction Stop in the helper) into the
    # outer catch and surfaces as Emit-Err instead of failing silently.
    if ($pendingRestart) {
      Invoke-DetachedSshdRestart
    }

    Emit-OK @{ deleted = $true; detached_action = $detachedAction; legacy_firewall_removed = @($legacyFwRemoved) }
  } catch {
    Emit-Err (Classify-SSHServer $_.Exception.Message) $_.Exception.Message @{}
  }
}
`

// buildApplyScript renders the apply script for the given input. Nil
// pointer/slice fields become $null (leave the host value untouched);
// non-nil slices (even empty) render as literal arrays (authoritative;
// empty strips the directive/segment). Every user-supplied string goes
// through psQuote.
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
	// Issue #654 sweep gate: nil/false render $false (safe default for
	// direct callers); only an explicit true sweeps.
	fwSweep := "$false"
	if input.LegacyFirewallSweep != nil && *input.LegacyFirewallSweep {
		fwSweep = "$true"
	}
	keys := "$null"
	if input.AuthorizedKeys != nil {
		parts := make([]string, 0, len(input.AuthorizedKeys))
		for u, k := range input.AuthorizedKeys {
			parts = append(parts, psQuote(u)+" = "+psQuote(k))
		}
		keys = "@{" + strings.Join(parts, "; ") + "}"
	}
	strPtr := func(s *string) string {
		if s == nil {
			return "$null"
		}
		return psQuote(*s)
	}
	intPtr := func(n *int64) string {
		if n == nil {
			return "$null"
		}
		return strconv.FormatInt(*n, 10)
	}
	strList := func(list []string) string {
		if list == nil {
			return "$null"
		}
		return psQuoteList(list)
	}
	subsystems := "$null"
	if input.Subsystems != nil {
		parts := make([]string, 0, len(input.Subsystems))
		for _, s := range input.Subsystems {
			parts = append(parts, "@{name = "+psQuote(s.Name)+"; command = "+psQuote(s.Command)+"}")
		}
		subsystems = "@(" + strings.Join(parts, ", ") + ")"
		if len(parts) == 0 {
			subsystems = "@()"
		}
	}
	matchBlocks := "$null"
	if input.MatchBlocks != nil {
		parts := make([]string, 0, len(input.MatchBlocks))
		for _, b := range input.MatchBlocks {
			dkeys := make([]string, 0, len(b.Directives))
			for k := range b.Directives {
				dkeys = append(dkeys, k)
			}
			sort.Strings(dkeys)
			dparts := make([]string, 0, len(dkeys))
			for _, k := range dkeys {
				dparts = append(dparts, psQuote(k)+" = "+psQuote(b.Directives[k]))
			}
			parts = append(parts, "@{criteria = "+psQuote(b.Criteria)+"; directives = @{"+strings.Join(dparts, "; ")+"}}")
		}
		matchBlocks = "@(" + strings.Join(parts, ", ") + ")"
		if len(parts) == 0 {
			matchBlocks = "@()"
		}
	}
	hostKeys := "$null"
	if input.HostKeys != nil {
		parts := make([]string, 0, len(input.HostKeys))
		for _, hk := range input.HostKeys {
			parts = append(parts, "@{type = "+psQuote(hk.Type)+"; bits = "+intPtr(hk.Bits)+"; path = "+psQuote(hk.Path)+"}")
		}
		hostKeys = "@(" + strings.Join(parts, ", ") + ")"
		if len(parts) == 0 {
			hostKeys = "@()"
		}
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
		"@@FWSWEEP@@", fwSweep,
		"@@KEYS@@", keys,
		"@@KEX@@", strList(input.KexAlgorithms),
		"@@CIPHERS@@", strList(input.Ciphers),
		"@@MACS@@", strList(input.MACs),
		"@@HKA@@", strList(input.HostKeyAlgorithms),
		"@@AUTHMETHODS@@", strList(input.AuthenticationMethods),
		"@@LISTEN@@", strList(input.ListenAddresses),
		"@@ADDRFAM@@", strPtr(input.AddressFamily),
		"@@PROTO@@", strPtr(input.Protocol),
		"@@LOGLEVEL@@", strPtr(input.LogLevel),
		"@@SYSLOG@@", strPtr(input.SyslogFacility),
		"@@MAXAUTHTRIES@@", intPtr(input.MaxAuthTries),
		"@@MAXSESSIONS@@", intPtr(input.MaxSessions),
		"@@MAXSTARTUPS@@", strPtr(input.MaxStartups),
		"@@LOGINGRACE@@", intPtr(input.LoginGraceTime),
		"@@CAI@@", intPtr(input.ClientAliveInterval),
		"@@CACM@@", intPtr(input.ClientAliveCountMax),
		"@@SUBSYSTEMS@@", subsystems,
		"@@EXTRA@@", strList(input.ExtraConfigLines),
		"@@MATCHBLOCKS@@", matchBlocks,
		"@@HOSTKEYS@@", hostKeys,
		"@@ROTATE@@", "$"+psBool(input.RotateHostKeys),
	)
	return repl.Replace(psSSHServerHeader + psSSHServerDetachedRestart + psSSHServerHostKeyHelpers + psSSHServerApplyBody)
}

// buildDeleteScript renders the delete script with the issue-#654
// legacy-sweep gate (@@FWSWEEP@@ -> $true/$false).
func buildDeleteScript(sweepLegacy bool) string {
	return strings.Replace(psSSHServerHeader+psSSHServerDetachedRestart+psSSHServerDeleteBody,
		"@@FWSWEEP@@", "$"+psBool(sweepLegacy), 1)
}

// parseSSHServerData unmarshals envelope data into sshServerData.
func parseSSHServerData(resp *sshServerPSResponse) (*sshServerData, error) {
	var data sshServerData
	if err := json.Unmarshal(resp.Data, &data); err != nil {
		return nil, NewSSHServerError(SSHServerErrorUnknown,
			"failed to parse sshd response data", err, nil)
	}
	return &data, nil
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
// before sshd drops the transport. The envelope carries
// detached_action=restart|stop|none (F23a) and this method CONSUMES it:
// for restart/stop it verifies the detached action actually landed
// (bounded, ctx-aware tiered poll in ssh_server_verify.go; first probe
// only after the 5 s fuse plus margin, parked sessions drained) before
// returning success, and a restart returns the post-restart fresh
// read-back state (T1) instead of the pre-restart envelope state. If
// sshd never returns (or never stops), Create fails loudly with an
// SSHServerError naming the restart-log path and persists no state
// (the provider returns on error before State.Set). detached_action=
// none (no-op applies) skips verification entirely.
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
	data, err := parseSSHServerData(resp)
	if err != nil {
		return nil, fmt.Errorf("ssh_server create: %w", err)
	}
	st := stateFromData(data)
	if action := detachedActionOf(data); action != sshServerDetachedActionNone {
		verified, verr := s.verifyDetachedAction(ctx, "create", action, st)
		if verr != nil {
			return nil, fmt.Errorf("ssh_server create: %w", verr)
		}
		// Issue #654: the verified state is a fresh post-restart read-back
		// (or a stop copy) that never carries the apply envelope's
		// migration descriptors — re-attach them so restart-applies keep
		// their per-rule warnings.
		verified.LegacyFirewallRemoved = st.LegacyFirewallRemoved
		return verified, nil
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
// The envelope carries detached_action=restart|stop|none (F23a) and this
// method CONSUMES it exactly like Create: restart/stop are verified
// (bounded, ctx-aware tiered poll in ssh_server_verify.go) before
// success is reported, a restart returns the post-restart fresh
// read-back, and a stop that does not land fails loudly instead of
// persisting a false running state. Port/auth changes may drop the
// provider's own SSH session: the apply completes server-side first,
// then the client reconnects with the new endpoint/credentials (for a
// port change the authenticated tier is skipped by design and the
// banner/fingerprint tier proves sshd returned on the new port — see
// ssh_server_verify.go); never stop sshd inline.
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
	data, err := parseSSHServerData(resp)
	if err != nil {
		return nil, fmt.Errorf("ssh_server update: %w", err)
	}
	st := stateFromData(data)
	if action := detachedActionOf(data); action != sshServerDetachedActionNone {
		verified, verr := s.verifyDetachedAction(ctx, "update", action, st)
		if verr != nil {
			return nil, fmt.Errorf("ssh_server update: %w", verr)
		}
		// Issue #654: re-attach the apply envelope's migration
		// descriptors (see Create).
		verified.LegacyFirewallRemoved = st.LegacyFirewallRemoved
		return verified, nil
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
// Emit-OK, and the delete envelope carries
// detached_action=restart|none (F23a, previously only {deleted=true}).
// Delete CONSUMES it: a restart is verified (bounded, ctx-aware tiered
// poll in ssh_server_verify.go) before success is reported, and a
// restart that never lands fails Delete loudly naming the
// %SystemRoot%\Temp\terraform-windows_ssh_server-sshd-restart.log path
// instead of reporting teardown over a dead sshd. sweepLegacy gates
// the issue-#654 tightened legacy sweep after the unique-rule removal;
// the removed descriptors are returned for the provider's warning.
//
// Godoc: SSHServerClient.Delete implementation.
func (s *SSHServerClientImpl) Delete(ctx context.Context, sweepLegacy bool) ([]SSHServerLegacyFirewallRuleRemoved, error) {
	resp, err := s.runScript(ctx, "delete", buildDeleteScript(sweepLegacy))
	if err != nil {
		return nil, fmt.Errorf("ssh_server delete: %w", err)
	}
	var delData sshServerDeleteData
	if err := json.Unmarshal(resp.Data, &delData); err != nil {
		return nil, fmt.Errorf("ssh_server delete: %w", NewSSHServerError(SSHServerErrorUnknown,
			"failed to parse sshd delete response data", err, nil))
	}
	if action := detachedActionOfDeleteData(&delData); action != sshServerDetachedActionNone {
		if _, verr := s.verifyDetachedAction(ctx, "delete", action, nil); verr != nil {
			return nil, fmt.Errorf("ssh_server delete: %w", verr)
		}
	}
	return sshServerLegacyRemovedFromJSON(delData.LegacyFirewallRemoved), nil
}
