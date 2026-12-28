// Package winclient defines the SSHServerClient interface and associated
// types for managing the OpenSSH Server (sshd) on a remote Windows host
// over SSH.
//
// Scope: sshd_config global directives (legacy five Port,
// PasswordAuthentication, PubkeyAuthentication, PermitEmptyPasswords,
// StrictModes, plus the enhanced advanced directives), host keys
// (ssh-keygen.exe, SYSTEM-owned with strict ACLs), per-user authorized_keys
// (administrators_authorized_keys vs %USERPROFILE%\.ssh\authorized_keys with
// strict ACLs), managed Match blocks, an extra-lines escape hatch,
// subsystems, the sshd service state/startup (Set-Service/Start-Service)
// and the inbound firewall rule (New-NetFirewallRule). File:
// $env:ProgramData\ssh\sshd_config.
//
// Spec alignment: windows_ssh_server enhancement spec (issue #520) on the
// delivered #515 baseline (issue #494). All #515 behavior is preserved;
// the enhanced surface is additive (no attribute removed, renamed,
// retyped, made required, or given ForceNew).
//
// Singleton: the host has exactly one sshd configuration. The Terraform
// resource ID is the fixed string "sshd".
package winclient

import (
	"context"
)

// ---------------------------------------------------------------------------
// SSHServer startup / state enums
// ---------------------------------------------------------------------------

// Supported sshd service startup types (Set-Service StartupType).
const (
	// SSHServerStartupAutomatic starts sshd at boot.
	SSHServerStartupAutomatic = "Automatic"
	// SSHServerStartupManual starts sshd on demand.
	SSHServerStartupManual = "Manual"
	// SSHServerStartupDisabled prevents sshd from starting.
	SSHServerStartupDisabled = "Disabled"
)

// Supported sshd service desired states.
const (
	// SSHServerStateRunning wants the sshd service running.
	SSHServerStateRunning = "running"
	// SSHServerStateStopped wants the sshd service stopped.
	SSHServerStateStopped = "stopped"
)

// SSHServerSingletonID is the fixed Terraform resource ID and import ID of
// the singleton windows_ssh_server resource.
const SSHServerSingletonID = "sshd"

// ---------------------------------------------------------------------------
// Enhanced-spec defaults and enums (issue #520 gaps 2-4)
// ---------------------------------------------------------------------------
//
// Scalar gap-4 attributes are Optional+Computed with the sshd built-in
// default as the effective value when the directive line is absent.
// Removal of a scalar = set the documented default-equivalent value
// (the canonical hash is default-based, so no rewrite loop occurs).
// Algorithm/list attributes instead carry presence semantics (absent =
// no directive line; see SSHServerInput).
const (
	// SSHServerDefaultAddressFamily is the effective AddressFamily when
	// the directive is absent.
	SSHServerDefaultAddressFamily = "any"
	// SSHServerDefaultProtocol is the effective Protocol when absent.
	// Only "2" is supported by Win32-OpenSSH.
	SSHServerDefaultProtocol = "2"
	// SSHServerDefaultLogLevel is the effective LogLevel when absent.
	SSHServerDefaultLogLevel = "INFO"
	// SSHServerDefaultSyslogFacility is the effective SyslogFacility
	// when absent.
	SSHServerDefaultSyslogFacility = "AUTH"
	// SSHServerDefaultMaxStartups is the effective MaxStartups when
	// absent.
	SSHServerDefaultMaxStartups = "10:30:100"
	// SSHServerDefaultMaxAuthTries is the effective MaxAuthTries when
	// absent.
	SSHServerDefaultMaxAuthTries = 6
	// SSHServerDefaultMaxSessions is the effective sshd MaxSessions
	// when absent (NOT the provider client-pool setting).
	SSHServerDefaultMaxSessions = 10
	// SSHServerDefaultLoginGraceTime is the effective LoginGraceTime in
	// seconds when absent.
	SSHServerDefaultLoginGraceTime = 120
	// SSHServerDefaultClientAliveInterval is the effective
	// ClientAliveInterval when absent (0 = disabled, the sshd default).
	SSHServerDefaultClientAliveInterval = 0
	// SSHServerDefaultClientAliveCountMax is the effective
	// ClientAliveCountMax when absent.
	SSHServerDefaultClientAliveCountMax = 3
)

// Supported AddressFamily values (exact lowercase).
const (
	SSHServerAddressFamilyAny   = "any"
	SSHServerAddressFamilyInet  = "inet"
	SSHServerAddressFamilyInet6 = "inet6"
)

// Supported Protocol values. Only "2" is supported by Win32-OpenSSH.
const SSHServerProtocol2 = "2"

// Supported LogLevel values (uppercase; read normalized uppercase).
const (
	SSHServerLogLevelQuiet   = "QUIET"
	SSHServerLogLevelFatal   = "FATAL"
	SSHServerLogLevelError   = "ERROR"
	SSHServerLogLevelInfo    = "INFO"
	SSHServerLogLevelVerbose = "VERBOSE"
	SSHServerLogLevelDebug   = "DEBUG"
	SSHServerLogLevelDebug1  = "DEBUG1"
	SSHServerLogLevelDebug2  = "DEBUG2"
	SSHServerLogLevelDebug3  = "DEBUG3"
)

// Supported SyslogFacility values (uppercase; read normalized uppercase).
const (
	SSHServerSyslogFacilityAuth   = "AUTH"
	SSHServerSyslogFacilityDaemon = "DAEMON"
	SSHServerSyslogFacilityUser   = "USER"
	SSHServerSyslogFacilityLocal0 = "LOCAL0"
	SSHServerSyslogFacilityLocal1 = "LOCAL1"
	SSHServerSyslogFacilityLocal2 = "LOCAL2"
	SSHServerSyslogFacilityLocal3 = "LOCAL3"
	SSHServerSyslogFacilityLocal4 = "LOCAL4"
	SSHServerSyslogFacilityLocal5 = "LOCAL5"
	SSHServerSyslogFacilityLocal6 = "LOCAL6"
	SSHServerSyslogFacilityLocal7 = "LOCAL7"
)

// Supported managed host-key types (ssh-keygen -t).
const (
	SSHServerHostKeyTypeRSA     = "rsa"
	SSHServerHostKeyTypeECDSA   = "ecdsa"
	SSHServerHostKeyTypeED25519 = "ed25519"
)

// SSHServerManagedGlobalDirectives maps every Terraform-managed global
// attribute (snake_case) to its canonical sshd_config keyword. Used for
// stripping kept lines on render, reverse parsing, Delete strip set and
// extra_config_lines keyword rejection. Order matches the spec table.
var SSHServerManagedGlobalDirectives = map[string]string{
	"port":                    "Port",
	"password_authentication": "PasswordAuthentication",
	"pubkey_authentication":   "PubkeyAuthentication",
	"permit_empty_passwords":  "PermitEmptyPasswords",
	"strict_modes":            "StrictModes",
	"listen_addresses":        "ListenAddress",
	"address_family":          "AddressFamily",
	"protocol":                "Protocol",
	"kex_algorithms":          "KexAlgorithms",
	"ciphers":                 "Ciphers",
	"macs":                    "MACs",
	"host_key_algorithms":     "HostKeyAlgorithms",
	"host_keys":               "HostKey",
	"authentication_methods":  "AuthenticationMethods",
	"log_level":               "LogLevel",
	"syslog_facility":         "SyslogFacility",
	"max_auth_tries":          "MaxAuthTries",
	"max_sessions":            "MaxSessions",
	"max_startups":            "MaxStartups",
	"login_grace_time":        "LoginGraceTime",
	"client_alive_interval":   "ClientAliveInterval",
	"client_alive_count_max":  "ClientAliveCountMax",
	"subsystems":              "Subsystem",
}

// SSHServerMatchDirectiveNames maps every legal match_blocks.directives
// map key (snake_case) to its canonical sshd keyword. Any other key is
// rejected pre-flight; `include` is deliberately excluded (file
// inclusion is an escape-hatch concern; extra_config_lines is the
// global lever). sshd -t remains the final arbiter for values.
var SSHServerMatchDirectiveNames = map[string]string{
	"password_authentication":        "PasswordAuthentication",
	"pubkey_authentication":          "PubkeyAuthentication",
	"permit_empty_passwords":         "PermitEmptyPasswords",
	"kbd_interactive_authentication": "KbdInteractiveAuthentication",
	"hostbased_authentication":       "HostbasedAuthentication",
	"gssapi_authentication":          "GSSAPIAuthentication",
	"ignore_rhosts":                  "IgnoreRhosts",
	"authentication_methods":         "AuthenticationMethods",
	"authorized_keys_file":           "AuthorizedKeysFile",
	"authorized_principals_file":     "AuthorizedPrincipalsFile",
	"banner":                         "Banner",
	"chroot_directory":               "ChrootDirectory",
	"force_command":                  "ForceCommand",
	"gateway_ports":                  "GatewayPorts",
	"log_level":                      "LogLevel",
	"max_auth_tries":                 "MaxAuthTries",
	"max_sessions":                   "MaxSessions",
	"permit_root_login":              "PermitRootLogin",
	"permit_tunnel":                  "PermitTunnel",
	"permit_open":                    "PermitOpen",
	"permit_listen":                  "PermitListen",
	"permit_tty":                     "PermitTTY",
	"allow_agent_forwarding":         "AllowAgentForwarding",
	"allow_tcp_forwarding":           "AllowTcpForwarding",
	"allow_stream_local_forwarding":  "AllowStreamLocalForwarding",
	"x11_forwarding":                 "X11Forwarding",
	"x11_display_offset":             "X11DisplayOffset",
	"x11_use_localhost":              "X11UseLocalhost",
	"accept_env":                     "AcceptEnv",
	"ip_qos":                         "IPQoS",
	"permit_user_rc":                 "PermitUserRC",
	"stream_local_bind_mask":         "StreamLocalBindMask",
	"stream_local_bind_unmask":       "StreamLocalBindUnmask",
}

// ---------------------------------------------------------------------------
// SSHServerErrorKind
// ---------------------------------------------------------------------------

// SSHServerErrorKind categorises errors returned by SSHServerClient operations.
type SSHServerErrorKind string

const (
	// SSHServerErrorInvalidConfig is returned when the effective
	// sshd_config fails `sshd -t` validation. The write must be rolled
	// back and sshd never restarted with the invalid config.
	SSHServerErrorInvalidConfig = "invalid_config"

	// SSHServerErrorPermission is returned when the caller lacks Local
	// Administrator rights (sshd_config/host-key writes, service
	// control, firewall rules all require elevation).
	SSHServerErrorPermission = "permission_denied"

	// SSHServerErrorNotFound is returned when sshd (config, service or
	// host keys) is absent on the target host.
	SSHServerErrorNotFound = "not_found"

	// SSHServerErrorUnknown is returned for unrecognised PowerShell
	// errors or unexpected SSH transport failures.
	SSHServerErrorUnknown = "unknown"
)

// ---------------------------------------------------------------------------
// SSHServerError
// ---------------------------------------------------------------------------

// SSHServerError is the structured error type returned by all
// SSHServerClient methods.
type SSHServerError = ResourceError

// NewSSHServerError constructs a *SSHServerError. Pass nil cause when no
// underlying error exists. ctx may be nil.
func NewSSHServerError(kind SSHServerErrorKind, message string, cause error, ctx map[string]string) *SSHServerError {
	return NewResourceError("windows_ssh_server", string(kind), message, cause, ctx)
}

// IsSSHServerError reports whether err is a *SSHServerError with the given kind.
func IsSSHServerError(err error, kind SSHServerErrorKind) bool {
	return IsResourceError(err, "windows_ssh_server", string(kind))
}

// Sentinel errors for use with errors.Is.
var (
	// ErrSSHServerInvalidConfig is the sentinel for SSHServerErrorInvalidConfig.
	ErrSSHServerInvalidConfig = &SSHServerError{Resource: "windows_ssh_server", Kind: SSHServerErrorInvalidConfig}

	// ErrSSHServerPermission is the sentinel for SSHServerErrorPermission.
	ErrSSHServerPermission = &SSHServerError{Resource: "windows_ssh_server", Kind: SSHServerErrorPermission}

	// ErrSSHServerNotFound is the sentinel for SSHServerErrorNotFound.
	ErrSSHServerNotFound = &SSHServerError{Resource: "windows_ssh_server", Kind: SSHServerErrorNotFound}

	// ErrSSHServerUnknown is the sentinel for SSHServerErrorUnknown.
	ErrSSHServerUnknown = &SSHServerError{Resource: "windows_ssh_server", Kind: SSHServerErrorUnknown}
)

// ---------------------------------------------------------------------------
// Enhanced element types (subsystems, Match blocks, host keys)
// ---------------------------------------------------------------------------

// SSHServerSubsystem is one Subsystem directive ({name, command}),
// rendered as `Subsystem <name> <command>` in list/file order.
type SSHServerSubsystem struct {
	// Name is the subsystem name (e.g. sftp).
	Name string

	// Command is the subsystem command path/tokens rendered verbatim
	// after the name (single line).
	Command string
}

// SSHServerMatchBlock is one Match block ({criteria, directives}).
// Directives maps a snake_case key from SSHServerMatchDirectiveNames to
// its raw single-line value string.
type SSHServerMatchBlock struct {
	// Criteria is the text after the Match keyword (e.g. "Group
	// administrators"). Identity is the criteria after trim +
	// whitespace-collapse, compared case-insensitively.
	Criteria string

	// Directives maps snake_case-directive-key -> value string.
	Directives map[string]string
}

// SSHServerHostKeyInput is one desired host key (input side). Bits and
// Path are omittable: nil Bits preserves an existing key's size (or
// generates with the provider default: rsa 3072, ecdsa 256); empty Path
// uses %ProgramData%\ssh\ssh_host_<type>_key.
type SSHServerHostKeyInput struct {
	// Type is the ssh-keygen key type (rsa|ecdsa|ed25519).
	Type string

	// Bits is the desired key size. Nil leaves the on-disk key's size
	// untouched. MUST be nil for ed25519 (rejected pre-flight).
	Bits *int64

	// Path is the absolute Windows private-key path (public key is
	// path + ".pub"). Empty uses the default ssh_host_<type>_key path.
	Path string
}

// SSHServerHostKey is one observed host key (state side): type, bits and
// SHA256 fingerprint parsed from `ssh-keygen -l`, the absolute
// private-key path, and the full .pub contents.
type SSHServerHostKey struct {
	// Type is the key type as reported by ssh-keygen -l (normalized
	// lowercase where mappable: rsa|ecdsa|ed25519).
	Type string

	// Bits is the bit size as reported by ssh-keygen -l (first field).
	Bits int64

	// Path is the absolute private-key path (.pub sibling holds the
	// public key).
	Path string

	// Fingerprint is the SHA256 token parsed from ssh-keygen -l.
	Fingerprint string

	// PublicKey is the full contents of the .pub file (public
	// material, not sensitive).
	PublicKey string
}

// ---------------------------------------------------------------------------
// SSHServerInput — desired state for Create/Update
// ---------------------------------------------------------------------------

// SSHServerInput carries the parameters for SSHServerClient.Create and
// SSHServerClient.Update calls.
//
// Pointer fields distinguish "unset" (nil: leave the host value untouched)
// from an explicit zero value. AuthorizedKeys maps a Windows username to
// newline-separated authorized public keys; a nil map leaves all key files
// untouched.
//
// Enhanced list fields follow the same rule: a nil slice leaves the host
// presence/value untouched; a non-nil slice (even empty) is authoritative
// (empty strips the directive/segment). Scalar gap-4 fields are pointers:
// nil = untouched, non-nil = set (removal = set the sshd-default value).
// HostKeyRegenerateOnChange is the provider-side rotation token (never
// written to sshd_config, never host-observed); the provider layer derives
// RotateHostKeys from token change (Create: any non-null token rotates;
// Update: token differs from prior state; token removal never rotates).
type SSHServerInput struct {
	// Port is the TCP port sshd listens on (sshd_config Port directive,
	// mirrored in the firewall rule). Nil leaves it untouched.
	Port *int64

	// PasswordAuthentication controls the PasswordAuthentication directive.
	// Nil leaves it untouched.
	PasswordAuthentication *bool

	// PubkeyAuthentication controls the PubkeyAuthentication directive.
	// Nil leaves it untouched.
	PubkeyAuthentication *bool

	// PermitEmptyPasswords controls the PermitEmptyPasswords directive.
	// Nil leaves it untouched.
	PermitEmptyPasswords *bool

	// StrictModes controls the StrictModes directive for user key files
	// (host keys are always strict). Nil leaves it untouched.
	StrictModes *bool

	// ServiceStartup is the sshd service startup type
	// (Automatic|Manual|Disabled). Empty leaves it untouched.
	ServiceStartup string

	// ServiceState is the desired sshd service state
	// (running|stopped). Empty leaves it untouched.
	ServiceState string

	// FirewallEnabled controls whether the inbound firewall rule for the
	// sshd port is managed. Nil leaves it untouched.
	FirewallEnabled *bool

	// LegacyFirewallSweep gates the one-time tightened legacy firewall
	// migration sweep (issues #654, #688): when true, an apply whose
	// firewall block runs (FirewallEnabled non-nil) removes every rule
	// matching the exact pre-#581 creation fingerprint (braced-GUID
	// Name, Any/Any, single TCP LocalPort == effective port at sweep
	// time — a legacy rule on a previous port deliberately never
	// matches — Any interface alias, and the unscoped security filter:
	// NotRequired authentication/encryption, Any local/remote user and
	// remote-machine principals) — on both the true path (after the
	// unique rule is ensured) and the false path (after the unique
	// rule is removed). Any non-Any interface-alias or security scope
	// makes a same-DisplayName rule foreign: it is never swept. Nil
	// means no sweep (safe default for direct callers); the provider
	// computes the gate from its private migration marker and the
	// migrate_legacy_firewall_rule opt-out.
	LegacyFirewallSweep *bool

	// AuthorizedKeys maps a Windows username to newline-separated
	// authorized public keys. Nil leaves all key files untouched.
	AuthorizedKeys map[string]string

	// --- gap 4: advanced global directives ---

	// KexAlgorithms is the KexAlgorithms directive (comma-joined on
	// render). Nil preserves file presence; non-nil empty strips the
	// directive (sshd built-in default resumes).
	KexAlgorithms []string

	// Ciphers is the Ciphers directive. Same nil/empty semantics as
	// KexAlgorithms.
	Ciphers []string

	// MACs is the MACs directive. Same nil/empty semantics as
	// KexAlgorithms.
	MACs []string

	// HostKeyAlgorithms is the HostKeyAlgorithms directive. Same
	// nil/empty semantics. Pre-flight cross-check: when set non-empty
	// AND HostKeys is authoritative non-empty, every declared key type
	// must map into this list, else invalid_config before any write.
	HostKeyAlgorithms []string

	// AuthenticationMethods is the AuthenticationMethods directive;
	// each element is one space-separated alternative (comma-joined
	// method combo), rendered space-joined. Nil preserves; empty
	// strips (sshd default semantics resume).
	AuthenticationMethods []string

	// ListenAddresses holds the ListenAddress directives, one line per
	// element in order. Nil preserves; empty strips all (wildcard
	// default resumes).
	ListenAddresses []string

	// AddressFamily is the AddressFamily directive (any|inet|inet6).
	// Nil leaves it untouched; removal = set SSHServerDefaultAddressFamily.
	AddressFamily *string

	// Protocol is the Protocol directive (only "2" supported). Nil
	// leaves it untouched; removal = set SSHServerDefaultProtocol.
	Protocol *string

	// LogLevel is the LogLevel directive. Nil leaves it untouched;
	// removal = set SSHServerDefaultLogLevel.
	LogLevel *string

	// SyslogFacility is the SyslogFacility directive. Nil leaves it
	// untouched; removal = set SSHServerDefaultSyslogFacility.
	SyslogFacility *string

	// MaxAuthTries is the MaxAuthTries directive. Nil leaves it
	// untouched; removal = set SSHServerDefaultMaxAuthTries.
	MaxAuthTries *int64

	// MaxSessions is the sshd MaxSessions directive (NOT the provider
	// client-pool setting). Nil leaves it untouched; removal = set
	// SSHServerDefaultMaxSessions.
	MaxSessions *int64

	// MaxStartups is the MaxStartups directive verbatim
	// ("<start>:<rate>:<full>" or a single number). Nil leaves it
	// untouched; removal = set SSHServerDefaultMaxStartups.
	MaxStartups *string

	// LoginGraceTime is LoginGraceTime in seconds, rendered as a bare
	// integer. Nil leaves it untouched; removal = set
	// SSHServerDefaultLoginGraceTime.
	LoginGraceTime *int64

	// ClientAliveInterval is ClientAliveInterval seconds (0 disables).
	// Nil leaves it untouched; removal = set 0.
	ClientAliveInterval *int64

	// ClientAliveCountMax is ClientAliveCountMax. Nil leaves it
	// untouched; removal = set SSHServerDefaultClientAliveCountMax.
	ClientAliveCountMax *int64

	// Subsystems holds the Subsystem directives in order. Nil
	// preserves all existing Subsystem lines; non-nil empty strips ALL
	// Subsystem lines (including a pre-existing default sftp line);
	// non-empty replaces the whole set.
	Subsystems []SSHServerSubsystem

	// --- gap 3: Match blocks + extra lines ---

	// ExtraConfigLines is the raw-global-lines escape hatch managed
	// inside a marker block after the managed globals, before the
	// first Match. Nil leaves any existing marker block untouched;
	// empty strips the marker block; non-empty is authoritative.
	ExtraConfigLines []string

	// MatchBlocks holds the managed Match blocks in plan order.
	// Nil leaves the tail untouched; empty strips marker-wrapped
	// managed blocks only (unmanaged preserved verbatim); non-empty
	// replaces the whole managed segment (rendered before the
	// unmanaged tail).
	MatchBlocks []SSHServerMatchBlock

	// --- gap 2: host keys + rotation ---

	// HostKeys holds the declared host keys. Nil = legacy behavior (no
	// HostKey lines written, ssh-keygen -A if no keys, ACL repair);
	// non-nil empty strips all HostKey directive lines (files
	// untouched); non-empty is exactly these HostKey directives in
	// list order, each key ensured at its path.
	HostKeys []SSHServerHostKeyInput

	// HostKeyRegenerateOnChange is the caller-supplied rotation token
	// (provider-side only, never written to sshd_config). Carried for
	// validation/logging; RotateHostKeys is the authoritative switch
	// derived by the provider layer from token change vs prior state.
	HostKeyRegenerateOnChange string

	// RotateHostKeys, when true, rotates every managed host key via
	// the temp-generate/strict-ACL/backup/swap/verify procedure.
	// Derived provider-side: Create with any non-null token, Update
	// with token != prior-state token. Bits-mismatch regeneration is
	// decided winclient-side from ssh-keygen -l vs desired bits.
	RotateHostKeys bool
}

// ---------------------------------------------------------------------------
// SSHServerState — observed state returned by Read/Create/Update
// ---------------------------------------------------------------------------

// SSHServerLegacyFirewallRuleRemoved describes one legacy firewall rule
// removed by the one-time tightened migration sweep (issue #654). The
// descriptor is captured before removal (for the provider's apply-time
// warning): the rule Name (braced GUID), its Profile string and its
// LocalAddress/RemoteAddress scope strings.
type SSHServerLegacyFirewallRuleRemoved struct {
	// Name is the removed rule's Name (braced GUID, as captured).
	Name string

	// Profile is the removed rule's Profile string (e.g. "Any").
	Profile string

	// LocalAddress is the removed rule's LocalAddress scope string.
	LocalAddress string

	// RemoteAddress is the removed rule's RemoteAddress scope string.
	RemoteAddress string
}

// SSHServerState is the observed state of the OpenSSH Server on the remote
// host, as returned by SSHServerClient.Read (and by Create/Update after
// applying).
type SSHServerState struct {
	// ID is the fixed singleton identifier ("sshd").
	ID string

	// Port is the effective sshd_config Port.
	Port int64

	// PasswordAuthentication is the effective PasswordAuthentication directive.
	PasswordAuthentication bool

	// PubkeyAuthentication is the effective PubkeyAuthentication directive.
	PubkeyAuthentication bool

	// PermitEmptyPasswords is the effective PermitEmptyPasswords directive.
	PermitEmptyPasswords bool

	// StrictModes is the effective StrictModes directive.
	StrictModes bool

	// ServiceStartup is the observed sshd service startup type.
	ServiceStartup string

	// ServiceState is the observed sshd service state (running|stopped).
	ServiceState string

	// FirewallEnabled reports whether the inbound firewall rule for the
	// sshd port exists.
	FirewallEnabled bool

	// AuthorizedKeys maps a Windows username to newline-separated
	// authorized public keys.
	AuthorizedKeys map[string]string

	// HostKeyFingerprints holds the SHA256 fingerprint tokens of the
	// host public keys (e.g. "SHA256:..."), as parsed from
	// ssh-keygen -l output. Tokens only — never whole -l lines — so
	// the list changes iff the key material changes (F37); .pub
	// comment-only drift does not churn it.
	HostKeyFingerprints []string

	// ConfigHash is the SHA256 of the effective global sshd_config
	// directives, for drift detection and restart gating.
	ConfigHash string

	// --- gap 4: effective advanced directives ---
	// Scalars always carry effective values (sshd default when the
	// directive line is absent). Lists are presence-based: non-nil,
	// empty when the directive is absent (provider projects null vs []
	// from the plan/prior-state hint, mirroring authorized_keys).

	// KexAlgorithms is the effective KexAlgorithms token list in file
	// order; empty when absent (built-in default applies).
	KexAlgorithms []string

	// Ciphers is the effective Ciphers token list; empty when absent.
	Ciphers []string

	// MACs is the effective MACs token list; empty when absent.
	MACs []string

	// HostKeyAlgorithms is the effective HostKeyAlgorithms token list;
	// empty when absent.
	HostKeyAlgorithms []string

	// AuthenticationMethods is the effective alternatives (one element
	// per space-separated combo); empty when absent.
	AuthenticationMethods []string

	// ListenAddresses is every ListenAddress value in file order;
	// empty when absent (wildcard default).
	ListenAddresses []string

	// AddressFamily is the effective AddressFamily (default "any"
	// when absent), normalized lowercase.
	AddressFamily string

	// Protocol is the effective Protocol (default "2" when absent).
	Protocol string

	// LogLevel is the effective LogLevel (default INFO), normalized
	// uppercase.
	LogLevel string

	// SyslogFacility is the effective SyslogFacility (default AUTH),
	// normalized uppercase.
	SyslogFacility string

	// MaxAuthTries is the effective MaxAuthTries (default 6).
	MaxAuthTries int64

	// MaxSessions is the effective sshd MaxSessions (default 10).
	MaxSessions int64

	// MaxStartups is the effective MaxStartups verbatim (default
	// "10:30:100").
	MaxStartups string

	// LoginGraceTime is the effective LoginGraceTime in seconds
	// (default 120); sshd time formats are converted to seconds.
	LoginGraceTime int64

	// ClientAliveInterval is the effective ClientAliveInterval (0).
	ClientAliveInterval int64

	// ClientAliveCountMax is the effective ClientAliveCountMax (3).
	ClientAliveCountMax int64

	// Subsystems is every Subsystem directive in file order; empty
	// when none.
	Subsystems []SSHServerSubsystem

	// --- gap 3 views ---

	// ExtraConfigLines is the lines inside the managed extra_config
	// marker block; empty when no marker block exists. Unmarked lines
	// are never included here.
	ExtraConfigLines []string

	// MatchBlocks is the MANAGED (marker-wrapped) Match blocks only,
	// in file order — the resource view. Unmanaged out-of-band blocks
	// never enter resource state (so destroy cannot delete them).
	MatchBlocks []SSHServerMatchBlock

	// AllMatchBlocks is EVERY effective Match block in file order
	// (managed + unmanaged) — the datasource view. Same underlying
	// parse as MatchBlocks, different projection.
	AllMatchBlocks []SSHServerMatchBlock

	// GlobalDirectives is the structured view of ALL global directives
	// above the first Match (first occurrence wins for singletons;
	// Port/ListenAddress/HostKey joined with ","; Subsystem excluded —
	// see Subsystems). Datasource-only projection.
	GlobalDirectives map[string]string

	// EffectiveConfig is the raw sshd_config with line endings
	// normalized to LF and trailing newlines trimmed. Datasource-only
	// projection (lossless drift signal).
	EffectiveConfig string

	// --- gap 2 views ---

	// HostKeys is every discovered host key in deterministic order
	// (HostKey-directive paths in file order when HostKey lines exist,
	// else default ssh_host_{rsa,ecdsa,ed25519}_key files sorted by
	// path). Empty when no key files exist.
	HostKeys []SSHServerHostKey

	// HostKeyPaths is the rendered HostKey directive paths in file
	// order (the canonical_hash_v2 HostKey field input). It is empty
	// when sshd_config has no HostKey lines — discovered default key
	// files in HostKeys are NOT included here, so the Go hash matches
	// the PowerShell "<absent>" field for legacy (null host_keys)
	// files, and the provider layer can tell directive-backed keys
	// apart from default-file discoveries.
	HostKeyPaths []string

	// HostPublicKeys is the full .pub contents for every discovered
	// host key, in the same order as HostKeys.
	HostPublicKeys []string

	// --- gap 5 ---

	// AuthorizedKeysPaths maps username -> authorized_keys file path
	// for every user with a managed marker block (admins -> shared
	// administrators_authorized_keys; others -> <profile>\.ssh\
	// authorized_keys). Empty (non-nil) when none; unmanaged
	// users/files are never listed.
	AuthorizedKeysPaths map[string]string

	// --- issue #654 legacy firewall migration (apply-scoped) ---

	// LegacyFirewallRemoved lists the legacy rules removed by the
	// migration sweep during THIS Create/Update call (empty on Read and
	// on applies that did not sweep). Apply-scoped evidence for the
	// provider's per-rule warning; re-attached after detached-action
	// verification so restart-applies keep their warnings.
	LegacyFirewallRemoved []SSHServerLegacyFirewallRuleRemoved
}

// ---------------------------------------------------------------------------
// SSHServerClient — interface
// ---------------------------------------------------------------------------

// SSHServerClient is the interface for managing the OpenSSH Server (sshd)
// of a remote Windows host over SSH.
//
// All methods accept a context.Context for cancellation/timeout
// propagation. All methods return *SSHServerError (wrapped in error).
//
//	Notable invariants:
//	  - Singleton: the host has exactly one sshd configuration. Create and
//	    Update both apply in place (atomic temp-file write, `sshd -t`
//	    validation, rename, restart only on effective config change).
//	  - Match blocks and unknown directives are preserved verbatim (never
//	    dropped or reordered); globals are written before the first Match
//	    block. Resource MatchBlocks = managed (marker) blocks only; the
//	    datasource additionally surfaces AllMatchBlocks.
//	  - Delete never uninstalls OpenSSH (provisioning is delegated to
//	    windows_capability / windows_feature; this client never installs
//	    or uninstalls): it removes managed authorized_keys entries and
//	    the managed firewall rule, restores Port 22 + pubkey defaults
//	    (and, per the enhanced spec, strips managed gap-4 directives),
//	    and leaves sshd running.
type SSHServerClient interface {
	// Create writes sshd_config (atomically, validated with `sshd -t`),
	// generates missing host keys as SYSTEM, writes authorized_keys with
	// strict ACLs, ensures the firewall rule for the port, sets the
	// service startup type and starts sshd.
	Create(ctx context.Context, input SSHServerInput) (*SSHServerState, error)

	// Read returns the currently configured sshd state (global
	// directives, service state/startup, firewall rule presence, key
	// fingerprints).
	Read(ctx context.Context) (*SSHServerState, error)

	// Update applies sshd configuration changes in place. The config is
	// validated with `sshd -t` before any restart, and sshd restarts
	// only when the effective config changed.
	Update(ctx context.Context, input SSHServerInput) (*SSHServerState, error)

	// Delete removes managed authorized_keys entries and the managed
	// firewall rule, restores Port 22 + pubkey defaults, and leaves sshd
	// running. It never uninstalls OpenSSH. When sweepLegacy is true it
	// also removes the tightened-fingerprint legacy duplicates (issue
	// #654) after the unique rule, returning a descriptor per removed
	// rule (captured before removal) for the provider's warning.
	Delete(ctx context.Context, sweepLegacy bool) ([]SSHServerLegacyFirewallRuleRemoved, error)
}
