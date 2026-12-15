// Package winclient defines the SSHServerClient interface and associated
// types for managing the OpenSSH Server (sshd) on a remote Windows host
// over SSH.
//
// Scope (skeleton): sshd_config global directives (Port,
// PasswordAuthentication, PubkeyAuthentication, PermitEmptyPasswords,
// StrictModes), host keys (ssh-keygen.exe, SYSTEM-owned with strict ACLs),
// per-user authorized_keys (administrators_authorized_keys vs
// %USERPROFILE%\.ssh\authorized_keys with strict ACLs), the sshd service
// state/startup (Set-Service/Start-Service) and the inbound firewall rule
// (New-NetFirewallRule). File: $env:ProgramData\ssh\sshd_config.
//
// Spec alignment: windows_ssh_server spec (issue #494).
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
// SSHServerInput — desired state for Create/Update
// ---------------------------------------------------------------------------

// SSHServerInput carries the parameters for SSHServerClient.Create and
// SSHServerClient.Update calls.
//
// Pointer fields distinguish "unset" (nil: leave the host value untouched)
// from an explicit zero value. AuthorizedKeys maps a Windows username to
// newline-separated authorized public keys; a nil map leaves all key files
// untouched.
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

	// AuthorizedKeys maps a Windows username to newline-separated
	// authorized public keys. Nil leaves all key files untouched.
	AuthorizedKeys map[string]string
}

// ---------------------------------------------------------------------------
// SSHServerState — observed state returned by Read/Create/Update
// ---------------------------------------------------------------------------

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

	// HostKeyFingerprints holds the SHA256 fingerprints of the host
	// public keys, as reported by ssh-keygen.
	HostKeyFingerprints []string

	// ConfigHash is the SHA256 of the effective global sshd_config
	// directives, for drift detection and restart gating.
	ConfigHash string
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
//	    block.
//	  - Delete never uninstalls OpenSSH: it removes managed
//	    authorized_keys entries and the managed firewall rule, restores
//	    Port 22 + pubkey defaults, and leaves sshd running.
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
	// running. It never uninstalls OpenSSH.
	Delete(ctx context.Context) error
}
