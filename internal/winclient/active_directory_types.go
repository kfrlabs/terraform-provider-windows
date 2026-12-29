// Package winclient: Active Directory foundation types (issue #531).
//
// This file defines the shared Active Directory configuration, error
// taxonomy and client contract used by every AD resource
// (windows_ad_organizational_unit #532, windows_ad_group #533,
// windows_ad_user #534, windows_ad_group_membership #535).
//
// The execution and credential model is recorded in ADR-0015: AD
// cmdlets (RSAT ActiveDirectory module, Windows PowerShell 5.1) run
// one-shot over SSH because an SSH public-key session carries no
// network credentials for the second hop to a domain controller, so
// the provider maps an optional service credential and a pinned
// -Server onto every cmdlet.
package winclient

import (
	"context"
	"fmt"
	"strings"
)

// ActiveDirectoryConfig carries the optional second-hop settings for
// Active Directory cmdlets: the domain controller to pin with
// -Server and the service credential to pass with -Credential.
//
// Server may be set on its own (the SSH session identity is used,
// which is the normal shape when the SSH target is itself a domain
// controller). Username and Password must be set together: a
// PSCredential cannot be built from half a credential, and silently
// dropping one half would run cmdlets under an identity the operator
// did not intend.
type ActiveDirectoryConfig struct {
	// Server is the domain controller host name passed as -Server.
	// Empty leaves -Server unset (default DC discovery).
	Server string
	// Username is the service account passed in the PSCredential,
	// typically "DOMAIN\\svc-terraform".
	Username string
	// Password is the service account password. It is never placed
	// in a PowerShell script: it travels on stdin and is read back
	// with [Console]::In.ReadLine() (see active_directory.go).
	Password string
}

// Configured reports whether any Active Directory setting is in
// effect (provider block or environment fallback).
func (c ActiveDirectoryConfig) Configured() bool {
	return c.Server != "" || c.Username != "" || c.Password != ""
}

// Validate checks the credential pairing. Server is optional and
// independent. The error never contains credential material.
//
// The password is also rejected when it contains CR or LF (#627): it
// travels on stdin and is consumed host-side with
// [Console]::In.ReadLine(), so a line break would silently truncate it
// and surface later as an opaque authentication_failed. This mirrors
// the line-break guards on the other stdin-framed secrets; the
// WINDOWS_AD_PASSWORD environment path and direct winclient callers
// reach this check through New/Configure before any dial. The value is
// rejected, never trimmed: a trailing newline is indistinguishable
// from a password that genuinely ends in whitespace.
func (c ActiveDirectoryConfig) Validate() error {
	if strings.ContainsAny(c.Password, "\r\n\x00") {
		return fmt.Errorf("active_directory password must not contain carriage return or line feed characters: secrets are read with ReadLine(), so anything from the first line break on would be silently truncated; if the value comes from a file, wrap it with trimspace() to strip the trailing newline")
	}
	if c.Username != "" && c.Password == "" {
		return fmt.Errorf("active_directory username is set but password is empty: set both username and password, or neither")
	}
	if c.Password != "" && c.Username == "" {
		return fmt.Errorf("active_directory password is set but username is empty: set both username and password, or neither")
	}
	return nil
}

// ---------------------------------------------------------------------------
// ActiveDirectoryErrorKind — typed error categories
// ---------------------------------------------------------------------------

// ActiveDirectoryErrorKind categorises errors returned by Active
// Directory operations. The string values are the wire kinds emitted
// by the shared Classify-ActiveDirectory PowerShell classifier.
type ActiveDirectoryErrorKind string

const (
	// ActiveDirectoryErrorNotFound: the target object does not exist.
	ActiveDirectoryErrorNotFound = "not_found"
	// ActiveDirectoryErrorAlreadyExists: an object with the same
	// identity already exists.
	ActiveDirectoryErrorAlreadyExists = "already_exists"
	// ActiveDirectoryErrorPermission: the identity lacks rights for
	// the operation.
	ActiveDirectoryErrorPermission = "permission_denied"
	// ActiveDirectoryErrorServerUnreachable: the pinned (or
	// discovered) domain controller could not be contacted.
	ActiveDirectoryErrorServerUnreachable = "server_unreachable"
	// ActiveDirectoryErrorAuthentication: the service credential was
	// rejected (bad password, locked/disabled/expired account).
	ActiveDirectoryErrorAuthentication = "authentication_failed"
	// ActiveDirectoryErrorInvalidInput: the request itself is invalid.
	ActiveDirectoryErrorInvalidInput = "invalid_input"
	// ActiveDirectoryErrorModuleMissing: the ActiveDirectory module
	// (RSAT-AD-PowerShell) is not installed on the target host. This
	// kind extends the list in issue #531 because a missing module is
	// an operator-actionable host defect, not invalid input.
	ActiveDirectoryErrorModuleMissing = "module_missing"
	// ActiveDirectoryErrorUnknown is the catch-all for unmapped
	// PowerShell or transport failures.
	ActiveDirectoryErrorUnknown = "unknown"
)

// ---------------------------------------------------------------------------
// ActiveDirectoryError — alias of the generic ResourceError (ADR-0013)
//
// Resource key "active_directory": foundation errors are not tied to
// one windows_ad_* resource. Future resource clients map the wire
// kinds onto their own typed kinds (see mapActiveDirectoryKind).
// ---------------------------------------------------------------------------

type ActiveDirectoryError = ResourceError

// NewActiveDirectoryError constructs a *ActiveDirectoryError.
func NewActiveDirectoryError(kind ActiveDirectoryErrorKind, message string, cause error, ctx map[string]string) *ActiveDirectoryError {
	return NewResourceError(activeDirectoryResource, string(kind), message, cause, ctx)
}

// IsActiveDirectoryError reports whether err is an
// *ActiveDirectoryError of the given kind.
func IsActiveDirectoryError(err error, kind ActiveDirectoryErrorKind) bool {
	return IsResourceError(err, activeDirectoryResource, string(kind))
}

// activeDirectoryResource is the Resource key carried by every
// ActiveDirectoryError.
const activeDirectoryResource = "active_directory"

// Sentinel errors — use with errors.Is.
var (
	ErrActiveDirectoryNotFound          = &ActiveDirectoryError{Resource: activeDirectoryResource, Kind: ActiveDirectoryErrorNotFound}
	ErrActiveDirectoryAlreadyExists     = &ActiveDirectoryError{Resource: activeDirectoryResource, Kind: ActiveDirectoryErrorAlreadyExists}
	ErrActiveDirectoryPermission        = &ActiveDirectoryError{Resource: activeDirectoryResource, Kind: ActiveDirectoryErrorPermission}
	ErrActiveDirectoryServerUnreachable = &ActiveDirectoryError{Resource: activeDirectoryResource, Kind: ActiveDirectoryErrorServerUnreachable}
	ErrActiveDirectoryAuthentication    = &ActiveDirectoryError{Resource: activeDirectoryResource, Kind: ActiveDirectoryErrorAuthentication}
	ErrActiveDirectoryInvalidInput      = &ActiveDirectoryError{Resource: activeDirectoryResource, Kind: ActiveDirectoryErrorInvalidInput}
	ErrActiveDirectoryModuleMissing     = &ActiveDirectoryError{Resource: activeDirectoryResource, Kind: ActiveDirectoryErrorModuleMissing}
	ErrActiveDirectoryUnknown           = &ActiveDirectoryError{Resource: activeDirectoryResource, Kind: ActiveDirectoryErrorUnknown}
)

// ---------------------------------------------------------------------------
// ActiveDirectoryDomainInfo — result of the Ping probe
// ---------------------------------------------------------------------------

// ActiveDirectoryDomainInfo is the subset of Get-ADDomain the
// foundation probe returns. It proves, in one call, that the
// ActiveDirectory module is installed, the pinned server (if any)
// answered, and the configured credential (if any) was accepted.
type ActiveDirectoryDomainInfo struct {
	// DomainName is the NetBIOS-style domain name (ADDomain.Name).
	DomainName string
	// DNSRoot is the DNS name of the domain (ADDomain.DNSRoot).
	DNSRoot string
	// DistinguishedName is the domain root DN.
	DistinguishedName string
	// NetBIOSName is the domain NetBIOS name.
	NetBIOSName string
	// Forest is the forest DNS root.
	Forest string
	// PDCEmulator is the host name of the PDC emulator DC.
	PDCEmulator string
}

// ---------------------------------------------------------------------------
// ActiveDirectoryClient — shared AD contract (issue #531)
// ---------------------------------------------------------------------------

// ActiveDirectoryClient is the shared Active Directory contract.
// Every windows_ad_* resource client wraps the same underlying
// *Client and reuses the prelude in active_directory.go; Ping is the
// foundation probe future acceptance campaigns use to verify the
// module, the pinned server and the second-hop credential before
// exercising a concrete resource.
type ActiveDirectoryClient interface {
	// Ping runs Get-ADDomain with the configured common
	// -Server/-Credential arguments and returns the domain identity.
	// It fails with ErrActiveDirectoryModuleMissing when the RSAT
	// ActiveDirectory module is absent on the target host.
	Ping(ctx context.Context) (*ActiveDirectoryDomainInfo, error)
}
