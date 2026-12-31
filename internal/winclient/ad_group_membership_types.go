// Package winclient: windows_ad_group_membership types (issue #535,
// foundation #531, ADR-0015).
//
// This file defines the typed error taxonomy and the Input/State
// structs consumed by ADGroupMembershipClient (declared in
// ad_group_membership.go). The execution model (one-shot Windows
// PowerShell 5.1, $__AdCommon splat, stdin service password) lives in
// active_directory.go and ad_group_membership.go.
package winclient

// ---------------------------------------------------------------------------
// ADGroupMembershipErrorKind — typed error categories
// ---------------------------------------------------------------------------

// ADGroupMembershipErrorKind categorises errors returned by
// ADGroupMembershipClient operations. The string values are the wire
// kinds emitted by the shared Classify-ActiveDirectory PowerShell
// classifier (plus group_not_empty, raised by the client preflight).
type ADGroupMembershipErrorKind string

const (
	// ADGroupMembershipErrorNotFound: the target group object (or a
	// configured member identity) does not exist.
	ADGroupMembershipErrorNotFound ADGroupMembershipErrorKind = "not_found"

	// ADGroupMembershipErrorGroupNotEmpty: Create preflight found
	// existing members on the group. Nothing was added or removed
	// and no state was persisted; the provider diagnostic carries a
	// terraform import hint so existing members are adopted through
	// a reviewed plan instead of being silently adopted or destroyed.
	ADGroupMembershipErrorGroupNotEmpty ADGroupMembershipErrorKind = "group_not_empty"

	// ADGroupMembershipErrorPermission: the identity lacks rights for
	// the operation (typically write to the group's member attribute).
	ADGroupMembershipErrorPermission ADGroupMembershipErrorKind = "permission_denied"

	// ADGroupMembershipErrorServerUnreachable: the pinned (or
	// discovered) domain controller could not be contacted.
	ADGroupMembershipErrorServerUnreachable ADGroupMembershipErrorKind = "server_unreachable"

	// ADGroupMembershipErrorAuthentication: the service credential
	// was rejected (bad password, locked/disabled/expired account).
	ADGroupMembershipErrorAuthentication ADGroupMembershipErrorKind = "authentication_failed"

	// ADGroupMembershipErrorInvalidInput: the request itself is
	// invalid (for example an unresolvable member identity form).
	ADGroupMembershipErrorInvalidInput ADGroupMembershipErrorKind = "invalid_input"

	// ADGroupMembershipErrorModuleMissing: the ActiveDirectory
	// PowerShell module (RSAT-AD-PowerShell) is not installed on the
	// SSH target host.
	ADGroupMembershipErrorModuleMissing ADGroupMembershipErrorKind = "module_missing"

	// ADGroupMembershipErrorUnknown is the catch-all for unmapped
	// PowerShell or transport failures.
	ADGroupMembershipErrorUnknown ADGroupMembershipErrorKind = "unknown"
)

// ---------------------------------------------------------------------------
// ADGroupMembershipError — structured error type (ADR-0013 pattern)
// ---------------------------------------------------------------------------

// ADGroupMembershipError is the structured error type returned by all
// ADGroupMembershipClient methods. Callers should use errors.Is(err,
// ErrADGroupMembership*) for kind-based matching or errors.As to
// access the full context map for diagnostics.
type ADGroupMembershipError = ResourceError

// adGroupMembershipResource is the Resource key carried by every
// ADGroupMembershipError.
const adGroupMembershipResource = "windows_ad_group_membership"

// NewADGroupMembershipError constructs a *ADGroupMembershipError. Pass
// nil cause when no underlying error exists. The ctx map may be nil.
func NewADGroupMembershipError(kind ADGroupMembershipErrorKind, message string, cause error, ctx map[string]string) *ADGroupMembershipError {
	return NewResourceError(adGroupMembershipResource, string(kind), message, cause, ctx)
}

// IsADGroupMembershipError reports whether err is a
// *ADGroupMembershipError with the given kind.
func IsADGroupMembershipError(err error, kind ADGroupMembershipErrorKind) bool {
	return IsResourceError(err, adGroupMembershipResource, string(kind))
}

// Sentinel errors — use with errors.Is.
var (
	ErrADGroupMembershipNotFound          = &ADGroupMembershipError{Resource: adGroupMembershipResource, Kind: string(ADGroupMembershipErrorNotFound)}
	ErrADGroupMembershipGroupNotEmpty     = &ADGroupMembershipError{Resource: adGroupMembershipResource, Kind: string(ADGroupMembershipErrorGroupNotEmpty)}
	ErrADGroupMembershipPermission        = &ADGroupMembershipError{Resource: adGroupMembershipResource, Kind: string(ADGroupMembershipErrorPermission)}
	ErrADGroupMembershipServerUnreachable = &ADGroupMembershipError{Resource: adGroupMembershipResource, Kind: string(ADGroupMembershipErrorServerUnreachable)}
	ErrADGroupMembershipAuthentication    = &ADGroupMembershipError{Resource: adGroupMembershipResource, Kind: string(ADGroupMembershipErrorAuthentication)}
	ErrADGroupMembershipInvalidInput      = &ADGroupMembershipError{Resource: adGroupMembershipResource, Kind: string(ADGroupMembershipErrorInvalidInput)}
	ErrADGroupMembershipModuleMissing     = &ADGroupMembershipError{Resource: adGroupMembershipResource, Kind: string(ADGroupMembershipErrorModuleMissing)}
	ErrADGroupMembershipUnknown           = &ADGroupMembershipError{Resource: adGroupMembershipResource, Kind: string(ADGroupMembershipErrorUnknown)}
)

// ---------------------------------------------------------------------------
// ADGroupMembershipInput — desired configuration for Create/Update
// ---------------------------------------------------------------------------

// ADGroupMembershipInput carries the desired state of a managed
// group membership list. Group is the -Identity of the managed group
// in any accepted form (distinguished name, objectGUID braced or
// unbraced, SID or sAMAccountName); Members is the authoritative set
// of direct member identities in any of those forms. An empty Members
// slice means the group must have no direct members.
type ADGroupMembershipInput struct {
	// Group is the identity of the managed AD group (-Identity on
	// every cmdlet).
	Group string

	// Members are the configured direct member identities
	// (-Members): users, groups, computers and service accounts,
	// each as DN, objectGUID, SID or sAMAccountName. May be empty.
	Members []string
}

// ---------------------------------------------------------------------------
// ADGroupMembershipState — observed state returned by Read/Create/Update/Import
// ---------------------------------------------------------------------------

// ADGroupMembershipState holds the observed state of a managed group
// membership list as returned by Get-ADGroup. Group carries the
// configured (or, on import, supplied) identity form when it denotes
// the managed group; on a bare read it carries the observed identity
// (the objectGUID id). Members holds the member identities in the
// preserved configured form per member when it denotes the observed
// object, otherwise the observed DNs (and verbatim DN strings for
// foreign or unresolvable principals).
type ADGroupMembershipState struct {
	// ID is the managed group's objectGUID as an unbraced lowercase
	// GUID string. Stable across group rename/move; used as the
	// Terraform ID.
	ID string

	// Group is the identity of the managed group in the preserved
	// configured form (or the supplied form on import).
	Group string

	// Members are the direct member identities. Empty means the
	// group has no direct members.
	Members []string
}
