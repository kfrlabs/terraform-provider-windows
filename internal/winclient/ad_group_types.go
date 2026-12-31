// Package winclient: windows_ad_group types (issue #533, ADR-0015).
//
// This file defines the typed error taxonomy and the Input/State
// structs consumed by ADGroupClient (declared in ad_group.go). The
// execution model (one-shot Windows PowerShell 5.1, $__AdCommon
// splat, stdin service password) lives in active_directory.go and
// ad_group.go.
package winclient

// ---------------------------------------------------------------------------
// ADGroupErrorKind — typed error categories
// ---------------------------------------------------------------------------

// ADGroupErrorKind categorises errors returned by ADGroupClient
// operations. The string values are the wire kinds emitted by the
// shared Classify-ActiveDirectory PowerShell classifier.
type ADGroupErrorKind string

const (
	// ADGroupErrorNotFound: the target group object does not exist.
	ADGroupErrorNotFound = "not_found"

	// ADGroupErrorAlreadyExists: the sAMAccountName is already taken
	// (preflight hit or a race between preflight and New-ADGroup).
	ADGroupErrorAlreadyExists = "already_exists"

	// ADGroupErrorPermission: the identity lacks rights for the
	// operation.
	ADGroupErrorPermission = "permission_denied"

	// ADGroupErrorServerUnreachable: the pinned (or discovered)
	// domain controller could not be contacted.
	ADGroupErrorServerUnreachable = "server_unreachable"

	// ADGroupErrorAuthentication: the service credential was
	// rejected (bad password, locked/disabled/expired account).
	ADGroupErrorAuthentication = "authentication_failed"

	// ADGroupErrorInvalidInput: the request itself is invalid. A
	// refused group-scope conversion (for example a Global group
	// with nested members cannot become DomainLocal) is refused in
	// place with a typed error carrying the observed state, never
	// by replacing the group (replacement would change the SID).
	// The exact kind a live refusal surfaces as is not guaranteed
	// to be invalid_input: the shared classifier has no
	// scope-conversion pattern, so a refusal may classify as
	// unknown. Callers must not branch on a specific kind for
	// refusals.
	ADGroupErrorInvalidInput = "invalid_input"

	// ADGroupErrorModuleMissing: the ActiveDirectory PowerShell
	// module (RSAT-AD-PowerShell) is not installed on the SSH
	// target host.
	ADGroupErrorModuleMissing = "module_missing"

	// ADGroupErrorUnknown is the catch-all for unmapped PowerShell
	// or transport failures.
	ADGroupErrorUnknown = "unknown"
)

// ---------------------------------------------------------------------------
// ADGroupError — structured error type (ADR-0013 pattern)
// ---------------------------------------------------------------------------

// ADGroupError is the structured error type returned by all
// ADGroupClient methods. Callers should use errors.Is(err,
// ErrADGroup*) for kind-based matching or errors.As(err, &age) to
// access the full context map for diagnostics.
type ADGroupError = ResourceError

// adGroupResource is the Resource key carried by every ADGroupError.
const adGroupResource = "windows_ad_group"

// NewADGroupError constructs a *ADGroupError. Pass nil cause when no
// underlying error exists. The ctx map may be nil.
func NewADGroupError(kind ADGroupErrorKind, message string, cause error, ctx map[string]string) *ADGroupError {
	return NewResourceError(adGroupResource, string(kind), message, cause, ctx)
}

// IsADGroupError reports whether err is a *ADGroupError with the given kind.
func IsADGroupError(err error, kind ADGroupErrorKind) bool {
	return IsResourceError(err, adGroupResource, string(kind))
}

// Sentinel errors — use with errors.Is.
var (
	ErrADGroupNotFound          = &ADGroupError{Resource: adGroupResource, Kind: ADGroupErrorNotFound}
	ErrADGroupAlreadyExists     = &ADGroupError{Resource: adGroupResource, Kind: ADGroupErrorAlreadyExists}
	ErrADGroupPermission        = &ADGroupError{Resource: adGroupResource, Kind: ADGroupErrorPermission}
	ErrADGroupServerUnreachable = &ADGroupError{Resource: adGroupResource, Kind: ADGroupErrorServerUnreachable}
	ErrADGroupAuthentication    = &ADGroupError{Resource: adGroupResource, Kind: ADGroupErrorAuthentication}
	ErrADGroupInvalidInput      = &ADGroupError{Resource: adGroupResource, Kind: ADGroupErrorInvalidInput}
	ErrADGroupModuleMissing     = &ADGroupError{Resource: adGroupResource, Kind: ADGroupErrorModuleMissing}
	ErrADGroupUnknown           = &ADGroupError{Resource: adGroupResource, Kind: ADGroupErrorUnknown}
)

// ---------------------------------------------------------------------------
// ADGroupInput — desired configuration for Create/Update
// ---------------------------------------------------------------------------

// ADGroupInput carries the desired state of an Active Directory group
// object. Pointer fields distinguish "not configured" (nil) from an
// explicit value and are used for the non-clearable Optional+Computed
// attributes (path, sam_account_name, category, display_name): nil or
// empty means "omit / no diff", never an explicit clear. Plain string
// fields follow the Optional+Computed static-default-"" schema
// contract ("" means clear on update, omit on create).
type ADGroupInput struct {
	// Name is the CN of the group (-Name). Max 64 chars.
	Name string

	// Scope is the group scope (-GroupScope): DomainLocal, Global
	// or Universal. Required at create; changed in place via
	// Set-ADGroup. A refused conversion surfaces as a typed error.
	Scope string

	// Category is the group category (-GroupCategory): Security or
	// Distribution. Nil means not configured: the parameter is
	// omitted at create (AD defaults to Security) and no category
	// diff is sent on update.
	Category *string

	// SamAccountName is the pre-Windows-2000 name (-SamAccountName).
	// 1..20 chars. Nil means not configured: omitted at create (AD
	// generates one) and no diff is sent on update.
	SamAccountName *string

	// Path is the distinguished name of the container/OU holding
	// the group (-Path). Nil means not configured on create and no
	// move on update.
	Path *string

	// Description is the free-text description (-Description).
	// "" clears.
	Description string

	// DisplayName is the display name (-DisplayName). Nil means
	// not configured: the parameter is omitted and no diff is sent
	// on update. Non-clearable (mirrors windows_ad_user).
	DisplayName *string

	// HomePage is the home page URL (-HomePage, wWWHomePage).
	// "" clears.
	HomePage string

	// ManagedBy identifies the group manager (-ManagedBy): a
	// distinguished name, objectGUID, SID or sAMAccountName.
	// "" clears. On create and update the configured form is
	// resolved through Get-ADObject before New-/Set-ADGroup (see
	// ad_group.go).
	ManagedBy string
}

// ---------------------------------------------------------------------------
// ADGroupState — observed state returned by Read/Create/Update/Import
// ---------------------------------------------------------------------------

// ADGroupState holds the observed state of an Active Directory group
// object as returned by Get-ADGroup. Plain strings are normalised to
// "" when AD holds no value.
type ADGroupState struct {
	// ID is the objectGUID as an unbraced lowercase GUID string.
	// Stable across rename/move; used as the Terraform ID.
	ID string

	// DistinguishedName is the distinguished name of the group.
	DistinguishedName string

	// SID is the security identifier (S-1-5-21-...) of the group.
	SID string

	// Name is the CN of the group.
	Name string

	// SamAccountName is the pre-Windows-2000 name.
	SamAccountName string

	// Scope is the group scope (DomainLocal, Global or Universal).
	Scope string

	// Category is the group category (Security or Distribution).
	Category string

	// Path is the parent DN of DistinguishedName (the container
	// or OU holding the group).
	Path string

	// Description is the free-text description.
	Description string

	// DisplayName is the display name.
	DisplayName string

	// HomePage is the home page URL.
	HomePage string

	// ManagedBy is the distinguished name of the manager object, as
	// stored by AD. On create and update it may carry the
	// configured spelling or identity form when the winclient
	// resolved it to the same object (see ad_group.go).
	ManagedBy string
}
