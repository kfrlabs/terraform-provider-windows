// Package winclient: windows_ad_organizational_unit types (issue #532, ADR-0015).
//
// This file defines the typed error taxonomy and the Input/State
// structs consumed by ADOrganizationalUnitClient (declared in
// ad_organizational_unit.go). The execution model (one-shot Windows
// PowerShell 5.1, $__AdCommon splat, stdin service-password line)
// lives in active_directory.go and ad_organizational_unit.go.
package winclient

// ---------------------------------------------------------------------------
// ADOrganizationalUnitErrorKind — typed error categories
// ---------------------------------------------------------------------------

// ADOrganizationalUnitErrorKind categorises errors returned by
// ADOrganizationalUnitClient operations. The string values are the
// wire kinds emitted by the shared Classify-ActiveDirectory
// PowerShell classifier, plus the two destroy-specific kinds the
// delete script emits directly (protected_from_accidental_deletion
// and non_empty).
type ADOrganizationalUnitErrorKind string

const (
	// ADOrganizationalUnitErrorNotFound: the target OU object does
	// not exist.
	ADOrganizationalUnitErrorNotFound = "not_found"

	// ADOrganizationalUnitErrorAlreadyExists: an OU with the same
	// name already exists under the target parent (preflight hit or
	// a race between preflight and New-ADOrganizationalUnit).
	ADOrganizationalUnitErrorAlreadyExists = "already_exists"

	// ADOrganizationalUnitErrorPermission: the identity lacks rights
	// for the operation.
	ADOrganizationalUnitErrorPermission = "permission_denied"

	// ADOrganizationalUnitErrorServerUnreachable: the pinned (or
	// discovered) domain controller could not be contacted.
	ADOrganizationalUnitErrorServerUnreachable = "server_unreachable"

	// ADOrganizationalUnitErrorAuthentication: the service
	// credential was rejected (bad password, locked/disabled/
	// expired account).
	ADOrganizationalUnitErrorAuthentication = "authentication_failed"

	// ADOrganizationalUnitErrorInvalidInput: the request itself is
	// invalid.
	ADOrganizationalUnitErrorInvalidInput = "invalid_input"

	// ADOrganizationalUnitErrorModuleMissing: the ActiveDirectory
	// PowerShell module (RSAT-AD-PowerShell) is not installed on the
	// SSH target host.
	ADOrganizationalUnitErrorModuleMissing = "module_missing"

	// ADOrganizationalUnitErrorProtectedFromAccidentalDeletion: the
	// OU is protected from accidental deletion and a delete was
	// attempted. Emitted only by the delete script (step
	// delete_protected); no Remove is attempted in that case.
	ADOrganizationalUnitErrorProtectedFromAccidentalDeletion = "protected_from_accidental_deletion"

	// ADOrganizationalUnitErrorNonEmpty: the OU still contains
	// child objects and a delete was attempted. Emitted only by the
	// delete script (step delete_non_empty); the OU is never
	// deleted recursively.
	ADOrganizationalUnitErrorNonEmpty = "non_empty"

	// ADOrganizationalUnitErrorUnknown is the catch-all for unmapped
	// PowerShell or transport failures.
	ADOrganizationalUnitErrorUnknown = "unknown"
)

// ---------------------------------------------------------------------------
// ADOrganizationalUnitError — structured error type (ADR-0013 pattern)
// ---------------------------------------------------------------------------

// ADOrganizationalUnitError is the structured error type returned by
// all ADOrganizationalUnitClient methods. Callers should use
// errors.Is(err, ErrADOrganizationalUnit*) for kind-based matching or
// errors.As(err, &aoue) to access the full context map for
// diagnostics.
type ADOrganizationalUnitError = ResourceError

// adOrganizationalUnitResource is the Resource key carried by every
// ADOrganizationalUnitError.
const adOrganizationalUnitResource = "windows_ad_organizational_unit"

// NewADOrganizationalUnitError constructs a *ADOrganizationalUnitError.
// Pass nil cause when no underlying error exists. The ctx map may be
// nil.
func NewADOrganizationalUnitError(kind ADOrganizationalUnitErrorKind, message string, cause error, ctx map[string]string) *ADOrganizationalUnitError {
	return NewResourceError(adOrganizationalUnitResource, string(kind), message, cause, ctx)
}

// IsADOrganizationalUnitError reports whether err is a
// *ADOrganizationalUnitError with the given kind.
func IsADOrganizationalUnitError(err error, kind ADOrganizationalUnitErrorKind) bool {
	return IsResourceError(err, adOrganizationalUnitResource, string(kind))
}

// Sentinel errors — use with errors.Is.
var (
	ErrADOrganizationalUnitNotFound                        = &ADOrganizationalUnitError{Resource: adOrganizationalUnitResource, Kind: ADOrganizationalUnitErrorNotFound}
	ErrADOrganizationalUnitAlreadyExists                   = &ADOrganizationalUnitError{Resource: adOrganizationalUnitResource, Kind: ADOrganizationalUnitErrorAlreadyExists}
	ErrADOrganizationalUnitPermission                      = &ADOrganizationalUnitError{Resource: adOrganizationalUnitResource, Kind: ADOrganizationalUnitErrorPermission}
	ErrADOrganizationalUnitServerUnreachable               = &ADOrganizationalUnitError{Resource: adOrganizationalUnitResource, Kind: ADOrganizationalUnitErrorServerUnreachable}
	ErrADOrganizationalUnitAuthentication                  = &ADOrganizationalUnitError{Resource: adOrganizationalUnitResource, Kind: ADOrganizationalUnitErrorAuthentication}
	ErrADOrganizationalUnitInvalidInput                    = &ADOrganizationalUnitError{Resource: adOrganizationalUnitResource, Kind: ADOrganizationalUnitErrorInvalidInput}
	ErrADOrganizationalUnitModuleMissing                   = &ADOrganizationalUnitError{Resource: adOrganizationalUnitResource, Kind: ADOrganizationalUnitErrorModuleMissing}
	ErrADOrganizationalUnitProtectedFromAccidentalDeletion = &ADOrganizationalUnitError{Resource: adOrganizationalUnitResource, Kind: ADOrganizationalUnitErrorProtectedFromAccidentalDeletion}
	ErrADOrganizationalUnitNonEmpty                        = &ADOrganizationalUnitError{Resource: adOrganizationalUnitResource, Kind: ADOrganizationalUnitErrorNonEmpty}
	ErrADOrganizationalUnitUnknown                         = &ADOrganizationalUnitError{Resource: adOrganizationalUnitResource, Kind: ADOrganizationalUnitErrorUnknown}
)

// ---------------------------------------------------------------------------
// ADOrganizationalUnitInput — desired configuration for Create/Update
// ---------------------------------------------------------------------------

// ADOrganizationalUnitInput carries the desired state of an Active
// Directory organizational unit object. Path is a pointer so "not
// configured" (nil: domain root on create, unchanged on update) is
// distinguished from an explicit value; plain string fields follow
// the Optional+Computed static-default-"" schema contract ("" means
// clear on update, omit on create).
type ADOrganizationalUnitInput struct {
	// Name is the OU name (-Name, the RDN value). Max 64 chars.
	Name string

	// Path is the distinguished name of the container/OU holding
	// this OU (-Path). Nil means not configured: on create the
	// parameter is omitted and AD defaults to the domain root.
	Path *string

	// Description is the free-text description (-Description).
	// "" clears.
	Description string

	// DisplayName is the display name (-DisplayName). "" clears.
	DisplayName string

	// ManagedBy is the distinguished name of the managing user or
	// group (-ManagedBy). "" clears. The DN form is required: the
	// cmdlet rejects a GUID here (lab-verified 2026-12-30).
	ManagedBy string

	// StreetAddress is the street address (-StreetAddress, stored
	// in the LDAP "street" attribute). "" clears.
	StreetAddress string

	// City is the city (-City, LDAP "l"). "" clears.
	City string

	// State is the state/province (-State, LDAP "st"). "" clears.
	State string

	// PostalCode is the postal code (-PostalCode). "" clears.
	PostalCode string

	// Country is the country code (-Country, LDAP "c"), two
	// letters when set. "" clears.
	Country string

	// ProtectedFromAccidentalDeletion is whether the OU is
	// protected from accidental deletion
	// (-ProtectedFromAccidentalDeletion). Always sent explicitly
	// on create; the provider schema defaults it to true.
	ProtectedFromAccidentalDeletion bool
}

// ---------------------------------------------------------------------------
// ADOrganizationalUnitState — observed state returned by Read/Create/Update/Import
// ---------------------------------------------------------------------------

// ADOrganizationalUnitState holds the observed state of an Active
// Directory organizational unit object as returned by
// Get-ADOrganizationalUnit. Plain strings are normalised to "" when
// AD holds no value.
type ADOrganizationalUnitState struct {
	// ID is the objectGUID as an unbraced lowercase GUID string.
	// Stable across rename/move; used as the Terraform ID.
	ID string

	// DistinguishedName is the distinguished name of the OU.
	DistinguishedName string

	// Name is the OU name (the RDN value).
	Name string

	// Path is the parent DN of DistinguishedName (the container
	// or OU holding this OU).
	Path string

	// Description is the free-text description.
	Description string

	// DisplayName is the display name.
	DisplayName string

	// ManagedBy is the distinguished name of the managing user or
	// group, as stored by AD.
	ManagedBy string

	// StreetAddress is the street address (LDAP "street").
	StreetAddress string

	// City is the city.
	City string

	// State is the state/province.
	State string

	// PostalCode is the postal code.
	PostalCode string

	// Country is the country code.
	Country string

	// Protected reports whether the OU is protected from
	// accidental deletion.
	Protected bool
}
