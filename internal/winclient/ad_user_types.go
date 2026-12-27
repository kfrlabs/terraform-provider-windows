// Package winclient: windows_ad_user types (issue #534, ADR-0015).
//
// This file defines the typed error taxonomy and the Input/State
// structs consumed by ADUserClient (declared in ad_user.go). The
// execution model (one-shot Windows PowerShell 5.1, $__AdCommon
// splat, stdin password lines) lives in active_directory.go and
// ad_user.go.
package winclient

// ---------------------------------------------------------------------------
// ADUserErrorKind — typed error categories
// ---------------------------------------------------------------------------

// ADUserErrorKind categorises errors returned by ADUserClient
// operations. The string values are the wire kinds emitted by the
// shared Classify-ActiveDirectory PowerShell classifier, plus the
// resource-specific password_policy kind for domain password-policy
// rejections of a reset.
type ADUserErrorKind string

const (
	// ADUserErrorNotFound: the target user object does not exist.
	ADUserErrorNotFound = "not_found"

	// ADUserErrorAlreadyExists: the sAMAccountName or
	// userPrincipalName is already taken (preflight hit or a race
	// between preflight and New-ADUser).
	ADUserErrorAlreadyExists = "already_exists"

	// ADUserErrorPermission: the identity lacks rights for the
	// operation.
	ADUserErrorPermission = "permission_denied"

	// ADUserErrorServerUnreachable: the pinned (or discovered)
	// domain controller could not be contacted.
	ADUserErrorServerUnreachable = "server_unreachable"

	// ADUserErrorAuthentication: the service credential was
	// rejected (bad password, locked/disabled/expired account).
	ADUserErrorAuthentication = "authentication_failed"

	// ADUserErrorInvalidInput: the request itself is invalid.
	ADUserErrorInvalidInput = "invalid_input"

	// ADUserErrorModuleMissing: the ActiveDirectory PowerShell
	// module (RSAT-AD-PowerShell) is not installed on the SSH
	// target host.
	ADUserErrorModuleMissing = "module_missing"

	// ADUserErrorPasswordPolicy: the domain password policy
	// rejected a password that was set or reset (length,
	// complexity, history).
	ADUserErrorPasswordPolicy = "password_policy"

	// ADUserErrorUnknown is the catch-all for unmapped PowerShell
	// or transport failures.
	ADUserErrorUnknown = "unknown"
)

// ---------------------------------------------------------------------------
// ADUserError — structured error type (ADR-0013 pattern)
// ---------------------------------------------------------------------------

// ADUserError is the structured error type returned by all
// ADUserClient methods. Callers should use errors.Is(err,
// ErrADUser*) for kind-based matching or errors.As(err, &aue) to
// access the full context map for diagnostics.
type ADUserError = ResourceError

// adUserResource is the Resource key carried by every ADUserError.
const adUserResource = "windows_ad_user"

// NewADUserError constructs a *ADUserError. Pass nil cause when no
// underlying error exists. The ctx map may be nil.
func NewADUserError(kind ADUserErrorKind, message string, cause error, ctx map[string]string) *ADUserError {
	return NewResourceError(adUserResource, string(kind), message, cause, ctx)
}

// IsADUserError reports whether err is a *ADUserError with the given kind.
func IsADUserError(err error, kind ADUserErrorKind) bool {
	return IsResourceError(err, adUserResource, string(kind))
}

// Sentinel errors — use with errors.Is.
var (
	ErrADUserNotFound          = &ADUserError{Resource: adUserResource, Kind: ADUserErrorNotFound}
	ErrADUserAlreadyExists     = &ADUserError{Resource: adUserResource, Kind: ADUserErrorAlreadyExists}
	ErrADUserPermission        = &ADUserError{Resource: adUserResource, Kind: ADUserErrorPermission}
	ErrADUserServerUnreachable = &ADUserError{Resource: adUserResource, Kind: ADUserErrorServerUnreachable}
	ErrADUserAuthentication    = &ADUserError{Resource: adUserResource, Kind: ADUserErrorAuthentication}
	ErrADUserInvalidInput      = &ADUserError{Resource: adUserResource, Kind: ADUserErrorInvalidInput}
	ErrADUserModuleMissing     = &ADUserError{Resource: adUserResource, Kind: ADUserErrorModuleMissing}
	ErrADUserPasswordPolicy    = &ADUserError{Resource: adUserResource, Kind: ADUserErrorPasswordPolicy}
	ErrADUserUnknown           = &ADUserError{Resource: adUserResource, Kind: ADUserErrorUnknown}
)

// ---------------------------------------------------------------------------
// ADUserInput — desired configuration for Create/Update
// ---------------------------------------------------------------------------

// ADUserInput carries the desired state of an Active Directory user
// object. Pointer fields distinguish "not configured" (nil) from an
// explicit value; plain string fields follow the Optional+Computed
// static-default-"" schema contract ("" means clear on update, omit
// on create).
type ADUserInput struct {
	// Name is the CN of the user (-Name). Max 64 chars.
	Name string

	// SamAccountName is the pre-Windows-2000 logon name
	// (-SamAccountName). 1..20 chars.
	SamAccountName string

	// UserPrincipalName is the UPN (-UserPrincipalName). Nil means
	// not configured: the parameter is omitted and AD stores the
	// UPN empty at create (AD generates no default UPN).
	UserPrincipalName *string

	// Path is the distinguished name of the container/OU holding
	// the user (-Path). Nil means not configured on create.
	Path *string

	// GivenName is the first name (-GivenName). "" clears.
	GivenName string

	// Surname is the last name (-Surname). "" clears.
	Surname string

	// Initials is the middle initials (-Initials). "" clears.
	Initials string

	// OtherName is the middle name (-OtherName). "" clears.
	OtherName string

	// DisplayName is the display name (-DisplayName). Nil means
	// not configured: the parameter is omitted and AD stores the
	// display name empty at create (AD generates none).
	DisplayName *string

	// Description is the free-text description (-Description).
	// "" clears.
	Description string

	// Enabled is whether the account is enabled (-Enabled).
	// Create always builds the object disabled and applies this
	// value in the final Set-ADUser phase.
	Enabled bool

	// AccountExpirationDate is the account expiry in canonical
	// RFC3339 UTC second-precision Z form. Nil means never
	// expires (on update, sent as -AccountExpirationDate $null).
	AccountExpirationDate *string

	// ChangePasswordAtLogon forces a password change at next
	// logon (-ChangePasswordAtLogon). Nil means "do not send the
	// parameter" (AD default / no diff from prior state).
	ChangePasswordAtLogon *bool

	// CannotChangePassword blocks self-service password change
	// (-CannotChangePassword).
	CannotChangePassword bool

	// PasswordNeverExpires exempts the password from the domain
	// expiry policy (-PasswordNeverExpires).
	PasswordNeverExpires bool

	// PasswordNotRequired permits an account with no password
	// (-PasswordNotRequired).
	PasswordNotRequired bool

	// SmartcardLogonRequired requires smart-card logon
	// (-SmartcardLogonRequired).
	SmartcardLogonRequired bool

	// AccountNotDelegated is the trusted-for-delegation-sensitive
	// flag (-AccountNotDelegated).
	AccountNotDelegated bool

	// Title is the job title (-Title). "" clears.
	Title string

	// Department is the department (-Department). "" clears.
	Department string

	// Division is the division (-Division). "" clears.
	Division string

	// Company is the company (-Company). "" clears.
	Company string

	// Organization is the organization (-Organization). "" clears.
	Organization string

	// Office is the office location (-Office). "" clears.
	Office string

	// EmployeeID is the employee ID (-EmployeeID). "" clears.
	EmployeeID string

	// EmployeeNumber is the employee number (-EmployeeNumber).
	// "" clears.
	EmployeeNumber string

	// Manager is the distinguished name of the manager user
	// (-Manager). "" clears.
	Manager string

	// EmailAddress is the email address (-EmailAddress). "" clears.
	EmailAddress string

	// OfficePhone is the office phone (-OfficePhone). "" clears.
	OfficePhone string

	// MobilePhone is the mobile phone (-MobilePhone). "" clears.
	MobilePhone string

	// HomePhone is the home phone (-HomePhone). "" clears.
	HomePhone string

	// Fax is the fax number (-Fax). "" clears.
	Fax string

	// HomePage is the home page URL (-HomePage). "" clears.
	HomePage string

	// StreetAddress is the street address (-StreetAddress). "" clears.
	StreetAddress string

	// POBox is the PO box (-POBox). "" clears.
	POBox string

	// City is the city (-City). "" clears.
	City string

	// State is the state/province (-State). "" clears.
	State string

	// PostalCode is the postal code (-PostalCode). "" clears.
	PostalCode string

	// Country is the country code (-Country), two letters when
	// set. "" clears.
	Country string

	// HomeDirectory is the home directory UNC path
	// (-HomeDirectory). "" clears.
	HomeDirectory string

	// HomeDrive is the home drive letter (-HomeDrive), e.g. "H:".
	// "" clears.
	HomeDrive string

	// ProfilePath is the roaming profile path (-ProfilePath).
	// "" clears.
	ProfilePath string

	// ScriptPath is the logon script path (-ScriptPath). "" clears.
	ScriptPath string

	// LogonWorkstations lists the computer names the user may log
	// on from (-LogonWorkstations). Nil means unrestricted (clear
	// on update); a non-empty slice sets the list verbatim.
	LogonWorkstations []string
}

// ---------------------------------------------------------------------------
// ADUserState — observed state returned by Read/Create/Update/Import
// ---------------------------------------------------------------------------

// ADUserState holds the observed state of an Active Directory user
// object as returned by Get-ADUser. Plain strings are normalised to
// "" when AD holds no value. Password material is never present.
type ADUserState struct {
	// ID is the objectGUID as an unbraced lowercase GUID string.
	// Stable across rename/move; used as the Terraform ID.
	ID string

	// DistinguishedName is the distinguished name of the user.
	DistinguishedName string

	// SID is the security identifier (S-1-5-21-...) of the user.
	SID string

	// Name is the CN of the user.
	Name string

	// SamAccountName is the pre-Windows-2000 logon name.
	SamAccountName string

	// UserPrincipalName is the user principal name.
	UserPrincipalName string

	// Path is the parent DN of DistinguishedName (the container
	// or OU holding the user).
	Path string

	// GivenName is the first name.
	GivenName string

	// Surname is the last name.
	Surname string

	// Initials is the middle initials.
	Initials string

	// OtherName is the middle name.
	OtherName string

	// DisplayName is the display name.
	DisplayName string

	// Description is the free-text description.
	Description string

	// Enabled reports whether the account is enabled.
	Enabled bool

	// AccountExpirationDate is the account expiry in canonical
	// RFC3339 UTC second-precision Z form, or "" when the account
	// never expires.
	AccountExpirationDate string

	// ChangePasswordAtLogon reports whether the user must change
	// their password at next logon, derived on read from
	// pwdLastSet == 0 (PasswordLastSet null or 1601 sentinel).
	ChangePasswordAtLogon bool

	// PasswordLastSet is the internal read data the
	// ChangePasswordAtLogon derivation consumed (RFC3339 UTC or
	// ""). Not a Terraform attribute.
	PasswordLastSet string

	// CannotChangePassword reports whether the user may not
	// change their own password.
	CannotChangePassword bool

	// PasswordNeverExpires reports whether the password never
	// expires regardless of domain policy.
	PasswordNeverExpires bool

	// PasswordNotRequired reports whether the account may have no
	// password.
	PasswordNotRequired bool

	// SmartcardLogonRequired reports whether smart-card logon is
	// required.
	SmartcardLogonRequired bool

	// AccountNotDelegated reports the trusted-for-delegation
	// sensitive flag.
	AccountNotDelegated bool

	// Title is the job title.
	Title string

	// Department is the department.
	Department string

	// Division is the division.
	Division string

	// Company is the company.
	Company string

	// Organization is the organization.
	Organization string

	// Office is the office location.
	Office string

	// EmployeeID is the employee ID.
	EmployeeID string

	// EmployeeNumber is the employee number.
	EmployeeNumber string

	// Manager is the distinguished name of the manager user, as
	// stored by AD.
	Manager string

	// EmailAddress is the email address.
	EmailAddress string

	// OfficePhone is the office phone.
	OfficePhone string

	// MobilePhone is the mobile phone.
	MobilePhone string

	// HomePhone is the home phone.
	HomePhone string

	// Fax is the fax number.
	Fax string

	// HomePage is the home page URL.
	HomePage string

	// StreetAddress is the street address.
	StreetAddress string

	// POBox is the PO box.
	POBox string

	// City is the city.
	City string

	// State is the state/province.
	State string

	// PostalCode is the postal code.
	PostalCode string

	// Country is the country code.
	Country string

	// HomeDirectory is the home directory UNC path.
	HomeDirectory string

	// HomeDrive is the home drive letter.
	HomeDrive string

	// ProfilePath is the roaming profile path.
	ProfilePath string

	// ScriptPath is the logon script path.
	ScriptPath string

	// LogonWorkstations lists the computer names the user may log
	// on from. Nil means unrestricted.
	LogonWorkstations []string
}
