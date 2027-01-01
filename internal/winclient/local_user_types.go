// Package winclient defines types and the client interface for managing
// Windows local user accounts over SSH.
//
// Spec alignment: windows_local_user spec v1 (2026-04-25).
//
// File layout:
//
//	LocalUserErrorKind      — string enum of typed error categories (11 kinds)
//	LocalUserError          — structured error type with Kind, Message, Context, Cause
//	Sentinel errors          — pre-constructed *LocalUserError values for errors.Is
//	UserInput               — input parameters for Create/Update operations
//	UserState               — observed state returned by Read / Create / Import
//	LocalUserClient         — granular CRUD + import interface
//	LocalUserFilter         — List filter for the windows_local_users inventory
//	LocalUserLister         — read-only inventory interface (collection DS)
package winclient

import (
	"context"
)

// ---------------------------------------------------------------------------
// LocalUserErrorKind — typed error categories (ADR-LU-10)
// ---------------------------------------------------------------------------

// LocalUserErrorKind categorises errors returned by LocalUserClient methods.
// Use errors.Is(err, ErrLocalUser*) or IsLocalUserError(err, kind) for
// programmatic error handling in resource CRUD handlers.
type LocalUserErrorKind string

const (
	// LocalUserErrorNotFound is returned when Get-LocalUser raises UserNotFound
	// for the given SID. In Read, this triggers RemoveResource() (EC-3).
	LocalUserErrorNotFound = "not_found"

	// LocalUserErrorAlreadyExists is returned when Create detects a pre-existing
	// user with the same name (EC-1). Hard error — use terraform import.
	LocalUserErrorAlreadyExists = "already_exists"

	// LocalUserErrorBuiltinAccount is returned when Delete detects a built-in
	// RID (500/501/503/504, ADR-LU-2, EC-2). Hard error — not a warning.
	LocalUserErrorBuiltinAccount = "builtin_account"

	// LocalUserErrorRenameConflict is returned when Rename-LocalUser fails
	// because the target name is already used by another local user (EC-5).
	LocalUserErrorRenameConflict = "rename_conflict"

	// LocalUserErrorPasswordPolicy is returned when New-LocalUser or
	// Set-LocalUser -Password violates the local password policy (EC-7).
	LocalUserErrorPasswordPolicy = "password_policy"

	// LocalUserErrorPermission is returned when a mutating cmdlet is
	// rejected with AccessDenied (EC-9).
	LocalUserErrorPermission = "permission_denied"

	// LocalUserErrorInvalidName is returned when a user name fails
	// Windows-side validation — defence-in-depth (EC-10).
	LocalUserErrorInvalidName = "invalid_name"

	// LocalUserErrorInvalidParameter is returned when a List filter fails
	// Go-side validation (e.g. name_regex does not compile). No host call
	// is made.
	LocalUserErrorInvalidParameter = "invalid_parameter"

	// LocalUserErrorUnsupportedOnDC is returned when any operation runs on
	// a domain controller (Win32_ComputerSystem DomainRole >= 4), where
	// the LocalAccounts cmdlets address the domain database instead of
	// local user accounts.
	LocalUserErrorUnsupportedOnDC = "unsupported_on_domain_controller"

	// LocalUserErrorLastAdministrator is returned, fail-closed, when Delete
	// or Disable would remove the sole remaining enabled local administrator
	// (the only Administrators (S-1-5-32-544) member resolving via
	// Get-LocalUser to an enabled local account) and
	// unsafe_allow_last_admin_removal is not set (#645). Nothing is applied.
	// The opt-out never bypasses LocalUserErrorBuiltinAccount on Delete.
	LocalUserErrorLastAdministrator = "last_administrator"

	// LocalUserErrorUnknown is the catch-all for unrecognised PowerShell
	// errors or unexpected SSH transport failures.
	LocalUserErrorUnknown = "unknown"
)

// ---------------------------------------------------------------------------
// LocalUserError — structured error type
// ---------------------------------------------------------------------------

// LocalUserError is the structured error type returned by all LocalUserClient
// methods.
//
// Callers should use errors.Is(err, ErrLocalUser*) for kind matching, or
// errors.As(err, &lue) to access the full Context map for diagnostics.
type LocalUserError = ResourceError

// NewLocalUserError constructs a *LocalUserError. Pass nil cause when no
// underlying error exists. The ctx map may be nil.
func NewLocalUserError(
	kind LocalUserErrorKind,
	message string,
	cause error,
	ctx map[string]string,
) *LocalUserError {
	return NewResourceError("windows_local_user", string(kind), message, cause, ctx)
}

// IsLocalUserError reports whether err is a *LocalUserError with the given kind.
func IsLocalUserError(err error, kind LocalUserErrorKind) bool {
	return IsResourceError(err, "windows_local_user", string(kind))
}

// ---------------------------------------------------------------------------
// Sentinel errors — use with errors.Is
// ---------------------------------------------------------------------------

// ErrLocalUserNotFound is a sentinel for UserNotFound (EC-3, EC-11).
var ErrLocalUserNotFound = &LocalUserError{Resource: "windows_local_user", Kind: LocalUserErrorNotFound}

// ErrLocalUserAlreadyExists is a sentinel for name collision at Create (EC-1).
var ErrLocalUserAlreadyExists = &LocalUserError{Resource: "windows_local_user", Kind: LocalUserErrorAlreadyExists}

// ErrLocalUserBuiltinAccount is a sentinel for built-in RID deletion (EC-2).
var ErrLocalUserBuiltinAccount = &LocalUserError{Resource: "windows_local_user", Kind: LocalUserErrorBuiltinAccount}

// ErrLocalUserRenameConflict is a sentinel for rename target already taken (EC-5).
var ErrLocalUserRenameConflict = &LocalUserError{Resource: "windows_local_user", Kind: LocalUserErrorRenameConflict}

// ErrLocalUserPasswordPolicy is a sentinel for password policy violation (EC-7).
var ErrLocalUserPasswordPolicy = &LocalUserError{Resource: "windows_local_user", Kind: LocalUserErrorPasswordPolicy}

// ErrLocalUserPermission is a sentinel for AccessDenied (EC-9).
var ErrLocalUserPermission = &LocalUserError{Resource: "windows_local_user", Kind: LocalUserErrorPermission}

// ErrLocalUserInvalidName is a sentinel for invalid name (EC-10).
var ErrLocalUserInvalidName = &LocalUserError{Resource: "windows_local_user", Kind: LocalUserErrorInvalidName}

// ErrLocalUserInvalidParameter is a sentinel for List filter validation.
var ErrLocalUserInvalidParameter = &LocalUserError{Resource: "windows_local_user", Kind: LocalUserErrorInvalidParameter}

// ErrLocalUserUnsupportedOnDC is a sentinel for any operation on a domain controller.
var ErrLocalUserUnsupportedOnDC = &LocalUserError{Resource: "windows_local_user", Kind: LocalUserErrorUnsupportedOnDC}

// ErrLocalUserLastAdministrator is a sentinel for the last-administrator lockout guard (#645).
var ErrLocalUserLastAdministrator = &LocalUserError{Resource: "windows_local_user", Kind: LocalUserErrorLastAdministrator}

// ErrLocalUserUnknown is a sentinel for unexpected errors.
var ErrLocalUserUnknown = &LocalUserError{Resource: "windows_local_user", Kind: LocalUserErrorUnknown}

// ---------------------------------------------------------------------------
// UserInput — input parameters for Create and Update
// ---------------------------------------------------------------------------

// UserInput carries the desired configuration for a Windows local user account.
// Consumed by Create and Update methods of LocalUserClient.
type UserInput struct {
	// Name is the SAM account name (1..20 chars, no forbidden chars).
	Name string

	// FullName is the optional display name of the user.
	FullName string

	// Description is the optional free-text description (max 48 chars, EC-8).
	Description string

	// PasswordNeverExpires maps to -PasswordNeverExpires (New-LocalUser switch)
	// or -PasswordNeverExpires $true/$false (Set-LocalUser bool param).
	PasswordNeverExpires bool

	// UserMayNotChangePassword maps to -UserMayNotChangePassword (positive=cannot).
	// NOTE: Windows stores/returns UserMayChangePassword (positive=can); this field
	// uses the negated form to match the Terraform attribute name.
	UserMayNotChangePassword bool

	// AccountNeverExpires maps to -AccountNeverExpires (mutually exclusive with AccountExpires).
	AccountNeverExpires bool

	// AccountExpires is an RFC3339 timestamp. Non-empty only when AccountNeverExpires=false
	// and the operator has set an explicit expiry. Empty means no expiry change.
	AccountExpires string

	// Enabled is the desired account state. Create: false => pass -Disabled to New-LocalUser.
	Enabled bool
}

// ---------------------------------------------------------------------------
// UserState — observed state returned by Read / Create / Import
// ---------------------------------------------------------------------------

// UserState holds the observed state of a Windows local user account as
// returned by Get-LocalUser -SID | ConvertTo-Json.
//
// Password is intentionally absent: the Windows API cannot return plaintext
// passwords. The resource handler is responsible for preserving the in-state
// password value unchanged across Read cycles (ADR-LU-3).
type UserState struct {
	// Name is the SAM account name as returned by Windows (Windows casing wins).
	Name string

	// FullName is the display name.
	FullName string

	// Description is the account description.
	Description string

	// Enabled is true when the account is active.
	Enabled bool

	// PasswordNeverExpires is true when the password has no expiry policy.
	PasswordNeverExpires bool

	// UserMayNotChangePassword is true when self-service password change is blocked.
	// Derived from the Windows UserMayChangePassword property (inverted).
	UserMayNotChangePassword bool

	// AccountNeverExpires is true when AccountExpires == null / zero-date.
	AccountNeverExpires bool

	// AccountExpires is the RFC3339 expiry timestamp, or "" when the account
	// never expires (AccountNeverExpires == true).
	AccountExpires string

	// LastLogon is the RFC3339 timestamp of the last logon, or "" if never.
	LastLogon string

	// PasswordLastSet is the RFC3339 timestamp of the last password change,
	// or "" if not yet set.
	PasswordLastSet string

	// PrincipalSource is the origin of the account ("Local", "ActiveDirectory", etc.).
	PrincipalSource string

	// SID is the Security Identifier (e.g. "S-1-5-21-...-1001").
	// Stable across renames — used as the Terraform resource ID (ADR-LU-1).
	SID string
}

// ---------------------------------------------------------------------------
// LocalUserClient — granular CRUD + import interface (ADR-LU-6)
// ---------------------------------------------------------------------------

// LocalUserClient defines the contract for managing Windows local user accounts
// over SSH (Microsoft.PowerShell.LocalAccounts module).
//
// Methods are intentionally granular (Rename/SetPassword/Enable/Disable as
// separate calls) to match the distinct PowerShell cmdlets and allow
// independent error handling in the resource handler (ADR-LU-6).
//
// All methods accept a context.Context and return *LocalUserError (wrapped
// in error) for structured error handling.
type LocalUserClient interface {
	// Create creates a new local user via New-LocalUser.
	// password is injected via stdin (never in the script body, ADR-LU-3).
	// Pre-flight: module check + name collision guard (EC-1).
	Create(ctx context.Context, input UserInput, password string) (*UserState, error)

	// Read retrieves the current state of the user identified by SID.
	// Returns (nil, nil) when the user does not exist (EC-3 drift detection).
	Read(ctx context.Context, sid string) (*UserState, error)

	// Update applies scalar attribute changes via Set-LocalUser -SID.
	// Does NOT handle name changes (use Rename), password (use SetPassword),
	// or enabled state (use Enable/Disable).
	Update(ctx context.Context, sid string, input UserInput) (*UserState, error)

	// Rename renames the user via Rename-LocalUser -SID -NewName.
	// The SID is unchanged; must be called BEFORE Update in the same plan.
	Rename(ctx context.Context, sid, newName string) error

	// SetPassword rotates the password via Set-LocalUser -SID -Password.
	// password is injected via stdin (never logged, ADR-LU-3, EC-6).
	SetPassword(ctx context.Context, sid, password string) error

	// Enable enables the account via Enable-LocalUser -SID.
	Enable(ctx context.Context, sid string) error

	// Disable disables the account via Disable-LocalUser -SID.
	// Unless unsafeAllowLastAdminRemoval (unsafe_allow_last_admin_removal)
	// is set, a fail-closed last-administrator guard runs first in the same
	// script and refuses with ErrLocalUserLastAdministrator when the account
	// is the sole remaining enabled local administrator (#645).
	Disable(ctx context.Context, sid string, unsafeAllowLastAdminRemoval bool) error

	// Delete removes the user via Remove-LocalUser -SID.
	// Pre-flight built-in RID guard: returns ErrLocalUserBuiltinAccount for
	// RIDs 500/501/503/504 (EC-2, ADR-LU-2); unsafeAllowLastAdminRemoval
	// does NOT bypass that guard. Unless the opt-out is set, the same
	// last-administrator guard as Disable runs first (#645).
	Delete(ctx context.Context, sid string, unsafeAllowLastAdminRemoval bool) error

	// ImportByName resolves a user by SAM name (non-SID import path).
	ImportByName(ctx context.Context, name string) (*UserState, error)

	// ImportBySID resolves a user by SID string (SID import path).
	ImportBySID(ctx context.Context, sid string) (*UserState, error)
}

// ---------------------------------------------------------------------------
// LocalUserFilter / LocalUserLister — read-only inventory (issue #297)
// ---------------------------------------------------------------------------

// LocalUserFilter narrows a LocalUserLister List call. The zero value
// matches every non-built-in local user account on the host; set
// IncludeBuiltin to include built-in accounts.
type LocalUserFilter struct {
	// NameRegex is an optional RE2 regular expression matched against the
	// SAM account name. Matching is case-sensitive; prefix the pattern
	// with (?i) for a case-insensitive match.
	NameRegex string

	// Enabled narrows by account state when non-nil (true keeps enabled
	// accounts, false keeps disabled ones); nil matches both.
	Enabled *bool

	// IncludeBuiltin keeps built-in accounts (SID RID below 1000, e.g.
	// Administrator, Guest) when true; false drops them.
	IncludeBuiltin bool
}

// LocalUserLister is the read-only inventory contract for the
// windows_local_users collection data source.
//
// It is intentionally separate from LocalUserClient: adding List to
// LocalUserClient would break every existing fake implementing that
// interface (resource + singular data source tests). List reuses the exact
// Get-UserData projection and parseUserData mapping of the sibling Read, so
// both paths evolve together in local_user.go.
type LocalUserLister interface {
	// List returns every local user account in a single round-trip,
	// filtered Go-side and sorted by name (case-insensitive). An empty
	// inventory match is valid (empty slice, nil error); invalid filters
	// return a typed invalid_parameter error without any host call.
	List(ctx context.Context, filter LocalUserFilter) ([]UserState, error)
}
