// Package winclient — shared types for the windows_local_group_member resource.
//
// Spec alignment: windows_local_group_member spec v1 (2026-04-25).
//
// File layout (this file only — no helpers):
//
//	LocalGroupMemberErrorKind  — string enum of typed error categories (10 kinds)
//	LocalGroupMemberError      — structured error type with Kind, Message, Context, Cause
//	Sentinel errors            — pre-constructed *LocalGroupMemberError for errors.Is
//	LocalGroupMemberInput      — parameters consumed by ClientLocalGroupMember.Add
//	LocalGroupMemberState      — observed state returned by Get / Add
//	ClientLocalGroupMember     — interface for managing (group, member) pairs
package winclient

import (
	"context"
)

// ---------------------------------------------------------------------------
// LocalGroupMemberErrorKind — typed error categories
// ---------------------------------------------------------------------------

// LocalGroupMemberErrorKind categorises errors returned by
// ClientLocalGroupMember operations.  Use
// errors.Is(err, ErrLocalGroupMember*) or
// IsLocalGroupMemberError(err, kind) for programmatic error handling in
// resource CRUD handlers.
type LocalGroupMemberErrorKind string

const (
	// LocalGroupMemberErrorGroupNotFound is returned when the group resolved
	// from groupSID is absent (Get-LocalGroup -SID returns GroupNotFound).
	//
	//   • Add (Create) → hard error; diagnostic attribute path: "group" (EC-2).
	//   • Get (Read)   → the caller MUST call resp.State.RemoveResource()
	//                    and return nil — not an error (EC-5).
	//   • Remove (Delete) → treat as success; log tflog.Debug and return nil.
	LocalGroupMemberErrorGroupNotFound = "group_not_found"

	// LocalGroupMemberErrorAlreadyExists is returned by Add when the
	// pre-flight duplicate check detects that the resolved member SID is
	// already present in the group (EC-1, ADR-LGM-3).
	//
	// The diagnostic MUST include an import hint.
	LocalGroupMemberErrorAlreadyExists = "member_already_exists"

	// LocalGroupMemberErrorUnresolvable is returned when the member identity
	// string cannot be resolved to a SID on the target host (EC-3, EC-10).
	//
	// Context MUST carry:
	//   "sub_type"  → "local" or "domain"
	//   "member"    → the original identity string.
	//   "host"      → the SSH target hostname.
	//
	// Diagnostic attribute path: "member".
	LocalGroupMemberErrorUnresolvable = "member_unresolvable"

	// LocalGroupMemberErrorNotFound is used by the import path when the
	// requested membership is absent after full resolution.  During normal
	// Read, Get returns (nil, nil) rather than this error (EC-4 drift).
	LocalGroupMemberErrorNotFound = "member_not_found"

	// LocalGroupMemberErrorPermission is returned when Add-LocalGroupMember
	// or Remove-LocalGroupMember raises AccessDenied (EC-8).
	LocalGroupMemberErrorPermission = "permission_denied"

	// LocalGroupMemberErrorEnumerationFailed is returned when every
	// member-enumeration tier fails (Tier 1 Get-LocalGroupMember, Tier 2
	// CIM, Tier 3 net localgroup) so no authoritative member list exists
	// (#561). It is deliberately distinct from a confirmed-empty group:
	// collapsing it to an empty list made Read remove state as absent.
	// Callers MUST surface it as an error and keep prior state.
	LocalGroupMemberErrorEnumerationFailed = "enumeration_failed"

	// LocalGroupMemberErrorUnsupportedOnDC is returned by every operation on
	// a domain controller (DomainRole >= 4), where the LocalAccounts cmdlets
	// address the domain database (#650).
	LocalGroupMemberErrorUnsupportedOnDC = "unsupported_on_domain_controller"

	// LocalGroupMemberErrorInvalidInput is returned when a SID-typed
	// argument (the group SID on every operation, the member SID on
	// Get/Remove) fails Go-side SID syntax validation (#631). Validation
	// runs before any dial, so a malformed or quote-bearing SID derived
	// from state or an import ID never reaches PowerShell — let alone
	// the WQL -Filter strings in Get-LgmMembers tiers 2/3. A member
	// *identity* on Add is not necessarily a SID (names and UPNs are
	// accepted) and keeps the existing member_unresolvable path for
	// S-form inputs (F01).
	LocalGroupMemberErrorInvalidInput = "invalid_input"

	// LocalGroupMemberErrorLastAdministrator is returned, fail-closed, when
	// removing the member from the Administrators group (S-1-5-32-544)
	// would remove the sole remaining enabled local administrator and
	// unsafe_allow_last_admin_removal is not set (#645). Nothing is applied.
	// Removal from any other group is never guarded by this kind.
	LocalGroupMemberErrorLastAdministrator = "last_administrator"

	// LocalGroupMemberErrorUnknown is the catch-all for unrecognised
	// PowerShell errors or SSH transport failures.
	LocalGroupMemberErrorUnknown = "unknown"
)

// ---------------------------------------------------------------------------
// LocalGroupMemberError — structured error type
// ---------------------------------------------------------------------------

// LocalGroupMemberError is the structured error type returned by all
// ClientLocalGroupMember methods.
//
// Caller idiom:
//
//	errors.Is(err, ErrLocalGroupMemberAlreadyExists)  // kind matching
//	errors.As(err, &lgme)                             // full Context access
//
// No secrets (passwords, tokens) may appear in Message, Context, or Cause.
type LocalGroupMemberError = ResourceError

// NewLocalGroupMemberError constructs a *LocalGroupMemberError.
// Pass nil cause when no underlying error exists; ctx may be nil.
func NewLocalGroupMemberError(
	kind LocalGroupMemberErrorKind,
	message string,
	cause error,
	ctx map[string]string,
) *LocalGroupMemberError {
	return NewResourceError("windows_local_group_member", string(kind), message, cause, ctx)
}

// IsLocalGroupMemberError reports whether err is a *LocalGroupMemberError
// of the given kind.
func IsLocalGroupMemberError(err error, kind LocalGroupMemberErrorKind) bool {
	return IsResourceError(err, "windows_local_group_member", string(kind))
}

// ---------------------------------------------------------------------------
// Sentinel errors — use with errors.Is
// ---------------------------------------------------------------------------

// ErrLocalGroupMemberGroupNotFound is a sentinel for group-not-found (EC-5).
var ErrLocalGroupMemberGroupNotFound = &LocalGroupMemberError{Resource: "windows_local_group_member", Kind: LocalGroupMemberErrorGroupNotFound}

// ErrLocalGroupMemberAlreadyExists is a sentinel for duplicate membership (EC-1).
var ErrLocalGroupMemberAlreadyExists = &LocalGroupMemberError{Resource: "windows_local_group_member", Kind: LocalGroupMemberErrorAlreadyExists}

// ErrLocalGroupMemberUnresolvable is a sentinel for unresolvable member identity (EC-3).
var ErrLocalGroupMemberUnresolvable = &LocalGroupMemberError{Resource: "windows_local_group_member", Kind: LocalGroupMemberErrorUnresolvable}

// ErrLocalGroupMemberNotFound is a sentinel for absent membership (import path, EC-4).
var ErrLocalGroupMemberNotFound = &LocalGroupMemberError{Resource: "windows_local_group_member", Kind: LocalGroupMemberErrorNotFound}

// ErrLocalGroupMemberPermission is a sentinel for AccessDenied (EC-8).
var ErrLocalGroupMemberPermission = &LocalGroupMemberError{Resource: "windows_local_group_member", Kind: LocalGroupMemberErrorPermission}

// ErrLocalGroupMemberEnumerationFailed is a sentinel for total member-enumeration failure (#561).
var ErrLocalGroupMemberEnumerationFailed = &LocalGroupMemberError{Resource: "windows_local_group_member", Kind: LocalGroupMemberErrorEnumerationFailed}

// ErrLocalGroupMemberUnsupportedOnDC is a sentinel for any operation on a domain controller.
var ErrLocalGroupMemberUnsupportedOnDC = &LocalGroupMemberError{Resource: "windows_local_group_member", Kind: LocalGroupMemberErrorUnsupportedOnDC}

// ErrLocalGroupMemberInvalidInput is a sentinel for a malformed SID argument rejected before dialing (#631).
var ErrLocalGroupMemberInvalidInput = &LocalGroupMemberError{Resource: "windows_local_group_member", Kind: LocalGroupMemberErrorInvalidInput}

// ErrLocalGroupMemberLastAdministrator is a sentinel for the last-administrator lockout guard (#645).
var ErrLocalGroupMemberLastAdministrator = &LocalGroupMemberError{Resource: "windows_local_group_member", Kind: LocalGroupMemberErrorLastAdministrator}

// ErrLocalGroupMemberUnknown is a sentinel for unmapped errors.
var ErrLocalGroupMemberUnknown = &LocalGroupMemberError{Resource: "windows_local_group_member", Kind: LocalGroupMemberErrorUnknown}

// ---------------------------------------------------------------------------
// LocalGroupMemberInput — parameters for ClientLocalGroupMember.Add
// ---------------------------------------------------------------------------

// LocalGroupMemberInput carries the inputs required to add one member to a
// group.  Consumed exclusively by ClientLocalGroupMember.Add.
//
// Naming mirrors the PowerShell parameter semantics:
//
//	Add-LocalGroupMember -SID <GroupSID> -Member <Member>
type LocalGroupMemberInput struct {
	// GroupSID is the Security Identifier of the target local group,
	// obtained by calling ResolveGroup (ADR-LGM-6) before invoking Add.
	GroupSID string

	// Member is the Windows identity string for the account being added.
	// Accepted formats (passed verbatim to Add-LocalGroupMember -Member):
	//   "DOMAIN\username"    — domain user via NetBIOS domain
	//   "MACHINE\username"   — local account with explicit machine prefix
	//   "username"           — local account (implicit local machine)
	//   "user@domain.tld"    — UPN format (domain account)
	//   "S-1-5-21-...-XXXX" — direct SID string (skip SID pre-resolution)
	Member string
}

// ---------------------------------------------------------------------------
// LocalGroupMemberState — observed state returned by Add / Get
// ---------------------------------------------------------------------------

// LocalGroupMemberState holds the observed state of a single (group, member)
// membership as resolved by Windows.
//
// SID comparisons MUST use strings.EqualFold (case-insensitive) per EC-7.
//
// Orphaned AD SID handling (EC-6):
//   - MemberName      is set to MemberSID when Windows returns an empty name.
//   - PrincipalSource is set to "Unknown" when the account is orphaned.
type LocalGroupMemberState struct {
	// GroupSID is the Security Identifier of the containing group.
	GroupSID string

	// MemberSID is the Security Identifier of the member account as resolved
	// by Windows. Source of truth for drift detection and Remove.
	MemberSID string

	// MemberName is the canonical display name returned by Windows.
	// Set to MemberSID for orphaned AD SIDs (EC-6).
	MemberName string

	// PrincipalSource is the account origin: "Local", "ActiveDirectory",
	// "AzureAD", "MicrosoftAccount", or "Unknown" (orphaned SIDs, EC-6).
	PrincipalSource string

	// ObjectClass is the Windows account class as reported by
	// Get-LocalGroupMember (e.g. "User", "Group"). Tier 2/3 fallbacks
	// (CIM Win32_Group association, net localgroup) cannot observe it and report
	// "Unknown", as does the Add fallback state (issue #298). Empty when
	// unset by older payloads; the List mapping normalises it to "Unknown".
	ObjectClass string `json:"object_class"`
}

// ---------------------------------------------------------------------------
// ClientLocalGroupMember — interface for managing a single (group, member) pair
// ---------------------------------------------------------------------------

// ClientLocalGroupMember defines the contract for managing a single
// (group, member) membership on a remote Windows host via SSH.
//
// Design invariants:
//   - All group lookups use the group SID to be immune to concurrent renames (ADR-LGM-6).
//   - The member SID is used for Remove and Get after initial creation (ADR-LGM-2, ADR-LGM-4).
//   - Non-authoritative: List and Get only observe; they never alter unowned memberships.
//   - Idempotent delete: Remove treats "member not found" as success (EC-4).
//   - Orphaned AD SID fallback: List applies the three-tier fallback (EC-6, ADR-LGM-5).
//   - Update is a no-op at the resource layer (all attributes are ForceNew, EC-11).
type ClientLocalGroupMember interface {
	// Add adds a single member to the group identified by input.GroupSID.
	//
	// Pre-conditions (in order):
	//  1. SID resolution: non-SID identities are resolved via
	//     NTAccount.Translate; SID strings are syntax/range-validated and
	//     probed for existence on the target (F01). Failure → ErrLocalGroupMemberUnresolvable.
	//  2. Pre-flight duplicate check via List. Duplicate → ErrLocalGroupMemberAlreadyExists.
	//
	// After success: calls Get to populate computed attributes and returns
	// the resulting *LocalGroupMemberState. An empty Get after a successful
	// Add is a hard ErrLocalGroupMemberUnresolvable (F01), never a
	// minimal-state fallback.
	// A malformed group SID is rejected Go-side with
	// ErrLocalGroupMemberInvalidInput before any dial (#631).
	Add(ctx context.Context, input LocalGroupMemberInput) (*LocalGroupMemberState, error)

	// Remove removes the member identified by memberSID from the group.
	// Treats "member not found" and "group not found" as success (idempotent).
	// A malformed group or member SID is rejected Go-side with
	// ErrLocalGroupMemberInvalidInput before any dial (#631).
	// When the group is Administrators (S-1-5-32-544) and
	// unsafeAllowLastAdminRemoval (unsafe_allow_last_admin_removal) is not
	// set, a fail-closed last-administrator guard runs first in the same
	// script and refuses with ErrLocalGroupMemberLastAdministrator when the
	// member is the sole remaining enabled local administrator (#645).
	// For every other group the opt-out has no effect and no guard runs.
	Remove(ctx context.Context, groupSID string, memberSID string, unsafeAllowLastAdminRemoval bool) error

	// Get returns the observed state of the membership.
	//
	// Return semantics:
	//   (*LocalGroupMemberState, nil) — membership exists.
	//   (nil, nil)                    — membership absent; group exists (EC-4 drift).
	//   (nil, ErrLocalGroupMemberGroupNotFound) — group absent (EC-5 drift).
	//   (nil, ErrLocalGroupMemberEnumerationFailed) — total read failure (#561).
	//   (nil, ErrLocalGroupMemberInvalidInput) — malformed SID argument,
	//     rejected before any dial (#631).
	Get(ctx context.Context, groupSID string, memberSID string) (*LocalGroupMemberState, error)

	// List returns all current members of the group, applying the three-tier
	// orphan-SID fallback (EC-6). On all-tiers failure: returns
	// ErrLocalGroupMemberEnumerationFailed (#561) — never a fabricated
	// empty list, which is reserved for a tier that authoritatively
	// reports no members.
	// Returns (nil, ErrLocalGroupMemberGroupNotFound) when the group is absent.
	// A malformed group SID is rejected Go-side with
	// ErrLocalGroupMemberInvalidInput before any dial (#631).
	List(ctx context.Context, groupSID string) ([]*LocalGroupMemberState, error)
}
