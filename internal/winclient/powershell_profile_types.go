// Package winclient — types for windows_powershell_profile
//
// This file contains the PowershellProfileErrorKind enum,
// PowershellProfileError struct, sentinel errors, PowershellProfileInput,
// PowershellProfileState and PowershellProfileContent. The
// PowershellProfileClient interface and its concrete implementation live in
// powershell_profile.go.
//
// The profile path is never configured: it is resolved host-side from
// (edition, profile_type) on every operation (spike-validated precedence:
// same-edition $PROFILE property, then a cross-edition target-edition
// -NoProfile probe, then the arithmetic fallback, else
// path_resolution_failed). The resolved path is observed state only.
//
// Spec alignment: windows_powershell_profile spec v1 (issue #526).
package winclient

// ---------------------------------------------------------------------------
// PowershellProfileErrorKind — typed error categories
// ---------------------------------------------------------------------------

// PowershellProfileErrorKind categorises errors returned by
// PowershellProfileClient operations. Use errors.Is(err, ErrPowershellProfile*)
// or IsPowershellProfileError for programmatic error handling in resource
// CRUD handlers.
type PowershellProfileErrorKind string

const (
	// PowershellProfileErrorNotFound is returned when the resolved profile
	// file is absent. For the resource, Read maps it to (nil, nil) drift
	// removal; for the data source and for import it is an error.
	PowershellProfileErrorNotFound = "not_found"

	// PowershellProfileErrorAlreadyExists is returned when overwrite=false
	// and the profile file already exists at create time (create-only
	// guardrail; import is the adoption path).
	PowershellProfileErrorAlreadyExists = "already_exists"

	// PowershellProfileErrorPermissionDenied is returned when the SSH
	// account cannot read or write the resolved profile path (AllUsers
	// profiles under $PSHOME require an elevated/local-admin account).
	PowershellProfileErrorPermissionDenied = "permission_denied"

	// PowershellProfileErrorPathNotFound is returned when the parent
	// directory of the resolved profile path is missing and
	// create_parents=false.
	PowershellProfileErrorPathNotFound = "path_not_found"

	// PowershellProfileErrorInvalidInput is returned when a caller-supplied
	// value is rejected before any host write: a bad (edition,
	// profile_type) pair, an encoding failure (e.g. non-ASCII content with
	// encoding=ascii), a malformed import ID, or oversized content.
	PowershellProfileErrorInvalidInput = "invalid_input"

	// PowershellProfileErrorChecksumMismatch is returned when the SHA-256
	// observed after a write does not equal the desired digest.
	PowershellProfileErrorChecksumMismatch = "checksum_mismatch"

	// PowershellProfileErrorEditionNotAvailable is returned when the target
	// edition executable (pwsh/powershell) cannot be located host-side
	// during a cross-edition path-resolution probe.
	PowershellProfileErrorEditionNotAvailable = "edition_not_available"

	// PowershellProfileErrorPathResolutionFailed is returned when neither
	// the $PROFILE probe nor the arithmetic fallback produces a validated
	// absolute .ps1 path. No write is ever attempted against a guessed
	// path.
	PowershellProfileErrorPathResolutionFailed = "path_resolution_failed"

	// PowershellProfileErrorTimeout is returned when an operation is
	// cancelled or exceeds its per-operation timeout.
	PowershellProfileErrorTimeout = "timeout"

	// PowershellProfileErrorUnknown is returned for unexpected PowerShell
	// errors or SSH transport failures not matching any of the above
	// categories.
	PowershellProfileErrorUnknown = "unknown"
)

// ---------------------------------------------------------------------------
// PowershellProfileError — structured error type
// ---------------------------------------------------------------------------

// PowershellProfileError is the structured error type returned by all
// PowershellProfileClient methods.
//
// Use errors.Is(err, ErrPowershellProfile*) for kind matching, or
// errors.As(err, &pe) to access the full Context map for diagnostics.
type PowershellProfileError = ResourceError

// NewPowershellProfileError constructs a *PowershellProfileError. Pass nil
// for cause when no underlying error exists. The ctx map may be nil.
func NewPowershellProfileError(kind PowershellProfileErrorKind, message string, cause error, ctx map[string]string) *PowershellProfileError {
	return NewResourceError("windows_powershell_profile", string(kind), message, cause, ctx)
}

// IsPowershellProfileError reports whether err is a
// *PowershellProfileError with the given kind.
func IsPowershellProfileError(err error, kind PowershellProfileErrorKind) bool {
	return IsResourceError(err, "windows_powershell_profile", string(kind))
}

// ---------------------------------------------------------------------------
// Sentinel errors — use with errors.Is
// ---------------------------------------------------------------------------

// Pre-constructed sentinel *PowershellProfileError values. Because
// PowershellProfileError.Is compares by Kind only,
// errors.Is(returnedErr, ErrPowershellProfileNotFound) returns true for any
// *PowershellProfileError{Kind: PowershellProfileErrorNotFound}.
var (
	ErrPowershellProfileNotFound             = &PowershellProfileError{Resource: "windows_powershell_profile", Kind: PowershellProfileErrorNotFound}
	ErrPowershellProfileAlreadyExists        = &PowershellProfileError{Resource: "windows_powershell_profile", Kind: PowershellProfileErrorAlreadyExists}
	ErrPowershellProfilePermissionDenied     = &PowershellProfileError{Resource: "windows_powershell_profile", Kind: PowershellProfileErrorPermissionDenied}
	ErrPowershellProfilePathNotFound         = &PowershellProfileError{Resource: "windows_powershell_profile", Kind: PowershellProfileErrorPathNotFound}
	ErrPowershellProfileInvalidInput         = &PowershellProfileError{Resource: "windows_powershell_profile", Kind: PowershellProfileErrorInvalidInput}
	ErrPowershellProfileChecksumMismatch     = &PowershellProfileError{Resource: "windows_powershell_profile", Kind: PowershellProfileErrorChecksumMismatch}
	ErrPowershellProfileEditionNotAvailable  = &PowershellProfileError{Resource: "windows_powershell_profile", Kind: PowershellProfileErrorEditionNotAvailable}
	ErrPowershellProfilePathResolutionFailed = &PowershellProfileError{Resource: "windows_powershell_profile", Kind: PowershellProfileErrorPathResolutionFailed}
	ErrPowershellProfileTimeout              = &PowershellProfileError{Resource: "windows_powershell_profile", Kind: PowershellProfileErrorTimeout}
	ErrPowershellProfileUnknown              = &PowershellProfileError{Resource: "windows_powershell_profile", Kind: PowershellProfileErrorUnknown}
)

// ---------------------------------------------------------------------------
// Edition and profile_type enums (schema allowlists)
// ---------------------------------------------------------------------------

// Target PowerShell editions. The values are the executable names:
// pwsh = PowerShell 7, powershell = Windows PowerShell 5.1.
const (
	PowershellProfileEditionPwsh       = "pwsh"
	PowershellProfileEditionPowershell = "powershell"
)

// $PROFILE properties managed by profile_type, mirroring the $PROFILE
// property names exactly.
const (
	PowershellProfileTypeAllUsersAllHosts       = "all_users_all_hosts"       // $PROFILE.AllUsersAllHosts (profile.ps1)
	PowershellProfileTypeAllUsersCurrentHost    = "all_users_current_host"    // $PROFILE.AllUsersCurrentHost (Microsoft.PowerShell_profile.ps1)
	PowershellProfileTypeCurrentUserAllHosts    = "current_user_all_hosts"    // $PROFILE.CurrentUserAllHosts (profile.ps1)
	PowershellProfileTypeCurrentUserCurrentHost = "current_user_current_host" // $PROFILE.CurrentUserCurrentHost (Microsoft.PowerShell_profile.ps1)
)

// ---------------------------------------------------------------------------
// PowershellProfileInput — desired configuration for Create and Update
// ---------------------------------------------------------------------------

// PowershellProfileInput carries the desired configuration for a profile
// operation. Consumed by Create, Update and Delete.
//
// ContentBase64 is the already-resolved payload (the provider layer has
// encoded `content`/`content_wo` with `encoding` or taken the verbatim
// bytes of `content_base64`/`source`, mirroring FileInput) and is written
// verbatim: no line-ending translation. Content size caps are inherited
// from windows_file (FileMaxContentBytes hard cap, FileWarnContentBytes
// warning) and enforced by the delegated FileClient machinery.
type PowershellProfileInput struct {
	// Edition is the target PowerShell edition: "pwsh" or "powershell".
	// Required.
	Edition string

	// ProfileType selects the $PROFILE property: one of
	// all_users_all_hosts, all_users_current_host, current_user_all_hosts,
	// current_user_current_host. Required.
	ProfileType string

	// ContentBase64 is the profile content to write, base64-encoded.
	// Encoding applies only to text sources, already resolved by the
	// provider layer. Required for Create/Update.
	ContentBase64 string

	// Overwrite=false makes Create fail with already_exists when the
	// profile file already exists. Update of an owned resource always
	// overwrites (create-only guardrail, windows_file semantics).
	Overwrite bool

	// CreateParents creates missing parent directories of the resolved
	// profile path. Parent directories are never removed on destroy.
	CreateParents bool
}

// ---------------------------------------------------------------------------
// PowershellProfileState — observed state returned by Read
// ---------------------------------------------------------------------------

// PowershellProfileState holds the observed state of a profile file as
// returned by the client pipeline.
//
// Path is the host-side resolved absolute profile path on every operation;
// it is output only, never a lookup key (lookup is always (edition,
// profile_type) re-resolved host-side). ContentSHA256 is the lowercase hex
// SHA-256 of the encoded bytes actually present. Content bytes are
// intentionally absent: Read never transfers content (D-1); use
// ReadContent, which only ImportState may call.
type PowershellProfileState struct {
	// Edition is the target edition the path was resolved for.
	Edition string

	// ProfileType is the $PROFILE property observed.
	ProfileType string

	// Path is the absolute resolved profile path on the host.
	Path string

	// ContentSHA256 is the SHA-256 (lowercase hex) of the profile file
	// bytes as observed on the host.
	ContentSHA256 string

	// SizeBytes is the size of the profile file in bytes.
	SizeBytes int64

	// LastWriteTime is the last write timestamp, ISO 8601 UTC.
	LastWriteTime string
}

// ---------------------------------------------------------------------------
// PowershellProfileContent — payload returned by ReadContent (import only)
// ---------------------------------------------------------------------------

// PowershellProfileContent is the payload returned by ReadContent. It
// mirrors winclient.FileContent so the provider ImportState can apply the
// windows_file import decision (b) unchanged.
type PowershellProfileContent struct {
	// ContentBase64 is the profile content, base64-encoded. Empty when
	// Truncated is true.
	ContentBase64 string

	// SizeBytes is the size of the profile file in bytes.
	SizeBytes int64

	// ContentSHA256 is the SHA-256 (lowercase hex) of the profile file
	// bytes.
	ContentSHA256 string

	// Truncated is true when the file exceeded the requested ceiling and
	// no bytes were transferred.
	Truncated bool
}
