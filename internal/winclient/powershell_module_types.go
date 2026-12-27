// Package winclient — types for windows_powershell_module
//
// This file contains the PowershellModuleErrorKind enum,
// PowershellModuleError struct, sentinel errors, PowershellModuleInput and
// PowershellModuleState. The PowershellModuleClient interface and its
// concrete implementation live in powershell_module.go.
//
// Spec alignment: windows_powershell_module spec v1 (issue #525).
package winclient

// ---------------------------------------------------------------------------
// PowershellModuleErrorKind — typed error categories
// ---------------------------------------------------------------------------

// PowershellModuleErrorKind categorises errors returned by
// PowershellModuleClient operations. Use errors.Is(err, ErrPowershellModule*)
// or IsPowershellModuleError for programmatic error handling in resource
// CRUD handlers.
type PowershellModuleErrorKind string

const (
	// PowershellModuleErrorNotFound is returned when no matching module is
	// present in AllUsers scope (including inbox-only or CurrentUser-only
	// matches, which are reported not_found for management purposes).
	PowershellModuleErrorNotFound = "not_found"

	// PowershellModuleErrorVersionNotAvailable is returned when the pinned
	// version is absent from the repository (including a prerelease pin
	// requested without allow_prerelease).
	PowershellModuleErrorVersionNotAvailable = "version_not_available"

	// PowershellModuleErrorVersionNotConverged is returned when an install or
	// update completes without error but the observed installed version still
	// does not match the pinned version. No state must claim the pin.
	PowershellModuleErrorVersionNotConverged = "version_not_converged"

	// PowershellModuleErrorRepositoryNotFound is returned when the named
	// repository is not registered host-side (preflight failure before any
	// install attempt).
	PowershellModuleErrorRepositoryNotFound = "repository_not_found"

	// PowershellModuleErrorPermissionDenied is returned when the SSH session
	// lacks Local Administrator privileges for an AllUsers-scope write.
	PowershellModuleErrorPermissionDenied = "permission_denied"

	// PowershellModuleErrorModuleMissing is returned when the
	// Microsoft.PowerShell.PSResourceGet engine is absent on the host
	// (e.g. a PowerShell 5.1-only host without pwsh >= 7.4).
	PowershellModuleErrorModuleMissing = "module_missing"

	// PowershellModuleErrorInstallFailed is returned when Install-PSResource
	// fails for reasons other than the more specific kinds above.
	PowershellModuleErrorInstallFailed = "install_failed"

	// PowershellModuleErrorRemoveFailed is returned when
	// Uninstall-PSResource fails, or the target is still present after a
	// delete attempt (including inbox-module delete guidance).
	PowershellModuleErrorRemoveFailed = "remove_failed"

	// PowershellModuleErrorInvalidParameter is returned when a
	// caller-supplied value is rejected before reaching the engine (e.g.
	// NuGet version-range syntax instead of an exact version).
	PowershellModuleErrorInvalidParameter = "invalid_parameter"

	// PowershellModuleErrorTimeout is returned when an operation is cancelled
	// or exceeds its per-operation timeout.
	PowershellModuleErrorTimeout = "timeout"

	// PowershellModuleErrorInsufficientDiskSpace is returned when the system
	// drive has less than the minimum free-space headroom before an install
	// starts (#662).
	PowershellModuleErrorInsufficientDiskSpace = "insufficient_disk_space"

	// PowershellModuleErrorUnknown is returned for unexpected PowerShell
	// errors or SSH transport failures not matching any of the above
	// categories.
	PowershellModuleErrorUnknown = "unknown"
)

// ---------------------------------------------------------------------------
// PowershellModuleError — structured error type
// ---------------------------------------------------------------------------

// PowershellModuleError is the structured error type returned by all
// PowershellModuleClient methods.
//
// Use errors.Is(err, ErrPowershellModule*) for kind matching, or
// errors.As(err, &pe) to access the full Context map for diagnostics.
type PowershellModuleError = ResourceError

// NewPowershellModuleError constructs a *PowershellModuleError. Pass nil for
// cause when no underlying error exists. The ctx map may be nil.
func NewPowershellModuleError(kind PowershellModuleErrorKind, message string, cause error, ctx map[string]string) *PowershellModuleError {
	return NewResourceError("windows_powershell_module", string(kind), message, cause, ctx)
}

// IsPowershellModuleError reports whether err is a *PowershellModuleError
// with the given kind.
func IsPowershellModuleError(err error, kind PowershellModuleErrorKind) bool {
	return IsResourceError(err, "windows_powershell_module", string(kind))
}

// ---------------------------------------------------------------------------
// Sentinel errors — use with errors.Is
// ---------------------------------------------------------------------------

// Pre-constructed sentinel *PowershellModuleError values. Because
// PowershellModuleError.Is compares by Kind only,
// errors.Is(returnedErr, ErrPowershellModuleNotFound) returns true for any
// *PowershellModuleError{Kind: PowershellModuleErrorNotFound}.
var (
	ErrPowershellModuleNotFound              = &PowershellModuleError{Resource: "windows_powershell_module", Kind: PowershellModuleErrorNotFound}
	ErrPowershellModuleVersionNotAvailable   = &PowershellModuleError{Resource: "windows_powershell_module", Kind: PowershellModuleErrorVersionNotAvailable}
	ErrPowershellModuleVersionNotConverged   = &PowershellModuleError{Resource: "windows_powershell_module", Kind: PowershellModuleErrorVersionNotConverged}
	ErrPowershellModuleRepositoryNotFound    = &PowershellModuleError{Resource: "windows_powershell_module", Kind: PowershellModuleErrorRepositoryNotFound}
	ErrPowershellModulePermissionDenied      = &PowershellModuleError{Resource: "windows_powershell_module", Kind: PowershellModuleErrorPermissionDenied}
	ErrPowershellModuleModuleMissing         = &PowershellModuleError{Resource: "windows_powershell_module", Kind: PowershellModuleErrorModuleMissing}
	ErrPowershellModuleInstallFailed         = &PowershellModuleError{Resource: "windows_powershell_module", Kind: PowershellModuleErrorInstallFailed}
	ErrPowershellModuleRemoveFailed          = &PowershellModuleError{Resource: "windows_powershell_module", Kind: PowershellModuleErrorRemoveFailed}
	ErrPowershellModuleInvalidParameter      = &PowershellModuleError{Resource: "windows_powershell_module", Kind: PowershellModuleErrorInvalidParameter}
	ErrPowershellModuleTimeout               = &PowershellModuleError{Resource: "windows_powershell_module", Kind: PowershellModuleErrorTimeout}
	ErrPowershellModuleInsufficientDiskSpace = &PowershellModuleError{Resource: "windows_powershell_module", Kind: PowershellModuleErrorInsufficientDiskSpace}
	ErrPowershellModuleUnknown               = &PowershellModuleError{Resource: "windows_powershell_module", Kind: PowershellModuleErrorUnknown}
)

// ---------------------------------------------------------------------------
// PowershellModuleInput — desired configuration for Create and Update
// ---------------------------------------------------------------------------

// PowershellModuleInput carries the desired configuration for a PowerShell
// module operation. Consumed by Create, Update and Delete.
//
// Zero-value / empty-string semantics for optional fields:
//   - Version ""     → latest available / unpinned (no -Version flag).
//   - Repository ""  → PSGallery (the PSResourceGet default at the resource
//     layer; the client defaults an empty repository the same way).
//   - AllowPrerelease false → no -Prerelease flag at install/update time.
type PowershellModuleInput struct {
	// Name is the PowerShell module name (e.g. PSWindowsUpdate). Required.
	Name string

	// Version is the exact pinned version. Empty means unpinned: any
	// already-present AllUsers version is adopted as-is with no install;
	// only when none is present is the latest installed at Create, and
	// unpinned state is drift-blind thereafter.
	Version string

	// Repository is the registered PSResourceGet repository name on the
	// host (e.g. PSGallery). Empty means PSGallery.
	Repository string

	// AllowPrerelease passes -Prerelease at install/update time only.
	AllowPrerelease bool
}

// ---------------------------------------------------------------------------
// PowershellModuleState — observed state returned by Read
// ---------------------------------------------------------------------------

// PowershellModuleState holds the observed state of a PowerShell module as
// returned by the client pipeline.
//
// Name carries the canonical host casing reported by the installed
// PSResourceGet object. InstalledVersion is the full installed version
// (numeric Version plus any Prerelease label) — the exact pinned version
// when pinned, otherwise the highest installed AllUsers version.
// Description is the module metadata description, or "" when the module
// publishes none.
type PowershellModuleState struct {
	// Name is the canonical module name as reported host-side.
	Name string

	// Repository is the registered repository the module was sourced from /
	// the effective repository requested. Config-echoed, not observed.
	Repository string

	// InstalledVersion is the version currently present in AllUsers scope.
	InstalledVersion string

	// Description is the description reported by the installed module
	// metadata. Empty string when the module publishes none.
	Description string
}
