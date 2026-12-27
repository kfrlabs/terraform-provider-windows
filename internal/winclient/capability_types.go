// Package winclient defines types for the windows_capability resource.
//
// CapabilityState is the observed state returned by Read/Create/Update;
// CapabilityInput carries the desired configuration for Create/Update;
// CapabilityErrorKind / CapabilityError follow the same shape as the other
// per-resource error types so the provider layer can branch with errors.Is.
package winclient

// ---------------------------------------------------------------------------
// CapabilityInstallState — observed State enum
// ---------------------------------------------------------------------------

// CapabilityInstallState is the State value reported by
// Get-WindowsCapability for a capability.
type CapabilityInstallState string

const (
	// CapabilityInstallStateInstalled means the capability payload is installed.
	CapabilityInstallStateInstalled CapabilityInstallState = "Installed"
	// CapabilityInstallStateNotPresent means the capability was never installed.
	CapabilityInstallStateNotPresent CapabilityInstallState = "NotPresent"
	// CapabilityInstallStateStaged means the capability is staged but not
	// fully installed.
	CapabilityInstallStateStaged CapabilityInstallState = "Staged"
	// CapabilityInstallStateInstallPending means a CBS install is in flight.
	CapabilityInstallStateInstallPending CapabilityInstallState = "InstallPending"
	// CapabilityInstallStateUninstallPending means a CBS uninstall is in flight.
	CapabilityInstallStateUninstallPending CapabilityInstallState = "UninstallPending"
)

// ---------------------------------------------------------------------------
// CapabilityErrorKind — typed error categories
// ---------------------------------------------------------------------------

// CapabilityErrorKind categorises errors returned by CapabilityClient operations.
type CapabilityErrorKind string

const (
	// CapabilityErrorNotFound is returned when the host capability catalog
	// enumerates no object for the name. Read maps it to (nil, nil): the
	// resource Read handler removes the resource from state, while Create
	// surfaces it as an error and Delete treats it as a success.
	CapabilityErrorNotFound = "not_found"
	// CapabilityErrorPermissionDenied is returned when the SSH account lacks
	// Local Administrator rights for DISM online servicing.
	CapabilityErrorPermissionDenied = "permission_denied"
	// CapabilityErrorSourceMissing is returned when a non-empty -Source path
	// fails the host-side existence check or holds no usable FoD payload.
	CapabilityErrorSourceMissing = "source_missing"
	// CapabilityErrorInvalidParameter is returned for invalid input, notably
	// limit_access=true with an empty source.
	CapabilityErrorInvalidParameter = "invalid_parameter"
	// CapabilityErrorInstallFailed is returned when Add-WindowsCapability
	// fails or the post-check state is not Installed.
	CapabilityErrorInstallFailed = "install_failed"
	// CapabilityErrorDownloadFailed is returned when DISM cannot reach the
	// payload (no source / Windows Update unreachable).
	CapabilityErrorDownloadFailed = "download_failed"
	// CapabilityErrorRemoveFailed is returned when Remove-WindowsCapability
	// fails or the post-remove verification finds the capability still
	// installed (or otherwise not confirmed removed).
	CapabilityErrorRemoveFailed = "remove_failed"
	// CapabilityErrorModuleMissing is returned when the DISM PowerShell
	// cmdlets (Add/Get/Remove-WindowsCapability) are unavailable on the host.
	CapabilityErrorModuleMissing = "module_missing"
	// CapabilityErrorTransitionalState is returned when CBS reports
	// InstallPending/UninstallPending and an operation would race it.
	CapabilityErrorTransitionalState = "transitional_state"
	// CapabilityErrorTimeout is returned when an operation exceeds its timeout.
	CapabilityErrorTimeout = "timeout"
	// CapabilityErrorInsufficientDiskSpace is returned when the system drive
	// has less than the minimum free-space headroom before an install starts
	// (#662). Distinct from CapabilityErrorDownloadFailed: the payload
	// source was never contacted.
	CapabilityErrorInsufficientDiskSpace = "insufficient_disk_space"
	// CapabilityErrorUnknown is returned for unrecognised PowerShell errors
	// or SSH transport failures.
	CapabilityErrorUnknown = "unknown"
)

// ---------------------------------------------------------------------------
// CapabilityError — structured error type
// ---------------------------------------------------------------------------

// CapabilityError is the structured error type returned by all
// CapabilityClient methods.
//
// Callers should use errors.Is(err, ErrCapability*) for kind-based matching
// or errors.As(err, &ce) to access the full Context map for diagnostics.
type CapabilityError = ResourceError

// NewCapabilityError constructs a *CapabilityError. Pass nil cause when no
// underlying error exists. ctx may be nil.
func NewCapabilityError(kind CapabilityErrorKind, message string, cause error, ctx map[string]string) *CapabilityError {
	return NewResourceError("windows_capability", string(kind), message, cause, ctx)
}

// IsCapabilityError reports whether err is a *CapabilityError of the given kind.
func IsCapabilityError(err error, kind CapabilityErrorKind) bool {
	return IsResourceError(err, "windows_capability", string(kind))
}

// ---------------------------------------------------------------------------
// Sentinel errors — use with errors.Is
// ---------------------------------------------------------------------------

var (
	// ErrCapabilityNotFound is the sentinel for CapabilityErrorNotFound.
	ErrCapabilityNotFound = &CapabilityError{Resource: "windows_capability", Kind: CapabilityErrorNotFound}
	// ErrCapabilityPermissionDenied is the sentinel for CapabilityErrorPermissionDenied.
	ErrCapabilityPermissionDenied = &CapabilityError{Resource: "windows_capability", Kind: CapabilityErrorPermissionDenied}
	// ErrCapabilitySourceMissing is the sentinel for CapabilityErrorSourceMissing.
	ErrCapabilitySourceMissing = &CapabilityError{Resource: "windows_capability", Kind: CapabilityErrorSourceMissing}
	// ErrCapabilityInvalidParameter is the sentinel for CapabilityErrorInvalidParameter.
	ErrCapabilityInvalidParameter = &CapabilityError{Resource: "windows_capability", Kind: CapabilityErrorInvalidParameter}
	// ErrCapabilityInstallFailed is the sentinel for CapabilityErrorInstallFailed.
	ErrCapabilityInstallFailed = &CapabilityError{Resource: "windows_capability", Kind: CapabilityErrorInstallFailed}
	// ErrCapabilityDownloadFailed is the sentinel for CapabilityErrorDownloadFailed.
	ErrCapabilityDownloadFailed = &CapabilityError{Resource: "windows_capability", Kind: CapabilityErrorDownloadFailed}
	// ErrCapabilityRemoveFailed is the sentinel for CapabilityErrorRemoveFailed.
	ErrCapabilityRemoveFailed = &CapabilityError{Resource: "windows_capability", Kind: CapabilityErrorRemoveFailed}
	// ErrCapabilityModuleMissing is the sentinel for CapabilityErrorModuleMissing.
	ErrCapabilityModuleMissing = &CapabilityError{Resource: "windows_capability", Kind: CapabilityErrorModuleMissing}
	// ErrCapabilityTransitionalState is the sentinel for CapabilityErrorTransitionalState.
	ErrCapabilityTransitionalState = &CapabilityError{Resource: "windows_capability", Kind: CapabilityErrorTransitionalState}
	// ErrCapabilityTimeout is the sentinel for CapabilityErrorTimeout.
	ErrCapabilityTimeout = &CapabilityError{Resource: "windows_capability", Kind: CapabilityErrorTimeout}
	// ErrCapabilityInsufficientDiskSpace is the sentinel for CapabilityErrorInsufficientDiskSpace.
	ErrCapabilityInsufficientDiskSpace = &CapabilityError{Resource: "windows_capability", Kind: CapabilityErrorInsufficientDiskSpace}
	// ErrCapabilityUnknown is the sentinel for CapabilityErrorUnknown.
	ErrCapabilityUnknown = &CapabilityError{Resource: "windows_capability", Kind: CapabilityErrorUnknown}
)

// ---------------------------------------------------------------------------
// CapabilityInput — input parameters for Create/Update operations
// ---------------------------------------------------------------------------

// CapabilityInput carries the parameters for CapabilityClient.Create and
// CapabilityClient.Update calls. One instance manages a single capability;
// batch installs use one windows_capability resource per capability.
type CapabilityInput struct {
	// Name is the exact capability name as enumerated by
	// Get-WindowsCapability (usually Name~~~~Version).
	Name string

	// Source is the optional path on the target host (local folder, mounted
	// ISO root, WIM file or UNC share) holding the FoD payload, passed as
	// -Source to Add-WindowsCapability only. Empty means DISM defaults.
	Source string

	// LimitAccess passes -LimitAccess to Add-WindowsCapability so DISM does
	// not contact Windows Update. Requires Source to be set. Never passed to
	// Remove-WindowsCapability or reads.
	LimitAccess bool
}

// ---------------------------------------------------------------------------
// CapabilityState — observed state returned by Read/Create/Update/Delete
// ---------------------------------------------------------------------------

// CapabilityState is the observed state of a Windows capability on a host.
type CapabilityState struct {
	// Name is the host-returned canonical capability name (canonical casing
	// wins over the configured name).
	Name string

	// DisplayName is the human-readable DisplayName reported by
	// Get-WindowsCapability.
	DisplayName string

	// Installed is true exactly when InstallState == Installed.
	Installed bool

	// InstallState is one of Installed, NotPresent, Staged, InstallPending
	// or UninstallPending.
	InstallState CapabilityInstallState

	// RestartPending is true when the OS exposes a pending-reboot flag or
	// the last Add/Remove result reported RestartNeeded. The provider never
	// reboots automatically.
	RestartPending bool

	// Source mirrors the configured -Source path on Create/Update returns.
	// Get-WindowsCapability does not report it, so Read leaves it empty and
	// the provider layer preserves the prior value (mirrors windows_feature).
	Source string

	// LimitAccess mirrors the configured -LimitAccess flag on
	// Create/Update returns. It is not observable via reads and is never
	// passed to Remove-WindowsCapability.
	LimitAccess bool
}
