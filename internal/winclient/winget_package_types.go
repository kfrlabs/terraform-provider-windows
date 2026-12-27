// Package winclient — types for windows_winget_package
//
// This file contains the WingetPackageErrorKind enum, WingetPackageError
// struct, sentinel errors, WingetPackageInput, WingetPackageState, and the
// WingetPackageClient interface. The concrete implementation lives in
// winget_package.go.
//
// Spec alignment: windows_winget_package spec v1 (2026-05-01).
package winclient

import (
	"context"
)

// ---------------------------------------------------------------------------
// WingetPackageErrorKind — typed error categories
// ---------------------------------------------------------------------------

// WingetPackageErrorKind categorises errors returned by WingetPackageClient
// operations. Use errors.Is(err, ErrWingetPackage*) or IsWingetPackageError
// for programmatic error handling in resource CRUD handlers.
type WingetPackageErrorKind string

const (
	// WingetPackageErrorModuleMissing is returned when winget.exe is not
	// found on the host (EC-1). The kind name is kept for compatibility.
	WingetPackageErrorModuleMissing = "module_missing"

	// WingetPackageErrorAlreadyInstalled is returned when Install detects a
	// pre-existing package via the pre-flight "winget list" (EC-2).
	WingetPackageErrorAlreadyInstalled = "already_installed"

	// WingetPackageErrorVersionNotAvailable is returned when "winget
	// install/upgrade" reports NO_APPLICABLE_INSTALLER, or NO_MANIFEST_FOUND
	// for a pinned version (EC-4).
	WingetPackageErrorVersionNotAvailable = "version_not_available"

	// WingetPackageErrorBlockedByPolicy is returned when the source requires
	// interactive MSA authentication or is policy-blocked (EC-5).
	WingetPackageErrorBlockedByPolicy = "blocked_by_policy"

	// WingetPackageErrorPermission is returned when the SSH session lacks
	// Local Administrator privileges (EC-7).
	WingetPackageErrorPermission = "permission_denied"

	// WingetPackageErrorSourceUnreachable is returned after one retry for a
	// transient network failure contacting the winget source (EC-8).
	WingetPackageErrorSourceUnreachable = "source_unreachable"

	// WingetPackageErrorCatalogError is returned when the package ID has been
	// renamed or removed from the catalog (EC-9).
	WingetPackageErrorCatalogError = "catalog_error"

	// WingetPackageErrorResourceInUse is returned when winget's per-machine
	// mutex is held after 3 back-off retries (EC-10).
	WingetPackageErrorResourceInUse = "resource_in_use"

	// WingetPackageErrorUpgradeNotConverged is returned when a versioned
	// Update completes without error but the installed version still does
	// not match the pinned version (winget reported a benign no-op code
	// while the pin is unmet — e.g. an installer-technology change that
	// requires uninstall + reinstall). Recording the pin as satisfied
	// would leave a state lie followed by perpetual No changes plans.
	// Also reused by the tracked (track_latest) Update post-condition when
	// the package is still behind the latest known catalog version.
	WingetPackageErrorUpgradeNotConverged = "upgrade_not_converged"

	// WingetPackageErrorInstallNotConverged is returned when Install
	// completes without error but the package is not detected afterwards
	// (empty installed version from the script's fabricated empty re-read)
	// or the installed version does not match the pinned version (#556).
	// The Install counterpart of upgrade_not_converged.
	WingetPackageErrorInstallNotConverged = "install_not_converged"

	// WingetPackageErrorUninstallNotConverged is returned when Uninstall
	// completes with an acceptable exit code but the package is still
	// detected on re-read (#652). Recording that as a converged destroy
	// would drop a still-installed package from state, so Delete fails
	// loudly and the resource stays in state for a retry. Reboot exit
	// codes are exempt (see the Uninstall post-condition).
	WingetPackageErrorUninstallNotConverged = "uninstall_not_converged"

	// WingetPackageErrorInsufficientDiskSpace is returned when the system
	// drive has less than the minimum free-space headroom before an install
	// or upgrade starts (#662). It is not retryable.
	WingetPackageErrorInsufficientDiskSpace = "insufficient_disk_space"

	// WingetPackageErrorUnknown is returned for unexpected PowerShell errors
	// or SSH transport failures not matching any of the above categories.
	WingetPackageErrorUnknown = "unknown"
)

// ---------------------------------------------------------------------------
// WingetPackageError — structured error type
// ---------------------------------------------------------------------------

// WingetPackageError is the structured error type returned by all
// WingetPackageClient methods.
//
// Use errors.Is(err, ErrWingetPackage*) for kind matching, or
// errors.As(err, &we) to access the full Context map for diagnostics.
type WingetPackageError = ResourceError

// NewWingetPackageError constructs a *WingetPackageError. Pass nil for cause
// when no underlying error exists. The ctx map may be nil.
func NewWingetPackageError(kind WingetPackageErrorKind, message string, cause error, ctx map[string]string) *WingetPackageError {
	return NewResourceError("windows_winget_package", string(kind), message, cause, ctx)
}

// IsWingetPackageError reports whether err is a *WingetPackageError with the
// given kind.
func IsWingetPackageError(err error, kind WingetPackageErrorKind) bool {
	return IsResourceError(err, "windows_winget_package", string(kind))
}

// ---------------------------------------------------------------------------
// Sentinel errors — use with errors.Is
// ---------------------------------------------------------------------------

// Pre-constructed sentinel *WingetPackageError values. Because
// WingetPackageError.Is compares by Kind only,
// errors.Is(returnedErr, ErrWingetPackageModuleMissing) returns true for any
// *WingetPackageError{Kind: WingetPackageErrorModuleMissing}.
var (
	ErrWingetPackageModuleMissing         = &WingetPackageError{Resource: "windows_winget_package", Kind: WingetPackageErrorModuleMissing}
	ErrWingetPackageAlreadyInstalled      = &WingetPackageError{Resource: "windows_winget_package", Kind: WingetPackageErrorAlreadyInstalled}
	ErrWingetPackageVersionNotAvailable   = &WingetPackageError{Resource: "windows_winget_package", Kind: WingetPackageErrorVersionNotAvailable}
	ErrWingetPackageBlockedByPolicy       = &WingetPackageError{Resource: "windows_winget_package", Kind: WingetPackageErrorBlockedByPolicy}
	ErrWingetPackagePermission            = &WingetPackageError{Resource: "windows_winget_package", Kind: WingetPackageErrorPermission}
	ErrWingetPackageSourceUnreachable     = &WingetPackageError{Resource: "windows_winget_package", Kind: WingetPackageErrorSourceUnreachable}
	ErrWingetPackageCatalogError          = &WingetPackageError{Resource: "windows_winget_package", Kind: WingetPackageErrorCatalogError}
	ErrWingetPackageResourceInUse         = &WingetPackageError{Resource: "windows_winget_package", Kind: WingetPackageErrorResourceInUse}
	ErrWingetPackageUpgradeNotConverged   = &WingetPackageError{Resource: "windows_winget_package", Kind: WingetPackageErrorUpgradeNotConverged}
	ErrWingetPackageInstallNotConverged   = &WingetPackageError{Resource: "windows_winget_package", Kind: WingetPackageErrorInstallNotConverged}
	ErrWingetPackageUninstallNotConverged = &WingetPackageError{Resource: "windows_winget_package", Kind: WingetPackageErrorUninstallNotConverged}
	ErrWingetPackageInsufficientDiskSpace = &WingetPackageError{Resource: "windows_winget_package", Kind: WingetPackageErrorInsufficientDiskSpace}
	ErrWingetPackageUnknown               = &WingetPackageError{Resource: "windows_winget_package", Kind: WingetPackageErrorUnknown}
)

// ---------------------------------------------------------------------------
// WingetPackageInput — desired configuration for Install and Update
// ---------------------------------------------------------------------------

// WingetPackageInput carries the desired configuration for a winget package
// operation. Consumed by Install and Update.
//
// Zero-value / empty-string semantics for optional fields:
//   - Version ""     → latest available (no --version flag passed to winget).
//   - Override ""    → no --override flag passed to "winget install".
//   - TrackLatest false → no tracked post-condition (legacy semantics).
type WingetPackageInput struct {
	// PackageID is the winget catalog identifier. Required.
	PackageID string

	// Source is the winget catalog name (e.g. "winget", "msstore"). Required.
	Source string

	// Version is the pinned package version. Empty means "latest available".
	Version string

	// Override is the raw argument string for the underlying installer's
	// --override parameter. Empty means no --override flag is passed.
	Override string

	// TrackLatest opts into continuous tracking of the latest catalog
	// version. Consulted ONLY by Update's post-condition; Install MUST
	// ignore it. Defensive rule: when Version != "" the pinned branch
	// wins and TrackLatest is ignored.
	TrackLatest bool
}

// ---------------------------------------------------------------------------
// WingetPackageState — observed state returned by Read
// ---------------------------------------------------------------------------

// WingetPackageState holds the observed state of a winget-managed package as
// returned by the Read pipeline.
//
// RebootRequired signals that the last Install/Update/Uninstall reported a
// winget reboot exit code. The resource handler converts this into a
// Terraform warning diagnostic without failing (EC-6). This field is never
// persisted in Terraform state.
type WingetPackageState struct {
	// PackageID is the winget catalog identifier.
	PackageID string

	// Source is the winget catalog name.
	Source string

	// InstalledVersion is the version currently installed on the host.
	InstalledVersion string

	// AvailableVersion is the latest version known from the source
	// catalog at observation time. Empty means unknown (ARP-only entry,
	// no catalog row, or availability probe degraded).
	AvailableVersion string

	// Name is the human-readable package display name.
	Name string

	// RebootRequired indicates that winget reported a reboot exit code.
	// Transient: always false when returned by Read.
	RebootRequired bool
}

// ---------------------------------------------------------------------------
// WingetPackageClient — CRUD interface
// ---------------------------------------------------------------------------

// WingetPackageClient defines the contract for managing Windows packages by
// executing winget.exe directly over SSH (no PowerShell module required).
//
// All methods accept a context.Context for cancellation and timeout
// propagation. All errors are returned as *WingetPackageError (wrapped in
// error). Use errors.Is(err, ErrWingetPackage*) or IsWingetPackageError for
// programmatic branching.
//
// Notable invariants:
//   - Install performs EC-1 (winget.exe check) and EC-2 (existence pre-flight).
//   - Read returns (nil, nil) on absent package (EC-3 drift).
//   - Uninstall treats NO_APPLICATIONS_FOUND as success (EC-3 idempotency).
//   - Reboot exit codes set WingetPackageState.RebootRequired = true and
//     do NOT cause an error (EC-6).
//   - EC-10 (ResourceInUse): retried 3× with 5 s / 15 s / 30 s back-off.
//   - EC-8 (network failure): retried once after 5 s.
type WingetPackageClient interface {
	// Install adds a new package via "winget install".
	Install(ctx context.Context, input WingetPackageInput) (*WingetPackageState, error)

	// Read retrieves the current installed state. Returns (nil, nil) when not
	// installed (EC-3).
	Read(ctx context.Context, packageID, source string) (*WingetPackageState, error)

	// Update applies a version change via "winget upgrade".
	Update(ctx context.Context, input WingetPackageInput) (*WingetPackageState, error)

	// Uninstall removes the package. NO_APPLICATIONS_FOUND is treated as
	// success. Reboot exit codes are propagated via the returned state (EC-6).
	Uninstall(ctx context.Context, packageID, source string) (*WingetPackageState, error)
}
