// Package winclient: types for the windows_feature resource.
//
// FeatureInfo is the observed state returned by Read; InstallResult is the
// extra payload returned by Create/Update/Delete (mainly RestartNeeded).
// FeatureErrorKind / FeatureError follow the same shape as ServiceError so the
// resource layer can branch with errors.Is.
package winclient

import (
	"context"
)

// FeatureErrorKind categorises errors returned by WindowsFeatureClient.
type FeatureErrorKind string

const (
	FeatureErrorNotFound          = "not_found"
	FeatureErrorPermission        = "permission_denied"
	FeatureErrorSourceMissing     = "source_missing"
	FeatureErrorDependencyMissing = "dependency_missing"
	FeatureErrorUnsupportedSKU    = "unsupported_sku"
	FeatureErrorTimeout           = "timeout"
	FeatureErrorInvalidParameter  = "invalid_parameter"
	// FeatureErrorInstallFailed is returned when Install-WindowsFeature
	// reports Success=false or the post-install re-read does not show the
	// feature Installed (#556).
	FeatureErrorInstallFailed = "install_failed"
	// FeatureErrorUninstallFailed is returned when Uninstall-WindowsFeature
	// reports Success=false or the post-uninstall re-read still shows the
	// feature Installed (#556).
	FeatureErrorUninstallFailed = "uninstall_failed"
	// FeatureErrorInsufficientDiskSpace is returned when the system drive has
	// less than the minimum free-space headroom before an install starts (#662).
	FeatureErrorInsufficientDiskSpace = "insufficient_disk_space"
	FeatureErrorUnknown               = "unknown"
)

// FeatureError is the structured error type returned by WindowsFeatureClient.
type FeatureError = ResourceError

// NewFeatureError constructs a *FeatureError.
func NewFeatureError(kind FeatureErrorKind, msg string, cause error, ctx map[string]string) *FeatureError {
	return NewResourceError("windows_feature", string(kind), msg, cause, ctx)
}

// IsFeatureError reports whether err is a *FeatureError of the given kind.
func IsFeatureError(err error, kind FeatureErrorKind) bool {
	return IsResourceError(err, "windows_feature", string(kind))
}

// Sentinel errors usable with errors.Is.
var (
	ErrFeatureNotFound              = &FeatureError{Resource: "windows_feature", Kind: FeatureErrorNotFound}
	ErrFeaturePermission            = &FeatureError{Resource: "windows_feature", Kind: FeatureErrorPermission}
	ErrFeatureSourceMissing         = &FeatureError{Resource: "windows_feature", Kind: FeatureErrorSourceMissing}
	ErrFeatureDependencyMissing     = &FeatureError{Resource: "windows_feature", Kind: FeatureErrorDependencyMissing}
	ErrFeatureUnsupportedSKU        = &FeatureError{Resource: "windows_feature", Kind: FeatureErrorUnsupportedSKU}
	ErrFeatureTimeout               = &FeatureError{Resource: "windows_feature", Kind: FeatureErrorTimeout}
	ErrFeatureInvalidParameter      = &FeatureError{Resource: "windows_feature", Kind: FeatureErrorInvalidParameter}
	ErrFeatureInstallFailed         = &FeatureError{Resource: "windows_feature", Kind: FeatureErrorInstallFailed}
	ErrFeatureUninstallFailed       = &FeatureError{Resource: "windows_feature", Kind: FeatureErrorUninstallFailed}
	ErrFeatureInsufficientDiskSpace = &FeatureError{Resource: "windows_feature", Kind: FeatureErrorInsufficientDiskSpace}
	ErrFeatureUnknown               = &FeatureError{Resource: "windows_feature", Kind: FeatureErrorUnknown}
)

// FeatureSubfeatureState is the observed install state of one recursive
// sub-feature of a Windows feature (#687). The provider projects these as
// the computed-only `observed_subfeatures` list (`<name>=<install_state>`
// entries, sorted by name) so out-of-band sub-feature removal is visible
// to the next plan instead of being silently trusted.
type FeatureSubfeatureState struct {
	// Name is the technical short name of the sub-feature.
	Name string
	// InstallState is the raw host spelling (Installed, Available,
	// Removed, InstallPending, ...).
	InstallState string
}

// FeatureInfo is the observed state of a Windows feature on a host.
type FeatureInfo struct {
	// Name is the technical short name (e.g. Web-Server).
	Name string
	// DisplayName is the human-readable name.
	DisplayName string
	// Description is the description string returned by Get-WindowsFeature.
	Description string
	// Installed is true when InstallState == "Installed".
	Installed bool
	// InstallState is one of "Installed", "Available", "Removed".
	InstallState string
	// RestartPending is true when the OS exposes a pending reboot flag.
	RestartPending bool
	// SubFeatures is the observed recursive SubFeatures tree (names
	// resolved via Get-WindowsFeature, seen-set deduped), sorted by name
	// case-insensitively by the client (#687). Empty when the feature
	// has no sub-features; nil on legacy/stubbed payloads.
	SubFeatures []FeatureSubfeatureState
	// ManagementTools is the verified management-tools identity set for
	// this feature (#687): the Windows-resolved
	// -IncludeManagementTools set captured pre-install, intersected with
	// the reachable SubFeatures tree (falling back to the depth-1
	// *Mgmt*/*Management* pattern scope for the host-side post-check
	// only when the probe is empty or unreliable; that fallback scope
	// is emitted as nil here, never persisted as an identity set).
	// Non-nil (possibly empty) on identity-scope Install results where
	// the script authoritatively computed the set; nil on Read results
	// (no install-time identity probe runs) and on fallback-scope
	// Install results, so the provider preserves (Update) or empties
	// (Create) instead of overwriting a persisted identity set with a
	// pattern set.
	ManagementTools []string
}

// InstallResult is the side-channel returned by Install/Uninstall.
type InstallResult struct {
	// RestartNeeded is true when the cmdlet result reports RestartNeeded=Yes.
	RestartNeeded bool
	// Success is the raw Success boolean from the cmdlet result.
	Success bool
	// ExitCode is the cmdlet ExitCode (often "Success", "NoChangeNeeded", "SuccessRestartRequired").
	ExitCode string
	// RebootScheduled is true when the host-side script successfully
	// scheduled the deferred reboot (shutdown.exe exit code 0).
	RebootScheduled bool
}

// FeatureInput carries the desired configuration for Install/Uninstall.
type FeatureInput struct {
	Name                   string
	IncludeSubFeatures     bool
	IncludeManagementTools bool
	Source                 string
	Restart                bool
}

// WindowsFeatureClient is the contract for the windows_feature resource.
type WindowsFeatureClient interface {
	// Read returns the current state of the feature, or (nil, nil) if the
	// feature does not exist on the target host (drift removal).
	Read(ctx context.Context, name string) (*FeatureInfo, error)

	// Install installs the feature with the given options. Returns the
	// observed FeatureInfo plus the InstallResult for restart_pending.
	Install(ctx context.Context, in FeatureInput) (*FeatureInfo, *InstallResult, error)

	// Uninstall removes the feature. IncludeManagementTools and Restart are
	// honoured; Source / IncludeSubFeatures are ignored.
	Uninstall(ctx context.Context, in FeatureInput) (*FeatureInfo, *InstallResult, error)
}
