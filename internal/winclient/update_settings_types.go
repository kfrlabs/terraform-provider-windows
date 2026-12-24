// Package winclient defines the types for managing the client-side Windows
// Update settings (WindowsUpdate.admx policy registry keys) over SSH.
//
// Spec alignment: windows_update_settings spec (issue #489).
//
// File layout:
//
//	UpdateSettingsScanSource   — string enum {wsus, windows_update}
//	UpdateSettingsErrorKind    — string enum of typed error categories
//	UpdateSettingsError        — structured error type (ResourceError alias)
//	UpdateSettingsInput        — desired tri-state configuration for SetConfig
//	UpdateSettingsState        — observed tri-state configuration from GetConfig
//	UpdateSettingsPendingUpdates — COM pending-update enumeration result
//	                             (twin data source only)
//
// The UpdateSettingsClient interface itself lives inline in
// update_settings.go next to its implementation.
package winclient

// ---------------------------------------------------------------------------
// UpdateSettingsScanSource — per-class scan source enum
// ---------------------------------------------------------------------------

// UpdateSettingsScanSource identifies the policy-driven update source for one
// update class. String values match the Terraform schema attribute values
// exactly. Registry mapping: wsus = DWORD 1, windows_update = DWORD 0.
type UpdateSettingsScanSource string

const (
	// UpdateSettingsScanSourceWSUS scans the intranet (WSUS) service.
	UpdateSettingsScanSourceWSUS UpdateSettingsScanSource = "wsus"

	// UpdateSettingsScanSourceWindowsUpdate scans Microsoft Update.
	UpdateSettingsScanSourceWindowsUpdate UpdateSettingsScanSource = "windows_update"
)

// ---------------------------------------------------------------------------
// UpdateSettingsErrorKind — typed error categories
// ---------------------------------------------------------------------------

// UpdateSettingsErrorKind categorises errors returned by
// UpdateSettingsClient operations.
type UpdateSettingsErrorKind string

const (
	// UpdateSettingsErrorRegistryAccessDenied is returned when writing the
	// HKLM policy keys fails for lack of privilege (unelevated token). The
	// registry path/value name is carried in the error Context.
	UpdateSettingsErrorRegistryAccessDenied UpdateSettingsErrorKind = "registry_access_denied"

	// UpdateSettingsErrorInvalidConfiguration is returned when the desired
	// configuration is rejected host-side (defence in depth behind the
	// plan-time validators).
	UpdateSettingsErrorInvalidConfiguration UpdateSettingsErrorKind = "invalid_configuration"

	// UpdateSettingsErrorServiceNotRunning is returned by the COM
	// pending-update enumeration when the Windows Update Agent service
	// (wuauserv) is stopped or unreachable. Registry reads/writes never
	// fail with this kind.
	UpdateSettingsErrorServiceNotRunning UpdateSettingsErrorKind = "service_not_running"

	// UpdateSettingsErrorCOMError is returned when Windows Update Agent COM
	// itself errors during the pending-update enumeration.
	UpdateSettingsErrorCOMError UpdateSettingsErrorKind = "com_error"

	// UpdateSettingsErrorScanFailed is returned when the COM pending-update
	// search itself fails to complete.
	UpdateSettingsErrorScanFailed UpdateSettingsErrorKind = "scan_failed"

	// UpdateSettingsErrorUnknown is returned for unrecognised PowerShell
	// errors or unexpected SSH transport failures.
	UpdateSettingsErrorUnknown UpdateSettingsErrorKind = "unknown"
)

// ---------------------------------------------------------------------------
// UpdateSettingsError — structured error type
// ---------------------------------------------------------------------------

// UpdateSettingsError is the structured error type returned by all
// UpdateSettingsClient methods (Kind/Message/Context/Cause, Is on Kind).
//
// Callers should use errors.Is(err, ErrUpdateSettings*) for kind-based
// matching or errors.As(err, &ue) to access the full Context map.
type UpdateSettingsError = ResourceError

// NewUpdateSettingsError constructs a *UpdateSettingsError. Pass nil cause
// when no underlying error exists. ctx may be nil.
func NewUpdateSettingsError(kind UpdateSettingsErrorKind, message string, cause error, ctx map[string]string) *UpdateSettingsError {
	return NewResourceError("windows_update_settings", string(kind), message, cause, ctx)
}

// IsUpdateSettingsError reports whether err is an *UpdateSettingsError with
// the given kind.
func IsUpdateSettingsError(err error, kind UpdateSettingsErrorKind) bool {
	return IsResourceError(err, "windows_update_settings", string(kind))
}

// ---------------------------------------------------------------------------
// Sentinel errors — use with errors.Is
// ---------------------------------------------------------------------------

var (
	// ErrUpdateSettingsRegistryAccessDenied is the sentinel for
	// UpdateSettingsErrorRegistryAccessDenied.
	ErrUpdateSettingsRegistryAccessDenied = &UpdateSettingsError{Resource: "windows_update_settings", Kind: string(UpdateSettingsErrorRegistryAccessDenied)}

	// ErrUpdateSettingsInvalidConfiguration is the sentinel for
	// UpdateSettingsErrorInvalidConfiguration.
	ErrUpdateSettingsInvalidConfiguration = &UpdateSettingsError{Resource: "windows_update_settings", Kind: string(UpdateSettingsErrorInvalidConfiguration)}

	// ErrUpdateSettingsServiceNotRunning is the sentinel for
	// UpdateSettingsErrorServiceNotRunning.
	ErrUpdateSettingsServiceNotRunning = &UpdateSettingsError{Resource: "windows_update_settings", Kind: string(UpdateSettingsErrorServiceNotRunning)}

	// ErrUpdateSettingsCOMError is the sentinel for
	// UpdateSettingsErrorCOMError.
	ErrUpdateSettingsCOMError = &UpdateSettingsError{Resource: "windows_update_settings", Kind: string(UpdateSettingsErrorCOMError)}

	// ErrUpdateSettingsScanFailed is the sentinel for
	// UpdateSettingsErrorScanFailed.
	ErrUpdateSettingsScanFailed = &UpdateSettingsError{Resource: "windows_update_settings", Kind: string(UpdateSettingsErrorScanFailed)}

	// ErrUpdateSettingsUnknown is the sentinel for
	// UpdateSettingsErrorUnknown.
	ErrUpdateSettingsUnknown = &UpdateSettingsError{Resource: "windows_update_settings", Kind: string(UpdateSettingsErrorUnknown)}
)

// ---------------------------------------------------------------------------
// UpdateSettingsInput — desired tri-state configuration
// ---------------------------------------------------------------------------

// UpdateSettingsInput carries the full desired Windows Update configuration
// for a SetConfig call. Create and Update share it (the settings are a
// singleton: the config always conceptually exists, only its values are
// managed).
//
// Tri-state contract for every field: nil = Not Configured (the registry
// value is deleted on apply); a non-nil false/0 = explicit Disabled (DWORD 0
// is written); a non-nil true/value is written verbatim. Registry roots:
// HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate (ROOT) and its AU
// subkey; each field's comment names its registry value.
type UpdateSettingsInput struct {
	// UseWSUSServer (ROOT UseWUServer DWORD).
	UseWSUSServer *bool

	// WSUSServerURL (ROOT WUServer REG_SZ).
	WSUSServerURL *string

	// WSUSStatusServerURL (ROOT WUStatusServer REG_SZ).
	WSUSStatusServerURL *string

	// AlternateDownloadServerURL (ROOT UpdateServiceUrlAlternate REG_SZ).
	AlternateDownloadServerURL *string

	// TargetGroupEnabled (ROOT TargetGroupEnabled DWORD).
	TargetGroupEnabled *bool

	// TargetGroup (ROOT TargetGroup REG_SZ); multiple groups separated by ";".
	TargetGroup *string

	// AllowSignedUpdatesFromIntranet (ROOT AcceptTrustedPublisherCerts DWORD).
	AllowSignedUpdatesFromIntranet *bool

	// DoNotConnectToWindowsUpdateInternetLocations (ROOT DWORD of the same name).
	DoNotConnectToWindowsUpdateInternetLocations *bool

	// UseUpdateClassPolicySource (AU UseUpdateClassPolicySource DWORD).
	UseUpdateClassPolicySource *bool

	// ScanSourceForFeatureUpdates (AU SetPolicyDrivenUpdateSourceForFeatureUpdates DWORD).
	ScanSourceForFeatureUpdates *UpdateSettingsScanSource

	// ScanSourceForQualityUpdates (AU SetPolicyDrivenUpdateSourceForQualityUpdates DWORD).
	ScanSourceForQualityUpdates *UpdateSettingsScanSource

	// ScanSourceForDriverUpdates (AU SetPolicyDrivenUpdateSourceForDriverUpdates DWORD).
	ScanSourceForDriverUpdates *UpdateSettingsScanSource

	// ScanSourceForOtherUpdates (AU SetPolicyDrivenUpdateSourceForOtherUpdates DWORD).
	ScanSourceForOtherUpdates *UpdateSettingsScanSource

	// NoAutoUpdate (AU NoAutoUpdate DWORD).
	NoAutoUpdate *bool

	// AUOptions (AU AUOptions DWORD): 2, 3, 4 or 7.
	AUOptions *int64

	// ScheduledInstallDay (AU ScheduledInstallDay DWORD): 0-7.
	ScheduledInstallDay *int64

	// ScheduledInstallTime (AU ScheduledInstallTime DWORD): integer hour 0-23.
	ScheduledInstallTime *int64

	// ScheduledInstallEveryWeek (AU ScheduledInstallEveryWeek DWORD).
	ScheduledInstallEveryWeek *bool

	// DetectionFrequencyEnabled (AU DetectionFrequencyEnabled DWORD).
	DetectionFrequencyEnabled *bool

	// DetectionFrequencyHours (AU DetectionFrequency DWORD): 1-22.
	DetectionFrequencyHours *int64

	// RescheduleWaitTimeEnabled (AU RescheduleWaitTimeEnabled DWORD).
	RescheduleWaitTimeEnabled *bool

	// RescheduleWaitTimeMinutes (AU RescheduleWaitTime DWORD): 1-60.
	RescheduleWaitTimeMinutes *int64

	// AutoInstallMinorUpdates (AU AutoInstallMinorUpdates DWORD).
	AutoInstallMinorUpdates *bool

	// NoAutoRebootWithLoggedOnUsers (AU NoAutoRebootWithLoggedOnUsers DWORD).
	NoAutoRebootWithLoggedOnUsers *bool

	// AlwaysAutoRebootAtScheduledTime (AU AlwaysAutoRebootAtScheduledTime DWORD).
	AlwaysAutoRebootAtScheduledTime *bool

	// AlwaysAutoRebootAtScheduledTimeMinutes (AU AlwaysAutoRebootAtScheduledTimeMinutes DWORD): 15-180.
	AlwaysAutoRebootAtScheduledTimeMinutes *int64

	// RebootRelaunchTimeoutEnabled (AU RebootRelaunchTimeoutEnabled DWORD).
	RebootRelaunchTimeoutEnabled *bool

	// RebootRelaunchTimeoutMinutes (AU RebootRelaunchTimeout DWORD): 1-1440.
	RebootRelaunchTimeoutMinutes *int64

	// RebootWarningTimeoutEnabled (AU RebootWarningTimeoutEnabled DWORD).
	RebootWarningTimeoutEnabled *bool

	// RebootWarningTimeoutMinutes (AU RebootWarningTimeout DWORD): 1-30.
	RebootWarningTimeoutMinutes *int64

	// SetActiveHours (ROOT SetActiveHours DWORD).
	SetActiveHours *bool

	// ActiveHoursStart (ROOT ActiveHoursStart DWORD): integer hour 0-23.
	ActiveHoursStart *int64

	// ActiveHoursEnd (ROOT ActiveHoursEnd DWORD): integer hour 0-23.
	ActiveHoursEnd *int64

	// SetActiveHoursMaxRange (ROOT SetActiveHoursMaxRange DWORD).
	SetActiveHoursMaxRange *bool

	// ActiveHoursMaxRange (ROOT ActiveHoursMaxRange DWORD): 8-18.
	ActiveHoursMaxRange *int64

	// DeferQualityUpdatesEnabled (ROOT DeferQualityUpdates DWORD).
	DeferQualityUpdatesEnabled *bool

	// DeferQualityUpdatesPeriodInDays (ROOT DeferQualityUpdatesPeriodInDays DWORD): 0-30.
	DeferQualityUpdatesPeriodInDays *int64

	// PauseQualityUpdatesStartTime (ROOT PauseQualityUpdatesStartTime REG_SZ "yyyy-mm-dd").
	PauseQualityUpdatesStartTime *string

	// ExcludeDriversFromQualityUpdates (ROOT ExcludeWUDriversInQualityUpdate DWORD).
	ExcludeDriversFromQualityUpdates *bool

	// AllowOptionalContent (ROOT AllowOptionalContent DWORD): 1, 2 or 3.
	// Written together with SetAllowOptionalContent=1; both deleted when nil.
	AllowOptionalContent *int64

	// AllowMUUpdateService (ROOT AllowMUUpdateService DWORD).
	AllowMUUpdateService *bool

	// DisableDualScan (ROOT DisableDualScan DWORD, legacy).
	DisableDualScan *bool

	// SetComplianceDeadlineForQualityUpdates (ROOT SetComplianceDeadlineForQU DWORD).
	SetComplianceDeadlineForQualityUpdates *bool

	// DeadlineForQualityUpdatesDays (ROOT ConfigureDeadlineForQualityUpdates DWORD): 0-30.
	DeadlineForQualityUpdatesDays *int64

	// DeadlineGracePeriodDays (ROOT ConfigureDeadlineGracePeriod DWORD): 0-7.
	DeadlineGracePeriodDays *int64

	// DeadlineNoAutoRebootForQualityUpdates (ROOT ConfigureDeadlineNoAutoRebootForQualityUpdates DWORD).
	DeadlineNoAutoRebootForQualityUpdates *bool

	// DisableWindowsUpdateAccess (ROOT SetDisableUXWUAccess DWORD).
	DisableWindowsUpdateAccess *bool
}

// ---------------------------------------------------------------------------
// UpdateSettingsState — observed tri-state configuration
// ---------------------------------------------------------------------------

// UpdateSettingsState is the observed Windows Update configuration returned
// by GetConfig and SetConfig.
//
// Tri-state fidelity mirrors UpdateSettingsInput: a nil pointer means the
// registry value is absent (Not Configured); a non-nil false/0 means the
// value is present with DWORD 0 (Disabled). Non-canonical DWORDs read back
// verbatim (any nonzero bool DWORD observes as true; ints and strings are
// not normalised) so GPO drift surfaces as a diff.
type UpdateSettingsState struct {
	UseWSUSServer                                *bool
	WSUSServerURL                                *string
	WSUSStatusServerURL                          *string
	AlternateDownloadServerURL                   *string
	TargetGroupEnabled                           *bool
	TargetGroup                                  *string
	AllowSignedUpdatesFromIntranet               *bool
	DoNotConnectToWindowsUpdateInternetLocations *bool
	UseUpdateClassPolicySource                   *bool
	ScanSourceForFeatureUpdates                  *UpdateSettingsScanSource
	ScanSourceForQualityUpdates                  *UpdateSettingsScanSource
	ScanSourceForDriverUpdates                   *UpdateSettingsScanSource
	ScanSourceForOtherUpdates                    *UpdateSettingsScanSource
	NoAutoUpdate                                 *bool
	AUOptions                                    *int64
	ScheduledInstallDay                          *int64
	ScheduledInstallTime                         *int64
	ScheduledInstallEveryWeek                    *bool
	DetectionFrequencyEnabled                    *bool
	DetectionFrequencyHours                      *int64
	RescheduleWaitTimeEnabled                    *bool
	RescheduleWaitTimeMinutes                    *int64
	AutoInstallMinorUpdates                      *bool
	NoAutoRebootWithLoggedOnUsers                *bool
	AlwaysAutoRebootAtScheduledTime              *bool
	AlwaysAutoRebootAtScheduledTimeMinutes       *int64
	RebootRelaunchTimeoutEnabled                 *bool
	RebootRelaunchTimeoutMinutes                 *int64
	RebootWarningTimeoutEnabled                  *bool
	RebootWarningTimeoutMinutes                  *int64
	SetActiveHours                               *bool
	ActiveHoursStart                             *int64
	ActiveHoursEnd                               *int64
	SetActiveHoursMaxRange                       *bool
	ActiveHoursMaxRange                          *int64
	DeferQualityUpdatesEnabled                   *bool
	DeferQualityUpdatesPeriodInDays              *int64
	PauseQualityUpdatesStartTime                 *string
	ExcludeDriversFromQualityUpdates             *bool
	AllowOptionalContent                         *int64
	AllowMUUpdateService                         *bool
	DisableDualScan                              *bool
	SetComplianceDeadlineForQualityUpdates       *bool
	DeadlineForQualityUpdatesDays                *int64
	DeadlineGracePeriodDays                      *int64
	DeadlineNoAutoRebootForQualityUpdates        *bool
	DisableWindowsUpdateAccess                   *bool

	// RebootRequired is the pending-reboot probe (CBS RebootPending,
	// WindowsUpdate AU RebootRequired, PendingFileRenameOperations).
	// Advisory only; plain bool (not tri-state) because it is Computed.
	RebootRequired bool

	// OSBuild is the target OS build number (winclient-internal only, NOT a
	// Terraform attribute). It gates the scan-source warning: per-class scan
	// sources are ignored below Server 2022 (build 20348).
	OSBuild int
}

// ---------------------------------------------------------------------------
// UpdateSettingsPendingUpdates — COM pending enumeration (data source only)
// ---------------------------------------------------------------------------

// UpdateSettingsPendingUpdates is the result of the Windows Update Agent COM
// pending-update enumeration used by the twin data source. It is the one
// DS-only method of the shared client (ADR-0009); the resource Read path
// never calls it (the COM enumeration is slow).
type UpdateSettingsPendingUpdates struct {
	// Count is the number of pending updates.
	Count int

	// Titles are the pending update titles, in enumeration order.
	Titles []string

	// LastScanTime is the last successful detection time reported by the
	// Windows Update Agent, as an opaque string (empty when unknown).
	LastScanTime string

	// LastInstallationTime is the last successful installation time
	// reported by the Windows Update Agent, as an opaque string (empty
	// when unknown).
	LastInstallationTime string
}
