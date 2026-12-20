// Package winclient: PagefileClient associated types for managing the
// Windows pagefile (virtual memory) pending configuration of a remote
// Windows host over SSH + PowerShell.
//
// Spec alignment: windows_pagefile spec (issue #498).
//
// File layout:
//
//	PagefileErrorKind   — string enum of typed error categories
//	PagefileError       — alias of ResourceError (Resource windows_pagefile)
//	Sentinel errors     — pre-constructed *PagefileError for errors.Is
//	PagefileInput       — desired pending configuration for Set
//	PagefileState       — observed state returned by Read/Set
//	PagefileClient      — Read/Set contract (inline in pagefile.go)
//
// Scope note: the pagefile configuration is a singleton — the host always
// has exactly one pending configuration. Set is the single idempotent
// mutation funnel shared by Create, Update and restore-on-destroy; it
// writes the registry PagingFiles value plus the
// Win32_ComputerSystem.AutomaticManagedPagefile CIM flag and never
// reboots the host.
package winclient

// ---------------------------------------------------------------------------
// PagefileErrorKind — typed error categories
// ---------------------------------------------------------------------------

// PagefileErrorKind categorises errors returned by PagefileClient
// operations. Use errors.Is(err, ErrPagefile*) or IsPagefileError(err, kind)
// for programmatic error handling.
type PagefileErrorKind string

const (
	// PagefileErrorDriveLetterInvalid is returned when a drive letter
	// spelling is rejected by the ^[A-Za-z]:?$ rule (client-side defence
	// in depth behind the plan validator).
	PagefileErrorDriveLetterInvalid = "drive_letter_invalid"

	// PagefileErrorDuplicateDriveLetter is returned when two volumes
	// entries canonicalise to the same drive letter (case/colon-insensitive
	// duplicate).
	PagefileErrorDuplicateDriveLetter = "duplicate_drive_letter"

	// PagefileErrorVolumeNotFound is returned when no formatted volume
	// with the configured drive letter exists on the host at apply
	// pre-flight.
	PagefileErrorVolumeNotFound = "volume_not_found"

	// PagefileErrorInvalidSize is returned when a size pair is rejected:
	// mixed 0/non-zero, custom size below 2 MB, maximum below initial,
	// sizes combined with no_pagefile=true, or a custom-mode volumes list
	// that is empty.
	PagefileErrorInvalidSize = "invalid_size"

	// PagefileErrorSizeExceedsVolume is returned when maximum_size_mb
	// exceeds the total size of the target volume. A maximum above the
	// currently free space (but within the volume) is only a transient
	// warning (PagefileState.Warnings), not this error.
	PagefileErrorSizeExceedsVolume = "size_exceeds_volume"

	// PagefileErrorAutomaticManagedConflict is returned on a mode/list
	// mismatch: volumes set while automatic_managed=true, or volumes
	// unset/empty while automatic_managed=false.
	PagefileErrorAutomaticManagedConflict = "automatic_managed_conflict"

	// PagefileErrorAccessDenied is returned when the caller lacks local
	// administrator rights, SeCreatePagefilePrivilege, or an elevated
	// token (registry write, CIM flag write or HKLM reads refused).
	PagefileErrorAccessDenied = "access_denied"

	// PagefileErrorWMI is returned on a CIM failure reading or writing
	// Win32_ComputerSystem / Win32_PageFileUsage / pagefile classes, or a
	// post-write verification mismatch between desired and observed
	// pending configuration.
	PagefileErrorWMI = "wmi_error"

	// PagefileErrorTimeout is returned when the operation timed out or
	// was cancelled; the pending-config outcome is unknown and must be
	// re-read before retrying.
	PagefileErrorTimeout = "timeout"

	// PagefileErrorUnknown is the catch-all for unmapped PowerShell or
	// SSH failures. Stdout/stderr SHOULD be captured in Context.
	PagefileErrorUnknown = "unknown"
)

// ---------------------------------------------------------------------------
// PagefileError — alias of the generic ResourceError
// ---------------------------------------------------------------------------

// PagefileError is the structured error type returned by all
// PagefileClient methods. It is an alias of the generic ResourceError with
// Resource fixed to "windows_pagefile": use errors.Is(err, ErrPagefile*)
// for kind matching, or errors.As(err, &pe) to inspect Context.
type PagefileError = ResourceError

// pagefileResource is the Resource key carried by every PagefileError.
const pagefileResource = "windows_pagefile"

// NewPagefileError constructs a *PagefileError. Pass a nil cause when no
// underlying error exists. The ctx map may be nil.
func NewPagefileError(kind PagefileErrorKind, message string, cause error, ctx map[string]string) *PagefileError {
	return NewResourceError(pagefileResource, string(kind), message, cause, ctx)
}

// IsPagefileError reports whether err is a *PagefileError of the given kind.
func IsPagefileError(err error, kind PagefileErrorKind) bool {
	return IsResourceError(err, pagefileResource, string(kind))
}

// ---------------------------------------------------------------------------
// Sentinel errors — use with errors.Is
// ---------------------------------------------------------------------------

var (
	ErrPagefileDriveLetterInvalid       = &PagefileError{Resource: pagefileResource, Kind: PagefileErrorDriveLetterInvalid}
	ErrPagefileDuplicateDriveLetter     = &PagefileError{Resource: pagefileResource, Kind: PagefileErrorDuplicateDriveLetter}
	ErrPagefileVolumeNotFound           = &PagefileError{Resource: pagefileResource, Kind: PagefileErrorVolumeNotFound}
	ErrPagefileInvalidSize              = &PagefileError{Resource: pagefileResource, Kind: PagefileErrorInvalidSize}
	ErrPagefileSizeExceedsVolume        = &PagefileError{Resource: pagefileResource, Kind: PagefileErrorSizeExceedsVolume}
	ErrPagefileAutomaticManagedConflict = &PagefileError{Resource: pagefileResource, Kind: PagefileErrorAutomaticManagedConflict}
	ErrPagefileAccessDenied             = &PagefileError{Resource: pagefileResource, Kind: PagefileErrorAccessDenied}
	ErrPagefileWMI                      = &PagefileError{Resource: pagefileResource, Kind: PagefileErrorWMI}
	ErrPagefileTimeout                  = &PagefileError{Resource: pagefileResource, Kind: PagefileErrorTimeout}
	ErrPagefileUnknown                  = &PagefileError{Resource: pagefileResource, Kind: PagefileErrorUnknown}
)

// ---------------------------------------------------------------------------
// Size bounds
// ---------------------------------------------------------------------------

const (
	// PagefileMinCustomSizeMB is the smallest valid custom (non
	// system-managed, non-zero) pagefile size in MB. The pair 0/0 is the
	// Windows system-managed-size sentinel and is the only valid use of 0.
	PagefileMinCustomSizeMB int64 = 2

	// PagefileMaxSizeMB is the largest valid pagefile size in MB accepted
	// by the schema (custom sizes must additionally fit the target volume,
	// checked host-side at apply).
	PagefileMaxSizeMB int64 = 4194303
)

// ---------------------------------------------------------------------------
// PagefileInput — desired pending configuration for Set
// ---------------------------------------------------------------------------

// PagefileInput carries the desired pending pagefile configuration.
// Consumed by Set, the single mutation funnel shared by Create, Update
// and restore-on-destroy (the pagefile configuration is a singleton, so
// there is no separate Create/Update client operation).
type PagefileInput struct {
	// AutomaticManaged, when true, lets Windows manage the pagefile size
	// for all drives (Win32_ComputerSystem AutomaticManagedPagefile);
	// Volumes must then be unset or empty.
	AutomaticManaged bool

	// Volumes is the authoritative per-volume pending configuration in
	// custom mode (AutomaticManaged=false): sized/system-managed entries
	// plus no_pagefile assertions. Ignored when AutomaticManaged is true.
	// It must be non-empty when AutomaticManaged is false.
	Volumes []PagefileVolumeInput
}

// PagefileVolumeInput is one desired per-volume pending entry.
type PagefileVolumeInput struct {
	// DriveLetter is the volume drive letter in canonical upper-case
	// letter plus colon spelling, e.g. C:. Accepted spellings are a
	// single letter A-Z with an optional colon, case-insensitive.
	DriveLetter string

	// InitialSizeMB is the initial (minimum) pagefile size in MB. 0 is
	// valid only together with MaximumSizeMB 0 (the Windows
	// system-managed-size sentinel); any custom size must be at least
	// PagefileMinCustomSizeMB. Must be unused when NoPagefile is true.
	InitialSizeMB int64

	// MaximumSizeMB is the maximum pagefile size in MB (equal to
	// InitialSizeMB means fixed size). Must be unused when NoPagefile is
	// true.
	MaximumSizeMB int64

	// NoPagefile, when true, asserts the volume must have no pagefile
	// (no PagingFiles entry for the drive). Mutually exclusive with
	// InitialSizeMB and MaximumSizeMB.
	NoPagefile bool
}

// ---------------------------------------------------------------------------
// PagefileState — observed state returned by Read/Set
// ---------------------------------------------------------------------------

// PagefileVolume is one pending (registry) pagefile entry observed on the
// host. Pending entries are the drift-relevant projection: they never
// synthesise no_pagefile rows (those exist only as managed desired
// configuration merged in by the provider layer).
type PagefileVolume struct {
	// DriveLetter is the canonical upper-case letter plus colon, e.g. C:.
	DriveLetter string

	// InitialSizeMB is the pending initial size in MB (0/0 is the
	// system-managed sentinel and contributes 0 to the totals).
	InitialSizeMB int64

	// MaximumSizeMB is the pending maximum size in MB (0/0 is the
	// system-managed sentinel).
	MaximumSizeMB int64

	// NoPagefile marks a managed no-pagefile assertion merged in by the
	// provider layer; Read never synthesises it for absent drives.
	NoPagefile bool
}

// PagefileActiveVolume is one active runtime pagefile observed via
// Win32_PageFileUsage: the pagefiles actually in use since the last boot.
// Informational only — never used for drift.
type PagefileActiveVolume struct {
	// DriveLetter is the canonical upper-case letter plus colon parsed
	// from the Win32_PageFileUsage Name path, e.g. C:.
	DriveLetter string

	// AllocatedSizeMB is AllocatedBaseSize: the active allocated
	// pagefile size on the volume.
	AllocatedSizeMB int64

	// CurrentUsageMB is CurrentUsage at read time (changes constantly).
	CurrentUsageMB int64

	// PeakUsageMB is PeakUsage since boot.
	PeakUsageMB int64

	// TempPageFile reports a Win32_PageFileUsage TempPageFile entry.
	// Temp entries are excluded from the pending-vs-active letter match
	// and from the reboot_required computation.
	TempPageFile bool
}

// PagefileState is the observed pagefile configuration of the remote
// Windows host: the pending configuration (registry PagingFiles plus the
// automatic-managed flag) projected for drift, plus the active runtime
// state and the computed reboot flag.
type PagefileState struct {
	// MachineID is the value of HKLM:\SOFTWARE\Microsoft\Cryptography\
	// MachineGuid — stable per machine, anchors the Terraform resource ID.
	// Internal only (no machine_id attribute, windows_timezone precedent).
	MachineID string

	// AutomaticManaged is the actual pending AutomaticManagedPagefile
	// flag read back from the host.
	AutomaticManaged bool

	// Volumes are the pending entries only; no_pagefile rows are a
	// provider-layer merge, never synthesised by Read. Empty in automatic
	// mode.
	Volumes []PagefileVolume

	// ActiveVolumes are the active runtime pagefiles
	// (Win32_PageFileUsage), sorted by drive letter.
	ActiveVolumes []PagefileActiveVolume

	// TotalInitialSizeMB is the sum of initial sizes over all sized
	// pending volumes (system-managed 0/0 entries contribute 0). Zero in
	// automatic mode.
	TotalInitialSizeMB int64

	// TotalMaximumSizeMB is the sum of maximum sizes over all sized
	// pending volumes (system-managed 0/0 entries contribute 0). Zero in
	// automatic mode.
	TotalMaximumSizeMB int64

	// RebootRequired is true when the pending configuration differs from
	// the active runtime state, or when this Set call changed the pending
	// configuration. Pagefile changes only take effect after a reboot;
	// the provider never reboots the host.
	RebootRequired bool

	// Changed is transient: true when this Set call actually changed the
	// pending configuration. Never persisted as a Terraform attribute.
	Changed bool

	// Warnings carries transient free-space and crash-dump warnings for
	// the provider layer. Never persisted as Terraform attributes.
	Warnings []string
}
