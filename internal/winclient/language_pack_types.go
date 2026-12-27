// Package winclient defines the LanguagePackClient interface and associated
// types for managing Windows language packs over SSH.
//
// Spec alignment: windows_language_pack spec v1 (2026).
//
// File layout:
//
//	LanguagePackErrorKind    — string enum of typed error categories
//	LanguagePackError        — structured error type (alias of ResourceError)
//	Sentinel errors          — pre-constructed *LanguagePackError values for errors.Is
//	LanguagePackInput        — input parameters for Create/Update operations
//	LanguagePackState        — observed state returned by Read/Create/Update
//	LanguagePackClient       — interface: Create / Read / Update / Delete
package winclient

import (
	"context"
)

// ---------------------------------------------------------------------------
// LanguagePackErrorKind — typed error categories
// ---------------------------------------------------------------------------

// LanguagePackErrorKind categorises errors returned by LanguagePackClient operations.
type LanguagePackErrorKind string

const (
	// LanguagePackErrorNotFound is returned when the pack does not exist and
	// the caller requires its presence (read drift maps to (nil, nil), not an error).
	LanguagePackErrorNotFound = "not_found"
	// LanguagePackErrorAlreadyInstalled is returned on create when the pack
	// is already installed (idempotent skip at the client layer).
	LanguagePackErrorAlreadyInstalled = "already_installed"
	// LanguagePackErrorNotInstalled is returned when an operation requires
	// an installed pack (delete maps it to a no-op success).
	LanguagePackErrorNotInstalled = "not_installed"
	// LanguagePackErrorSourceNotFound is returned when the DISM .cab source
	// path does not exist on the target.
	LanguagePackErrorSourceNotFound = "source_not_found"
	// LanguagePackErrorSourceInvalid is returned when the DISM .cab source
	// is corrupt or rejected by DISM.
	LanguagePackErrorSourceInvalid = "source_invalid"
	// LanguagePackErrorInstallFailed is returned when Add-WindowsCapability
	// or Add-WindowsPackage fails.
	LanguagePackErrorInstallFailed = "install_failed"
	// LanguagePackErrorRemoveFailed is returned when Remove-WindowsCapability
	// or Remove-WindowsPackage fails.
	LanguagePackErrorRemoveFailed = "remove_failed"
	// LanguagePackErrorInvalidLanguageTag is returned when the BCP-47 tag
	// fails host-side validation or is unknown to the host.
	LanguagePackErrorInvalidLanguageTag = "invalid_language_tag"
	// LanguagePackErrorInvalidInputMethod is returned when the input method
	// tag is not available for the language.
	LanguagePackErrorInvalidInputMethod = "invalid_input_method"
	// LanguagePackErrorUserNotFound is returned when set_as_user_ui_language
	// names an unknown user.
	LanguagePackErrorUserNotFound = "user_not_found"
	// LanguagePackErrorSystemLocaleChangeFailed is returned when
	// Set-WinSystemLocale fails (e.g. LIP-only tag as system UI).
	LanguagePackErrorSystemLocaleChangeFailed = "system_locale_change_failed"
	// LanguagePackErrorUserLanguageListChangeFailed is returned when
	// Set-WinUserLanguageList fails.
	LanguagePackErrorUserLanguageListChangeFailed = "user_language_list_change_failed"
	// LanguagePackErrorRebootRequired signals that Set-WinSystemLocale
	// succeeded but a reboot is pending (surfaced as reboot_required=true,
	// never an automatic reboot).
	LanguagePackErrorRebootRequired = "reboot_required"
	// LanguagePackErrorInsufficientPrivileges is returned when the caller
	// lacks Local Administrator rights.
	LanguagePackErrorInsufficientPrivileges = "insufficient_privileges"
	// LanguagePackErrorCapabilityNotAvailable is returned when the FoD
	// payload is unavailable (no Windows Update / FoD ISO, or SKU without
	// capabilities support).
	LanguagePackErrorCapabilityNotAvailable = "capability_not_available"
	// LanguagePackErrorInsufficientDiskSpace is returned when the system
	// drive has less than the minimum free-space headroom before an install
	// starts (#662).
	LanguagePackErrorInsufficientDiskSpace = "insufficient_disk_space"
	// LanguagePackErrorUnknown is returned for unrecognised PS errors or
	// unexpected SSH transport failures.
	LanguagePackErrorUnknown = "unknown"
)

// ---------------------------------------------------------------------------
// LanguagePackError — structured error type
// ---------------------------------------------------------------------------

// LanguagePackError is the structured error type returned by all
// LanguagePackClient methods.
//
// Callers should use errors.Is(err, ErrLanguagePack*) for kind-based matching or
// errors.As(err, &lpe) to access the full Context map for diagnostics.
type LanguagePackError = ResourceError

// NewLanguagePackError constructs a *LanguagePackError. Pass nil cause when no
// underlying error exists. ctx may be nil.
func NewLanguagePackError(kind LanguagePackErrorKind, message string, cause error, ctx map[string]string) *LanguagePackError {
	return NewResourceError("windows_language_pack", string(kind), message, cause, ctx)
}

// IsLanguagePackError reports whether err is a *LanguagePackError with the given kind.
func IsLanguagePackError(err error, kind LanguagePackErrorKind) bool {
	return IsResourceError(err, "windows_language_pack", string(kind))
}

// ---------------------------------------------------------------------------
// Sentinel errors — use with errors.Is
// ---------------------------------------------------------------------------

var (
	// ErrLanguagePackNotFound is the sentinel for LanguagePackErrorNotFound.
	ErrLanguagePackNotFound = &LanguagePackError{Resource: "windows_language_pack", Kind: LanguagePackErrorNotFound}
	// ErrLanguagePackAlreadyInstalled is the sentinel for LanguagePackErrorAlreadyInstalled.
	ErrLanguagePackAlreadyInstalled = &LanguagePackError{Resource: "windows_language_pack", Kind: LanguagePackErrorAlreadyInstalled}
	// ErrLanguagePackNotInstalled is the sentinel for LanguagePackErrorNotInstalled.
	ErrLanguagePackNotInstalled = &LanguagePackError{Resource: "windows_language_pack", Kind: LanguagePackErrorNotInstalled}
	// ErrLanguagePackSourceNotFound is the sentinel for LanguagePackErrorSourceNotFound.
	ErrLanguagePackSourceNotFound = &LanguagePackError{Resource: "windows_language_pack", Kind: LanguagePackErrorSourceNotFound}
	// ErrLanguagePackSourceInvalid is the sentinel for LanguagePackErrorSourceInvalid.
	ErrLanguagePackSourceInvalid = &LanguagePackError{Resource: "windows_language_pack", Kind: LanguagePackErrorSourceInvalid}
	// ErrLanguagePackInstallFailed is the sentinel for LanguagePackErrorInstallFailed.
	ErrLanguagePackInstallFailed = &LanguagePackError{Resource: "windows_language_pack", Kind: LanguagePackErrorInstallFailed}
	// ErrLanguagePackRemoveFailed is the sentinel for LanguagePackErrorRemoveFailed.
	ErrLanguagePackRemoveFailed = &LanguagePackError{Resource: "windows_language_pack", Kind: LanguagePackErrorRemoveFailed}
	// ErrLanguagePackInvalidLanguageTag is the sentinel for LanguagePackErrorInvalidLanguageTag.
	ErrLanguagePackInvalidLanguageTag = &LanguagePackError{Resource: "windows_language_pack", Kind: LanguagePackErrorInvalidLanguageTag}
	// ErrLanguagePackInvalidInputMethod is the sentinel for LanguagePackErrorInvalidInputMethod.
	ErrLanguagePackInvalidInputMethod = &LanguagePackError{Resource: "windows_language_pack", Kind: LanguagePackErrorInvalidInputMethod}
	// ErrLanguagePackUserNotFound is the sentinel for LanguagePackErrorUserNotFound.
	ErrLanguagePackUserNotFound = &LanguagePackError{Resource: "windows_language_pack", Kind: LanguagePackErrorUserNotFound}
	// ErrLanguagePackSystemLocaleChangeFailed is the sentinel for LanguagePackErrorSystemLocaleChangeFailed.
	ErrLanguagePackSystemLocaleChangeFailed = &LanguagePackError{Resource: "windows_language_pack", Kind: LanguagePackErrorSystemLocaleChangeFailed}
	// ErrLanguagePackUserLanguageListChangeFailed is the sentinel for LanguagePackErrorUserLanguageListChangeFailed.
	ErrLanguagePackUserLanguageListChangeFailed = &LanguagePackError{Resource: "windows_language_pack", Kind: LanguagePackErrorUserLanguageListChangeFailed}
	// ErrLanguagePackRebootRequired is the sentinel for LanguagePackErrorRebootRequired.
	ErrLanguagePackRebootRequired = &LanguagePackError{Resource: "windows_language_pack", Kind: LanguagePackErrorRebootRequired}
	// ErrLanguagePackInsufficientPrivileges is the sentinel for LanguagePackErrorInsufficientPrivileges.
	ErrLanguagePackInsufficientPrivileges = &LanguagePackError{Resource: "windows_language_pack", Kind: LanguagePackErrorInsufficientPrivileges}
	// ErrLanguagePackCapabilityNotAvailable is the sentinel for LanguagePackErrorCapabilityNotAvailable.
	ErrLanguagePackCapabilityNotAvailable = &LanguagePackError{Resource: "windows_language_pack", Kind: LanguagePackErrorCapabilityNotAvailable}
	// ErrLanguagePackInsufficientDiskSpace is the sentinel for LanguagePackErrorInsufficientDiskSpace.
	ErrLanguagePackInsufficientDiskSpace = &LanguagePackError{Resource: "windows_language_pack", Kind: LanguagePackErrorInsufficientDiskSpace}
	// ErrLanguagePackUnknown is the sentinel for LanguagePackErrorUnknown.
	ErrLanguagePackUnknown = &LanguagePackError{Resource: "windows_language_pack", Kind: LanguagePackErrorUnknown}
)

// ---------------------------------------------------------------------------
// LanguagePackInput — input parameters for Create/Update operations
// ---------------------------------------------------------------------------

// LanguagePackInput carries the parameters for LanguagePackClient.Create and
// LanguagePackClient.Update calls. One instance manages a single BCP-47
// language tag (multi-language setups use one resource per language).
type LanguagePackInput struct {
	// Language is the BCP-47 language tag of the pack to manage (e.g. fr-FR).
	Language string

	// Type is the pack flavour: LanguagePack, LanguageInterfacePack or FeatureOnDemand.
	Type string

	// Source is the local .cab path on the target used with DISM
	// Add-WindowsPackage when InstallViaCapability is false.
	Source string

	// InstallViaCapability selects Add-WindowsCapability (true, preferred) over
	// DISM Add-WindowsPackage (false).
	InstallViaCapability bool

	// SetAsSystemUILanguage calls Set-WinSystemLocale for this language.
	// Takes effect after reboot and sets reboot_required.
	SetAsSystemUILanguage bool

	// SetAsUserUILanguage makes this language the preferred user UI language
	// via Set-WinUserLanguageList / Set-WinUILanguageOverride.
	SetAsUserUILanguage bool

	// User targets set_as_user_ui_language. Empty means the SSH connection user.
	User string

	// InputMethod is the input method / keyboard tag to ensure present
	// (may differ from Language, e.g. zh-CN-Pinyin).
	InputMethod string

	// AddInputMethod ensures InputMethod is in the user's language list.
	AddInputMethod bool

	// RegionalFormat is the desired regional culture applied via Set-Culture.
	RegionalFormat string

	// InstallSpeech installs Language.Speech~~~<tag>.
	InstallSpeech bool

	// InstallHandwriting installs Language.Handwriting~~~<tag>.
	InstallHandwriting bool

	// InstallOCR installs Language.OCR~~~<tag>.
	InstallOCR bool

	// RemoveUnusedLanguages removes other installed language capabilities
	// outside this language during update. Never removes en-US or the active
	// system UI language.
	RemoveUnusedLanguages bool
}

// ---------------------------------------------------------------------------
// LanguagePackState — observed state returned by Read/Create/Update
// ---------------------------------------------------------------------------

// LanguagePackState is the observed state of a Windows language pack as
// returned by LanguagePackClient.Read, Create and Update.
type LanguagePackState struct {
	// Language is the BCP-47 tag this state describes.
	Language string

	// Type mirrors the configured pack flavour.
	Type string

	// Source mirrors the configured DISM source path.
	Source string

	// InstallViaCapability mirrors the configured install flavour.
	InstallViaCapability bool

	// SetAsSystemUILanguage mirrors the configured system UI flag.
	SetAsSystemUILanguage bool

	// SetAsUserUILanguage mirrors the configured user UI flag.
	SetAsUserUILanguage bool

	// User mirrors the configured target user.
	User string

	// InputMethod mirrors the configured input method tag.
	InputMethod string

	// AddInputMethod mirrors the configured flag.
	AddInputMethod bool

	// RegionalFormat is the live regional format culture (Get-Culture).
	RegionalFormat string

	// InstallSpeech mirrors the configured optional-feature flag.
	InstallSpeech bool

	// InstallHandwriting mirrors the configured optional-feature flag.
	InstallHandwriting bool

	// InstallOCR mirrors the configured optional-feature flag.
	InstallOCR bool

	// RemoveUnusedLanguages mirrors the configured pruning flag.
	RemoveUnusedLanguages bool

	// Installed is true when the Basic capability (FoD) or DISM package is installed.
	Installed bool

	// CapabilityName is the synthesised FoD name Language.Basic~~~<tag>~0.0.1.0.
	CapabilityName string

	// SystemUILanguage is the live system UI language (Get-WinSystemLocale).
	SystemUILanguage string

	// UserUILanguages is the live per-user preferred UI language list
	// (Get-WinUserLanguageList).
	UserUILanguages []string

	// InputMethods is the live installed input method tag list.
	InputMethods []string

	// SpeechInstalled is true when Language.Speech~~~<tag> is installed.
	SpeechInstalled bool

	// HandwritingInstalled is true when Language.Handwriting~~~<tag> is installed.
	HandwritingInstalled bool

	// OCRInstalled is true when Language.OCR~~~<tag> is installed.
	OCRInstalled bool

	// RebootRequired is true when the system UI language changed and a
	// reboot is pending. The provider never reboots automatically.
	RebootRequired bool
}

// ---------------------------------------------------------------------------
// LanguagePackClient — interface
// ---------------------------------------------------------------------------

// LanguagePackClient is the interface for creating, reading, updating, and
// deleting Windows language packs over SSH.
//
// Error conventions:
//   - Read returns (nil, nil) when the pack is not installed (drift signal).
//   - Delete is idempotent: a missing pack is a silent no-op.
//   - A pending reboot is reported in LanguagePackState.RebootRequired,
//     never as an automatic reboot.
type LanguagePackClient interface {
	// Create installs the language pack and applies UI/input/regional settings.
	Create(ctx context.Context, input LanguagePackInput) (*LanguagePackState, error)

	// Read retrieves the language pack state.
	//
	// Returns (nil, nil) when the pack is not installed (drift signal).
	// The resource Read handler MUST call resp.State.RemoveResource() on (nil, nil).
	Read(ctx context.Context, language string) (*LanguagePackState, error)

	// Update applies settings-only changes in place (language/type/
	// install_via_capability are ForceNew and never reach Update).
	Update(ctx context.Context, input LanguagePackInput) (*LanguagePackState, error)

	// Delete removes the language pack (FoD capability or DISM package).
	//
	// Idempotent: a missing pack is a silent no-op. System/user UI language
	// and regional format are left as-is (best effort); removing the active
	// system UI language or en-US is refused.
	Delete(ctx context.Context, language string) error
}
