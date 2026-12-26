// Package winclient: types for the windows_iis_site resource.
//
// IISSiteState is the observed site reported by Read; IISSiteSettings is
// the partial-management delta consumed by Create/Update (nil means
// unmanaged, never written). IISSiteErrorKind / IISSiteError follow the
// same shape as the sibling IIS resources so the provider layer branches
// with errors.Is.
//
// Bindings are intentionally a read-only view (protocol plus
// binding_information): they are observed here so plans stay stable, but
// they are managed by the windows_iis_binding resource (issue #285),
// never by this one.
package winclient

import (
	"context"
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// IISSiteErrorKind
// ---------------------------------------------------------------------------

// IISSiteErrorKind categorises errors returned by WindowsIISSiteClient.
type IISSiteErrorKind string

const (
	// IISSiteErrorNotFound is returned when the site does not exist.
	// Read maps it to (nil, nil) for drift removal; Delete treats it as
	// already absent.
	IISSiteErrorNotFound = "not_found"

	// IISSiteErrorAlreadyExists is returned by Create when a site with
	// the same name already exists. The message suggests terraform import.
	IISSiteErrorAlreadyExists = "already_exists"

	// IISSiteErrorIDConflict is returned by Create/Update when the
	// configured site_id is already used by another site. Site IDs share
	// one namespace across all sites; the message names the conflicting
	// site.
	IISSiteErrorIDConflict = "id_conflict"

	// IISSiteErrorIDMismatch is returned by Create when IIS does not
	// honour the configured site_id: the site comes back carrying a
	// different ID (observed: 4294967295 silently allocated the lowest
	// free ID instead of failing). Create removes the half-created site
	// best-effort and fails fast instead of returning a state that
	// disagrees with the plan ("inconsistent result after apply", F01).
	IISSiteErrorIDMismatch = "id_mismatch"

	// IISSiteErrorAppPoolNotFound is returned by Create/Update when the
	// configured application_pool does not exist on the host. The pool
	// must be managed separately (windows_iis_app_pool); it is never
	// created implicitly.
	IISSiteErrorAppPoolNotFound = "app_pool_not_found"

	// IISSiteErrorPathNotFound is returned by Create/Update when the
	// configured physical_path does not exist on the host. The directory
	// is never created implicitly (manage it with windows_directory).
	IISSiteErrorPathNotFound = "path_not_found"

	// IISSiteErrorIISNotInstalled is returned when the W3SVC/WAS
	// services or the WebAdministration module are missing. The message
	// points at the windows_feature resource (Web-Server).
	IISSiteErrorIISNotInstalled = "iis_not_installed"

	// IISSiteErrorAccessDenied is returned when the SSH user lacks the
	// privilege to manage IIS configuration.
	IISSiteErrorAccessDenied = "access_denied"

	// IISSiteErrorStartRefused is returned by Create when state Started
	// is requested for a brand-new site. A fresh site has no bindings and
	// IIS cannot run an unbound site, so honouring Started is impossible;
	// and the framework forbids planning a value that disagrees with a
	// non-null config without prior state, so neither coercing the plan
	// nor recording Stopped converges. Create with state Stopped (or
	// omit it), add windows_iis_binding resources, then set Started.
	IISSiteErrorStartRefused = "start_refused"

	// IISSiteErrorUnknown is the catch-all for unrecognised PowerShell
	// errors or SSH transport failures.
	IISSiteErrorUnknown = "unknown"
)

// ---------------------------------------------------------------------------
// IISSiteError
// ---------------------------------------------------------------------------

// IISSiteError is the structured error type returned by all
// WindowsIISSiteClient methods.
type IISSiteError = ResourceError

// NewIISSiteError constructs a *IISSiteError.
func NewIISSiteError(kind IISSiteErrorKind, message string, cause error, ctx map[string]string) *IISSiteError {
	return NewResourceError("windows_iis_site", string(kind), message, cause, ctx)
}

// IsIISSiteError reports whether err is a *IISSiteError with the given kind.
func IsIISSiteError(err error, kind IISSiteErrorKind) bool {
	return IsResourceError(err, "windows_iis_site", string(kind))
}

// Sentinel errors for use with errors.Is.
var (
	ErrIISSiteNotFound        = &IISSiteError{Resource: "windows_iis_site", Kind: IISSiteErrorNotFound}
	ErrIISSiteAlreadyExists   = &IISSiteError{Resource: "windows_iis_site", Kind: IISSiteErrorAlreadyExists}
	ErrIISSiteIDConflict      = &IISSiteError{Resource: "windows_iis_site", Kind: IISSiteErrorIDConflict}
	ErrIISSiteIDMismatch      = &IISSiteError{Resource: "windows_iis_site", Kind: IISSiteErrorIDMismatch}
	ErrIISSiteAppPoolNotFound = &IISSiteError{Resource: "windows_iis_site", Kind: IISSiteErrorAppPoolNotFound}
	ErrIISSitePathNotFound    = &IISSiteError{Resource: "windows_iis_site", Kind: IISSiteErrorPathNotFound}
	ErrIISSiteIISNotInstalled = &IISSiteError{Resource: "windows_iis_site", Kind: IISSiteErrorIISNotInstalled}
	ErrIISSiteAccessDenied    = &IISSiteError{Resource: "windows_iis_site", Kind: IISSiteErrorAccessDenied}
	ErrIISSiteStartRefused    = &IISSiteError{Resource: "windows_iis_site", Kind: IISSiteErrorStartRefused}
	ErrIISSiteUnknown         = &IISSiteError{Resource: "windows_iis_site", Kind: IISSiteErrorUnknown}
)

// ---------------------------------------------------------------------------
// Name and site-ID validation
// ---------------------------------------------------------------------------

// iisSiteIDMax is the largest IIS site ID: IDs are unsigned 32-bit values.
// When site_id is left unconfigured IIS allocates the lowest free ID
// itself, so this bound only guards explicitly configured values.
const iisSiteIDMax = 4294967295

// ValidateIISSiteName rejects names IIS cannot carry. The rules mirror
// ValidateIISAppPoolName (issue #284 open-question decision): 1-64
// characters, none of the forbidden / \ [ ] : ; , ? * " < > | set (which
// also keeps wildcard expansion impossible for the -Name parameters that
// accept wildcards), but a legal backtick is doubled at -Name selections
// (#555). No leading/trailing spaces, and no control characters
// (which would truncate or corrupt the applicationHost.config XML entry).
// The apostrophe is additionally forbidden even though IIS itself allows
// it: the MWA configuration query re-emits the XPath site predicate
// single-quoted (compare-string-ordinal), where an apostrophe terminates
// the literal and breaks every read and write (F02). Doubling the quote
// does not help (invalid in XPath 1.0), so the name is rejected here and
// at plan time instead of failing obscurely on the host.
func ValidateIISSiteName(name string) error {
	if len(name) < 1 || len(name) > 64 {
		return fmt.Errorf("invalid IIS site name %q: must be 1-64 characters", name)
	}
	if strings.TrimSpace(name) != name {
		return fmt.Errorf("invalid IIS site name %q: must not have leading or trailing spaces", name)
	}
	if strings.ContainsAny(name, iisAppPoolForbiddenChars) || strings.Contains(name, "'") {
		return fmt.Errorf("invalid IIS site name %q: must not contain any of / \\ [ ] : ; , ? * \" ' < > |", name)
	}
	if strings.IndexFunc(name, isControlRune) >= 0 {
		return fmt.Errorf("invalid IIS site name %q: must not contain control characters", name)
	}
	return nil
}

// ValidateIISSiteID rejects site IDs outside the IIS uint32 range.
func ValidateIISSiteID(id int64) error {
	if id < 1 || id > iisSiteIDMax {
		return fmt.Errorf("invalid IIS site ID %d: must be 1-%d", id, int64(iisSiteIDMax))
	}
	return nil
}

// ---------------------------------------------------------------------------
// IISSiteBinding — read-only bindings view (owned by issue #285)
// ---------------------------------------------------------------------------

// IISSiteBinding is one observed IIS binding: the protocol (http, https,
// net.tcp, ...) plus the bindingInformation string
// (IP:port:hostheader, e.g. "*:80:example.com"). The shape is frozen for
// issue #285, which promotes this exact view to a managed resource.
type IISSiteBinding struct {
	Protocol           string
	BindingInformation string
}

// ---------------------------------------------------------------------------
// IISSiteSettings — partial-management delta for Create/Update
// ---------------------------------------------------------------------------

// IISSiteSettings carries the desired configuration delta for an IIS
// site. Every field beyond Name is optional: a nil pointer means
// "unmanaged" — the attribute is omitted from the write script and the
// host value is left untouched. SiteID is create-only (ForceNew on the
// provider side): Update never sends it.
type IISSiteSettings struct {
	SiteID                   *int64
	PhysicalPath             *string
	ApplicationPool          *string
	AutoStart                *bool
	PreloadEnabled           *bool
	EnabledProtocols         *string
	LogEnabled               *bool
	LogDirectory             *string
	LogFormat                *string
	ConnectionTimeoutSeconds *int64
	MaxConnections           *int64
	State                    *string
}

// IISSiteConfigured reports whether at least one attribute is managed.
func (s IISSiteSettings) IISSiteConfigured() bool {
	return s.SiteID != nil ||
		s.PhysicalPath != nil ||
		s.ApplicationPool != nil ||
		s.AutoStart != nil ||
		s.PreloadEnabled != nil ||
		s.EnabledProtocols != nil ||
		s.LogEnabled != nil ||
		s.LogDirectory != nil ||
		s.LogFormat != nil ||
		s.ConnectionTimeoutSeconds != nil ||
		s.MaxConnections != nil ||
		s.State != nil
}

// ---------------------------------------------------------------------------
// IISSiteState — observed site state
// ---------------------------------------------------------------------------

// IISSiteState holds the observed state of an IIS site as returned by the
// Read pipeline. ConnectionTimeoutSeconds is whole seconds (converted
// server-side from the limits.connectionTimeout TimeSpan); Bindings is the
// read-only view owned by issue #285.
type IISSiteState struct {
	Name                     string
	SiteID                   int64
	PhysicalPath             string
	ApplicationPool          string
	AutoStart                bool
	PreloadEnabled           bool
	EnabledProtocols         string
	LogEnabled               bool
	LogDirectory             string
	LogFormat                string
	ConnectionTimeoutSeconds int64
	MaxConnections           int64
	Bindings                 []IISSiteBinding
	State                    string
}

// ---------------------------------------------------------------------------
// IISSiteInput — Create/Update envelope
// ---------------------------------------------------------------------------

// IISSiteInput carries the desired configuration for Create/Update.
type IISSiteInput struct {
	Name     string
	Settings IISSiteSettings
}

// ---------------------------------------------------------------------------
// WindowsIISSiteClient
// ---------------------------------------------------------------------------

// WindowsIISSiteClient defines the contract for managing IIS sites via
// SSH (WebAdministration PowerShell module).
//
// Error conventions:
//   - Read returns (nil, nil) when the site does not exist (drift removal).
//   - Create returns already_exists with an import hint when the site
//     already exists; on partial failure the half-created site is deleted
//     best-effort and the original error is returned.
//   - Create/Update return id_conflict when the configured site_id is
//     already used by another site, app_pool_not_found when the configured
//     application_pool does not exist, and path_not_found when the
//     configured physical_path does not exist (the directory is never
//     created implicitly).
//   - Update writes only the configured settings; site_id is never
//     re-sent (ForceNew).
//   - Delete removes the site (Remove-Website); a missing site is already
//     absent.
//   - A configured Started state with zero bindings leaves the site
//     Stopped without failing: IIS cannot run an unbound site. The caller
//     (provider layer) warns; the observed Stopped state is returned.
type WindowsIISSiteClient interface {
	// Create creates the site with zero bindings, applies the configured
	// settings in one script, enforces the configured state (subject to
	// the zero-bindings rule above), and returns the read-back state.
	Create(ctx context.Context, in IISSiteInput) (*IISSiteState, error)

	// Read returns the current state of the named site, or (nil, nil)
	// when the site does not exist.
	Read(ctx context.Context, name string) (*IISSiteState, error)

	// Update applies only the configured settings to the named site,
	// enforces the configured state (subject to the zero-bindings rule
	// above), and returns the read-back state. A missing site yields
	// not_found.
	Update(ctx context.Context, in IISSiteInput) (*IISSiteState, error)

	// Delete removes the named site. A missing site is already absent.
	Delete(ctx context.Context, name string) error
}
