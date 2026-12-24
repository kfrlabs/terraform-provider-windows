// Package winclient — PowershellProfileClientImpl
//
// Implements PowershellProfileClient by resolving the $PROFILE path
// host-side from (edition, profile_type) and delegating the actual file
// operations to the existing FileClient machinery (.NET [System.IO.File]
// write via temp file, host-computed SHA-256) over SSH.
//
// Path resolution precedence (spike-validated, issue #526 OQ1):
//  1. Same-edition session: read $PROFILE.<Property> directly.
//  2. Cross-edition: invoke the target edition executable with
//     -NoProfile -NonInteractive to emit $PROFILE.<Property>.
//  3. Spike-validated arithmetic fallback.
//  4. Typed path_resolution_failed — never a guessed write.
//
// The implementation lands in the provider-coder step; this file is the
// compiling skeleton only.
//
// Spec alignment: windows_powershell_profile spec v1 (issue #526).
package winclient

import (
	"context"
	"errors"
)

// Compile-time assertion: PowershellProfileClientImpl satisfies
// PowershellProfileClient.
var _ PowershellProfileClient = (*PowershellProfileClientImpl)(nil)

// errPowershellProfileNotImplemented is returned by every skeleton method
// until the provider-coder step replaces the stubs.
var errPowershellProfileNotImplemented = errors.New("powershell_profile: not implemented")

// PowershellProfileClient defines the contract for managing a PowerShell
// profile file ($PROFILE) on a remote Windows host over SSH.
//
// All methods accept a context.Context for cancellation and timeout
// propagation. All errors are returned as *PowershellProfileError (wrapped
// in error). Use errors.Is(err, ErrPowershellProfile*) or
// IsPowershellProfileError for programmatic branching.
//
// Notable invariants:
//   - The profile path is always re-resolved host-side from (edition,
//     profile_type); a stored path is output only, never a lookup key.
//   - Read returns (nil, nil) when the resolved profile file is absent, so
//     the resource Read handler removes the resource from state (drift).
//     The data source and import paths surface not_found as errors instead.
//   - Read never transfers content (D-1). ReadContent is the ONLY
//     content-transferring path and is reserved for ImportState, capped at
//     FileImportMaxBytes = 1 MiB.
//   - Delete is idempotent: an already-absent profile file is success, and
//     parent directories are always left in place.
//   - Content caps are inherited from windows_file: FileMaxContentBytes
//     (10 MiB) hard cap, FileWarnContentBytes (1 MiB) warning.
type PowershellProfileClient interface {
	// Create resolves the profile path host-side, then writes the encoded
	// content via the delegated FileClient.Set. Fails with already_exists
	// when Overwrite is false and the file exists, and with
	// checksum_mismatch when the observed post-write SHA-256 differs from
	// the desired digest.
	Create(ctx context.Context, input PowershellProfileInput) (*PowershellProfileState, error)

	// Read resolves the profile path host-side, then observes metadata
	// (path, SHA-256, size, last write time) via the delegated
	// FileClient.Read. Returns (nil, nil) when the file is absent.
	Read(ctx context.Context, edition, profileType string) (*PowershellProfileState, error)

	// Update resolves the profile path host-side, then writes the encoded
	// content via the delegated FileClient.Set. Update always overwrites
	// the owned file (the overwrite guardrail is create-only).
	Update(ctx context.Context, input PowershellProfileInput) (*PowershellProfileState, error)

	// Delete resolves the profile path host-side, then removes the profile
	// file only via the delegated FileClient.Delete. Parent directories
	// remain. Already absent is success.
	Delete(ctx context.Context, input PowershellProfileInput) error

	// ReadContent resolves the profile path host-side, then reads the
	// content back via the delegated FileClient.ReadContent (import only,
	// capped at maxBytes). Absent files return a not_found error.
	ReadContent(ctx context.Context, edition, profileType string, maxBytes int64) (*PowershellProfileContent, error)
}

// PowershellProfileClientImpl is the PowerShell/SSH-backed
// PowershellProfileClient.
type PowershellProfileClientImpl struct {
	c *Client
}

// NewPowershellProfileClient constructs a PowershellProfileClientImpl
// wrapping the given SSH Client.
func NewPowershellProfileClient(c *Client) *PowershellProfileClientImpl {
	return &PowershellProfileClientImpl{c: c}
}

// NewWindowsPowershellProfileClient is an alias for
// NewPowershellProfileClient, kept for callers that use the
// NewWindows<R>Client naming (windows_powershell_module precedent).
func NewWindowsPowershellProfileClient(c *Client) *PowershellProfileClientImpl {
	return NewPowershellProfileClient(c)
}

// Create implements PowershellProfileClient.Create (skeleton stub).
func (p *PowershellProfileClientImpl) Create(_ context.Context, _ PowershellProfileInput) (*PowershellProfileState, error) {
	return nil, errPowershellProfileNotImplemented
}

// Read implements PowershellProfileClient.Read (skeleton stub).
func (p *PowershellProfileClientImpl) Read(_ context.Context, _, _ string) (*PowershellProfileState, error) {
	return nil, errPowershellProfileNotImplemented
}

// Update implements PowershellProfileClient.Update (skeleton stub).
func (p *PowershellProfileClientImpl) Update(_ context.Context, _ PowershellProfileInput) (*PowershellProfileState, error) {
	return nil, errPowershellProfileNotImplemented
}

// Delete implements PowershellProfileClient.Delete (skeleton stub).
func (p *PowershellProfileClientImpl) Delete(_ context.Context, _ PowershellProfileInput) error {
	return errPowershellProfileNotImplemented
}

// ReadContent implements PowershellProfileClient.ReadContent (skeleton
// stub).
func (p *PowershellProfileClientImpl) ReadContent(_ context.Context, _, _ string, _ int64) (*PowershellProfileContent, error) {
	return nil, errPowershellProfileNotImplemented
}
