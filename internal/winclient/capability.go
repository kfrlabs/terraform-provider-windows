// Package winclient: Windows capability (Feature on Demand) CRUD over SSH.
//
// This file provides CapabilityClient, the concrete client used by the
// windows_capability Terraform resource and its twin data source. Operations
// execute PowerShell scripts wrapped in a JSON envelope (Emit-OK/Emit-Err)
// so stdout is machine-parseable regardless of Windows locale, backed by the
// DISM cmdlets Get/Add/Remove-WindowsCapability.
//
// Security invariants (to be honoured by the implementation):
//   - Every user-supplied value (name, source) is interpolated only through
//     psQuote (single-quoted PS literal) so $var / backtick / subexpression
//     injection is impossible.
//   - All scripts are sent via -EncodedCommand by Client.RunPowerShell.
//   - Scripts must never exit the shared persistent PowerShell session; the
//     cmdlets guard returns instead so a missing DISM module surfaces as a
//     typed error rather than a dead session.
package winclient

import (
	"context"
	"errors"
)

// CapabilityClient is the interface for creating, reading, updating, and
// deleting Windows capabilities (Features on Demand) over SSH.
//
// Error conventions:
//   - Read returns (nil, nil) only when the host catalog enumerates no
//     object for the name (CapabilityErrorNotFound); every catalog-known
//     capability is returned whatever its State (including NotPresent and
//     the pending states), so the twin data source can gate on
//     InstallState. The resource Read handler removes the resource when
//     Read returns (nil, nil) or InstallState is NotPresent.
//   - Create/Update are idempotent installs: an already Installed
//     capability skips Add-WindowsCapability entirely.
//   - Delete is idempotent: a NotPresent or unenumerated capability is a
//     silent no-op success. It returns the observed state (when non-nil)
//     as the restart side-channel: after a remove that reports
//     RestartNeeded or leaves a pending-reboot flag, RestartPending is
//     true so the provider can emit its reboot-required warning even
//     though the resource leaves state.
type CapabilityClient interface {
	// Create installs the capability if not already present and returns
	// the post-install observed state.
	Create(ctx context.Context, input CapabilityInput) (*CapabilityState, error)

	// Read retrieves the observed state of the named capability.
	//
	// Returns (nil, nil) when the host enumerates no object for the name
	// (drift signal for the resource; a hard not_found error for the twin
	// data source).
	Read(ctx context.Context, name string) (*CapabilityState, error)

	// Update converges the capability in place (name is ForceNew, so only
	// source/limit_access changes reach Update) and returns the observed
	// state.
	Update(ctx context.Context, input CapabilityInput) (*CapabilityState, error)

	// Delete removes the capability if present. Idempotent: a missing
	// capability is a silent no-op success.
	Delete(ctx context.Context, name string) (*CapabilityState, error)
}

// Compile-time assertion: CapabilityClientImpl satisfies CapabilityClient.
var _ CapabilityClient = (*CapabilityClientImpl)(nil)

// CapabilityClientImpl is the PowerShell/SSH-backed CapabilityClient.
type CapabilityClientImpl struct {
	c *Client
}

// NewCapabilityClient constructs a CapabilityClientImpl wrapping the given
// SSH Client.
func NewCapabilityClient(c *Client) *CapabilityClientImpl {
	return &CapabilityClientImpl{c: c}
}

// Create installs the capability. Not yet implemented (skeleton, phase 2).
func (c *CapabilityClientImpl) Create(_ context.Context, _ CapabilityInput) (*CapabilityState, error) {
	return nil, errors.New("capability: not implemented")
}

// Read retrieves the observed capability state. Not yet implemented (skeleton, phase 2).
func (c *CapabilityClientImpl) Read(_ context.Context, _ string) (*CapabilityState, error) {
	return nil, errors.New("capability: not implemented")
}

// Update converges the capability in place. Not yet implemented (skeleton, phase 2).
func (c *CapabilityClientImpl) Update(_ context.Context, _ CapabilityInput) (*CapabilityState, error) {
	return nil, errors.New("capability: not implemented")
}

// Delete removes the capability. Not yet implemented (skeleton, phase 2).
func (c *CapabilityClientImpl) Delete(_ context.Context, _ string) (*CapabilityState, error) {
	return nil, errors.New("capability: not implemented")
}
