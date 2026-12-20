// Package winclient: Windows pagefile (virtual memory) management over SSH.
//
// PagefileClientImpl is the concrete PagefileClient backing the
// windows_pagefile Terraform resource and its twin data source. All
// operations execute PowerShell scripts wrapped in a JSON envelope
// (Emit-OK/Emit-Err) so stdout is machine-parseable regardless of the
// Windows locale.
//
// Security invariants (to be honoured by the implementation):
//   - User-supplied values are interpolated only via psQuote
//     (single-quoted PS literal) so $var / backtick / subexpression
//     injection is impossible.
//   - All scripts are sent via -EncodedCommand by Client.RunPowerShell.
//   - The provider never reboots the host; a pending reboot is reported
//     via PagefileState.RebootRequired plus a provider warning diagnostic.
//
// Spec alignment: windows_pagefile spec (issue #498). This file is the
// schema skeleton: the interface and stub methods compile, the real
// PowerShell implementation lands in the provider-coder step.
package winclient

import (
	"context"
	"errors"
)

// PagefileClient defines the contract for managing the pending pagefile
// configuration of a remote Windows host over SSH.
//
// All methods accept a context.Context for cancellation/timeout
// propagation. All methods return *PagefileError (wrapped in error).
//
//	Notable invariants:
//	  - Singleton: the host has exactly one pending pagefile
//	    configuration. Create and Update on the resource layer both
//	    funnel into Set (idempotent when the live pending configuration
//	    already matches the input).
//	  - Drift compares the pending configuration only (registry
//	    PagingFiles + automatic flag); active runtime state is
//	    informational, so a pending reboot never causes an apply loop.
//	  - Reboot pending is never an error: it surfaces as
//	    PagefileState.RebootRequired, and the host is never rebooted.
type PagefileClient interface {
	// Read returns the currently observed pagefile state of the host:
	// MachineGuid, the AutomaticManagedPagefile flag, the parsed
	// PagingFiles pending entries, the Win32_PageFileUsage active
	// volumes, and the computed totals and reboot_required.
	//
	// Returns ErrPagefileTimeout when the operation timed out or was
	// cancelled, ErrPagefileAccessDenied when the HKLM/CIM reads are
	// refused, and ErrPagefileWMI when a CIM class is unavailable.
	Read(ctx context.Context) (*PagefileState, error)

	// Set applies the desired pending configuration (idempotent) and
	// returns the freshly observed state. It is the single mutation
	// funnel for Create, Update and restore-on-destroy: it pre-flights
	// the volumes, writes the CIM flag before the registry value,
	// verifies by re-reading, and reports the transient Changed and
	// Warnings fields on the returned state.
	//
	// Returns ErrPagefileVolumeNotFound when a configured volume does
	// not exist, ErrPagefileSizeExceedsVolume when a maximum exceeds
	// the volume total, ErrPagefileInvalidSize /
	// ErrPagefileDriveLetterInvalid / ErrPagefileDuplicateDriveLetter /
	// ErrPagefileAutomaticManagedConflict on invalid input,
	// ErrPagefileAccessDenied when privileges are lacking, and
	// ErrPagefileTimeout when the operation timed out or was cancelled.
	Set(ctx context.Context, input PagefileInput) (*PagefileState, error)
}

// Compile-time assertion: PagefileClientImpl satisfies PagefileClient.
var _ PagefileClient = (*PagefileClientImpl)(nil)

// PagefileClientImpl is the PowerShell/SSH-backed PagefileClient.
type PagefileClientImpl struct {
	c *Client
}

// NewPagefileClient wraps the given SSH Client.
func NewPagefileClient(c *Client) *PagefileClientImpl { return &PagefileClientImpl{c: c} }

// NewWindowsPagefileClient wraps the given SSH Client (provider-style
// constructor name, retained alongside NewPagefileClient).
func NewWindowsPagefileClient(c *Client) *PagefileClientImpl { return NewPagefileClient(c) }

// Read returns the currently observed pagefile state of the host.
//
// Skeleton stub: not implemented yet.
func (p *PagefileClientImpl) Read(_ context.Context) (*PagefileState, error) {
	return nil, errors.New("pagefile: not implemented")
}

// Set applies the desired pending pagefile configuration and returns the
// freshly observed state.
//
// Skeleton stub: not implemented yet.
func (p *PagefileClientImpl) Set(_ context.Context, _ PagefileInput) (*PagefileState, error) {
	return nil, errors.New("pagefile: not implemented")
}
