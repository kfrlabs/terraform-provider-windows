// Package winclient: Windows Update settings (WindowsUpdate.admx policy
// registry keys) implementation over SSH.
//
// Approach (issue #489, ADR-0010): PowerShell reads/writes the ROOT
// (HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate) and AU keys via
// Get-ItemProperty / New-ItemProperty / Remove-ItemProperty, output wrapped
// in the JSON envelope (Emit-OK/Emit-Err via runEnvelope, with
// $ErrorActionPreference='Stop'; the persistent session is never `exit`ed).
// Every interpolated value goes through psQuote only.
//
// Tri-state contract: a nil field in UpdateSettingsInput deletes the
// registry value (Not Configured); a non-nil false/0 writes DWORD 0
// (Disabled). GetConfig maps an absent key/value to nil — a missing key is
// a valid all-null state, never not_found.
//
// Spec alignment: windows_update_settings spec (issue #489).
package winclient

import (
	"context"
	"errors"
)

// Compile-time assertion: UpdateSettingsClientImpl satisfies UpdateSettingsClient.
var _ UpdateSettingsClient = (*UpdateSettingsClientImpl)(nil)

// UpdateSettingsClient is the interface for managing the client-side Windows
// Update settings over SSH, plus the twin data source's COM pending-update
// enumeration (the one DS-only method lives in this same shared client —
// ADR-0009, no second winclient file).
//
// Error conventions: all methods return *UpdateSettingsError (wrapped in
// error). GetConfig never returns not_found: absent ROOT/AU keys or values
// are a valid all-null (Not Configured) state. SetConfig with an all-nil
// input is Delete (removes every managed value, idempotent).
type UpdateSettingsClient interface {
	// GetConfig reads both policy keys in one script plus the
	// pending-reboot probe; it never calls the COM pending enumeration.
	// The returned state's OSBuild (winclient-internal, not a Terraform
	// attribute) gates the Server 2019 scan-source warning.
	GetConfig(ctx context.Context) (*UpdateSettingsState, error)

	// SetConfig converges the full desired set: every managed attribute
	// is written (true=1, false=0, strings REG_SZ, scan sources 1/0,
	// allow_optional_content also sets SetAllowOptionalContent=1) or its
	// registry value is removed when nil. Sequential per-value writes
	// with no rollback; a mid-write failure returns the typed error.
	// Returns the post-write observed state.
	SetConfig(ctx context.Context, input UpdateSettingsInput) (*UpdateSettingsState, error)

	// GetPendingUpdates enumerates pending updates via Windows Update
	// Agent COM (data source only; slow). Fails with
	// UpdateSettingsErrorServiceNotRunning / UpdateSettingsErrorScanFailed
	// when wuauserv is stopped or the search fails — the only path where
	// those kinds surface.
	GetPendingUpdates(ctx context.Context) (*UpdateSettingsPendingUpdates, error)
}

// UpdateSettingsClientImpl is the PowerShell/SSH-backed UpdateSettingsClient.
type UpdateSettingsClientImpl struct {
	c *Client
}

// NewUpdateSettingsClient constructs an UpdateSettingsClientImpl wrapping
// the given SSH Client.
func NewUpdateSettingsClient(c *Client) *UpdateSettingsClientImpl {
	return &UpdateSettingsClientImpl{c: c}
}

// NewWindowsUpdateSettingsClient is the Windows-prefixed alias of
// NewUpdateSettingsClient, following the NewWindows<R>Client naming used by
// the resource constructor.
func NewWindowsUpdateSettingsClient(c *Client) *UpdateSettingsClientImpl {
	return NewUpdateSettingsClient(c)
}

// GetConfig implements UpdateSettingsClient.GetConfig.
func (u *UpdateSettingsClientImpl) GetConfig(_ context.Context) (*UpdateSettingsState, error) {
	return nil, errors.New("update_settings: not implemented")
}

// SetConfig implements UpdateSettingsClient.SetConfig.
func (u *UpdateSettingsClientImpl) SetConfig(_ context.Context, _ UpdateSettingsInput) (*UpdateSettingsState, error) {
	return nil, errors.New("update_settings: not implemented")
}

// GetPendingUpdates implements UpdateSettingsClient.GetPendingUpdates.
func (u *UpdateSettingsClientImpl) GetPendingUpdates(_ context.Context) (*UpdateSettingsPendingUpdates, error) {
	return nil, errors.New("update_settings: not implemented")
}
