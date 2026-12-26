// Package winclient: windows_ad_user client (issue #534, ADR-0015).
//
// Every cmdlet runs one-shot under Windows PowerShell 5.1 through
// buildActiveDirectoryScript (active_directory.go): the $__AdCommon
// splat (-Server/-Credential) rides on every call, user-supplied
// scalars reach scripts only through psQuote, and output travels in
// the Emit-OK/Emit-Err envelope. When a user password is set, the
// stdin line order is [provider active_directory service password,
// only when configured and consumed by the foundation prelude] then
// [user password_wo]; neither plaintext ever enters a script, the
// encoded command, a log or an error message.
package winclient

import (
	"context"
	"errors"
)

// Compile-time assertion: ADUserClientImpl satisfies ADUserClient.
var _ ADUserClient = (*ADUserClientImpl)(nil)

// ADUserClient defines the contract for managing Active Directory
// user objects over SSH (RSAT ActiveDirectory module, ADR-0015).
//
// Error conventions:
//
//   - Read returns (nil, nil) when the user does not exist; the
//     resource Read handler MUST call resp.State.RemoveResource().
//   - Create and Update follow the ADR-0012 partial-failure
//     contract: on a failure after the object exists (or after
//     part of an update applied), they return the non-nil observed
//     state together with the classified error so the provider can
//     persist it (tainted) and reconcile on the next apply. A
//     failure before anything was applied returns nil state.
//   - Delete treats not_found as success (already gone).
//   - Password arguments are plaintext destined only for stdin on
//     the target host; "" means "no password phase" (the password
//     was not configured, or no rotation is due).
type ADUserClient interface {
	// Create creates the user (New-ADUser phased flow: preflight,
	// create disabled without -Password, optional password reset,
	// finalize enabled/change-password flags).
	Create(ctx context.Context, input ADUserInput, password string) (*ADUserState, error)

	// Read retrieves the user addressed by its objectGUID id.
	// Returns (nil, nil) when the user does not exist.
	Read(ctx context.Context, id string) (*ADUserState, error)

	// Update applies in-place changes in the ADR-0015 order
	// (password rotation, move, rename, Set-ADUser scalars plus a
	// separate -Clear call, ChangePasswordAtLogon last), diffing
	// input against prior (observed) state. password is non-empty
	// only when a rotation is due; the provider guarantees it is
	// present whenever password_wo_version changed.
	Update(ctx context.Context, id string, prior *ADUserState, input ADUserInput, password string) (*ADUserState, error)

	// Delete removes the user via Remove-ADUser -Confirm:$false.
	// not_found is treated as success.
	Delete(ctx context.Context, id string) error

	// Import resolves a user by objectGUID (braced or unbraced),
	// distinguished name or sAMAccountName — a single
	// Get-ADUser -Identity lookup serves all three forms.
	Import(ctx context.Context, identity string) (*ADUserState, error)
}

// ADUserClientImpl is the PowerShell/SSH-backed ADUserClient. It
// wraps the shared *Client and snapshots its Active Directory
// configuration, mirroring ActiveDirectoryClientImpl.
type ADUserClientImpl struct {
	c   *Client
	cfg ActiveDirectoryConfig
}

// NewWindowsADUserClient constructs an ADUserClientImpl wrapping
// the given SSH Client.
func NewWindowsADUserClient(c *Client) *ADUserClientImpl {
	impl := &ADUserClientImpl{c: c}
	if c != nil {
		impl.cfg = c.cfg.ActiveDirectory
	}
	return impl
}

// Create implements ADUserClient.Create.
func (a *ADUserClientImpl) Create(_ context.Context, _ ADUserInput, _ string) (*ADUserState, error) {
	return nil, errors.New("ad_user: not implemented")
}

// Read implements ADUserClient.Read.
func (a *ADUserClientImpl) Read(_ context.Context, _ string) (*ADUserState, error) {
	return nil, errors.New("ad_user: not implemented")
}

// Update implements ADUserClient.Update.
func (a *ADUserClientImpl) Update(_ context.Context, _ string, _ *ADUserState, _ ADUserInput, _ string) (*ADUserState, error) {
	return nil, errors.New("ad_user: not implemented")
}

// Delete implements ADUserClient.Delete.
func (a *ADUserClientImpl) Delete(_ context.Context, _ string) error {
	return errors.New("ad_user: not implemented")
}

// Import implements ADUserClient.Import.
func (a *ADUserClientImpl) Import(_ context.Context, _ string) (*ADUserState, error) {
	return nil, errors.New("ad_user: not implemented")
}
