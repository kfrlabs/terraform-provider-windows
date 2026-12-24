// Package winclient — PowershellModuleClientImpl
//
// Implements PowershellModuleClient by executing PowerShell cmdlets
// (Install-PSResource / Get-InstalledPSResource / Uninstall-PSResource via
// Microsoft.PowerShell.PSResourceGet) over SSH. Every script is emitted
// through the standard JSON envelope (Emit-OK / Emit-Err) so output is
// machine-parseable regardless of Windows locale.
//
// Scope is always AllUsers (explicit -Scope AllUsers): both engines default
// to CurrentUser, which would silently lie about scope. Installs always pass
// -TrustRepository -AcceptLicense -Confirm:$false so a registered-but-
// Untrusted repository never blocks the persistent session on a prompt.
//
// Requires pwsh >= 7.4 with Microsoft.PowerShell.PSResourceGet on the host;
// a PowerShell 5.1-only host fails with module_missing. The provider never
// bootstraps pwsh/PSResourceGet/PowerShellGet/NuGet itself.
//
// Spec alignment: windows_powershell_module spec v1 (issue #525).
package winclient

import (
	"context"
	"errors"
)

// Compile-time assertion: PowershellModuleClientImpl satisfies
// PowershellModuleClient.
var _ PowershellModuleClient = (*PowershellModuleClientImpl)(nil)

// PowershellModuleClient defines the contract for managing Windows
// PowerShell modules (AllUsers scope) by executing PSResourceGet cmdlets
// over SSH.
//
// All methods accept a context.Context for cancellation and timeout
// propagation. All errors are returned as *PowershellModuleError (wrapped in
// error). Use errors.Is(err, ErrPowershellModule*) or
// IsPowershellModuleError for programmatic branching.
//
// Notable invariants:
//   - Read returns (nil, nil) when no matching AllUsers module is present
//     (including inbox-only or CurrentUser-only matches), so the resource
//     Read handler removes the resource from state (drift).
//   - Delete is idempotent: an already-absent module is success.
//   - A pinned install/update that does not converge to the pin fails with
//     version_not_converged and no state is written.
type PowershellModuleClient interface {
	// Create installs the module via Install-PSResource -Scope AllUsers
	// (adopting an already-present pinned/any version when present).
	Create(ctx context.Context, input PowershellModuleInput) (*PowershellModuleState, error)

	// Read retrieves the current installed state via Get-InstalledPSResource
	// -Scope AllUsers. Returns (nil, nil) when not present in AllUsers scope.
	// version is the exact pin to govern presence, or "" when unpinned.
	Read(ctx context.Context, name, version string) (*PowershellModuleState, error)

	// Update converges the module to the (possibly changed) pinned version
	// in place via Install-PSResource -Scope AllUsers.
	Update(ctx context.Context, input PowershellModuleInput) (*PowershellModuleState, error)

	// Delete removes the module via Uninstall-PSResource -Scope AllUsers.
	// Pinned inputs remove only the pinned version; unpinned inputs remove
	// all AllUsers versions. Already absent is success.
	Delete(ctx context.Context, input PowershellModuleInput) error
}

// PowershellModuleClientImpl is the PowerShell/SSH-backed
// PowershellModuleClient.
type PowershellModuleClientImpl struct {
	c *Client
}

// NewPowershellModuleClient constructs a PowershellModuleClientImpl wrapping
// the given SSH Client.
func NewPowershellModuleClient(c *Client) *PowershellModuleClientImpl {
	return &PowershellModuleClientImpl{c: c}
}

// NewWindowsPowershellModuleClient is an alias for NewPowershellModuleClient,
// kept for callers that use the NewWindows<R>Client naming.
func NewWindowsPowershellModuleClient(c *Client) *PowershellModuleClientImpl {
	return NewPowershellModuleClient(c)
}

// Create implements PowershellModuleClient.Create.
func (p *PowershellModuleClientImpl) Create(_ context.Context, _ PowershellModuleInput) (*PowershellModuleState, error) {
	return nil, errors.New("powershell_module: not implemented")
}

// Read implements PowershellModuleClient.Read.
func (p *PowershellModuleClientImpl) Read(_ context.Context, _, _ string) (*PowershellModuleState, error) {
	return nil, errors.New("powershell_module: not implemented")
}

// Update implements PowershellModuleClient.Update.
func (p *PowershellModuleClientImpl) Update(_ context.Context, _ PowershellModuleInput) (*PowershellModuleState, error) {
	return nil, errors.New("powershell_module: not implemented")
}

// Delete implements PowershellModuleClient.Delete.
func (p *PowershellModuleClientImpl) Delete(_ context.Context, _ PowershellModuleInput) error {
	return errors.New("powershell_module: not implemented")
}
