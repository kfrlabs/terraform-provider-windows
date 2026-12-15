// Package winclient: OpenSSH Server (sshd) management over SSH (skeleton).
//
// SSHServerClientImpl is the concrete SSHServerClient backing the
// windows_ssh_server Terraform resource. All operations execute PowerShell
// scripts wrapped in a JSON envelope (Emit-OK/Emit-Err) so stdout is
// machine-parseable regardless of the Windows locale.
//
// Failure model (full implementation):
//   - All sshd_config writes go through a temp file + `sshd -t`
//     validation + rename; rollback on failure, and sshd is never
//     restarted with an unvalidated config.
//   - Host keys are generated as SYSTEM at runtime (a
//     ContainerAdministrator-owned key is rejected by sshd as "permissions
//     are too open"); ACLs are repaired with icacls.
//   - Changing the port or the in-use auth method drops the provider's own
//     SSH session: the apply completes server-side first, then the client
//     reconnects with the new endpoint/credentials.
//
// Security invariants:
//   - User-supplied values (directives, keys, usernames) are interpolated
//     only via psQuote (single-quoted PS literal) — no raw concatenation
//     of user input.
//   - All scripts are sent via -EncodedCommand by Client.RunPowerShell.
package winclient

import (
	"context"
	"errors"
)

// Compile-time assertion: SSHServerClientImpl satisfies SSHServerClient.
var _ SSHServerClient = (*SSHServerClientImpl)(nil)

// SSHServerClientImpl is the PowerShell/SSH-backed SSHServerClient.
type SSHServerClientImpl struct {
	c *Client
}

// NewSSHServerClient constructs an SSHServerClientImpl wrapping the given SSH Client.
func NewSSHServerClient(c *Client) *SSHServerClientImpl {
	return &SSHServerClientImpl{c: c}
}

// Create implements SSHServerClient.Create (skeleton).
func (s *SSHServerClientImpl) Create(ctx context.Context, input SSHServerInput) (*SSHServerState, error) {
	return nil, errors.New("ssh_server: not implemented")
}

// Read implements SSHServerClient.Read (skeleton).
func (s *SSHServerClientImpl) Read(ctx context.Context) (*SSHServerState, error) {
	return nil, errors.New("ssh_server: not implemented")
}

// Update implements SSHServerClient.Update (skeleton).
func (s *SSHServerClientImpl) Update(ctx context.Context, input SSHServerInput) (*SSHServerState, error) {
	return nil, errors.New("ssh_server: not implemented")
}

// Delete implements SSHServerClient.Delete (skeleton).
func (s *SSHServerClientImpl) Delete(ctx context.Context) error {
	return errors.New("ssh_server: not implemented")
}
