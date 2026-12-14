// Package winclient: Windows language pack CRUD skeleton over SSH.
//
// Manages a single BCP-47 language pack via Features on Demand capability
// (Add/Remove-WindowsCapability) or DISM .cab (Add/Remove-WindowsPackage),
// plus system/user UI language, input method and regional format settings.
//
// Security invariants:
//   - All user-supplied strings are interpolated via psQuote
//     (single-quoted PS literal) — no raw concatenation of user input.
//   - Scripts are sent via -EncodedCommand (UTF-16LE base64) by Client.RunPowerShell.
//   - Scripts must NEVER invoke `exit`: the client keeps one persistent
//     PowerShell session and `exit` would kill it for every other resource.
//   - Scripts emit a JSON envelope (Emit-OK/Emit-Err) for locale-independent,
//     machine-parseable output, parsed via the shared runEnvelope helper.
package winclient

import (
	"context"
	"errors"
)

// Compile-time assertion: LanguagePackClientImpl satisfies LanguagePackClient.
var _ LanguagePackClient = (*LanguagePackClientImpl)(nil)

// LanguagePackClientImpl is the PowerShell/SSH-backed LanguagePackClient.
type LanguagePackClientImpl struct {
	c *Client
}

// NewLanguagePackClient constructs a LanguagePackClientImpl wrapping the given SSH Client.
func NewLanguagePackClient(c *Client) *LanguagePackClientImpl {
	return &LanguagePackClientImpl{c: c}
}

// NewWindowsLanguagePackClient is an alias of NewLanguagePackClient kept for
// the windows_<resource> constructor naming convention.
func NewWindowsLanguagePackClient(c *Client) *LanguagePackClientImpl {
	return NewLanguagePackClient(c)
}

// Create installs the language pack. Skeleton: not implemented.
func (l *LanguagePackClientImpl) Create(ctx context.Context, input LanguagePackInput) (*LanguagePackState, error) {
	return nil, errors.New("language_pack: not implemented")
}

// Read retrieves the language pack state. Skeleton: not implemented.
func (l *LanguagePackClientImpl) Read(ctx context.Context, language string) (*LanguagePackState, error) {
	return nil, errors.New("language_pack: not implemented")
}

// Update applies settings-only changes. Skeleton: not implemented.
func (l *LanguagePackClientImpl) Update(ctx context.Context, input LanguagePackInput) (*LanguagePackState, error) {
	return nil, errors.New("language_pack: not implemented")
}

// Delete removes the language pack. Skeleton: not implemented.
func (l *LanguagePackClientImpl) Delete(ctx context.Context, language string) error {
	return errors.New("language_pack: not implemented")
}
