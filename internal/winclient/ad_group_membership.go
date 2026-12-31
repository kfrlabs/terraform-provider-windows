// Package winclient: windows_ad_group_membership client (issue #535,
// foundation #531, ADR-0015, ADR-0012).
//
// SKELETON (schema-architect step): the interface, Input/State structs
// and error taxonomy are declared and every method is a stub returning
// a "not implemented" error. The provider-coder step fills in the real
// PowerShell implementation; the design contract recorded here is the
// spec's authoritative model (mirroring hashicorp/ad
// ad_group_membership): this client owns the COMPLETE list of direct
// members of one AD group and never touches the group object itself
// (no New-/Remove-/Set-ADGroup).
//
// Execution model (ADR-0015): one-shot Windows PowerShell 5.1 on the
// SSH target through buildActiveDirectoryScript (active_directory.go);
// the RSAT ActiveDirectory module provides Get-ADGroup, Get-ADObject,
// Add-ADGroupMember and Remove-ADGroupMember, every cmdlet taking the
// $__AdCommon splat (-Server pin + -Credential, password on stdin
// only). User values reach scripts only via psQuote; identity lookups
// go through -Identity or an escaped -LDAPFilter, never -Filter
// interpolation.
//
// Planned operation semantics (spec v1):
//
//   - Create preflights before mutating anything: resolve the group
//     (Get-ADGroup -Properties member,ObjectGUID,...), fail typed if
//     the group already has any member (group_not_empty plus a
//     terraform import hint; nothing added, no state persisted), and
//     resolve every configured member to its objectGUID/DN before the
//     first Add (DN/GUID via Get-ADObject -Identity; SID/sAMAccountName
//     via an escaped -LDAPFilter, because Get-ADObject -Identity
//     rejects SID/sAM strings on RSAT - windows_ad_group managed_by
//     precedent). An empty configured set on an empty group succeeds
//     with no Add call. Then Add-ADGroupMember and re-read.
//   - Read uses the group member ATTRIBUTE (Get-ADGroup -Properties
//     member,ObjectGUID), never Get-ADGroupMember (ADWS
//     MaxGroupOrMemberEntries limit, foreign-forest errors). Observed
//     DNs resolve to objectGUIDs and identity equivalence is by
//     objectGUID; the configured spelling/form is preserved per
//     member when it denotes the same object. A gone group returns
//     (nil, nil); unresolvable foreign/deleted DNs are kept verbatim.
//   - Update reconciles authoritatively against a fresh
//     member-attribute read, diffed by objectGUID: ADD missing first
//     (Add-ADGroupMember), then REMOVE extras
//     (Remove-ADGroupMember), each -Confirm:$false, then re-read.
//     ADR-0012: on any add/remove/readback failure, re-read the
//     observed members and return the observed state together with
//     the typed error (phase and attempted identities in context,
//     never secrets) so the provider persists it tainted.
//   - Delete re-reads the member attribute and removes ALL currently
//     observed members, leaving the group empty; already-gone and
//     already-empty groups are success.
//   - Import resolves every input form (objectGUID braced/unbraced,
//     DN, SID, sAMAccountName) in a single Get-ADGroup -Identity
//     lookup; a missing group is a typed not_found import error.
package winclient

import (
	"context"
	"errors"
)

// Compile-time assertion: ADGroupMembershipClientImpl satisfies
// ADGroupMembershipClient.
var _ ADGroupMembershipClient = (*ADGroupMembershipClientImpl)(nil)

// ADGroupMembershipClient defines the contract for managing the
// complete direct membership list of one Active Directory group over
// SSH (RSAT ActiveDirectory module, ADR-0015).
//
// Error conventions:
//
//   - Read returns (nil, nil) when the group does not exist; the
//     resource Read handler MUST call resp.State.RemoveResource().
//   - Create returns nil state on a preflight failure (group not
//     found, group already has members, unresolvable member): nothing
//     was mutated and no state is persisted. A failure after members
//     were added returns the non-nil observed state together with the
//     classified error (ADR-0012 partial-failure contract).
//   - Update keeps prior state on failures before any mutation and
//     returns the re-read observed state together with the typed
//     error once a mutation phase has run (ADR-0012).
//   - Delete treats not_found (already-gone group) as success.
type ADGroupMembershipClient interface {
	// Create preflights (group resolution, empty-group check, member
	// resolution), then adds every configured member via
	// Add-ADGroupMember and re-reads the observed member list.
	Create(ctx context.Context, input ADGroupMembershipInput) (*ADGroupMembershipState, error)

	// Read retrieves the managed group addressed by its objectGUID
	// id, reading the member attribute. Returns (nil, nil) when the
	// group does not exist.
	Read(ctx context.Context, id string) (*ADGroupMembershipState, error)

	// Update applies the authoritative reconcile (add missing, then
	// remove extras, then re-read), diffing input against the prior
	// observed state and a fresh member-attribute read.
	Update(ctx context.Context, id string, prior *ADGroupMembershipState, input ADGroupMembershipInput) (*ADGroupMembershipState, error)

	// Delete removes all currently observed direct members via
	// Remove-ADGroupMember, leaving the group empty. The group
	// object itself is never touched. not_found is treated as
	// success.
	Delete(ctx context.Context, id string) error

	// Import resolves a group by objectGUID (braced or unbraced),
	// distinguished name, sAMAccountName or SID — a single
	// Get-ADGroup -Identity lookup serves all these forms. A missing
	// group is a typed not_found error.
	Import(ctx context.Context, identity string) (*ADGroupMembershipState, error)
}

// ADGroupMembershipClientImpl is the PowerShell/SSH-backed
// ADGroupMembershipClient. It wraps the shared *Client and snapshots
// its Active Directory configuration, mirroring ADGroupClientImpl.
type ADGroupMembershipClientImpl struct {
	c   *Client
	cfg ActiveDirectoryConfig
}

// NewWindowsADGroupMembershipClient constructs an
// ADGroupMembershipClientImpl wrapping the given SSH Client.
func NewWindowsADGroupMembershipClient(c *Client) *ADGroupMembershipClientImpl {
	impl := &ADGroupMembershipClientImpl{c: c}
	if c != nil {
		impl.cfg = c.cfg.ActiveDirectory
	}
	return impl
}

// Create implements ADGroupMembershipClient.Create (stub).
func (a *ADGroupMembershipClientImpl) Create(_ context.Context, _ ADGroupMembershipInput) (*ADGroupMembershipState, error) {
	return nil, errors.New("ad_group_membership: not implemented")
}

// Read implements ADGroupMembershipClient.Read (stub).
func (a *ADGroupMembershipClientImpl) Read(_ context.Context, _ string) (*ADGroupMembershipState, error) {
	return nil, errors.New("ad_group_membership: not implemented")
}

// Update implements ADGroupMembershipClient.Update (stub).
func (a *ADGroupMembershipClientImpl) Update(_ context.Context, _ string, _ *ADGroupMembershipState, _ ADGroupMembershipInput) (*ADGroupMembershipState, error) {
	return nil, errors.New("ad_group_membership: not implemented")
}

// Delete implements ADGroupMembershipClient.Delete (stub).
func (a *ADGroupMembershipClientImpl) Delete(_ context.Context, _ string) error {
	return errors.New("ad_group_membership: not implemented")
}

// Import implements ADGroupMembershipClient.Import (stub).
func (a *ADGroupMembershipClientImpl) Import(_ context.Context, _ string) (*ADGroupMembershipState, error) {
	return nil, errors.New("ad_group_membership: not implemented")
}
