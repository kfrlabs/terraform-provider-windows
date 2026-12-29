// Package winclient defines the WindowsFirewallRuleClient interface and
// associated types for managing Windows Defender Firewall rules via SSH.
//
// Spec alignment: windows_firewall_rule spec v1 (2026-05-01).
package winclient

import (
	"context"
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// FirewallRuleErrorKind
// ---------------------------------------------------------------------------

// FirewallRuleErrorKind categorises errors returned by
// WindowsFirewallRuleClient operations.
type FirewallRuleErrorKind string

const (
	// FirewallRuleErrorNotFound is returned when the target rule does not exist.
	FirewallRuleErrorNotFound = "not_found"

	// FirewallRuleErrorAlreadyExists is returned when Create detects a
	// pre-existing rule with the same Name.
	FirewallRuleErrorAlreadyExists = "already_exists"

	// FirewallRuleErrorPermission is returned when SSH or NetSecurity
	// refuses the operation due to insufficient privileges.
	FirewallRuleErrorPermission = "permission_denied"

	// FirewallRuleErrorReadOnlyStore is returned when Create, Update or Delete
	// is attempted against a read-only policy store (GroupPolicy or RSOP).
	FirewallRuleErrorReadOnlyStore = "read_only_store"

	// FirewallRuleErrorInvalidInput is returned when PowerShell rejects a
	// parameter value.
	FirewallRuleErrorInvalidInput = "invalid_input"

	// FirewallRuleErrorUnknown is returned for unexpected PowerShell errors
	// or SSH transport failures.
	FirewallRuleErrorUnknown = "unknown"

	// FirewallRuleErrorMgmtAtRisk is returned, fail-closed, when the
	// operation would block the SSH port this session arrived on, or remove
	// the inbound Allow coverage for it. Nothing is applied.
	FirewallRuleErrorMgmtAtRisk = "management_path_at_risk"

	// FirewallRuleErrorMgmtUnknown is returned, fail-closed, when the
	// management path cannot be determined for a risky operation (or the
	// prior rule needed to classify an Update/Delete cannot be read).
	// Nothing is applied.
	FirewallRuleErrorMgmtUnknown = "management_path_unknown"
)

// ---------------------------------------------------------------------------
// FirewallRuleError
// ---------------------------------------------------------------------------

// FirewallRuleError is the structured error type returned by all
// WindowsFirewallRuleClient methods.
type FirewallRuleError = ResourceError

// NewFirewallRuleError constructs a *FirewallRuleError.
func NewFirewallRuleError(kind FirewallRuleErrorKind, message string, cause error, ctx map[string]string) *FirewallRuleError {
	return NewResourceError("windows_firewall_rule", string(kind), message, cause, ctx)
}

// IsFirewallRuleError reports whether err is a *FirewallRuleError with the given kind.
func IsFirewallRuleError(err error, kind FirewallRuleErrorKind) bool {
	return IsResourceError(err, "windows_firewall_rule", string(kind))
}

// ---------------------------------------------------------------------------
// Sentinel errors
// ---------------------------------------------------------------------------

// Pre-constructed sentinel *FirewallRuleError values for errors.Is.
var (
	ErrFirewallRuleNotFound      = &FirewallRuleError{Resource: "windows_firewall_rule", Kind: FirewallRuleErrorNotFound}
	ErrFirewallRuleAlreadyExists = &FirewallRuleError{Resource: "windows_firewall_rule", Kind: FirewallRuleErrorAlreadyExists}
	ErrFirewallRulePermission    = &FirewallRuleError{Resource: "windows_firewall_rule", Kind: FirewallRuleErrorPermission}
	ErrFirewallRuleReadOnlyStore = &FirewallRuleError{Resource: "windows_firewall_rule", Kind: FirewallRuleErrorReadOnlyStore}
	ErrFirewallRuleInvalidInput  = &FirewallRuleError{Resource: "windows_firewall_rule", Kind: FirewallRuleErrorInvalidInput}
	ErrFirewallRuleUnknown       = &FirewallRuleError{Resource: "windows_firewall_rule", Kind: FirewallRuleErrorUnknown}
	ErrFirewallRuleMgmtAtRisk    = &FirewallRuleError{Resource: "windows_firewall_rule", Kind: FirewallRuleErrorMgmtAtRisk}
	ErrFirewallRuleMgmtUnknown   = &FirewallRuleError{Resource: "windows_firewall_rule", Kind: FirewallRuleErrorMgmtUnknown}
)

// ValidateFirewallRuleName rejects names containing PowerShell wildcard
// characters (* ? [ ] `): the wildcard introducers plus backtick, the
// PowerShell wildcard escape character (see psEscapeWildcard). The
// NetFirewallRule cmdlets treat -Name as a wildcard pattern, so a name
// like "ZZZ*" would match (and Create/Update/Delete could then modify or
// remove) unmanaged rules instead of one exact rule. The provider schema
// enforces the same rule at plan time; this is the defence-in-depth check
// shared by the mutating paths (Create, Update, Delete), by resource
// ImportState, and by the data source Read handler. The resource Read
// path deliberately does not call it (winclient Read itself is unguarded):
// refreshing an existing rule whose literal name contains these characters
// must keep working. Length and null-byte rules stay with the provider
// schema.
func ValidateFirewallRuleName(name string) error {
	if strings.ContainsAny(name, "*?[]`") {
		return NewFirewallRuleError(
			FirewallRuleErrorInvalidInput,
			fmt.Sprintf("firewall rule name %q must not contain PowerShell wildcard characters (* ? [ ] `); -Name parameters interpret them as wildcards and could match unmanaged rules", name),
			nil,
			map[string]string{"name": name},
		)
	}
	return nil
}

// ---------------------------------------------------------------------------
// FirewallRuleInput
// ---------------------------------------------------------------------------

// FirewallRuleInput carries the desired configuration for a Windows Defender
// Firewall rule. Consumed by Create and Update methods.
type FirewallRuleInput struct {
	Name                string
	DisplayName         string
	Description         string
	Enabled             *bool
	Direction           string
	Action              string
	Profile             []string
	EdgeTraversalPolicy string
	Group               string
	PolicyStore         string
	Protocol            string
	LocalPort           []string
	RemotePort          []string
	LocalAddress        []string
	RemoteAddress       []string
	Program             string
	Service             string
	InterfaceType       string

	// UnsafeSkipManagementCheck bypasses the management-path guard. The
	// host must stay reachable at the provider host address afterwards.
	UnsafeSkipManagementCheck bool
}

// ---------------------------------------------------------------------------
// FirewallRuleState
// ---------------------------------------------------------------------------

// FirewallRuleState holds the observed state of a Windows Defender Firewall
// rule as returned by the Read pipeline.
type FirewallRuleState struct {
	Name                string
	DisplayName         string
	Description         string
	Enabled             bool
	Direction           string
	Action              string
	Profile             []string
	EdgeTraversalPolicy string
	Group               string
	PolicyStore         string
	Protocol            string
	LocalPort           []string
	RemotePort          []string
	LocalAddress        []string
	RemoteAddress       []string
	Program             string
	Service             string
	InterfaceType       string
}

// ---------------------------------------------------------------------------
// WindowsFirewallRuleClient
// ---------------------------------------------------------------------------

// WindowsFirewallRuleClient defines the contract for managing Windows Defender
// Firewall rules via SSH (NetSecurity PowerShell module).
type WindowsFirewallRuleClient interface {
	// Create adds a new firewall rule via New-NetFirewallRule, then calls Read
	// to populate all computed filter attributes. When the create script
	// succeeded but the read-back fails or reports the rule absent, Create
	// returns a synthetic state projected from input together with a wrapped
	// read-back error (#633, ADR-0012) so the provider persists it tainted;
	// failures before the create script succeeds return (nil, err). Create
	// never returns (nil, nil).
	Create(ctx context.Context, input FirewallRuleInput) (*FirewallRuleState, error)

	// Read retrieves the current state of the named firewall rule.
	// Returns (nil, nil) when the rule does not exist.
	Read(ctx context.Context, name, policyStore string) (*FirewallRuleState, error)

	// Update applies in-place changes to an existing firewall rule. Like
	// Create, a successful update script followed by a failed or absent
	// read-back returns a synthetic state projected from input plus a
	// wrapped read-back error (#633); earlier failures return (nil, err).
	// Update never returns (nil, nil).
	//
	// Precondition on input (#633 review): the caller must populate input
	// with the prior values for attributes omitted from the new
	// configuration. Set-NetFirewallRule omits unset parameters, so the
	// host retains the prior values for omitted attributes, and the
	// synthetic projection assumes input carries them — an omitted field
	// would project the create default (Any lists/protocol/program/
	// service/interface_type, Block edge traversal, enabled=true) instead
	// of the prior host value. The provider path satisfies this via
	// UseStateForUnknown on the Optional+Computed attributes, so the plan
	// (and hence the input built from it) carries the prior state values
	// for omitted attributes; the next refresh Read reconciles any
	// remaining mismatch in any case.
	Update(ctx context.Context, name, policyStore string, input FirewallRuleInput) (*FirewallRuleState, error)

	// Delete removes the firewall rule via Remove-NetFirewallRule after the
	// management-path guard passes (a covering inbound Allow is refused
	// unless unsafeSkip is set). ItemNotFoundException is treated as success.
	Delete(ctx context.Context, name, policyStore string, unsafeSkip bool) error
}
