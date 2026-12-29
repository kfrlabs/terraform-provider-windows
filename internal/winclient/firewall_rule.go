// Package winclient - FirewallRuleClient is the concrete
// WindowsFirewallRuleClient backed by PowerShell over SSH.
//
// Security invariants:
//   - All user-supplied strings are interpolated via psQuote (single-quoted
//     PowerShell literal with embedded single-quotes doubled); no raw
//     concatenation of user input into PS scripts.
//   - All list values use psQuoteList rendering; no raw injection.
//   - No credentials are written to FirewallRuleError.Message or Context.
//
// Reused helpers from service.go (same package):
//   - psQuote, psQuoteList        - safe PS string/array literals
//   - runEnvelope                 - shared JSON envelope pipeline (envelope.go)
//   - runPowerShell                - package-level hook (testable)
//   - psResponse                   - Emit-OK / Emit-Err JSON envelope (aliases Envelope)
package winclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// Compile-time assertion: FirewallRuleClient satisfies WindowsFirewallRuleClient.
var _ WindowsFirewallRuleClient = (*FirewallRuleClient)(nil)

// FirewallRuleClient is the PowerShell/SSH-backed WindowsFirewallRuleClient.
type FirewallRuleClient struct {
	c *Client
}

// NewFirewallRuleClient constructs a FirewallRuleClient wrapping the given
// SSH Client.
func NewFirewallRuleClient(c *Client) *FirewallRuleClient {
	return &FirewallRuleClient{c: c}
}

// firewallRuleManagementPath is the package-level indirection for the shared
// management-path probe. Tests may override it; production code must not.
var firewallRuleManagementPath = func(ctx context.Context, c *Client) (*ManagementPath, error) {
	return c.ManagementPath(ctx)
}

// ---------------------------------------------------------------------------
// PowerShell header
// ---------------------------------------------------------------------------

// frPsHeader is prepended to every firewall-rule PS script.
// It pins the session culture to InvariantCulture (ADR-FR-5) so enum
// .ToString() values are always English regardless of the host locale, and
// defines the shared helper functions used by all operations.
//
// Note: Go raw-string literals (backtick-delimited) must not contain PS
// backtick sequences (`n, `t). None are needed here — [char]10 is used for
// newlines inside PS strings where required, and single-quoted PS literals
// avoid all expansion.
const frPsHeader = psEnvelopePrelude + psClassifyPrelude + frPsHeaderRemainder

// frPsHeaderRemainder Classify + rule bodies stay here; envelope emitters come from the prelude. Emit depth 10->8: payloads are flat rule dicts with string lists. Gains WarningPreference (suppression only).
const frPsHeaderRemainder = `
function Classify-FR([string]$Msg) {
  return (Classify-ByPatterns $Msg @(
    @('No MSFT_NetFirewallRule|ObjectNotFound|ItemNotFoundException|not exist', 'not_found'),
    @('already exists|AlreadyExists', 'already_exists'),
    @('Access is denied|PermissionDenied|Unauthorized', 'permission_denied'),
    @('[Ii]nvalid|[Aa]rgument', 'invalid_input')
  ))
}

function Norm-Arr([object]$val) {
  if ($null -eq $val) { return @('Any') }
  $joined = [string]::Join(',', @($val | ForEach-Object { [string]$_ }))
  if ($joined -eq '' -or $joined -eq 'Any') { return @('Any') }
  $parts = @($joined -split ',\s*' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
  if ($parts.Count -eq 0) { return @('Any') }
  return $parts
}
`

// ---------------------------------------------------------------------------
// Read state body
// ---------------------------------------------------------------------------

// frReadBody is the PS script fragment (without header) that reads a firewall
// rule and emits a normalised state JSON. Uses @@NAME@@ and @@PSTORE@@
// placeholders replaced by buildFirewallReplacer.
const frReadBody = `
$ruleName    = @@NAME@@
$policyStore = @@PSTORE@@

try {
  $rule = Get-NetFirewallRule -Name $ruleName -PolicyStore $policyStore -ErrorAction Stop
} catch {
  $k = Classify-FR $_.Exception.Message
  if ($k -eq 'not_found') { Emit-OK $null } else { Emit-Err $k ([string]$_.Exception.Message) @{} }
  return
}

$pf  = $rule | Get-NetFirewallPortFilter
$af  = $rule | Get-NetFirewallAddressFilter
$apf = $rule | Get-NetFirewallApplicationFilter
$sf  = $rule | Get-NetFirewallServiceFilter
$itf = $rule | Get-NetFirewallInterfaceTypeFilter

# Profile: split comma-separated enum string to array (ADR-FR-6)
$profileStr = [string]$rule.Profile
if ($profileStr -eq '' -or $null -eq $profileStr) { $profileStr = 'Any' }
$profileArr = @($profileStr -split ',\s*' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
if ($profileArr.Count -eq 0) { $profileArr = @('Any') }

# Direction: int-based map for locale safety (ADR-FR-5)
$dirMap = @{ 1 = 'Inbound'; 2 = 'Outbound' }
$dirInt = [int]$rule.Direction
$dir    = if ($dirMap.ContainsKey($dirInt)) { $dirMap[$dirInt] } else { [string]$rule.Direction }

# Action: int-based map
$actMap = @{ 2 = 'Allow'; 4 = 'Block'; 0 = 'NotConfigured' }
$actInt = [int]$rule.Action
$act    = if ($actMap.ContainsKey($actInt)) { $actMap[$actInt] } else { [string]$rule.Action }

# EdgeTraversalPolicy: int-based map
$etpMap = @{ 0 = 'Block'; 1 = 'Allow'; 2 = 'DeferToUser'; 3 = 'DeferToApp' }
$etpInt = [int]$rule.EdgeTraversalPolicy
$etp    = if ($etpMap.ContainsKey($etpInt)) { $etpMap[$etpInt] } else { [string]$rule.EdgeTraversalPolicy }

# InterfaceType: int-based map (flags: Any=0, Wired=1, Wireless=2, RemoteAccess=4)
$itMap = @{ 0 = 'Any'; 1 = 'Wired'; 2 = 'Wireless'; 4 = 'RemoteAccess' }
$itInt = [int]$itf.InterfaceType
$it    = if ($itMap.ContainsKey($itInt)) { $itMap[$itInt] } else { [string]$itf.InterfaceType }

# Protocol: coerce to string; numeric protocols (GRE=47 etc.) are preserved
$proto = [string]$pf.Protocol
if ($proto -eq '' -or $null -eq $proto) { $proto = 'Any' }

# Program / Service: normalise wildcards/empty to 'Any'
$prog = [string]$apf.Program
if ($prog -eq '' -or $prog -eq '*') { $prog = 'Any' }

$svc = [string]$sf.Service
if ($svc -eq '' -or $svc -eq '*') { $svc = 'Any' }

# Enabled: compare as string to handle both bool and string forms
$enabled = ($rule.Enabled -eq $true -or [string]$rule.Enabled -eq 'True')

$state = [ordered]@{
  name                  = [string]$rule.Name
  display_name          = [string]$rule.DisplayName
  description           = [string]$rule.Description
  enabled               = [bool]$enabled
  direction             = $dir
  action                = $act
  profile               = [array]$profileArr
  edge_traversal_policy = $etp
  group                 = [string]$rule.Group
  policy_store          = $policyStore
  protocol              = $proto
  local_port            = [array](Norm-Arr $pf.LocalPort)
  remote_port           = [array](Norm-Arr $pf.RemotePort)
  local_address         = [array](Norm-Arr $af.LocalAddress)
  remote_address        = [array](Norm-Arr $af.RemoteAddress)
  program               = $prog
  service               = $svc
  interface_type        = $it
}
Emit-OK $state
`

// frCreateBody is the PS script fragment for Create.
// Uses @@NAME@@, @@PSTORE@@, @@PARAMS@@ placeholders.
const frCreateBody = `
$ruleName    = @@NAME@@
$policyStore = @@PSTORE@@

# Pre-existence check (FirewallRuleClient spec: Create returns already_exists)
try {
  $null = Get-NetFirewallRule -Name $ruleName -PolicyStore $policyStore -ErrorAction Stop
  Emit-Err 'already_exists' "Firewall rule '$ruleName' already exists in policy store '$policyStore'" @{}
  return
} catch {
  $k = Classify-FR $_.Exception.Message
  if ($k -ne 'not_found') {
    Emit-Err $k ([string]$_.Exception.Message) @{}
    return
  }
  # 'not_found' -> rule does not exist, proceed with creation
}

@@PARAMS@@

try {
  New-NetFirewallRule @params | Out-Null
  Emit-OK $null
} catch {
  Emit-Err (Classify-FR $_.Exception.Message) ([string]$_.Exception.Message) @{}
}
`

// frUpdateBody is the PS script fragment for Update.
// Uses @@NAME@@, @@PSTORE@@, @@PARAMS@@ placeholders.
const frUpdateBody = `
$ruleName    = @@NAME@@
$policyStore = @@PSTORE@@

@@PARAMS@@

try {
  Set-NetFirewallRule @params
  Emit-OK $null
} catch {
  Emit-Err (Classify-FR $_.Exception.Message) ([string]$_.Exception.Message) @{}
}
`

// frDeleteBody is the PS script fragment for Delete.
// Uses @@NAME@@, @@PSTORE@@ placeholders.
const frDeleteBody = `
$ruleName    = @@NAME@@
$policyStore = @@PSTORE@@

try {
  Remove-NetFirewallRule -Name $ruleName -PolicyStore $policyStore -ErrorAction Stop
  Emit-OK $null
} catch {
  $k = Classify-FR $_.Exception.Message
  if ($k -eq 'not_found') {
    Emit-OK $null  # idempotent: already gone
    return
  }
  Emit-Err $k ([string]$_.Exception.Message) @{}
}
`

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// mapFirewallKind maps a PS-emitted kind string to FirewallRuleErrorKind.
func mapFirewallKind(k string) FirewallRuleErrorKind {
	switch FirewallRuleErrorKind(k) {
	case FirewallRuleErrorNotFound,
		FirewallRuleErrorAlreadyExists,
		FirewallRuleErrorPermission,
		FirewallRuleErrorReadOnlyStore,
		FirewallRuleErrorInvalidInput,
		FirewallRuleErrorMgmtAtRisk,
		FirewallRuleErrorMgmtUnknown:
		return FirewallRuleErrorKind(k)
	default:
		return FirewallRuleErrorUnknown
	}
}

// checkWritableStore returns ErrFirewallRuleReadOnlyStore for GroupPolicy/RSOP
// stores that this provider cannot write to (ADR-FR-3).
func checkWritableStore(policyStore string) error {
	switch policyStore {
	case "GroupPolicy", "RSOP":
		return NewFirewallRuleError(
			FirewallRuleErrorReadOnlyStore,
			fmt.Sprintf(
				"policy store %q is read-only; Create/Update/Delete operations are not "+
					"supported. Use GPO management tools for GroupPolicy/RSOP stores.",
				policyStore,
			),
			nil,
			map[string]string{"policy_store": policyStore},
		)
	}
	return nil
}

// buildFirewallReplacer returns a strings.Replacer for the two standard
// placeholders shared by all firewall PS scripts.
func buildFirewallReplacer(name, policyStore string) *strings.Replacer {
	return strings.NewReplacer(
		"@@NAME@@", psQuote(name),
		"@@PSTORE@@", psQuote(policyStore),
	)
}

// buildFirewallParams constructs the PowerShell $params hashtable assignment
// string that is injected at @@PARAMS@@ in Create and Update scripts.
// op must be "create" or "update"; "group" is only written for "create"
// because it is ForceNew and Set-NetFirewallRule does not accept it.
func buildFirewallParams(op, name, policyStore string, input FirewallRuleInput) string {
	var sb strings.Builder
	sb.WriteString("$params = @{\n")

	// Identity (always present)
	fmt.Fprintf(&sb, "  Name        = %s\n", psQuote(name))
	fmt.Fprintf(&sb, "  PolicyStore = %s\n", psQuote(policyStore))

	// Set-NetFirewallRule uses -NewDisplayName when selecting a rule by Name;
	// -DisplayName selects a different parameter set and cannot be combined
	// with -Name. New-NetFirewallRule uses -DisplayName on Create.
	displayNameParam := "DisplayName"
	if op == "update" {
		displayNameParam = "NewDisplayName"
	}
	fmt.Fprintf(&sb, "  %s = %s\n", displayNameParam, psQuote(input.DisplayName))
	fmt.Fprintf(&sb, "  Direction   = %s\n", psQuote(input.Direction))
	fmt.Fprintf(&sb, "  Action      = %s\n", psQuote(input.Action))

	// Optional root attributes
	if op == "update" {
		// F04: Description must always be sent on Update — even when empty.
		// Omitting it leaves the previous value in place (Set-NetFirewallRule
		// only touches what it is given), so clearing a description (plan
		// null/empty) would silently keep the old text and the post-Update
		// Read would report an inconsistent result. Emitting '' resets it.
		fmt.Fprintf(&sb, "  Description = %s\n", psQuote(input.Description))
	} else if input.Description != "" {
		fmt.Fprintf(&sb, "  Description = %s\n", psQuote(input.Description))
	}
	if input.Enabled != nil {
		// -Enabled is the NetSecurity.Enabled enum, not a [bool]: PowerShell
		// rejects $true/$false and requires the "True"/"False" string tokens.
		if *input.Enabled {
			sb.WriteString("  Enabled = 'True'\n")
		} else {
			sb.WriteString("  Enabled = 'False'\n")
		}
	}
	if len(input.Profile) > 0 {
		fmt.Fprintf(&sb, "  Profile = %s\n", psQuoteList(input.Profile))
	}
	if input.EdgeTraversalPolicy != "" {
		fmt.Fprintf(&sb, "  EdgeTraversalPolicy = %s\n", psQuote(input.EdgeTraversalPolicy))
	}
	// Group is ForceNew; only written on Create (Set-NetFirewallRule ignores it).
	if op == "create" && input.Group != "" {
		fmt.Fprintf(&sb, "  Group = %s\n", psQuote(input.Group))
	}

	// Filter attributes (canonicalised: the provider plan modifiers already
	// normalise these, but winclient callers bypassing the provider must not
	// send Windows-collapsible spellings such as "55014-55014" or "tcp").
	if protocol := CanonicalFirewallProtocol(input.Protocol); protocol != "" {
		fmt.Fprintf(&sb, "  Protocol = %s\n", psQuote(protocol))
	}
	if ports := CanonicalFirewallPortList(input.LocalPort); len(ports) > 0 {
		fmt.Fprintf(&sb, "  LocalPort = %s\n", psQuoteList(ports))
	}
	if ports := CanonicalFirewallPortList(input.RemotePort); len(ports) > 0 {
		fmt.Fprintf(&sb, "  RemotePort = %s\n", psQuoteList(ports))
	}
	if addrs := CanonicalFirewallAddressList(input.LocalAddress); len(addrs) > 0 {
		fmt.Fprintf(&sb, "  LocalAddress = %s\n", psQuoteList(addrs))
	}
	if addrs := CanonicalFirewallAddressList(input.RemoteAddress); len(addrs) > 0 {
		fmt.Fprintf(&sb, "  RemoteAddress = %s\n", psQuoteList(addrs))
	}
	if input.Program != "" {
		fmt.Fprintf(&sb, "  Program = %s\n", psQuote(input.Program))
	}
	if input.Service != "" {
		fmt.Fprintf(&sb, "  Service = %s\n", psQuote(input.Service))
	}
	if input.InterfaceType != "" {
		fmt.Fprintf(&sb, "  InterfaceType = %s\n", psQuote(input.InterfaceType))
	}

	sb.WriteString("}")
	return sb.String()
}

// runFirewallEnvelope executes script (prefixed with frPsHeader) and returns
// the parsed psResponse envelope through the shared runEnvelope helper
// (#198). Transport/PS-level errors that bypass Emit-Err are translated into
// *FirewallRuleError.
func (c *FirewallRuleClient) runFirewallEnvelope(ctx context.Context, op, name, script string) (*psResponse, error) {
	baseContext := map[string]string{"name": name, "host": c.c.cfg.Host}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runPowerShell(ctx, c.c, full)
		},
		op, frPsHeader+"\n"+script, "", baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage != EnvelopeStageRemote {
		return nil, NewFirewallRuleError(
			FirewallRuleErrorUnknown,
			eerr.Message,
			eerr.Cause,
			eerr.Context,
		)
	}
	kind := mapFirewallKind(eerr.RemoteKind)
	return resp, NewFirewallRuleError(kind, eerr.Message, nil, eerr.Context)
}

// ---------------------------------------------------------------------------
// Management-path guard
// ---------------------------------------------------------------------------
//
// A firewall rule can sever the very SSH session Terraform uses: an enabled
// inbound Block rule covering the sshd port kills inbound SSH, and under a
// Block-default profile the matching inbound Allow rule may be the only
// thing letting SSH through. The guard below mirrors the shared
// management-path pattern (mgmtpath.go, net_route.go) adapted to that
// shape:
//
//   - Classification is shape-first and pure Go: the port-independent
//     Block/Allow SHAPE (direction, action, enabled, protocol) decides
//     whether the ManagementPath probe runs at all, and port coverage is
//     evaluated only against the probed server port — never against the
//     configured provider port, which can differ from the port the
//     session actually arrived on (classifying against the configured
//     port first would fail open in that mismatch direction). Shapes
//     that cannot affect SSH over TCP never probe.
//   - Blocking and prior-coverage predicates are profile- and scope-blind
//     by design, so a scoped rule that would not affect this session can
//     still be refused; unsafe_skip_management_check is the documented
//     escape. The exception is retention on Update: narrowing the scope of
//     a covering Allow is refused unless the new value provably admits the
//     session (see firewall_rule_scope.go).
//   - Update and Delete classify the PRIOR rule (read back by name, one
//     extra round trip that is not a probe; Update pays it for every
//     non-Block operation, since prior coverage can only be judged
//     against the probed port): any covering inbound Allow whose
//     coverage the operation would remove is refused without enumerating
//     other rules — without enumeration there is no way to prove a
//     redundant Allow exists, so the guard assumes this rule may be
//     load-bearing.
//   - Fail closed: an undeterminable management path (or an unreadable
//     prior rule) refuses risky operations with management_path_unknown.

// firewallInputEnabled reports whether a FirewallRuleInput describes an
// enabled rule. A nil Enabled counts as enabled: New-NetFirewallRule
// defaults to True and an omitted -Enabled on Set-NetFirewallRule leaves
// the prior value in place.
func firewallInputEnabled(input FirewallRuleInput) bool {
	return input.Enabled == nil || *input.Enabled
}

// firewallProtocolCoversTCP reports whether a protocol value includes TCP
// traffic. Empty covers: the parameter is omitted host-side, which means
// Any on Create and "unchanged" on Update. "Any" covers every protocol
// and numeric 6 folds to TCP via CanonicalFirewallProtocol. Anything else
// (UDP, ICMP, other numerics) cannot carry SSH.
func firewallProtocolCoversTCP(protocol string) bool {
	switch CanonicalFirewallProtocol(protocol) {
	case "", "Any", "TCP":
		return true
	}
	return false
}

// firewallPortCovers reports whether a local-port filter covers port. An
// empty filter covers every port: the parameter is omitted host-side and
// New-NetFirewallRule then defaults LocalPort to Any. On Update an omitted
// LocalPort instead RETAINS the prior ports, so treating empty as covering
// can false-refuse a Block update whose retained ports do not cover the
// probed port — an accepted residual in the safe direction (refusal, not
// lockout). Tokens are canonicalised first (see
// CanonicalFirewallPortList) and may themselves be comma-joined: "Any"
// covers, numeric singles match exactly and inclusive ranges a-b match
// inclusively. Invariant: a token whose coverage semantics cannot be
// disproven counts as covering — keywords such as RPC or LocalSubnet,
// "*", service names, unparseable singles or ranges, out-of-range numerics
// (single port 0 or >65535, range bounds outside 1-65535) and reversed
// ranges (lo > hi) all fail closed as covering.
func firewallPortCovers(localPort []string, port int) bool {
	seen := false
	for _, tok := range CanonicalFirewallPortList(localPort) {
		for _, sub := range strings.Split(tok, ",") {
			sub = strings.TrimSpace(sub)
			if sub == "" {
				continue
			}
			seen = true
			if strings.EqualFold(sub, "Any") {
				return true
			}
			if lo, hi, hasDash := strings.Cut(sub, "-"); hasDash {
				loN, loErr := strconv.Atoi(strings.TrimSpace(lo))
				hiN, hiErr := strconv.Atoi(strings.TrimSpace(hi))
				if loErr != nil || hiErr != nil || loN < 1 || hiN > 65535 || loN > hiN {
					return true // unparseable or out-of-bounds range: cannot disprove coverage
				}
				if port >= loN && port <= hiN {
					return true
				}
				continue
			}
			n, err := strconv.Atoi(sub)
			if err != nil || n < 1 || n > 65535 {
				return true // keyword, unparseable or out-of-range token: cannot disprove coverage
			}
			if n == port {
				return true
			}
		}
	}
	// No usable token at all is the empty-filter case above: covering.
	return !seen
}

// The guard predicates split into port-independent SHAPES (direction,
// action, enabled, protocol — decidable before any probe) and AT helpers
// that additionally require the local-port filter to cover a specific
// port (only ever evaluated against the probed server port). Classifying
// against the configured provider port first would fail open whenever the
// configured port differs from the port the session actually arrived on.

// firewallBlockShape reports whether input describes an enabled inbound
// Block rule over TCP (or any protocol), regardless of its ports.
func firewallBlockShape(input FirewallRuleInput) bool {
	return strings.EqualFold(strings.TrimSpace(input.Direction), "Inbound") &&
		strings.EqualFold(strings.TrimSpace(input.Action), "Block") &&
		firewallInputEnabled(input) &&
		firewallProtocolCoversTCP(input.Protocol)
}

// firewallAllowingShape reports whether input describes an enabled
// inbound Allow rule over TCP (or any protocol), regardless of its ports.
func firewallAllowingShape(input FirewallRuleInput) bool {
	return strings.EqualFold(strings.TrimSpace(input.Direction), "Inbound") &&
		strings.EqualFold(strings.TrimSpace(input.Action), "Allow") &&
		firewallInputEnabled(input) &&
		firewallProtocolCoversTCP(input.Protocol)
}

// firewallPriorAllowingShape reports whether the observed prior rule has
// the enabling Allow shape, regardless of its ports. A nil prior (rule
// absent) never has the shape.
func firewallPriorAllowingShape(prior *FirewallRuleState) bool {
	if prior == nil || !prior.Enabled {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(prior.Direction), "Inbound") &&
		strings.EqualFold(strings.TrimSpace(prior.Action), "Allow") &&
		firewallProtocolCoversTCP(prior.Protocol)
}

// firewallBlocksAt reports whether input blocks port: Block shape plus a
// local-port filter covering port.
func firewallBlocksAt(input FirewallRuleInput, port int) bool {
	return firewallBlockShape(input) && firewallPortCovers(input.LocalPort, port)
}

// firewallPortProvablyCovers is the directional counterpart of
// firewallPortCovers for the PROPOSED rule (#559 review): only tokens
// whose coverage of port is provable count — Any, an exact numeric
// port, or an inclusive numeric range. Keywords (RPC, RPCEPMap,
// LocalSubnet-shaped port tokens), unparseable and out-of-bounds
// tokens count as NOT covering: since #559 such tokens are declarable
// in configuration, and counting them as covering on the proposed
// side would let an Update that moves the managed SSH Allow rule to
// e.g. LocalPort=RPC skip the allow-removal refusal. An empty filter
// still counts as covering: on Update an omitted LocalPort retains
// the prior ports host-side, and the prior side of the check has
// already established that those cover.
func firewallPortProvablyCovers(localPort []string, port int) bool {
	seen := false
	for _, tok := range CanonicalFirewallPortList(localPort) {
		for _, sub := range strings.Split(tok, ",") {
			sub = strings.TrimSpace(sub)
			if sub == "" {
				continue
			}
			seen = true
			if strings.EqualFold(sub, "Any") {
				return true
			}
			if lo, hi, hasDash := strings.Cut(sub, "-"); hasDash {
				loN, loErr := strconv.Atoi(strings.TrimSpace(lo))
				hiN, hiErr := strconv.Atoi(strings.TrimSpace(hi))
				// Bounds mirror the validator (0-65535): a 0-starting
				// range such as 0-65535 provably covers any real port.
				if loErr != nil || hiErr != nil || loN < 0 || hiN > 65535 || loN > hiN {
					continue // unprovable range: not covering on the proposed side
				}
				if port >= loN && port <= hiN {
					return true
				}
				continue
			}
			n, err := strconv.Atoi(sub)
			if err != nil || n < 1 || n > 65535 {
				continue // keyword/unparseable: not provably covering
			}
			if n == port {
				return true
			}
		}
	}
	return !seen
}

// firewallAllowsAt reports whether input keeps an inbound Allow on port:
// Allow shape plus a local-port filter provably covering port (see
// firewallPortProvablyCovers for the directional split).
func firewallAllowsAt(input FirewallRuleInput, port int) bool {
	return firewallAllowingShape(input) && firewallPortProvablyCovers(input.LocalPort, port)
}

// firewallPriorAllowsAt reports whether the observed prior rule allows
// SSH traffic on port: Allow shape plus a local-port filter covering it.
func firewallPriorAllowsAt(prior *FirewallRuleState, port int) bool {
	return firewallPriorAllowingShape(prior) && firewallPortCovers(prior.LocalPort, port)
}

// newFirewallRuleMgmtUnknownError builds the fail-closed
// management_path_unknown refusal shared by the probe and prior-read
// failure paths.
func (c *FirewallRuleClient) newFirewallRuleMgmtUnknownError(op, name, cause string) *FirewallRuleError {
	return NewFirewallRuleError(FirewallRuleErrorMgmtUnknown,
		formatFirewallRuleUnknownMessage(op, name, c.c.cfg.Host, cause),
		nil, map[string]string{
			"host": c.c.cfg.Host, "operation": op, "rule": name,
		})
}

// resolveFirewallRuleManagementPath resolves the management path once per
// operation, fail-closed. Callers gate unsafe_skip_management_check
// before probing (a skipped guard never reaches this helper) and must
// reuse the returned path for every guard decision in the same operation
// instead of probing again. A probe that returns (nil, nil) is treated
// exactly like a probe failure: on success the returned path is never
// nil, so callers need no nil check.
func (c *FirewallRuleClient) resolveFirewallRuleManagementPath(ctx context.Context, op, name string) (*ManagementPath, error) {
	mp, err := firewallRuleManagementPath(ctx, c.c)
	if err != nil {
		return nil, c.newFirewallRuleMgmtUnknownError(op, name, managementPathCause(err))
	}
	if mp == nil {
		return nil, c.newFirewallRuleMgmtUnknownError(op, name, "management path probe returned no result")
	}
	return mp, nil
}

// formatFirewallRuleUnknownMessage renders the fail-closed unknown-path
// message, shared by every mutating operation.
func formatFirewallRuleUnknownMessage(op, name, host, cause string) string {
	return fmt.Sprintf("cannot determine the management path for this SSH session, refusing %s of firewall rule %q fail-closed. Set unsafe_skip_management_check = true to proceed anyway; the host must stay reachable at the provider host address %q afterwards or the apply will hang and fail. Cause: %s",
		op, name, host, cause)
}

// newFirewallRuleBlockAtRiskError builds the refusal for an operation
// whose resulting shape blocks the SSH port.
func newFirewallRuleBlockAtRiskError(op, name, host string, mp *ManagementPath) *FirewallRuleError {
	return NewFirewallRuleError(FirewallRuleErrorMgmtAtRisk,
		fmt.Sprintf("refusing %s of firewall rule %q: it is an enabled inbound Block rule covering TCP port %d, the SSH port this session arrived on (server %s:%d via %s). Applying it would block the management path and cut the provider connection. Set unsafe_skip_management_check = true to proceed anyway; the host must stay reachable at the provider host address %q afterwards or the apply will hang and fail.",
			op, name, mp.ServerPort, mp.ServerIP, mp.ServerPort, mp.Source, host),
		nil, map[string]string{
			"host": host, "operation": op, "rule": name,
			"management_server_ip":   mp.ServerIP.String(),
			"management_server_port": strconv.Itoa(mp.ServerPort),
			"management_source":      mp.Source,
		})
}

// newFirewallRuleAllowRemovalAtRiskError builds the refusal for an
// operation that would remove the inbound Allow coverage of the SSH port.
func newFirewallRuleAllowRemovalAtRiskError(op, name, host string, mp *ManagementPath) *FirewallRuleError {
	return NewFirewallRuleError(FirewallRuleErrorMgmtAtRisk,
		fmt.Sprintf("refusing %s of firewall rule %q: it is an enabled inbound Allow rule covering TCP port %d, the SSH port this session arrived on (server %s:%d via %s). Removing that Allow coverage would cut the provider connection wherever the default profile action is Block. Set unsafe_skip_management_check = true to proceed anyway; the host must stay reachable at the provider host address %q afterwards or the apply will hang and fail.",
			op, name, mp.ServerPort, mp.ServerIP, mp.ServerPort, mp.Source, host),
		nil, map[string]string{
			"host": host, "operation": op, "rule": name,
			"management_server_ip":   mp.ServerIP.String(),
			"management_server_port": strconv.Itoa(mp.ServerPort),
			"management_source":      mp.Source,
		})
}

// newFirewallRuleScopeAtRiskError builds the refusal of an update narrowing
// the scope of the Allow rule that covers the SSH session.
func newFirewallRuleScopeAtRiskError(name, host string, narrowed []string, mp *ManagementPath) *FirewallRuleError {
	return NewFirewallRuleError(FirewallRuleErrorMgmtAtRisk,
		fmt.Sprintf("refusing update of firewall rule %q: it is an enabled inbound Allow rule covering TCP port %d, the SSH port this session arrived on (client %s, server %s:%d via %s), and the new %s cannot be proven to still admit this session. Set unsafe_skip_management_check = true to proceed anyway; the host must stay reachable at the provider host address %q afterwards or the apply will hang and fail.",
			name, mp.ServerPort, mp.ClientIP, mp.ServerIP, mp.ServerPort, mp.Source, strings.Join(narrowed, ", "), host),
		nil, map[string]string{
			"host": host, "operation": "update", "rule": name,
			"management_server_ip":   mp.ServerIP.String(),
			"management_server_port": strconv.Itoa(mp.ServerPort),
			"management_source":      mp.Source,
			"narrowed_attributes":    strings.Join(narrowed, ","),
		})
}

// ensureFirewallRuleManagementSafeForCreate refuses, fail-closed, a Create
// whose shape would block the SSH port. Classification is shape-first and
// port-independent: only a Block-shaped rule (enabled inbound Block over
// TCP/Any) probes at all, and refusal then requires the local-port filter
// to cover the PROBED server port — the configured provider port is never
// consulted, so a configured/actual port mismatch cannot fail open.
// Nothing is applied when it returns an error.
func (c *FirewallRuleClient) ensureFirewallRuleManagementSafeForCreate(ctx context.Context, input FirewallRuleInput) error {
	if input.UnsafeSkipManagementCheck {
		return nil
	}
	if !firewallBlockShape(input) {
		return nil
	}
	mp, err := c.resolveFirewallRuleManagementPath(ctx, "create", input.Name)
	if err != nil {
		return err
	}
	if !firewallBlocksAt(input, mp.ServerPort) {
		return nil
	}
	return newFirewallRuleBlockAtRiskError("create", input.Name, c.c.cfg.Host, mp)
}

// ensureFirewallRuleManagementSafeForUpdate refuses, fail-closed, an
// Update that would block the SSH port or strip its inbound Allow
// coverage. Classification is shape-first (see the guard section header)
// and the management path is probed at most once per operation: the
// probed path is reused by every check below.
//
//  1. Block shape: an enabled inbound Block over TCP/Any probes once and
//     is refused iff its ports cover the probed server port. When they
//     do not, the update does NOT skip the prior check: it falls through
//     to step 2 reusing the probed path, so flipping a load-bearing
//     Allow rule to Block on other ports (which removes the Allow
//     coverage without blocking the probed port) is still refused.
//  2. Prior check (every update not refused by step 1): the prior rule
//     is read back (one extra round trip, not a probe — acceptable
//     because prior coverage can only be judged against the probed port,
//     so no port-independent short-circuit is sound). An absent prior
//     proceeds (the host Set errors as it did before the guard); a prior
//     without the Allow shape proceeds; an Allow-shaped prior is
//     refused iff it covers the probed port while the new shape does
//     not (disabled, flipped to Block, port/protocol/direction moved
//     away, ...; for a Block-shaped input allowsAt is false by shape).
//     The probe runs here only when step 1 did not already probe. A
//     prior that cannot be read fails closed as management_path_unknown.
//
// unsafe_skip_management_check bypasses the guard entirely (no prior
// read, no probe). Nothing is applied when it returns an error.
func (c *FirewallRuleClient) ensureFirewallRuleManagementSafeForUpdate(ctx context.Context, name, policyStore string, input FirewallRuleInput) error {
	if input.UnsafeSkipManagementCheck {
		return nil
	}

	var mp *ManagementPath
	probed := false
	if firewallBlockShape(input) {
		resolved, err := c.resolveFirewallRuleManagementPath(ctx, "update", name)
		if err != nil {
			return err
		}
		mp = resolved
		probed = true
		if firewallBlocksAt(input, mp.ServerPort) {
			return newFirewallRuleBlockAtRiskError("update", name, c.c.cfg.Host, mp)
		}
		// Not blocking the probed port: fall through to the prior check
		// reusing mp — flipping a covering Allow to Block on other ports
		// removes its coverage and must still be refused there.
	}

	prior, err := c.Read(ctx, name, policyStore)
	if err != nil {
		if IsFirewallRuleError(err, FirewallRuleErrorNotFound) {
			return nil
		}
		return c.newFirewallRuleMgmtUnknownError("update", name, err.Error())
	}
	if !firewallPriorAllowingShape(prior) {
		return nil // absent or not an enabled inbound Allow: nothing to lose
	}

	if !probed {
		resolved, err := c.resolveFirewallRuleManagementPath(ctx, "update", name)
		if err != nil {
			return err
		}
		mp = resolved
	}
	// Retention shortcut (#559 review): a proposal that keeps the
	// allowing shape with a canonical port filter identical to the
	// prior one provably retains whatever ports the prior covered, even
	// when the tokens are keywords whose coverage the directional
	// predicate cannot prove — a description-only update must not be
	// refused. The shape condition is load-bearing: disabling the rule
	// loses coverage regardless of ports.
	if !firewallPriorAllowsAt(prior, mp.ServerPort) {
		return nil
	}
	portsRetained := firewallAllowsAt(input, mp.ServerPort) ||
		(firewallAllowingShape(input) &&
			strings.Join(CanonicalFirewallPortList(input.LocalPort), ",") == strings.Join(CanonicalFirewallPortList(prior.LocalPort), ","))
	if !portsRetained {
		return newFirewallRuleAllowRemovalAtRiskError("update", name, c.c.cfg.Host, mp)
	}
	// Scope narrowing (#648): unchanged attributes pass, changed ones
	// must provably admit the session.
	if firewallPriorScopeMayAdmit(prior, mp) {
		if narrowed := firewallNarrowedScope(prior, input, mp); len(narrowed) > 0 {
			return newFirewallRuleScopeAtRiskError(name, c.c.cfg.Host, narrowed, mp)
		}
	}
	return nil
}

// ensureFirewallRuleManagementSafeForDelete refuses, fail-closed, a Delete
// of the inbound Allow rule covering the SSH port. The prior rule is read
// back first: an absent rule proceeds (Delete stays idempotent), a prior
// without the Allow shape proceeds without probing, and an Allow-shaped
// prior probes once and is refused iff its ports cover the probed server
// port. A prior that cannot be read fails closed as
// management_path_unknown. unsafe_skip_management_check bypasses the
// guard entirely (no prior read, no probe). Nothing is applied when it
// returns an error.
func (c *FirewallRuleClient) ensureFirewallRuleManagementSafeForDelete(ctx context.Context, name, policyStore string, unsafeSkip bool) error {
	if unsafeSkip {
		return nil
	}

	prior, err := c.Read(ctx, name, policyStore)
	if err != nil {
		if IsFirewallRuleError(err, FirewallRuleErrorNotFound) {
			return nil
		}
		return NewFirewallRuleError(FirewallRuleErrorMgmtUnknown,
			formatFirewallRuleUnknownMessage("delete", name, c.c.cfg.Host, err.Error()),
			nil, map[string]string{
				"host": c.c.cfg.Host, "operation": "delete", "rule": name,
			})
	}
	if !firewallPriorAllowingShape(prior) {
		return nil // absent or not an enabled inbound Allow: nothing to lose
	}

	mp, err := c.resolveFirewallRuleManagementPath(ctx, "delete", name)
	if err != nil {
		return err
	}
	if !firewallPriorAllowsAt(prior, mp.ServerPort) {
		return nil
	}
	return newFirewallRuleAllowRemovalAtRiskError("delete", name, c.c.cfg.Host, mp)
}

// ---------------------------------------------------------------------------
// frStateJSON - mirrors the JSON emitted by frReadBody
// ---------------------------------------------------------------------------

type frStateJSON struct {
	Name                string   `json:"name"`
	DisplayName         string   `json:"display_name"`
	Description         string   `json:"description"`
	Enabled             bool     `json:"enabled"`
	Direction           string   `json:"direction"`
	Action              string   `json:"action"`
	Profile             []string `json:"profile"`
	EdgeTraversalPolicy string   `json:"edge_traversal_policy"`
	Group               string   `json:"group"`
	PolicyStore         string   `json:"policy_store"`
	Protocol            string   `json:"protocol"`
	LocalPort           []string `json:"local_port"`
	RemotePort          []string `json:"remote_port"`
	LocalAddress        []string `json:"local_address"`
	RemoteAddress       []string `json:"remote_address"`
	Program             string   `json:"program"`
	Service             string   `json:"service"`
	InterfaceType       string   `json:"interface_type"`
}

// firewallProtocolNumericAlias maps well-known IANA protocol numbers to the
// keyword Windows reports via Get-NetFirewallPortFilter (observed on 203:
// a rule created with "1" reads back "ICMPv4", "tcp" reads back "TCP").
// Protocol 2 has no accepted keyword: Windows rejects "IGMP"/"igmp" with
// "The protocol is invalid" and stores "2" verbatim, so "2" must be sent
// and kept as-is (F10). "IGMP"/"igmp" inputs fold to "2" in
// CanonicalFirewallProtocol.
var firewallProtocolNumericAlias = map[string]string{
	"1":  "ICMPv4",
	"6":  "TCP",
	"17": "UDP",
	"58": "ICMPv6",
}

// ---------------------------------------------------------------------------
// Address/port token grammar (#559)
// ---------------------------------------------------------------------------
//
// Windows Firewall address and port filters accept keyword tokens in
// addition to literals, and Read/import can produce them (system rules
// carry LocalSubnet, IP ranges, RPC ports...). The canonicalisers
// below fold those keywords to the spelling Windows reports back so
// plan, state and host spellings compare equal after import; the
// validators enforce the same grammar at plan time so every value
// Read can produce is declarable in configuration.

// firewallAddressKeywordCanonical maps a lower-cased address keyword to
// the spelling Windows reports. The set mirrors the keywords the host
// itself enumerates in its invalid-address error (verified on
// Server 2025 / build 26100, #559 review): LocalSubnet, DNS, DHCP,
// WINS, DefaultGateway, Internet, Intranet, IntranetRemoteAccess,
// PlayToDevice — plus CaptivePortal, accepted on the same host.
// Any was previously documented differently in this repo's guard
// comment ("Remoteinternet" does not exist host-side; both spellings
// are rejected by New-NetFirewallRule there).
var firewallAddressKeywordCanonical = map[string]string{
	"any":                  "Any",
	"localsubnet":          "LocalSubnet",
	"internet":             "Internet",
	"intranet":             "Intranet",
	"intranetremoteaccess": "IntranetRemoteAccess",
	"playtodevice":         "PlayToDevice",
	"captiveportal":        "CaptivePortal",
	"dns":                  "DNS",
	"dhcp":                 "DHCP",
	"wins":                 "WINS",
	"defaultgateway":       "DefaultGateway",
}

// firewallPortKeywordCanonical maps a lower-cased port keyword to the
// spelling Windows reports. Host-verified set (#559 review, same
// Server 2025 host): RPC, RPCEPMap, Teredo, IPHTTPSIn, IPHTTPSOut,
// PlayToDiscovery. The hyphenated "RPC-EPMap" spelling some docs use
// is NOT accepted by the host cmdlet, but is kept as an alias folding
// to RPCEPMap so configs/Rules using it converge; bare "IPHTTPS" is
// not a host keyword (the valid forms are IPHTTPSIn/IPHTTPSOut) and
// is deliberately absent.
var firewallPortKeywordCanonical = map[string]string{
	"any":             "Any",
	"rpc":             "RPC",
	"rpcepmap":        "RPCEPMap",
	"rpc-epmap":       "RPCEPMap",
	"teredo":          "Teredo",
	"iphttpsin":       "IPHTTPSIn",
	"iphttpsout":      "IPHTTPSOut",
	"playtodiscovery": "PlayToDiscovery",
}

// FirewallAddressKeywordCanonical resolves an address keyword (any
// casing) to its canonical spelling; the second result is false for
// non-keywords. IPv4/IPv6-restricted forms (LocalSubnet4, DNS6, ...)
// resolve by stripping the 4/6 suffix and re-appending it to the
// canonical base — the host accepts the suffix on every keyword
// except Any ("Keywords can be restricted to IPv4 or IPv6 by
// appending 4 or 6"; Any4/Any6 are rejected host-side, verified on
// Server 2025).
func FirewallAddressKeywordCanonical(value string) (string, bool) {
	v := strings.ToLower(strings.TrimSpace(value))
	if canon, ok := firewallAddressKeywordCanonical[v]; ok {
		return canon, true
	}
	for _, suffix := range []string{"4", "6"} {
		if strings.HasSuffix(v, suffix) {
			// Any is excluded: the host rejects Any4/Any6 (verified on
			// Server 2025, #559 review) — the suffix restriction does
			// not apply to it, and accepting the forms here would also
			// bypass the provider's "Any must appear alone" (CV-3) check.
			if canon, ok := firewallAddressKeywordCanonical[strings.TrimSuffix(v, suffix)]; ok && canon != "Any" {
				return canon + suffix, true
			}
		}
	}
	return "", false
}

// FirewallPortKeywordCanonical resolves a port keyword (any casing) to
// its canonical spelling; the second result is false for non-keywords.
func FirewallPortKeywordCanonical(value string) (string, bool) {
	canon, ok := firewallPortKeywordCanonical[strings.ToLower(strings.TrimSpace(value))]
	return canon, ok
}

// validateFirewallFreeString is the shared structural core behind
// ValidateFirewallProgram, ValidateFirewallService and
// ValidateFirewallGroup (#655): it rejects only CR, LF and NUL, the
// characters that cannot survive the single-quoted psQuote literal the
// values travel in (a line break would break the single-line $params
// layout of the generated script, and a NUL cannot be represented at
// all). There is deliberately
// no charset allowlist — values such as parenthesised paths
// (C:\Program Files (x86)\app.exe), environment tokens (%SystemRoot%),
// apostrophes, ampersands, $-instance names (MSSQL$INSTANCE) and
// firewall resource strings (@%SystemRoot%\system32\firewallapi.dll,-37302)
// must round-trip verbatim. Leading/trailing whitespace is accepted as
// written: the host compares the exact string, so trimming here could
// break exotic host values. The empty string is accepted (group "" is
// the Read-emitted unset value; program/service "" keeps legacy
// configurations that pass today working).
func validateFirewallFreeString(field, value string) error {
	if strings.ContainsAny(value, "\r\n\x00") {
		return NewFirewallRuleError(FirewallRuleErrorInvalidInput,
			fmt.Sprintf("%s %q must not contain line breaks or null bytes", field, value), nil,
			map[string]string{field: value})
	}
	return nil
}

// ValidateFirewallProgram checks the program filter value structurally
// (#655): no CR/LF/NUL (see validateFirewallFreeString), and no '*'
// or '?' wildcards anywhere — Windows itself rejects embedded
// wildcards in program paths (lab-verified: "C:\Probe*\app.exe" and
// "C:\Probe?\app.exe" both fail). The exact value "*" is accepted as
// the legacy Any sentinel spelling (Read normalises it to "Any").
// The provider plan validator delegates here; Create/Update mirror it
// on the mutating paths only (never Read).
func ValidateFirewallProgram(value string) error {
	if err := validateFirewallFreeString("program", value); err != nil {
		return err
	}
	if value != "*" && strings.ContainsAny(value, "*?") {
		return NewFirewallRuleError(FirewallRuleErrorInvalidInput,
			fmt.Sprintf("program %q must not contain '*' or '?' wildcards; only the exact value \"*\" is accepted (the legacy Any sentinel), and Windows rejects embedded wildcards in program paths", value), nil,
			map[string]string{"program": value})
	}
	return nil
}

// ValidateFirewallService checks the service filter value structurally
// (#655): no CR/LF/NUL (see validateFirewallFreeString). The provider
// plan validator delegates here; Create/Update mirror it on the
// mutating paths only (never Read).
func ValidateFirewallService(value string) error {
	return validateFirewallFreeString("service", value)
}

// ValidateFirewallGroup checks the rule-group value structurally
// (#655): no CR/LF/NUL (see validateFirewallFreeString). Resource
// strings such as "@%SystemRoot%\system32\firewallapi.dll,-37302" are
// accepted verbatim. The provider plan validator delegates here;
// Create mirrors it (group is only emitted there — it is ForceNew and
// Set-NetFirewallRule never receives it on Update).
func ValidateFirewallGroup(value string) error {
	return validateFirewallFreeString("group", value)
}

// ValidateFirewallAddressToken checks one local/remote address token
// against the full grammar Windows Firewall accepts and Read can
// produce (#559): an address keyword (Any, LocalSubnet, DNS, DHCP,
// WINS, DefaultGateway, Internet, Intranet, IntranetRemoteAccess,
// PlayToDevice, CaptivePortal, each optionally 4/6-suffixed), a single
// IP, a CIDR range, or an inclusive IP-IP range (same family, start
// <= end). Anything else — blanks, shell metacharacters, garbage —
// is rejected so a crafted value can never reach the PowerShell
// command line. The provider plan validator delegates here.
func ValidateFirewallAddressToken(value string) error {
	v := strings.TrimSpace(value)
	if _, ok := FirewallAddressKeywordCanonical(v); ok {
		return nil
	}
	if ip := net.ParseIP(v); ip != nil {
		return nil
	}
	if _, _, err := net.ParseCIDR(v); err == nil {
		return nil
	}
	// Inclusive ip-ip range: exactly one '-' separating two IPs of the
	// same family. Family is classified by literal form (a ':' means
	// IPv6) so an IPv4-mapped IPv6 literal never masquerades as IPv4.
	// Parts are not trimmed: interior whitespace is rejected (the host
	// range grammar carries no spaces), keeping validator and
	// canonicaliser in agreement.
	if lo, hi, ok := strings.Cut(v, "-"); ok && !strings.Contains(hi, "-") {
		if strings.Contains(lo, ":") != strings.Contains(hi, ":") {
			return NewFirewallRuleError(FirewallRuleErrorInvalidInput,
				fmt.Sprintf("address range %q mixes IPv4 and IPv6 addresses", value), nil,
				map[string]string{"address": value})
		}
		loIP, hiIP := net.ParseIP(lo), net.ParseIP(hi)
		if loIP != nil && hiIP != nil {
			if bytes.Compare(loIP.To16(), hiIP.To16()) > 0 {
				return NewFirewallRuleError(FirewallRuleErrorInvalidInput,
					fmt.Sprintf("address range %q is reversed: start must be <= end", value), nil,
					map[string]string{"address": value})
			}
			return nil
		}
	}
	return NewFirewallRuleError(FirewallRuleErrorInvalidInput,
		fmt.Sprintf("address %q must be a keyword (Any, LocalSubnet, DNS, DHCP, WINS, DefaultGateway, Internet, Intranet, IntranetRemoteAccess, PlayToDevice, CaptivePortal — the keywords other than Any optionally suffixed with 4 or 6), an IP address, a CIDR range, or an IP-IP range", value), nil,
		map[string]string{"address": value})
}

// ValidateFirewallPortToken checks one local/remote port token against
// the full grammar Windows Firewall accepts and Read can produce
// (#559): a port keyword (Any, RPC, RPCEPMap, Teredo, IPHTTPSIn,
// IPHTTPSOut, PlayToDiscovery), a numeric port 0-65535, or a numeric range with
// both ends in 0-65535 and start <= end. The provider plan validator
// delegates here.
func ValidateFirewallPortToken(value string) error {
	v := strings.TrimSpace(value)
	if _, ok := FirewallPortKeywordCanonical(v); ok {
		return nil
	}
	// Numeric terms must be digit-only: no interior whitespace, no
	// sign. (strconv.Atoi alone would accept "+80" and, after
	// trimming, "80 " — shapes the canonicaliser cannot reproduce.)
	if strings.Contains(v, "-") {
		parts := strings.SplitN(v, "-", 2)
		if !firewallPortDigitsOnly(parts[0]) || !firewallPortDigitsOnly(parts[1]) {
			return NewFirewallRuleError(FirewallRuleErrorInvalidInput,
				fmt.Sprintf("port range %q must have numeric ends within 0-65535", value), nil,
				map[string]string{"port": value})
		}
		lo, _ := strconv.Atoi(parts[0])
		hi, _ := strconv.Atoi(parts[1])
		if lo < 0 || lo > 65535 || hi < 0 || hi > 65535 {
			return NewFirewallRuleError(FirewallRuleErrorInvalidInput,
				fmt.Sprintf("port range %q must have numeric ends within 0-65535", value), nil,
				map[string]string{"port": value})
		}
		if lo > hi {
			return NewFirewallRuleError(FirewallRuleErrorInvalidInput,
				fmt.Sprintf("port range %q is reversed: start must be <= end", value), nil,
				map[string]string{"port": value})
		}
		return nil
	}
	if !firewallPortDigitsOnly(v) {
		return NewFirewallRuleError(FirewallRuleErrorInvalidInput,
			fmt.Sprintf("port %q must be a keyword (Any, RPC, RPCEPMap, Teredo, IPHTTPSIn, IPHTTPSOut, PlayToDiscovery), a numeric port 0-65535, or a numeric range within 0-65535", value), nil,
			map[string]string{"port": value})
	}
	n, _ := strconv.Atoi(v)
	if n < 0 || n > 65535 {
		return NewFirewallRuleError(FirewallRuleErrorInvalidInput,
			fmt.Sprintf("port %q must be a keyword (Any, RPC, RPCEPMap, Teredo, IPHTTPSIn, IPHTTPSOut, PlayToDiscovery), a numeric port 0-65535, or a numeric range within 0-65535", value), nil,
			map[string]string{"port": value})
	}
	return nil
}

// firewallPortDigitsOnly reports whether s is a non-empty run of
// ASCII digits (no sign, no spaces, no leading-plus).
func firewallPortDigitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// CanonicalFirewallProtocol folds a user-supplied protocol value to the
// spelling Windows reports back, so plan and post-apply state agree (F02):
// keywords are case-folded to their canonical form (tcp→TCP, ANY→Any),
// "IGMP"/"igmp" fold to "2" (F10: Windows rejects the IGMP keyword and
// stores protocol 2 verbatim as "2"), and well-known numeric aliases are
// mapped to keywords (1→ICMPv4, 6→TCP, 17→UDP, 58→ICMPv6). Unknown values
// (other numerics, garbage) pass through trimmed — validation stays in the
// provider validators.
func CanonicalFirewallProtocol(value string) string {
	v := strings.TrimSpace(value)
	// F10: fold before the keyword loop, otherwise "igmp" would fold to the
	// rejected "IGMP" keyword instead of the accepted numeric "2".
	if strings.EqualFold(v, "IGMP") {
		return "2"
	}
	for _, kw := range []string{"TCP", "UDP", "ICMPv4", "ICMPv6", "Any"} {
		if strings.EqualFold(v, kw) {
			return kw
		}
	}
	if kw, ok := firewallProtocolNumericAlias[v]; ok {
		return kw
	}
	return v
}

// CanonicalFirewallPort folds one port token to the spelling Windows reports
// back (F01): surrounding whitespace is trimmed, port keywords are
// case-folded to their canonical spelling (any→Any, rpc→RPC, #559),
// and a degenerate range X-X collapses to the singleton X (Windows
// stores it as a single port). Ranges with distinct ends, single ports and
// anything else pass through trimmed — validation stays in the provider.
func CanonicalFirewallPort(value string) string {
	v := strings.TrimSpace(value)
	if canon, ok := FirewallPortKeywordCanonical(v); ok {
		return canon
	}
	if strings.Contains(v, "-") {
		parts := strings.SplitN(v, "-", 2)
		lo := strings.TrimSpace(parts[0])
		hi := strings.TrimSpace(parts[1])
		// Numeric ranges rebuild from parsed ends so validator and
		// canonicaliser agree on leading zeros and interior spacing
		// ("080-090" -> "80-90", degenerate collapse by value).
		if firewallPortDigitsOnly(lo) && firewallPortDigitsOnly(hi) {
			loN, _ := strconv.Atoi(lo)
			hiN, _ := strconv.Atoi(hi)
			if loN == hiN {
				return strconv.Itoa(loN)
			}
			return strconv.Itoa(loN) + "-" + strconv.Itoa(hiN)
		}
		if lo != "" && lo == hi {
			return lo
		}
		return v
	}
	if firewallPortDigitsOnly(v) {
		n, _ := strconv.Atoi(v)
		return strconv.Itoa(n)
	}
	return v
}

// canonicalFirewallBareIP re-emits one bare IP token through
// net/netip (#655): expanded/uppercase spellings compress to the host
// form ("2001:0DB8::1"→"2001:db8::1") and IPv4-mapped IPv6 keeps its
// dotted form ("::ffff:c000:201"→"::ffff:192.0.2.1", lab-verified —
// net.IP.String would collapse the mapping). Zone-bearing addresses
// report false so the caller falls through verbatim.
func canonicalFirewallBareIP(value string) (string, bool) {
	addr, err := netip.ParseAddr(value)
	if err != nil || addr.Zone() != "" {
		return "", false
	}
	return addr.String(), true
}

// CanonicalFirewallAddress folds one address token to canonical form (F03,
// #655): surrounding whitespace is trimmed, address keywords are
// case-folded to their canonical spelling (any→Any,
// localsubnet→LocalSubnet), bare IPs are re-emitted via net/netip
// (compressed, lowercase, IPv4-mapped dotted form preserved), CIDR
// tokens are masked to their network address ("10.0.0.1/8"→
// "10.0.0.0/8"), and IP-IP ranges rebuild from their endpoints
// canonicalised individually (a degenerate lo==hi range is preserved,
// not collapsed). Host-route suffixes are stripped (F11): Windows
// drops them on read ("192.0.2.1/32"→"192.0.2.1",
// "2001:db8:1::5/128"→"2001:db8:1::5"), so both plan and state fold
// them to the bare IP. Zone-bearing and unparseable tokens pass
// through verbatim. Mask-to-CIDR conversion lives in
// normaliseFirewallAddress and is applied separately, before this
// function, in the Read pipeline.
func CanonicalFirewallAddress(value string) string {
	v := strings.TrimSpace(value)
	// Address keywords fold to the spelling Windows reports (any→Any,
	// localsubnet→LocalSubnet, #559) so an imported system rule's
	// tokens compare equal to the configured spelling.
	if canon, ok := FirewallAddressKeywordCanonical(v); ok {
		return canon
	}
	// IP-IP ranges: each endpoint canonicalised individually so a
	// spaced or expanded/mapped spelling folds to the host form
	// ("::ffff:c000:201-::ffff:c000:210"→
	// "::ffff:192.0.2.1-::ffff:192.0.2.16", lab-verified). A
	// zone-bearing or unparseable endpoint falls through verbatim.
	if lo, hi, ok := strings.Cut(v, "-"); ok && !strings.Contains(hi, "-") {
		loCanon, loOK := canonicalFirewallBareIP(strings.TrimSpace(lo))
		hiCanon, hiOK := canonicalFirewallBareIP(strings.TrimSpace(hi))
		if loOK && hiOK {
			return loCanon + "-" + hiCanon
		}
	}
	// CIDR tokens: host routes (/32, /128) fold to the bare IP (F11,
	// via the netip address spelling so IPv4-mapped forms are
	// preserved); other prefixes mask to the network address
	// ("10.0.0.1/8"→"10.0.0.0/8", lab-verified). Both plan and state
	// sides share this function, as do ListSemanticEquals and
	// ModifyPlan folding.
	if prefix, err := netip.ParsePrefix(v); err == nil {
		if prefix.Bits() == prefix.Addr().BitLen() {
			return prefix.Addr().String()
		}
		return prefix.Masked().String()
	}
	// Bare IPs re-emit in canonical spelling; zone-bearing forms
	// (ParseAddr accepts them) fall through verbatim.
	if canon, ok := canonicalFirewallBareIP(v); ok {
		return canon
	}
	return v
}

// canonicalFirewallList applies per-element canonicalisation, drops exact
// duplicates and sorts the result so plan and post-apply state compare equal
// regardless of the order Windows returns (F03). A nil input stays nil (unset
// vs empty distinction is preserved for the provider layer).
func canonicalFirewallList(in []string, canonicalise func(string) string) []string {
	if in == nil {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		c := canonicalise(v)
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// CanonicalFirewallPortList canonicalises each port token (see
// CanonicalFirewallPort), dedupes and sorts. Used plan-side (provider input
// and list plan modifiers) and state-side (parseFirewallRuleState).
func CanonicalFirewallPortList(in []string) []string {
	return canonicalFirewallList(in, CanonicalFirewallPort)
}

// CanonicalFirewallAddressList canonicalises each address token (see
// CanonicalFirewallAddress), dedupes and sorts.
func CanonicalFirewallAddressList(in []string) []string {
	return canonicalFirewallList(in, CanonicalFirewallAddress)
}

// normaliseStrArr ensures a nil/empty slice becomes ["Any"] (ADR-FR-6).
func normaliseStrArr(s []string) []string {
	if len(s) == 0 {
		return []string{"Any"}
	}
	return s
}

// normaliseFirewallAddress converts Windows' dotted IPv4 subnet-mask form
// (for example, 198.51.100.0/255.255.255.0) to Terraform's CIDR form
// (198.51.100.0/24). Windows Firewall returns the former after accepting the
// latter, which otherwise makes Create return an inconsistent state to
// Terraform. Non-CIDR address tokens (Any, LocalSubnet, ranges, and so on) are
// preserved verbatim.
func normaliseFirewallAddress(value string) string {
	address, mask, hasMask := strings.Cut(value, "/")
	if !hasMask {
		return value
	}

	if maskIP := net.ParseIP(mask); maskIP != nil {
		maskIPv4 := maskIP.To4()
		if maskIPv4 == nil {
			return value
		}
		ones, bits := net.IPMask(maskIPv4).Size()
		if bits != net.IPv4len*8 || ones < 0 {
			return value
		}
		addressIP := net.ParseIP(address)
		if addressIP == nil || addressIP.To4() == nil {
			return value
		}
		return addressIP.String() + "/" + strconv.Itoa(ones)
	}
	return value
}

func normaliseFirewallAddressArr(addresses []string) []string {
	addresses = normaliseStrArr(addresses)
	normalised := make([]string, len(addresses))
	for i, address := range addresses {
		normalised[i] = normaliseFirewallAddress(address)
	}
	return normalised
}

// parseFirewallRuleState parses the psResponse.Data field into a
// *FirewallRuleState. Returns (nil, nil) when Data is JSON null (rule gone).
func parseFirewallRuleState(resp *psResponse, policyStore string) (*FirewallRuleState, error) {
	if resp.Data == nil || string(resp.Data) == "null" {
		return nil, nil
	}
	var j frStateJSON
	if err := json.Unmarshal(resp.Data, &j); err != nil {
		return nil, NewFirewallRuleError(
			FirewallRuleErrorUnknown,
			"failed to parse firewall rule state JSON",
			err,
			map[string]string{"raw": truncate(string(resp.Data), 512)},
		)
	}
	// Fallback: if policy_store was absent from the JSON use the caller's value.
	store := j.PolicyStore
	if store == "" {
		store = policyStore
	}
	return &FirewallRuleState{
		Name:                j.Name,
		DisplayName:         j.DisplayName,
		Description:         j.Description,
		Enabled:             j.Enabled,
		Direction:           j.Direction,
		Action:              j.Action,
		Profile:             normaliseStrArr(j.Profile),
		EdgeTraversalPolicy: j.EdgeTraversalPolicy,
		Group:               j.Group,
		PolicyStore:         store,
		Protocol:            CanonicalFirewallProtocol(j.Protocol),
		LocalPort:           CanonicalFirewallPortList(normaliseStrArr(j.LocalPort)),
		RemotePort:          CanonicalFirewallPortList(normaliseStrArr(j.RemotePort)),
		LocalAddress:        CanonicalFirewallAddressList(normaliseFirewallAddressArr(j.LocalAddress)),
		RemoteAddress:       CanonicalFirewallAddressList(normaliseFirewallAddressArr(j.RemoteAddress)),
		Program:             j.Program,
		Service:             j.Service,
		InterfaceType:       j.InterfaceType,
	}, nil
}

// ---------------------------------------------------------------------------
// Synthetic read-back state (#633, ADR-0012)
// ---------------------------------------------------------------------------

// syntheticFirewallRuleState projects the desired input onto a
// FirewallRuleState for the post-script read-back failure path: the
// New/Set-NetFirewallRule script has already succeeded, so the rule exists
// (or carries the new values) on the host, but the follow-up Read failed or
// reported the rule absent. Returning this projection alongside the
// read-back error lets the provider's ADR-0012 branch persist it (tainted
// on create, partial on update) instead of orphaning the host rule.
//
// Unset fields mirror the host defaults the Read pipeline normalises to
// (frReadBody / parseFirewallRuleState): lists default to ["Any"], protocol
// and program/service/interface_type to "Any", edge_traversal_policy to
// "Block" and enabled to true. On Update an omitted field retains its prior
// host value rather than taking the create default, but the provider plan
// normally carries prior values for omitted Optional+Computed attributes,
// and the tainted state is corrected by the next refresh Read in any case.
// The projection is deliberately complete so firewallStateToModel never
// sees null required fields (name/display_name/direction/action come from
// the validated input; every computed string/list is a real value, never
// "": group and description keep "" exactly as an observed rule with no
// group/description does, which the provider maps to ""/null respectively).
func syntheticFirewallRuleState(name, policyStore string, input FirewallRuleInput) *FirewallRuleState {
	enabled := true
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	// Copy the profile slice: normaliseStrArr returns its input unchanged
	// when non-empty, and the caller's slice must not be aliased.
	profile := append([]string(nil), normaliseStrArr(input.Profile)...)

	protocol := CanonicalFirewallProtocol(input.Protocol)
	if protocol == "" {
		protocol = "Any"
	}
	edgeTraversalPolicy := input.EdgeTraversalPolicy
	if edgeTraversalPolicy == "" {
		edgeTraversalPolicy = "Block"
	}
	program := input.Program
	if program == "" || program == "*" {
		program = "Any"
	}
	service := input.Service
	if service == "" || service == "*" {
		service = "Any"
	}
	interfaceType := input.InterfaceType
	if interfaceType == "" {
		interfaceType = "Any"
	}
	store := policyStore
	if store == "" {
		store = input.PolicyStore
	}

	return &FirewallRuleState{
		Name:                name,
		DisplayName:         input.DisplayName,
		Description:         input.Description,
		Enabled:             enabled,
		Direction:           input.Direction,
		Action:              input.Action,
		Profile:             profile,
		EdgeTraversalPolicy: edgeTraversalPolicy,
		Group:               input.Group,
		PolicyStore:         store,
		Protocol:            protocol,
		LocalPort:           CanonicalFirewallPortList(normaliseStrArr(input.LocalPort)),
		RemotePort:          CanonicalFirewallPortList(normaliseStrArr(input.RemotePort)),
		LocalAddress:        CanonicalFirewallAddressList(normaliseFirewallAddressArr(input.LocalAddress)),
		RemoteAddress:       CanonicalFirewallAddressList(normaliseFirewallAddressArr(input.RemoteAddress)),
		Program:             program,
		Service:             service,
		InterfaceType:       interfaceType,
	}
}

// newFirewallRuleReadBackError builds the wrapped error returned alongside
// the synthetic state when the mutating script succeeded but the follow-up
// Read failed (#633). The read-back error's kind is preserved on the outer
// *FirewallRuleError (unknown for non-firewall causes) and the underlying
// read error stays reachable via Unwrap, so errors.Is still matches the
// original kind while the message states plainly that the rule was
// created/updated but could not be read back.
func (c *FirewallRuleClient) newFirewallRuleReadBackError(op, name, policyStore string, cause error) error {
	past := "created"
	if op == "update" {
		past = "updated"
	}
	var kind FirewallRuleErrorKind = FirewallRuleErrorUnknown
	var fe *FirewallRuleError
	if errors.As(cause, &fe) && fe.Kind != "" {
		kind = FirewallRuleErrorKind(fe.Kind)
	}
	return NewFirewallRuleError(kind,
		fmt.Sprintf("firewall rule %q was %s in policy store %q but could not be read back; returning a state projected from the desired input so Terraform persists it tainted instead of orphaning the rule on the host — fix the cause and re-apply (refresh Read will then reconcile the observed values)", name, past, policyStore),
		cause, map[string]string{
			"name":         name,
			"policy_store": policyStore,
			"host":         c.c.cfg.Host,
			"operation":    op,
		})
}

// readBackAfterMutation runs the follow-up Read shared by Create and
// Update and, when it fails or reports the rule absent (nil, nil) after
// the mutating script already succeeded, returns the synthetic projection
// of input plus the wrapped read-back error (#633). A successful Read
// returns the observed state unchanged.
func (c *FirewallRuleClient) readBackAfterMutation(ctx context.Context, op, name, policyStore string, input FirewallRuleInput) (*FirewallRuleState, error) {
	state, err := c.Read(ctx, name, policyStore)
	if err != nil {
		if state != nil {
			// Defensive: an observed state always beats the synthetic
			// projection (Read does not currently return both).
			return state, c.newFirewallRuleReadBackError(op, name, policyStore, err)
		}
		return syntheticFirewallRuleState(name, policyStore, input),
			c.newFirewallRuleReadBackError(op, name, policyStore, err)
	}
	if state == nil {
		cause := NewFirewallRuleError(FirewallRuleErrorNotFound,
			fmt.Sprintf("firewall rule %q not found in policy store %q on read-back after the %s script succeeded", name, policyStore, op),
			nil, map[string]string{"name": name, "policy_store": policyStore, "host": c.c.cfg.Host, "operation": op})
		return syntheticFirewallRuleState(name, policyStore, input),
			c.newFirewallRuleReadBackError(op, name, policyStore, cause)
	}
	return state, nil
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

// Create adds a new Windows Defender Firewall rule via New-NetFirewallRule,
// then calls Read to populate all computed filter attributes. The
// management-path guard runs before the script is built or dispatched, so
// a lockout shape is refused without touching the host (beyond at most one
// probe).
//
// Partial failure (#633, ADR-0012): when the create script succeeded but
// the follow-up Read fails or reports the rule absent, Create returns the
// synthetic state projected from input together with a wrapped read-back
// error, so the provider persists the resource tainted instead of
// orphaning the just-created host rule. Every failure before the create
// script succeeds (validation, read-only store, management-path guard,
// already_exists, script error) returns (nil, err) and persists nothing.
func (c *FirewallRuleClient) Create(ctx context.Context, input FirewallRuleInput) (*FirewallRuleState, error) {
	if err := ValidateFirewallRuleName(input.Name); err != nil {
		return nil, err
	}
	// #655: structural defence-in-depth on the mutating path (the
	// provider validators delegate to the same helpers at plan time).
	// Runs before the management-path probe and before any script is
	// built; Read is deliberately never guarded this way.
	if err := ValidateFirewallProgram(input.Program); err != nil {
		return nil, err
	}
	if err := ValidateFirewallService(input.Service); err != nil {
		return nil, err
	}
	if err := ValidateFirewallGroup(input.Group); err != nil {
		return nil, err
	}
	if err := checkWritableStore(input.PolicyStore); err != nil {
		return nil, err
	}
	if err := c.ensureFirewallRuleManagementSafeForCreate(ctx, input); err != nil {
		return nil, err
	}

	params := buildFirewallParams("create", input.Name, input.PolicyStore, input)
	script := strings.NewReplacer(
		"@@NAME@@", psQuote(input.Name),
		"@@PSTORE@@", psQuote(input.PolicyStore),
		"@@PARAMS@@", params,
	).Replace(frCreateBody)

	if _, err := c.runFirewallEnvelope(ctx, "Create", input.Name, script); err != nil {
		return nil, err
	}

	return c.readBackAfterMutation(ctx, "create", input.Name, input.PolicyStore, input)
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

// Read retrieves the current state of the named firewall rule using
// Get-NetFirewallRule piped into all associated Get-NetFirewall*Filter cmdlets.
// Returns (nil, nil) when the rule does not exist (ItemNotFoundException).
//
// Read itself is deliberately not guarded by ValidateFirewallRuleName:
// the resource Read path uses it to refresh a legacy rule whose literal
// name contains wildcard characters. The mutating paths
// (Create/Update/Delete) refuse such names, as does the data source
// handler, which validates before calling Read.
func (c *FirewallRuleClient) Read(ctx context.Context, name, policyStore string) (*FirewallRuleState, error) {
	script := buildFirewallReplacer(name, policyStore).Replace(frReadBody)
	resp, err := c.runFirewallEnvelope(ctx, "Read", name, script)
	if err != nil {
		if IsFirewallRuleError(err, FirewallRuleErrorNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return parseFirewallRuleState(resp, policyStore)
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

// Update applies in-place changes to an existing firewall rule via a single
// Set-NetFirewallRule call. The management-path guard runs before the
// script is built or dispatched (it may read the prior rule and probe at
// most once, see ensureFirewallRuleManagementSafeForUpdate).
//
// Partial failure (#633, ADR-0012): when the update script succeeded but
// the follow-up Read fails or reports the rule absent, Update returns the
// synthetic state projected from input together with a wrapped read-back
// error, so the provider persists the partial state. Every failure before
// the update script succeeds returns (nil, err).
func (c *FirewallRuleClient) Update(ctx context.Context, name, policyStore string, input FirewallRuleInput) (*FirewallRuleState, error) {
	if err := ValidateFirewallRuleName(name); err != nil {
		return nil, err
	}
	if err := ValidateFirewallRuleName(input.Name); err != nil {
		return nil, err
	}
	// #655: structural defence-in-depth on the mutating path (see
	// Create). Group is deliberately not re-validated here: it is
	// ForceNew and buildFirewallParams never emits it on Update, so
	// an exotic host group carried in state must not block unrelated
	// in-place changes.
	if err := ValidateFirewallProgram(input.Program); err != nil {
		return nil, err
	}
	if err := ValidateFirewallService(input.Service); err != nil {
		return nil, err
	}
	if err := checkWritableStore(policyStore); err != nil {
		return nil, err
	}
	if err := c.ensureFirewallRuleManagementSafeForUpdate(ctx, name, policyStore, input); err != nil {
		return nil, err
	}

	params := buildFirewallParams("update", name, policyStore, input)
	script := strings.NewReplacer(
		"@@NAME@@", psQuote(name),
		"@@PSTORE@@", psQuote(policyStore),
		"@@PARAMS@@", params,
	).Replace(frUpdateBody)

	if _, err := c.runFirewallEnvelope(ctx, "Update", name, script); err != nil {
		return nil, err
	}

	return c.readBackAfterMutation(ctx, "update", name, policyStore, input)
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

// Delete removes the firewall rule via Remove-NetFirewallRule after the
// management-path guard passes (see
// ensureFirewallRuleManagementSafeForDelete).
// ItemNotFoundException is treated as success (idempotency).
func (c *FirewallRuleClient) Delete(ctx context.Context, name, policyStore string, unsafeSkip bool) error {
	if err := ValidateFirewallRuleName(name); err != nil {
		return err
	}
	if err := checkWritableStore(policyStore); err != nil {
		return err
	}
	if err := c.ensureFirewallRuleManagementSafeForDelete(ctx, name, policyStore, unsafeSkip); err != nil {
		return err
	}

	script := buildFirewallReplacer(name, policyStore).Replace(frDeleteBody)
	_, err := c.runFirewallEnvelope(ctx, "Delete", name, script)
	return err
}
