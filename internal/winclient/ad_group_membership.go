// Package winclient: windows_ad_group_membership client (issue #535,
// foundation #531, ADR-0015, ADR-0012).
//
// This client owns the COMPLETE list of direct members of one AD
// group authoritatively (mirroring hashicorp/ad ad_group_membership):
// Create refuses a non-empty group, Update reconciles (add missing
// first, then remove extras) and Delete empties the group. The group
// object itself is never touched (no New-/Remove-/Set-ADGroup).
//
// Execution model (ADR-0015): one-shot Windows PowerShell 5.1 on the
// SSH target through buildActiveDirectoryScript (active_directory.go);
// the RSAT ActiveDirectory module provides Get-ADGroup, Get-ADObject,
// Add-ADGroupMember and Remove-ADGroupMember, every cmdlet taking the
// $__AdCommon splat (-Server pin + -Credential, password on stdin
// only). User values reach scripts only via psQuote; identity
// lookups go through -Identity or an escaped -LDAPFilter, never
// -Filter interpolation.
//
// Reads use the group member ATTRIBUTE (Get-ADGroup -Properties
// member,ObjectGUID,...), never Get-ADGroupMember (ADWS
// MaxGroupOrMemberEntries limit, foreign-forest errors). Observed
// members are DNs; a configured member in any form (DN, objectGUID,
// SID, sAMAccountName) is resolved to its DN (DN/objectGUID via
// Get-ADObject -Identity; SID/sAMAccountName via an escaped
// -LDAPFilter because Get-ADObject -Identity rejects SID/sAM strings
// on RSAT — windows_ad_group managed_by precedent, live-proven run
// 2612301832) and matched to observed DNs canonically. DN-form
// members that do not resolve on the pinned DC (foreign security
// principals, deleted objects) pass through by their configured DN;
// every other unresolvable form fails typed before any mutation.
//
// ADR-0012 partial failure: once a mutation phase has run, a failure
// re-reads the observed member list and returns the observed state
// (configured forms preserved where they denote an observed member)
// together with the typed error, so the provider persists it tainted
// and the next apply re-diffs to convergence. A successful readback
// that still differs from the desired set is likewise returned with
// an error. Failures before any mutation are error-only.
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Compile-time assertion: ADGroupMembershipClientImpl satisfies
// ADGroupMembershipClient.
var _ ADGroupMembershipClient = (*ADGroupMembershipClientImpl)(nil)

// ADGroupMembershipResolvedIdentity is the resolution of one AD
// identity in any accepted form (DN, objectGUID, SID or
// sAMAccountName) to the object's distinguished name and objectGUID.
// ObjectGUID is the unbraced lowercase form; it is empty only when
// AD returned none (a DN pass-through never reaches this type — see
// ResolveIdentity).
type ADGroupMembershipResolvedIdentity struct {
	// DistinguishedName is the DN AD stores for the object.
	DistinguishedName string

	// ObjectGUID is the object's GUID as an unbraced lowercase
	// string ("" when AD returned none).
	ObjectGUID string
}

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
	// group does not exist. Members are the observed DNs and Group
	// is the observed objectGUID (the provider preserves configured
	// forms across refresh via ResolveIdentity).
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

	// ResolveIdentity resolves an identity in any accepted form
	// (distinguished name, objectGUID braced or unbraced, SID or
	// sAMAccountName) to the object's distinguished name and
	// objectGUID. Resolution is split by form: DN/objectGUID via
	// Get-ADObject -Identity, SID/sAMAccountName via an escaped
	// Get-ADObject -LDAPFilter (Get-ADObject -Identity rejects
	// SID/sAM strings on the RSAT module — windows_ad_group
	// managed_by precedent). The provider uses it to preserve the
	// configured identity form across refresh (Read) and to fold a
	// planned group form denoting the prior group back to prior
	// state (ModifyPlan). An unresolvable identity is a typed error.
	ResolveIdentity(ctx context.Context, identity string) (ADGroupMembershipResolvedIdentity, error)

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

// ---------------------------------------------------------------------------
// PowerShell helpers shared by every windows_ad_group_membership script
// ---------------------------------------------------------------------------

// adGroupMembershipPsHelpers is prepended to every read-shaped
// windows_ad_group_membership body. It defines
// Get-ADGroupMembershipData, the normalised projection every group
// read emits: object_guid, distinguished_name and the observed
// member DNs from the member attribute. The member attribute may be
// $null, a single string or a string array; the projection always
// emits an array variable (PS 5.1 ConvertTo-Json may still unwrap a
// single-element array in Go-side parsing, which accepts both
// shapes).
//
// NOTE: this constant uses a Go raw string; PowerShell backtick
// escapes must not appear in the body.
const adGroupMembershipPsHelpers = `
function Get-ADGroupMembershipData($Group) {
  $__members = @()
  if ($null -ne $Group.member) { $__members = @($Group.member | ForEach-Object { [string]$_ }) }
  return [ordered]@{
    object_guid        = $Group.ObjectGuid.ToString('D')
    distinguished_name = [string]$Group.DistinguishedName
    members            = $__members
  }
}
`

// adGroupMembershipPropertiesPS is the explicit Get-ADGroup
// -Properties list for the read: only the identity and the member
// attribute are needed — deliberately NOT Get-ADGroupMember, which
// hits the ADWS MaxGroupOrMemberEntries limit (5000 by default) and
// errors on foreign-forest members.
const adGroupMembershipPropertiesPS = "@('ObjectGUID','DistinguishedName','member')"

// ---------------------------------------------------------------------------
// Envelope plumbing (mirrors ADGroupClientImpl, typed here)
// ---------------------------------------------------------------------------

// mapADGroupMembershipKind translates a PS-side kind string onto an
// ADGroupMembershipErrorKind. The foundation kinds pass through
// unchanged (group_not_empty is raised client-side only); unknown
// values fall through to unknown.
func mapADGroupMembershipKind(k string) ADGroupMembershipErrorKind {
	switch ADGroupMembershipErrorKind(k) {
	case ADGroupMembershipErrorNotFound,
		ADGroupMembershipErrorGroupNotEmpty,
		ADGroupMembershipErrorPermission,
		ADGroupMembershipErrorServerUnreachable,
		ADGroupMembershipErrorAuthentication,
		ADGroupMembershipErrorInvalidInput,
		ADGroupMembershipErrorModuleMissing:
		return ADGroupMembershipErrorKind(k)
	default:
		return ADGroupMembershipErrorUnknown
	}
}

// adGroupMembershipStdin composes the stdin document: the single line
// is the provider active_directory service password, present only
// when a username is configured (the foundation prelude consumes it
// in exactly that case). No membership value travels on stdin.
func (a *ADGroupMembershipClientImpl) adGroupMembershipStdin() string {
	if a.cfg.Username != "" {
		return a.cfg.Password + "\n"
	}
	return ""
}

// runADGroupMembershipEnvelope executes body under the shared AD
// prelude through runEnvelope and maps the result onto
// *ADGroupMembershipError. Transport/timeout failures stay unknown.
func (a *ADGroupMembershipClientImpl) runADGroupMembershipEnvelope(ctx context.Context, op, body string) (*Envelope, *ADGroupMembershipError) {
	script := buildActiveDirectoryScript(a.cfg, body)
	baseContext := map[string]string{"transport": "ssh"}
	if a.c != nil {
		baseContext["host"] = a.c.cfg.Host
		baseContext["port"] = fmt.Sprintf("%d", a.c.cfg.Port)
	}
	if a.cfg.Server != "" {
		baseContext["ad_server"] = a.cfg.Server
	}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runActiveDirectoryPowerShell(ctx, a.c, full, stdin)
		},
		op, script, a.adGroupMembershipStdin(), baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage != EnvelopeStageRemote {
		return resp, NewADGroupMembershipError(ADGroupMembershipErrorUnknown, eerr.Message, eerr.Cause, eerr.Context)
	}
	return resp, NewADGroupMembershipError(mapADGroupMembershipKind(eerr.RemoteKind), eerr.Message, nil, eerr.Context)
}

// asADGroupMembershipError normalises an error into a
// *ADGroupMembershipError for the ADR-0012 readback helpers.
func asADGroupMembershipError(err error) *ADGroupMembershipError {
	var aerr *ADGroupMembershipError
	if errors.As(err, &aerr) {
		return aerr
	}
	return NewADGroupMembershipError(ADGroupMembershipErrorUnknown, err.Error(), err, nil)
}

// adGroupMembershipErrWithContext returns err as a typed
// ADGroupMembershipError with extra context keys merged in (existing
// keys win under extra). Kind, message and cause are preserved.
func adGroupMembershipErrWithContext(err error, extra map[string]string) *ADGroupMembershipError {
	typed := asADGroupMembershipError(err)
	ctx := make(map[string]string, len(typed.Context)+len(extra))
	for k, v := range typed.Context {
		ctx[k] = v
	}
	for k, v := range extra {
		ctx[k] = v
	}
	return NewADGroupMembershipError(ADGroupMembershipErrorKind(typed.Kind), typed.Message, typed.Cause, ctx)
}

// ---------------------------------------------------------------------------
// Script builders
// ---------------------------------------------------------------------------

// buildADGroupMembershipReadBody renders the single Get-ADGroup read
// of the member attribute.
func buildADGroupMembershipReadBody(identity string) string {
	return adGroupMembershipPsHelpers + fmt.Sprintf(`
$__g = Get-ADGroup @__AdCommon -Identity %s -Properties %s -ErrorAction Stop
Emit-OK (Get-ADGroupMembershipData $__g)
`, psQuote(identity), adGroupMembershipPropertiesPS)
}

// buildADGroupMembershipResolveBody renders one identity resolution,
// split by form on the trimmed identity (windows_ad_group managed_by
// precedent, live-proven run 2612301832): DN and objectGUID (braced
// or bare) forms use Get-ADObject -Identity, while SID and
// sAMAccountName forms — which Get-ADObject -Identity rejects on the
// RSAT module — resolve through an escaped -LDAPFilter
// ((objectSid=<value>) / (sAMAccountName=<value>)). Values reach the
// script only via psQuote; LDAP metachars are escaped via
// escapeLDAPFilterValue and -Filter interpolation is never used
// (ADR-0015). Get-ADObject -LDAPFilter returns $null on no match
// instead of throwing, so those branches guard $null with a throw
// whose "cannot find an object" wording maps to not_found in
// Classify-ActiveDirectory (active_directory.go). The resolved DN
// and objectGUID are emitted for comparison against observed state.
func buildADGroupMembershipResolveBody(identity string) string {
	trimmed := strings.TrimSpace(identity)
	_, isDN := CanonicalADUserDN(trimmed)
	strippedGUID := trimmed
	if strings.HasPrefix(strippedGUID, "{") && strings.HasSuffix(strippedGUID, "}") && len(strippedGUID) >= 2 {
		strippedGUID = strippedGUID[1 : len(strippedGUID)-1]
	}
	if isDN || adUserGUIDRegex.MatchString(strippedGUID) {
		return fmt.Sprintf(`
$__o = Get-ADObject @__AdCommon -Identity %s -Properties @('ObjectGUID','DistinguishedName') -ErrorAction Stop
$__guid = ''
if ($null -ne $__o.ObjectGuid) { $__guid = $__o.ObjectGuid.ToString('D') }
Emit-OK @{ distinguished_name = [string]$__o.DistinguishedName; object_guid = $__guid }
`, psQuote(trimmed))
	}
	filterAttr := "sAMAccountName"
	if adGroupSIDRegex.MatchString(trimmed) {
		filterAttr = "objectSid"
	}
	filter := "(" + filterAttr + "=" + escapeLDAPFilterValue(trimmed) + ")"
	return fmt.Sprintf(`
$__id = %s
$__o = Get-ADObject @__AdCommon -LDAPFilter %s -Properties @('ObjectGUID','DistinguishedName') -ErrorAction Stop
if ($null -eq $__o) { throw ('Cannot find an object with identity: ' + $__id) }
$__guid = ''
if ($null -ne $__o.ObjectGuid) { $__guid = $__o.ObjectGuid.ToString('D') }
Emit-OK @{ distinguished_name = [string]$__o.DistinguishedName; object_guid = $__guid }
`, psQuote(trimmed), psQuote(filter))
}

// buildADGroupMembershipAddBody renders Add-ADGroupMember for the
// resolved member DNs, addressed by the group's stable objectGUID.
func buildADGroupMembershipAddBody(groupIdentity string, members []string) string {
	return fmt.Sprintf(`
Add-ADGroupMember @__AdCommon -Identity %s -Members %s -Confirm:$false -ErrorAction Stop
Emit-OK @{ added = $true }
`, psQuote(groupIdentity), psQuoteList(members))
}

// buildADGroupMembershipRemoveBody renders Remove-ADGroupMember for
// the observed member DNs, addressed by the group's stable
// objectGUID.
func buildADGroupMembershipRemoveBody(groupIdentity string, members []string) string {
	return fmt.Sprintf(`
Remove-ADGroupMember @__AdCommon -Identity %s -Members %s -Confirm:$false -ErrorAction Stop
Emit-OK @{ removed = $true }
`, psQuote(groupIdentity), psQuoteList(members))
}

// ---------------------------------------------------------------------------
// Read payload parsing
// ---------------------------------------------------------------------------

// adGroupMembershipGroupPayload is the JSON shape emitted by
// Get-ADGroupMembershipData. Members stays raw: PS 5.1
// ConvertTo-Json unwraps a single-element array to a bare string
// (and may render an empty array as null or ""), so the parser
// accepts an array, a single string and null alike.
type adGroupMembershipGroupPayload struct {
	ObjectGUID        string          `json:"object_guid"`
	DistinguishedName string          `json:"distinguished_name"`
	Members           json.RawMessage `json:"members"`
}

// parseADGroupMembershipMembers decodes the members payload: an
// array of DN strings, a single DN string (PS5 single-element
// unwrap), or null/empty (no members). DNs contain commas, so a
// bare string is never split.
func parseADGroupMembershipMembers(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return []string{}, nil
	}
	var arr []string
	if err := json.Unmarshal(raw, &arr); err == nil {
		out := make([]string, 0, len(arr))
		for _, m := range arr {
			if m != "" {
				out = append(out, m)
			}
		}
		return out, nil
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		if single == "" {
			return []string{}, nil
		}
		return []string{single}, nil
	}
	return nil, fmt.Errorf("members payload is neither an array nor a string: %s", string(raw))
}

// adGroupMembershipObservedGroup is the raw read result: the group's
// identity plus the observed member DNs (verbatim).
type adGroupMembershipObservedGroup struct {
	id      string // unbraced lowercase objectGUID
	dn      string
	members []string
}

// parseADGroupMembershipGroupPayload deserialises a
// Get-ADGroupMembershipData payload.
func parseADGroupMembershipGroupPayload(data json.RawMessage) (*adGroupMembershipObservedGroup, error) {
	op := "read"
	var p adGroupMembershipGroupPayload
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, NewADGroupMembershipError(ADGroupMembershipErrorUnknown,
			fmt.Sprintf("decode AD group membership response for %q: %v", op, err), err, nil)
	}
	if strings.TrimSpace(p.ObjectGUID) == "" {
		return nil, NewADGroupMembershipError(ADGroupMembershipErrorUnknown,
			fmt.Sprintf("AD group membership response for %q has an empty object_guid", op), nil, nil)
	}
	members, err := parseADGroupMembershipMembers(p.Members)
	if err != nil {
		return nil, NewADGroupMembershipError(ADGroupMembershipErrorUnknown,
			fmt.Sprintf("decode AD group membership members for %q: %v", op, err), err, nil)
	}
	return &adGroupMembershipObservedGroup{
		id:      normalizeADUserGUID(p.ObjectGUID),
		dn:      p.DistinguishedName,
		members: members,
	}, nil
}

// adGroupMembershipResolvePayload is the JSON shape emitted by the
// resolution body.
type adGroupMembershipResolvePayload struct {
	DistinguishedName string `json:"distinguished_name"`
	ObjectGUID        string `json:"object_guid"`
}

// parseADGroupMembershipResolvePayload deserialises the resolution
// payload. The DN is required; the GUID is normalised when present.
func parseADGroupMembershipResolvePayload(data json.RawMessage) (ADGroupMembershipResolvedIdentity, error) {
	op := "resolve_identity"
	var p adGroupMembershipResolvePayload
	if err := json.Unmarshal(data, &p); err != nil {
		return ADGroupMembershipResolvedIdentity{}, NewADGroupMembershipError(ADGroupMembershipErrorUnknown,
			fmt.Sprintf("decode AD group membership resolution for %q: %v", op, err), err, nil)
	}
	if strings.TrimSpace(p.DistinguishedName) == "" {
		return ADGroupMembershipResolvedIdentity{}, NewADGroupMembershipError(ADGroupMembershipErrorUnknown,
			fmt.Sprintf("AD group membership resolution for %q returned an empty distinguished_name", op), nil, nil)
	}
	return ADGroupMembershipResolvedIdentity{
		DistinguishedName: p.DistinguishedName,
		ObjectGUID:        normalizeADUserGUID(p.ObjectGUID),
	}, nil
}

// ---------------------------------------------------------------------------
// Member identity resolution and diffing (pure Go)
// ---------------------------------------------------------------------------

// adGroupMembershipResolvedMember is one configured member after
// resolution: the configured string verbatim (preserved in state when
// it denotes an observed member), the DN handed to
// Add-/Remove-ADGroupMember, and the objectGUID when known (""
// for a DN-form pass-through of an unresolvable foreign DN).
type adGroupMembershipResolvedMember struct {
	configured string
	dn         string
	guid       string
}

// adGroupMembershipIsDN reports whether s parses as a distinguished
// name under CanonicalADUserDN.
func adGroupMembershipIsDN(s string) bool {
	_, ok := CanonicalADUserDN(strings.TrimSpace(s))
	return ok
}

// adGroupMembershipMemberKey is the de-duplication key of a resolved
// member: objectGUID when known, else canonical DN, else the
// case-folded trimmed DN/configured string. Two configured forms
// denoting the same object (e.g. its GUID and its DN) share a key
// and are added once.
func adGroupMembershipMemberKey(m adGroupMembershipResolvedMember) string {
	if m.guid != "" {
		return "guid:" + normalizeADUserGUID(m.guid)
	}
	if canon, ok := CanonicalADUserDN(m.dn); ok {
		return "dn:" + canon
	}
	return "str:" + strings.ToLower(strings.TrimSpace(m.dn))
}

// adGroupMembershipDedupeResolved drops later resolved members whose
// key repeats an earlier one, preserving first-occurrence order.
func adGroupMembershipDedupeResolved(members []adGroupMembershipResolvedMember) []adGroupMembershipResolvedMember {
	seen := make(map[string]bool, len(members))
	out := make([]adGroupMembershipResolvedMember, 0, len(members))
	for _, m := range members {
		k := adGroupMembershipMemberKey(m)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, m)
	}
	return out
}

// adGroupMembershipObservedIndexFor returns the index of the first
// observed member DN denoting the resolved member (canonical DN
// equality against the resolved DN, falling back to the configured
// string), or -1. Identity equivalence is by objectGUID on AD's
// side; the resolved DN is that object's unique DN, so canonical DN
// equality against the observed member DNs decides the same pairs.
func adGroupMembershipObservedIndexFor(observed []string, m adGroupMembershipResolvedMember) int {
	for i, obs := range observed {
		if m.dn != "" && ADUserDNSEqual(m.dn, obs) {
			return i
		}
		if m.configured != "" && ADUserDNSEqual(m.configured, obs) {
			return i
		}
	}
	return -1
}

// adGroupMembershipDiff computes the reconcile against the observed
// member DNs: missing are the de-duplicated desired members with no
// observed match; extras are the observed DNs matched by no desired
// member (kept verbatim for removal / drift reporting).
func adGroupMembershipDiff(observed []string, desired []adGroupMembershipResolvedMember) (missing []adGroupMembershipResolvedMember, extras []string) {
	matchedObserved := make([]bool, len(observed))
	for _, d := range desired {
		if idx := adGroupMembershipObservedIndexFor(observed, d); idx >= 0 {
			matchedObserved[idx] = true
		} else {
			missing = append(missing, d)
		}
	}
	for i, obs := range observed {
		if !matchedObserved[i] {
			extras = append(extras, obs)
		}
	}
	return missing, extras
}

// adGroupMembershipResolvedMemberDNList projects resolved members to
// the DNs handed to Add-ADGroupMember.
func adGroupMembershipResolvedMemberDNList(members []adGroupMembershipResolvedMember) []string {
	out := make([]string, 0, len(members))
	for _, m := range members {
		out = append(out, m.dn)
	}
	return out
}

// adGroupMembershipBuildState builds the returned state from an
// observed group read: each configured member denoting an observed
// member is kept in its configured form (all of them, including
// duplicate forms of one object); observed members matched by no
// configured member are kept as verbatim DNs (drift, or every member
// on a bare read/import where desired is nil). groupForm is the
// preserved configured group identity; empty falls back to the
// objectGUID id.
func adGroupMembershipBuildState(observed *adGroupMembershipObservedGroup, desired []adGroupMembershipResolvedMember, groupForm string) *ADGroupMembershipState {
	matchedObserved := make([]bool, len(observed.members))
	members := make([]string, 0, len(observed.members)+len(desired))
	for _, d := range desired {
		if idx := adGroupMembershipObservedIndexFor(observed.members, d); idx >= 0 {
			matchedObserved[idx] = true
			members = append(members, d.configured)
		}
	}
	for i, obs := range observed.members {
		if !matchedObserved[i] {
			members = append(members, obs)
		}
	}
	group := strings.TrimSpace(groupForm)
	if group == "" {
		group = observed.id
	}
	return &ADGroupMembershipState{
		ID:      observed.id,
		Group:   group,
		Members: members,
	}
}

// adGroupMembershipReadbackMismatchError builds the typed error for
// a successful readback that still differs from the desired set
// (ADR-0012: the observed state is returned alongside it).
func adGroupMembershipReadbackMismatchError(groupID string, missing []adGroupMembershipResolvedMember, extras []string) *ADGroupMembershipError {
	return NewADGroupMembershipError(ADGroupMembershipErrorUnknown,
		"membership readback does not match the desired member set after apply; the observed state was persisted and the next apply will re-diff to convergence",
		nil, map[string]string{
			"phase":           "readback",
			"group":           groupID,
			"missing_members": strings.Join(adGroupMembershipResolvedMemberDNList(missing), ","),
			"extra_members":   strings.Join(extras, ","),
		})
}

// validateADGroupMembershipInput rejects empty group/member
// identities locally (the provider validators enforce the same rule;
// this is the winclient backstop mirroring ad_group).
func validateADGroupMembershipMembers(members []string) error {
	for _, m := range members {
		if strings.TrimSpace(m) == "" {
			return NewADGroupMembershipError(ADGroupMembershipErrorInvalidInput,
				"every configured member identity must be non-empty (DN, objectGUID, SID or sAMAccountName)", nil, nil)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Internal reads / resolution
// ---------------------------------------------------------------------------

// readGroupMembership is the internal group read: a single
// Get-ADGroup of the member attribute. A missing object surfaces as
// a typed not_found error (public Read converts as needed).
func (a *ADGroupMembershipClientImpl) readGroupMembership(ctx context.Context, identity string) (*adGroupMembershipObservedGroup, error) {
	identity = normalizeADUserGUID(identity)
	if identity == "" {
		return nil, NewADGroupMembershipError(ADGroupMembershipErrorInvalidInput,
			"an objectGUID, distinguished name, sAMAccountName or SID group identity is required", nil, nil)
	}
	resp, aerr := a.runADGroupMembershipEnvelope(ctx, "read", buildADGroupMembershipReadBody(identity))
	if aerr != nil {
		return nil, aerr
	}
	return parseADGroupMembershipGroupPayload(resp.Data)
}

// resolveIdentityRaw is the shared identity resolution: DN/GUID via
// Get-ADObject -Identity, SID/sAMAccountName via an escaped
// -LDAPFilter (Get-ADObject -Identity rejects SID and sAMAccountName
// strings on the RSAT module — live-proven run 2612301832).
func (a *ADGroupMembershipClientImpl) resolveIdentityRaw(ctx context.Context, identity string) (ADGroupMembershipResolvedIdentity, error) {
	if strings.TrimSpace(identity) == "" {
		return ADGroupMembershipResolvedIdentity{}, NewADGroupMembershipError(ADGroupMembershipErrorInvalidInput,
			"an identity (DN, objectGUID, SID or sAMAccountName) is required to resolve", nil, nil)
	}
	resp, aerr := a.runADGroupMembershipEnvelope(ctx, "resolve_identity", buildADGroupMembershipResolveBody(identity))
	if aerr != nil {
		return ADGroupMembershipResolvedIdentity{}, aerr
	}
	resolved, err := parseADGroupMembershipResolvePayload(resp.Data)
	if err != nil {
		return ADGroupMembershipResolvedIdentity{}, asADGroupMembershipError(err)
	}
	return resolved, nil
}

// ResolveIdentity implements ADGroupMembershipClient.ResolveIdentity.
func (a *ADGroupMembershipClientImpl) ResolveIdentity(ctx context.Context, identity string) (ADGroupMembershipResolvedIdentity, error) {
	return a.resolveIdentityRaw(ctx, identity)
}

// resolveMemberIdentity resolves one configured member for
// Create/Update. A DN-form identity that does not resolve on the
// pinned DC passes through by its configured DN (foreign security
// principals and deleted-object DNs stay removable/addable by DN and
// compare by canonical DN); every other resolution failure is typed
// and carries the configured member in context.
func (a *ADGroupMembershipClientImpl) resolveMemberIdentity(ctx context.Context, configured string) (adGroupMembershipResolvedMember, error) {
	trimmed := strings.TrimSpace(configured)
	resolved, err := a.resolveIdentityRaw(ctx, trimmed)
	if err != nil {
		if errors.Is(err, ErrADGroupMembershipNotFound) && adGroupMembershipIsDN(trimmed) {
			return adGroupMembershipResolvedMember{configured: configured, dn: trimmed}, nil
		}
		return adGroupMembershipResolvedMember{}, adGroupMembershipErrWithContext(err, map[string]string{"member": configured})
	}
	return adGroupMembershipResolvedMember{
		configured: configured,
		dn:         resolved.DistinguishedName,
		guid:       resolved.ObjectGUID,
	}, nil
}

// resolveMemberIdentities resolves every configured member in order.
// The first failure stops the sequence (nothing has been mutated
// yet, so the caller returns error-only).
func (a *ADGroupMembershipClientImpl) resolveMemberIdentities(ctx context.Context, members []string) ([]adGroupMembershipResolvedMember, error) {
	out := make([]adGroupMembershipResolvedMember, 0, len(members))
	for _, m := range members {
		resolved, err := a.resolveMemberIdentity(ctx, m)
		if err != nil {
			return nil, err
		}
		out = append(out, resolved)
	}
	return out, nil
}

// observedMembershipState re-reads the group and builds the state
// preserving configured member forms (ADR-0012 readback fetch).
func (a *ADGroupMembershipClientImpl) observedMembershipState(ctx context.Context, identity string, desired []adGroupMembershipResolvedMember, groupForm string) (*ADGroupMembershipState, *adGroupMembershipObservedGroup, error) {
	observed, err := a.readGroupMembership(ctx, identity)
	if err != nil {
		return nil, nil, err
	}
	return adGroupMembershipBuildState(observed, desired, groupForm), observed, nil
}

// observedMembershipOrErr is the ADR-0012 partial-failure fetch:
// after a failed phase it re-reads the group and returns the
// observed state alongside the original classified error. When the
// fetch itself fails it returns nil state with the error, and the
// provider keeps prior (Update) or no (Create) state.
func (a *ADGroupMembershipClientImpl) observedMembershipOrErr(ctx context.Context, identity string, desired []adGroupMembershipResolvedMember, groupForm string, cause *ADGroupMembershipError) (*ADGroupMembershipState, error) {
	st, _, rerr := a.observedMembershipState(ctx, identity, desired, groupForm)
	if rerr == nil && st != nil {
		return st, cause
	}
	return nil, cause
}

// ---------------------------------------------------------------------------
// CRUD operations
// ---------------------------------------------------------------------------

// Create implements ADGroupMembershipClient.Create. Preflight
// resolves the group and fails typed group_not_empty (with a
// terraform import hint downstream) when it already has members —
// nothing is added or removed and no state is returned — then
// resolves every configured member before the single batched
// Add-ADGroupMember. An empty configured set on an empty group
// succeeds with no Add call.
func (a *ADGroupMembershipClientImpl) Create(ctx context.Context, input ADGroupMembershipInput) (*ADGroupMembershipState, error) {
	if strings.TrimSpace(input.Group) == "" {
		return nil, NewADGroupMembershipError(ADGroupMembershipErrorInvalidInput,
			"a group identity (DN, objectGUID, SID or sAMAccountName) is required to manage its membership", nil, nil)
	}
	if err := validateADGroupMembershipMembers(input.Members); err != nil {
		return nil, err
	}

	observed, err := a.readGroupMembership(ctx, input.Group)
	if err != nil {
		return nil, err
	}
	if len(observed.members) > 0 {
		return nil, NewADGroupMembershipError(ADGroupMembershipErrorGroupNotEmpty,
			fmt.Sprintf("the target group already has %d direct member(s); refusing to adopt or destroy pre-existing members without a reviewed plan — import the existing membership instead (terraform import)", len(observed.members)),
			nil, map[string]string{
				"phase":                 "preflight",
				"group":                 input.Group,
				"existing_member_count": strconv.Itoa(len(observed.members)),
				"object_guid":           observed.id,
			})
	}

	resolved, err := a.resolveMemberIdentities(ctx, input.Members)
	if err != nil {
		return nil, err
	}
	deduped := adGroupMembershipDedupeResolved(resolved)

	if len(deduped) == 0 {
		// Empty configured set on an empty group: the preflight
		// read is the observed state, no Add call.
		return adGroupMembershipBuildState(observed, resolved, input.Group), nil
	}

	addDNList := adGroupMembershipResolvedMemberDNList(deduped)
	if _, aerr := a.runADGroupMembershipEnvelope(ctx, "add_members", buildADGroupMembershipAddBody(observed.id, addDNList)); aerr != nil {
		cause := adGroupMembershipErrWithContext(aerr, map[string]string{
			"phase":   "add",
			"group":   observed.id,
			"members": strings.Join(addDNList, ","),
		})
		return a.observedMembershipOrErr(ctx, observed.id, resolved, input.Group, cause)
	}

	st, finalObserved, rerr := a.observedMembershipState(ctx, observed.id, resolved, input.Group)
	if rerr != nil {
		cause := adGroupMembershipErrWithContext(rerr, map[string]string{"phase": "readback", "group": observed.id})
		return a.observedMembershipOrErr(ctx, observed.id, resolved, input.Group, cause)
	}
	if missing, extras := adGroupMembershipDiff(finalObserved.members, deduped); len(missing) > 0 || len(extras) > 0 {
		return st, adGroupMembershipReadbackMismatchError(observed.id, missing, extras)
	}
	return st, nil
}

// Read implements ADGroupMembershipClient.Read. It returns
// (nil, nil) when the group does not exist. Members are the
// observed DNs; the provider preserves configured forms across
// refresh via ResolveIdentity.
func (a *ADGroupMembershipClientImpl) Read(ctx context.Context, id string) (*ADGroupMembershipState, error) {
	observed, err := a.readGroupMembership(ctx, id)
	if err != nil {
		if errors.Is(err, ErrADGroupMembershipNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return adGroupMembershipBuildState(observed, nil, observed.id), nil
}

// Update implements ADGroupMembershipClient.Update:
// authoritative reconcile against a fresh member-attribute read —
// ADD missing members first (Add-ADGroupMember), then REMOVE extras
// (Remove-ADGroupMember), each a single batched call with
// -Confirm:$false — then a readback verification. Failures before
// any mutation (fresh read, member resolution) return error-only so
// the provider keeps prior state; failures after a mutation phase
// return the re-read observed state with the typed error (ADR-0012).
func (a *ADGroupMembershipClientImpl) Update(ctx context.Context, id string, prior *ADGroupMembershipState, input ADGroupMembershipInput) (*ADGroupMembershipState, error) {
	if prior == nil {
		return nil, NewADGroupMembershipError(ADGroupMembershipErrorInvalidInput,
			"prior state is required to diff an AD group membership update", nil,
			map[string]string{"id": id})
	}
	guid := normalizeADUserGUID(id)
	if guid == "" {
		guid = normalizeADUserGUID(prior.ID)
	}
	if guid == "" {
		return nil, NewADGroupMembershipError(ADGroupMembershipErrorInvalidInput,
			"an objectGUID id is required to update an AD group membership", nil,
			map[string]string{"id": id})
	}
	if err := validateADGroupMembershipMembers(input.Members); err != nil {
		return nil, err
	}
	groupForm := strings.TrimSpace(input.Group)
	if groupForm == "" {
		groupForm = prior.Group
	}
	if groupForm == "" {
		groupForm = guid
	}

	observed, err := a.readGroupMembership(ctx, guid)
	if err != nil {
		return nil, err
	}

	resolved, err := a.resolveMemberIdentities(ctx, input.Members)
	if err != nil {
		return nil, err
	}
	deduped := adGroupMembershipDedupeResolved(resolved)
	missing, extras := adGroupMembershipDiff(observed.members, deduped)

	mutated := false
	if len(missing) > 0 {
		mutated = true
		addDNList := adGroupMembershipResolvedMemberDNList(missing)
		if _, aerr := a.runADGroupMembershipEnvelope(ctx, "add_members", buildADGroupMembershipAddBody(guid, addDNList)); aerr != nil {
			cause := adGroupMembershipErrWithContext(aerr, map[string]string{
				"phase":   "add",
				"group":   guid,
				"members": strings.Join(addDNList, ","),
			})
			return a.observedMembershipOrErr(ctx, guid, resolved, groupForm, cause)
		}
	}
	if len(extras) > 0 {
		mutated = true
		if _, rerr := a.runADGroupMembershipEnvelope(ctx, "remove_members", buildADGroupMembershipRemoveBody(guid, extras)); rerr != nil {
			cause := adGroupMembershipErrWithContext(rerr, map[string]string{
				"phase":   "remove",
				"group":   guid,
				"members": strings.Join(extras, ","),
			})
			return a.observedMembershipOrErr(ctx, guid, resolved, groupForm, cause)
		}
	}

	if !mutated {
		// Nothing changed between the fresh read and the desired
		// set: the fresh read is the observed state.
		return adGroupMembershipBuildState(observed, resolved, groupForm), nil
	}

	st, finalObserved, rerr := a.observedMembershipState(ctx, guid, resolved, groupForm)
	if rerr != nil {
		cause := adGroupMembershipErrWithContext(rerr, map[string]string{"phase": "readback", "group": guid})
		return a.observedMembershipOrErr(ctx, guid, resolved, groupForm, cause)
	}
	if missing2, extras2 := adGroupMembershipDiff(finalObserved.members, deduped); len(missing2) > 0 || len(extras2) > 0 {
		return st, adGroupMembershipReadbackMismatchError(guid, missing2, extras2)
	}
	return st, nil
}

// Delete implements ADGroupMembershipClient.Delete: re-read the
// member attribute and remove ALL currently observed members,
// leaving the group empty (the group object itself is never
// touched). An already-gone or already-empty group is success.
func (a *ADGroupMembershipClientImpl) Delete(ctx context.Context, id string) error {
	identity := normalizeADUserGUID(id)
	if identity == "" {
		return NewADGroupMembershipError(ADGroupMembershipErrorInvalidInput,
			"an objectGUID identity is required to empty an AD group membership", nil, nil)
	}
	observed, err := a.readGroupMembership(ctx, identity)
	if err != nil {
		if errors.Is(err, ErrADGroupMembershipNotFound) {
			return nil
		}
		return err
	}
	if len(observed.members) == 0 {
		return nil
	}
	_, aerr := a.runADGroupMembershipEnvelope(ctx, "remove_members", buildADGroupMembershipRemoveBody(observed.id, observed.members))
	if aerr != nil {
		if errors.Is(aerr, ErrADGroupMembershipNotFound) {
			return nil
		}
		return adGroupMembershipErrWithContext(aerr, map[string]string{
			"phase":   "remove",
			"group":   observed.id,
			"members": strings.Join(observed.members, ","),
		})
	}
	return nil
}

// Import implements ADGroupMembershipClient.Import. A braced/
// unbraced GUID, a full DN, a sAMAccountName or a SID all resolve
// through the single Get-ADGroup -Identity lookup; the state group
// carries the supplied identity (GUID inputs normalised) and the
// members are the observed DNs. A missing group surfaces as a typed
// not_found error (unlike Read, import must not silently succeed).
func (a *ADGroupMembershipClientImpl) Import(ctx context.Context, identity string) (*ADGroupMembershipState, error) {
	trimmed := strings.TrimSpace(identity)
	if trimmed == "" {
		return nil, NewADGroupMembershipError(ADGroupMembershipErrorInvalidInput,
			"an objectGUID, distinguished name, sAMAccountName or SID identity is required to import", nil, nil)
	}
	observed, err := a.readGroupMembership(ctx, trimmed)
	if err != nil {
		return nil, err
	}
	return adGroupMembershipBuildState(observed, nil, normalizeADUserGUID(trimmed)), nil
}
