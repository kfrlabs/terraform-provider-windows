// Package winclient: windows_ad_group client (issue #533, ADR-0015).
//
// Every cmdlet runs one-shot under Windows PowerShell 5.1 through
// buildActiveDirectoryScript (active_directory.go): the $__AdCommon
// splat (-Server/-Credential) rides on every call, user-supplied
// scalars reach scripts only through psQuote, and output travels in
// the Emit-OK/Emit-Err envelope. The only stdin line is the provider
// active_directory service password, present only when a username is
// configured and consumed by the foundation prelude; it never enters
// a script, the encoded command, a log or an error message.
//
// Create is a single script: an sAMAccountName preflight (only when
// sam_account_name is configured) that fails with a typed
// already_exists plus an import hint, then New-ADGroup -PassThru and
// a re-read by the new objectGUID with the full property list.
//
// Update applies changes in the order move, rename, Set-ADGroup
// scalars, then a SEPARATE -Clear call, diffing the desired input
// against the prior observed state in Go so only changed parameters
// are sent. Nothing forces replacement: a scope conversion AD
// refuses (for example Global -> DomainLocal on a group with nested
// members) surfaces as a typed error from the Set phase, never as a
// destroy/recreate (replacement would change the SID).
//
// managed_by is multi-form (DN, objectGUID, SID or sAMAccountName)
// while AD stores and returns the manager DN. The diff therefore
// cannot decide a non-DN (or differently spelled DN) form by string
// comparison alone: Create resolves the configured identity first
// and passes the resolved DN to New-ADGroup (a resolution failure
// creates nothing), and Update resolves it before deciding its
// diff. Resolution splits by form (F01/F02, live-proven run
// 2612301832): DN and objectGUID forms go through
// Get-ADObject -Identity, while SID and sAMAccountName forms go
// through an escaped Get-ADObject -LDAPFilter, because
// Get-ADObject -Identity rejects SID and sAMAccountName strings on
// the RSAT module. Both compare the resolved DN to the observed DN
// with ADUserDNSEqual and echo the configured spelling/form into
// the returned state when they denote the same object;
// ResolveManagedBy exposes the same resolution so the provider can
// preserve the configured form across refresh.
// Group membership is out of scope here (future #535).
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Compile-time assertion: ADGroupClientImpl satisfies ADGroupClient.
var _ ADGroupClient = (*ADGroupClientImpl)(nil)

// ADGroupClient defines the contract for managing Active Directory
// group objects over SSH (RSAT ActiveDirectory module, ADR-0015).
//
// Error conventions:
//
//   - Read returns (nil, nil) when the group does not exist; the
//     resource Read handler MUST call resp.State.RemoveResource().
//   - Create and Update follow the ADR-0012 partial-failure
//     contract: on a failure after the object exists (or after part
//     of an update applied), they return the non-nil observed state
//     together with the classified error so the provider can persist
//     it (tainted) and reconcile on the next apply. A failure before
//     anything was applied (notably a preflight already_exists)
//     returns nil state.
//   - Delete treats not_found as success (already gone).
type ADGroupClient interface {
	// Create creates the group (sAMAccountName preflight when
	// configured, then New-ADGroup -PassThru and a re-read by GUID).
	Create(ctx context.Context, input ADGroupInput) (*ADGroupState, error)

	// Read retrieves the group addressed by its objectGUID id.
	// Returns (nil, nil) when the group does not exist.
	Read(ctx context.Context, id string) (*ADGroupState, error)

	// Update applies in-place changes in the order move, rename,
	// Set-ADGroup scalars, then a separate -Clear call, diffing
	// input against prior (observed) state. managed_by is resolved
	// through Get-ADObject before its diff is decided.
	Update(ctx context.Context, id string, prior *ADGroupState, input ADGroupInput) (*ADGroupState, error)

	// Delete removes the group via Remove-ADGroup -Confirm:$false.
	// not_found is treated as success.
	Delete(ctx context.Context, id string) error

	// ResolveManagedBy resolves a managed_by identity in any
	// accepted form (DN, objectGUID, SID or sAMAccountName) to the
	// manager DN AD stores, split by form: DN/GUID via
	// Get-ADObject -Identity, SID/sAMAccountName via an escaped
	// Get-ADObject -LDAPFilter (Get-ADObject -Identity rejects SID
	// and sAMAccountName strings on the RSAT module, live-proven
	// run 2612301832). The provider resource uses it on refresh to
	// preserve the configured form in state when it still denotes
	// the observed manager DN.
	ResolveManagedBy(ctx context.Context, value string) (string, error)

	// Import resolves a group by objectGUID (braced or unbraced),
	// distinguished name, sAMAccountName or SID — a single
	// Get-ADGroup -Identity lookup serves all these forms.
	Import(ctx context.Context, identity string) (*ADGroupState, error)
}

// ADGroupClientImpl is the PowerShell/SSH-backed ADGroupClient. It
// wraps the shared *Client and snapshots its Active Directory
// configuration, mirroring ADUserClientImpl.
type ADGroupClientImpl struct {
	c   *Client
	cfg ActiveDirectoryConfig
}

// NewWindowsADGroupClient constructs an ADGroupClientImpl wrapping
// the given SSH Client.
func NewWindowsADGroupClient(c *Client) *ADGroupClientImpl {
	impl := &ADGroupClientImpl{c: c}
	if c != nil {
		impl.cfg = c.cfg.ActiveDirectory
	}
	return impl
}

// ---------------------------------------------------------------------------
// PowerShell helpers shared by every windows_ad_group script
// ---------------------------------------------------------------------------

// adGroupPropertiesPS is the explicit Get-ADGroup -Properties list:
// the default property set is insufficient (scope/category, managedBy
// and home page are not in it by default).
const adGroupPropertiesPS = "@('ObjectGUID','SID','DistinguishedName','Name','SamAccountName','GroupScope','GroupCategory','Description','DisplayName','HomePage','ManagedBy')"

// adGroupPsHelpers is prepended to every windows_ad_group body. It
// defines the string-or-empty projection helper and Get-ADGroupData,
// the normalised projection every read-shaped script emits.
//
// NOTE: this constant uses a Go raw string; PowerShell backtick
// escapes must not appear in the body.
const adGroupPsHelpers = `
function Get-ADStr($v) {
  if ($null -eq $v) { return '' }
  return [string]$v
}
function Get-ADGroupData($Group) {
  return [ordered]@{
    object_guid        = $Group.ObjectGuid.ToString('D')
    distinguished_name = (Get-ADStr $Group.DistinguishedName)
    sid                = (Get-ADStr $Group.SID.Value)
    name               = (Get-ADStr $Group.Name)
    sam_account_name   = (Get-ADStr $Group.SamAccountName)
    group_scope        = [string]$Group.GroupScope
    group_category     = [string]$Group.GroupCategory
    description        = (Get-ADStr $Group.Description)
    display_name       = (Get-ADStr $Group.DisplayName)
    home_page          = (Get-ADStr $Group.HomePage)
    managed_by         = (Get-ADStr $Group.ManagedBy)
  }
}
`

// ---------------------------------------------------------------------------
// Attribute tables (clearable plain strings)
// ---------------------------------------------------------------------------

// adGroupStringField binds one clearable plain-string attribute to
// its New-/Set-ADGroup parameter name and the LDAP display name used
// by Set-ADGroup -Clear. managed_by is deliberately NOT in this table:
// its multi-form identity needs resolution before a diff can be
// decided (see adGroupUpdateDiff and Update).
type adGroupStringField struct {
	get   func(*ADGroupInput) string
	prior func(*ADGroupState) string
	param string
	clear string
}

// adGroupStringFields is the clearable plain-string attribute table.
var adGroupStringFields = []adGroupStringField{
	{func(i *ADGroupInput) string { return i.Description }, func(s *ADGroupState) string { return s.Description }, "Description", "description"},
	{func(i *ADGroupInput) string { return i.HomePage }, func(s *ADGroupState) string { return s.HomePage }, "HomePage", "wWWHomePage"},
}

// ---------------------------------------------------------------------------
// Envelope plumbing (mirrors ADUserClientImpl, typed here)
// ---------------------------------------------------------------------------

// mapADGroupKind translates a PS-side kind string onto an
// ADGroupErrorKind. The foundation kinds pass through unchanged;
// unknown values fall through to unknown.
func mapADGroupKind(k string) ADGroupErrorKind {
	switch ADGroupErrorKind(k) {
	case ADGroupErrorNotFound,
		ADGroupErrorAlreadyExists,
		ADGroupErrorPermission,
		ADGroupErrorServerUnreachable,
		ADGroupErrorAuthentication,
		ADGroupErrorInvalidInput,
		ADGroupErrorModuleMissing:
		return ADGroupErrorKind(k)
	default:
		return ADGroupErrorUnknown
	}
}

// adGroupStdin composes the stdin document: the single line is the
// provider active_directory service password, present only when a
// username is configured (the foundation prelude consumes it in
// exactly that case). No group attribute travels on stdin.
func (a *ADGroupClientImpl) adGroupStdin() string {
	if a.cfg.Username != "" {
		return a.cfg.Password + "\n"
	}
	return ""
}

// runADGroupEnvelope executes body under the shared AD prelude
// through runEnvelope and maps the result onto *ADGroupError.
// Transport/timeout failures stay unknown.
func (a *ADGroupClientImpl) runADGroupEnvelope(ctx context.Context, op, body string) (*Envelope, *ADGroupError) {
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
		op, script, a.adGroupStdin(), baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage != EnvelopeStageRemote {
		return resp, NewADGroupError(ADGroupErrorUnknown, eerr.Message, eerr.Cause, eerr.Context)
	}
	return resp, NewADGroupError(mapADGroupKind(eerr.RemoteKind), eerr.Message, nil, eerr.Context)
}

// ---------------------------------------------------------------------------
// Read payload parsing
// ---------------------------------------------------------------------------

// adGroupPayload is the JSON shape emitted by Get-ADGroupData.
type adGroupPayload struct {
	ObjectGUID        string `json:"object_guid"`
	DistinguishedName string `json:"distinguished_name"`
	SID               string `json:"sid"`
	Name              string `json:"name"`
	SamAccountName    string `json:"sam_account_name"`
	GroupScope        string `json:"group_scope"`
	GroupCategory     string `json:"group_category"`
	Description       string `json:"description"`
	DisplayName       string `json:"display_name"`
	HomePage          string `json:"home_page"`
	ManagedBy         string `json:"managed_by"`
}

// parseADGroupPayload deserialises a Get-ADGroupData payload into an
// ADGroupState. Normalisation: id is the unbraced lowercase
// objectGUID (normalizeADUserGUID, shared with windows_ad_user);
// path is the parent DN of distinguished_name (adUserParentDN,
// escaped commas respected).
func parseADGroupPayload(op string, data json.RawMessage) (*ADGroupState, error) {
	var p adGroupPayload
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, NewADGroupError(ADGroupErrorUnknown,
			fmt.Sprintf("decode AD group response for %q: %v", op, err), err, nil)
	}
	if strings.TrimSpace(p.ObjectGUID) == "" {
		return nil, NewADGroupError(ADGroupErrorUnknown,
			fmt.Sprintf("AD group response for %q has an empty object_guid", op), nil, nil)
	}

	return &ADGroupState{
		ID:                normalizeADUserGUID(p.ObjectGUID),
		DistinguishedName: p.DistinguishedName,
		SID:               p.SID,
		Name:              p.Name,
		SamAccountName:    p.SamAccountName,
		Scope:             p.GroupScope,
		Category:          p.GroupCategory,
		Path:              adUserParentDN(p.DistinguishedName),
		Description:       p.Description,
		DisplayName:       p.DisplayName,
		HomePage:          p.HomePage,
		ManagedBy:         p.ManagedBy,
	}, nil
}

// adGroupResolvePayload is the JSON shape emitted by the managed_by
// resolution body.
type adGroupResolvePayload struct {
	DistinguishedName string `json:"distinguished_name"`
}

// parseADGroupResolvePayload deserialises the resolution payload.
func parseADGroupResolvePayload(op string, data json.RawMessage) (string, error) {
	var p adGroupResolvePayload
	if err := json.Unmarshal(data, &p); err != nil {
		return "", NewADGroupError(ADGroupErrorUnknown,
			fmt.Sprintf("decode AD group managed_by resolution for %q: %v", op, err), err, nil)
	}
	if strings.TrimSpace(p.DistinguishedName) == "" {
		return "", NewADGroupError(ADGroupErrorUnknown,
			fmt.Sprintf("AD group managed_by resolution for %q returned an empty distinguished_name", op), nil, nil)
	}
	return p.DistinguishedName, nil
}

// normalizeADGroupIdentity prepares a read/import identity: braced or
// bare GUIDs are normalised to the unbraced lowercase form the state
// id uses; DNs, sAMAccountNames and SIDs pass through trimmed.
func normalizeADGroupIdentity(s string) string {
	return normalizeADUserGUID(s)
}

// ---------------------------------------------------------------------------
// Script builders
// ---------------------------------------------------------------------------

// buildADGroupCreateBody renders the preflight + New-ADGroup script:
// when sam_account_name is configured, a Get-ADGroup -Identity
// preflight fails with already_exists plus an import hint; then
// New-ADGroup runs with -PassThru and the created object is re-read
// by GUID with the full property list and emitted. Empty-string
// parameters are omitted (AD defaults apply).
func buildADGroupCreateBody(input ADGroupInput) string {
	var b strings.Builder
	b.WriteString(adGroupPsHelpers)

	if input.SamAccountName != nil && *input.SamAccountName != "" {
		b.WriteString("$__existing = $null\n")
		fmt.Fprintf(&b, "try { $__existing = Get-ADGroup @__AdCommon -Identity %s -ErrorAction Stop } catch {\n", psQuote(*input.SamAccountName))
		b.WriteString("  $__k = Classify-ActiveDirectory $_.Exception.Message\n")
		b.WriteString("  if ($__k -ne 'not_found') { Emit-Err $__k $_.Exception.Message @{ step = 'preflight_sam' }; return }\n")
		b.WriteString("}\n")
		b.WriteString("if ($null -ne $__existing) { Emit-Err 'already_exists' 'a group with the same sAMAccountName already exists in Active Directory; remove the conflicting group or use terraform import to bring it under management instead of creating a duplicate' @{ step = 'preflight_sam' }; return }\n")
	}

	fmt.Fprintf(&b, "$__params = @{ Name = %s; GroupScope = %s; PassThru = $true; ErrorAction = 'Stop' }\n",
		psQuote(input.Name), psQuote(input.Scope))
	addParam := func(param, lit string) {
		fmt.Fprintf(&b, "$__params[%s] = %s\n", psQuote(param), lit)
	}
	if input.SamAccountName != nil && *input.SamAccountName != "" {
		addParam("SamAccountName", psQuote(*input.SamAccountName))
	}
	if input.Category != nil && *input.Category != "" {
		addParam("GroupCategory", psQuote(*input.Category))
	}
	if input.Path != nil && *input.Path != "" {
		addParam("Path", psQuote(*input.Path))
	}
	if input.DisplayName != nil && *input.DisplayName != "" {
		addParam("DisplayName", psQuote(*input.DisplayName))
	}
	for _, f := range adGroupStringFields {
		if v := f.get(&input); v != "" {
			addParam(f.param, psQuote(v))
		}
	}
	if input.ManagedBy != "" {
		addParam("ManagedBy", psQuote(input.ManagedBy))
	}

	b.WriteString("$__created = New-ADGroup @__AdCommon @__params\n")
	fmt.Fprintf(&b, "$__fresh = Get-ADGroup @__AdCommon -Identity $__created.ObjectGuid -Properties %s -ErrorAction Stop\n", adGroupPropertiesPS)
	b.WriteString("Emit-OK (Get-ADGroupData $__fresh)\n")
	return b.String()
}

// buildADGroupReadBody renders the single Get-ADGroup read with the
// explicit property list.
func buildADGroupReadBody(identity string) string {
	return adGroupPsHelpers + fmt.Sprintf(`
$__g = Get-ADGroup @__AdCommon -Identity %s -Properties %s -ErrorAction Stop
Emit-OK (Get-ADGroupData $__g)
`, psQuote(identity), adGroupPropertiesPS)
}

// buildADGroupMoveBody renders Move-ADObject. The object is resolved
// fresh by GUID in the same script so the move never addresses a
// stale DN.
func buildADGroupMoveBody(identity, targetPath string) string {
	return adGroupPsHelpers + fmt.Sprintf(`
$__g = Get-ADGroup @__AdCommon -Identity %s -ErrorAction Stop
Move-ADObject @__AdCommon -Identity $__g.DistinguishedName -TargetPath %s -ErrorAction Stop
Emit-OK @{ moved = $true }
`, psQuote(identity), psQuote(targetPath))
}

// buildADGroupRenameBody renders Rename-ADObject by the freshly
// resolved DN (rename/move always address the object by GUID first,
// never by a stale planned DN).
func buildADGroupRenameBody(identity, newName string) string {
	return adGroupPsHelpers + fmt.Sprintf(`
$__g = Get-ADGroup @__AdCommon -Identity %s -ErrorAction Stop
Rename-ADObject @__AdCommon -Identity $__g.DistinguishedName -NewName %s -ErrorAction Stop
Emit-OK @{ renamed = $true }
`, psQuote(identity), psQuote(newName))
}

// adGroupSIDRegex recognises a SID string (S-1-<authority> with one
// or more -<subauthority> groups), used to split managed_by
// resolution by form (adUserGUIDRegex in ad_user.go is the GUID
// precedent). Get-ADObject -Identity rejects SID strings on the
// RSAT module (live-proven run 2612301832), so the SID form takes
// the -LDAPFilter branch below.
var adGroupSIDRegex = regexp.MustCompile(`^[Ss]-1-\d+(-\d+)+$`)

// buildADGroupResolveManagedByBody renders the managed_by identity
// resolution, split by form on the trimmed identity (F01/F02,
// live-proven run 2612301832): DN and objectGUID (braced or bare)
// forms keep the Get-ADObject -Identity lookup, while SID and
// sAMAccountName forms — which Get-ADObject -Identity rejects on
// the RSAT module — resolve through an escaped -LDAPFilter
// ((objectSid=<value>) / (sAMAccountName=<value>)). The value
// reaches the script only via psQuote (the filter whole, exactly
// like the UPN preflight in ad_user.go; the identity itself as the
// $__id data variable used by the null guard), LDAP metachars are
// escaped via escapeLDAPFilterValue, and -Filter interpolation is
// never used (ADR-0015). Get-ADObject -LDAPFilter returns $null on
// no match instead of throwing, so the LDAPFilter branches guard
// $null with a throw whose "cannot find an object" wording maps to
// not_found in Classify-ActiveDirectory (active_directory.go),
// preserving the error kind the -Identity branch produced. The
// resolved distinguished name is emitted for comparison against
// the observed managedBy DN.
func buildADGroupResolveManagedByBody(identity string) string {
	trimmed := strings.TrimSpace(identity)
	_, isDN := CanonicalADUserDN(trimmed)
	strippedGUID := trimmed
	if strings.HasPrefix(strippedGUID, "{") && strings.HasSuffix(strippedGUID, "}") && len(strippedGUID) >= 2 {
		strippedGUID = strippedGUID[1 : len(strippedGUID)-1]
	}
	if isDN || adUserGUIDRegex.MatchString(strippedGUID) {
		return adGroupPsHelpers + fmt.Sprintf(`
$__o = Get-ADObject @__AdCommon -Identity %s -ErrorAction Stop
Emit-OK @{ distinguished_name = [string]$__o.DistinguishedName }
`, psQuote(trimmed))
	}
	filterAttr := "sAMAccountName"
	if adGroupSIDRegex.MatchString(trimmed) {
		filterAttr = "objectSid"
	}
	filter := "(" + filterAttr + "=" + escapeLDAPFilterValue(trimmed) + ")"
	return adGroupPsHelpers + fmt.Sprintf(`
$__id = %s
$__o = Get-ADObject @__AdCommon -LDAPFilter %s -ErrorAction Stop
if ($null -eq $__o) { throw ('Cannot find an object with identity: ' + $__id) }
Emit-OK @{ distinguished_name = [string]$__o.DistinguishedName }
`, psQuote(trimmed), psQuote(filter))
}

// buildADGroupSetBody renders the scalar Set-ADGroup call from
// pre-rendered parameter lines (each line is a Go-built
// `$__params[<ps-quoted param>] = <lit>` assignment; every literal
// passed through psQuote by the diff builder).
func buildADGroupSetBody(identity string, paramLines []string) string {
	var b strings.Builder
	b.WriteString(adGroupPsHelpers)
	b.WriteString("$__params = @{}\n")
	for _, line := range paramLines {
		b.WriteString(line)
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "if ($__params.Count -gt 0) { Set-ADGroup @__AdCommon -Identity %s @__params -ErrorAction Stop }\n", psQuote(identity))
	b.WriteString("Emit-OK @{ set = $true }\n")
	return b.String()
}

// buildADGroupClearBody renders the separate -Clear Set-ADGroup call.
// A parameter and its -Clear cannot coexist in one call, hence the
// dedicated script. LDAP names are internal constants, still rendered
// through psQuoteList.
func buildADGroupClearBody(identity string, clears []string) string {
	return adGroupPsHelpers + fmt.Sprintf(`
Set-ADGroup @__AdCommon -Identity %s -Clear %s -ErrorAction Stop
Emit-OK @{ cleared = $true }
`, psQuote(identity), psQuoteList(clears))
}

// buildADGroupDeleteBody renders Remove-ADGroup -Confirm:$false.
func buildADGroupDeleteBody(identity string) string {
	return adGroupPsHelpers + fmt.Sprintf(`
Remove-ADGroup @__AdCommon -Identity %s -Confirm:$false -ErrorAction Stop
Emit-OK @{ deleted = $true }
`, psQuote(identity))
}

// ---------------------------------------------------------------------------
// Update diff
// ---------------------------------------------------------------------------

// adGroupUpdateDiff computes the Set-ADGroup parameter lines and the
// -Clear LDAP names for an update, diffing input against prior
// observed state. Only changed values produce parameters; clearable
// plain strings going non-empty -> "" produce clears (description,
// home_page, managedBy). Pointer fields (category, sam_account_name,
// display_name) that are nil/empty produce no diff: they are
// non-clearable, so omission leaves the observed value unchanged.
//
// managed_by is special: when the configured value is non-empty and
// differs from prior state as a string and is not DN-equal to it, the
// diff cannot yet decide (the configured form may be a GUID, SID or
// sAMAccountName denoting the same object whose DN is stored), so
// resolveManagedBy reports true and the caller resolves the identity
// through Get-ADObject and decides with adGroupManagedByResolvedEqual
// before adding the ManagedBy parameter itself.
func adGroupUpdateDiff(prior *ADGroupState, input ADGroupInput) (paramLines []string, clears []string, resolveManagedBy bool) {
	addSet := func(param, lit string) {
		paramLines = append(paramLines, "$__params["+psQuote(param)+"] = "+lit)
	}

	if input.Scope != "" && input.Scope != prior.Scope {
		addSet("GroupScope", psQuote(input.Scope))
	}
	if input.Category != nil && *input.Category != "" && *input.Category != prior.Category {
		addSet("GroupCategory", psQuote(*input.Category))
	}
	if input.SamAccountName != nil && *input.SamAccountName != "" && *input.SamAccountName != prior.SamAccountName {
		addSet("SamAccountName", psQuote(*input.SamAccountName))
	}
	if input.DisplayName != nil && *input.DisplayName != "" && *input.DisplayName != prior.DisplayName {
		addSet("DisplayName", psQuote(*input.DisplayName))
	}

	for _, f := range adGroupStringFields {
		iv, pv := f.get(&input), f.prior(prior)
		if iv == pv {
			continue
		}
		if iv != "" {
			addSet(f.param, psQuote(iv))
		} else {
			clears = append(clears, f.clear)
		}
	}

	// managed_by: exact match and DN-spelling-only differences are
	// no-ops (F19); "" against a non-empty prior is a clear; anything
	// else needs identity resolution before the diff is decided.
	if input.ManagedBy != prior.ManagedBy {
		switch {
		case input.ManagedBy == "":
			clears = append(clears, "managedBy")
		case ADUserDNSEqual(input.ManagedBy, prior.ManagedBy):
			// Same DN, different spelling: no Set, no resolve.
		default:
			resolveManagedBy = true
		}
	}

	return paramLines, clears, resolveManagedBy
}

// adGroupManagedByResolvedEqual reports whether a resolved manager DN
// denotes the same object as the observed managedBy DN (canonical DN
// equality, ADUserDNSEqual). An empty observed value is equal only to
// an empty resolved value, which resolution never returns.
func adGroupManagedByResolvedEqual(resolvedDN, observedDN string) bool {
	return ADUserDNSEqual(resolvedDN, observedDN)
}

// ---------------------------------------------------------------------------
// CRUD operations
// ---------------------------------------------------------------------------

// readByIdentity is the internal read: a single Get-ADGroup with the
// explicit property list. A missing object surfaces as a typed
// not_found error (public Read and callers convert as needed).
func (a *ADGroupClientImpl) readByIdentity(ctx context.Context, identity string) (*ADGroupState, error) {
	identity = normalizeADGroupIdentity(identity)
	if identity == "" {
		return nil, NewADGroupError(ADGroupErrorInvalidInput,
			"an objectGUID, distinguished name, sAMAccountName or SID identity is required", nil, nil)
	}
	resp, aerr := a.runADGroupEnvelope(ctx, "read", buildADGroupReadBody(identity))
	if aerr != nil {
		return nil, aerr
	}
	return parseADGroupPayload("read", resp.Data)
}

// observedOrErr is the ADR-0012 partial-failure fetch: after a failed
// phase it re-reads the object and returns the observed state alongside
// the original classified error. When the fetch itself fails it returns
// the error only, and the provider keeps the prior state.
func (a *ADGroupClientImpl) observedOrErr(ctx context.Context, identity string, cause *ADGroupError) (*ADGroupState, error) {
	if observed, rerr := a.readByIdentity(ctx, identity); rerr == nil && observed != nil {
		return observed, cause
	}
	return nil, cause
}

// ResolveManagedBy implements ADGroupClient.ResolveManagedBy.
func (a *ADGroupClientImpl) ResolveManagedBy(ctx context.Context, value string) (string, error) {
	return a.resolveManagedByDN(ctx, value)
}

// resolveManagedByDN is the shared managed_by resolution body: it
// resolves any accepted form (DN, objectGUID, SID or
// sAMAccountName) to the manager DN AD stores, split by form
// (DN/GUID via Get-ADObject -Identity; SID/sAMAccountName via an
// escaped Get-ADObject -LDAPFilter, because Get-ADObject -Identity
// rejects SID and sAMAccountName strings on the RSAT module —
// live-proven run 2612301832). Create, Update and the provider's
// refresh preservation all resolve through this one helper so the
// three paths cannot drift apart.
func (a *ADGroupClientImpl) resolveManagedByDN(ctx context.Context, value string) (string, error) {
	if strings.TrimSpace(value) == "" {
		return "", NewADGroupError(ADGroupErrorInvalidInput,
			"a managed_by identity (DN, objectGUID, SID or sAMAccountName) is required to resolve the manager", nil, nil)
	}
	resp, aerr := a.runADGroupEnvelope(ctx, "resolve_managed_by", buildADGroupResolveManagedByBody(value))
	if aerr != nil {
		return "", aerr
	}
	dn, err := parseADGroupResolvePayload("resolve_managed_by", resp.Data)
	if err != nil {
		return "", asADGroupError(err)
	}
	return dn, nil
}

// Create implements ADGroupClient.Create. A configured managed_by
// is resolved to its DN first and only the resolved DN reaches
// New-ADGroup; the configured form is echoed into the returned
// state when the observed manager DN denotes the same object.
func (a *ADGroupClientImpl) Create(ctx context.Context, input ADGroupInput) (*ADGroupState, error) {
	if input.Name == "" || input.Scope == "" {
		return nil, NewADGroupError(ADGroupErrorInvalidInput,
			"name and scope are required to create an Active Directory group", nil, nil)
	}
	sam := ""
	if input.SamAccountName != nil {
		sam = *input.SamAccountName
	}

	// Resolve a configured managed_by before creating anything:
	// New-ADGroup receives the resolved DN (a raw SID/GUID/sAM form
	// is not a valid -ManagedBy value to rely on), and a resolution
	// failure is a typed error with no group created. No manager
	// configured means no resolution call.
	configuredManagedBy := input.ManagedBy
	resolvedManagedByDN := ""
	createInput := input
	if configuredManagedBy != "" {
		resolvedDN, rerr := a.resolveManagedByDN(ctx, configuredManagedBy)
		if rerr != nil {
			return nil, rerr
		}
		resolvedManagedByDN = resolvedDN
		createInput.ManagedBy = resolvedDN
	}

	resp, aerr := a.runADGroupEnvelope(ctx, "create", buildADGroupCreateBody(createInput))
	if aerr != nil {
		if errors.Is(aerr, ErrADGroupAlreadyExists) {
			// Preflight/race already_exists: error-only, nil
			// state (nothing new was created by this apply). The
			// provider layer adds the terraform import hint.
			return nil, aerr
		}
		// Any other create-envelope failure may still have created
		// the object (notably a failure of the bundled
		// post-New-ADGroup re-read). Per ADR-0012, attempt a
		// by-sAMAccountName readback when one was configured and
		// return the observed state with the classified error when
		// the object exists; without a configured sAMAccountName
		// there is no stable readback identity, so the failure
		// stays error-only.
		if sam != "" {
			st, rerr := a.observedOrErr(ctx, sam, aerr)
			if st != nil && resolvedManagedByDN != "" && adGroupManagedByResolvedEqual(resolvedManagedByDN, st.ManagedBy) {
				st.ManagedBy = configuredManagedBy
			}
			return st, rerr
		}
		return nil, aerr
	}
	created, err := parseADGroupPayload("create", resp.Data)
	if err != nil {
		if sam != "" {
			st, rerr := a.observedOrErr(ctx, sam, asADGroupError(err))
			if st != nil && resolvedManagedByDN != "" && adGroupManagedByResolvedEqual(resolvedManagedByDN, st.ManagedBy) {
				st.ManagedBy = configuredManagedBy
			}
			return st, rerr
		}
		return nil, asADGroupError(err)
	}
	if resolvedManagedByDN != "" && adGroupManagedByResolvedEqual(resolvedManagedByDN, created.ManagedBy) {
		created.ManagedBy = configuredManagedBy
	}
	return created, nil
}

// Read implements ADGroupClient.Read. It returns (nil, nil) when the
// group does not exist.
func (a *ADGroupClientImpl) Read(ctx context.Context, id string) (*ADGroupState, error) {
	st, err := a.readByIdentity(ctx, id)
	if err != nil {
		if errors.Is(err, ErrADGroupNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return st, nil
}

// Update implements ADGroupClient.Update. Phases run in the order
// move, rename, managed_by resolution (decision only), Set-ADGroup
// scalars, then a separate -Clear call; the first failure stops the
// sequence and returns the observed state with the classified error
// (ADR-0012).
func (a *ADGroupClientImpl) Update(ctx context.Context, id string, prior *ADGroupState, input ADGroupInput) (*ADGroupState, error) {
	if prior == nil {
		return nil, NewADGroupError(ADGroupErrorInvalidInput,
			"prior state is required to diff an Active Directory group update", nil,
			map[string]string{"id": id})
	}
	guid := normalizeADUserGUID(id)
	if guid == "" {
		guid = prior.ID
	}

	// (1) Move when the planned path differs from prior state. The
	// comparison is DN-canonical (F19): AD returns the escaped
	// canonical form, so a spelling-only difference (bare "#" vs
	// "\#") must not move the object.
	if input.Path != nil && *input.Path != "" && !ADUserDNSEqual(*input.Path, prior.Path) {
		if _, merr := a.runADGroupEnvelope(ctx, "move", buildADGroupMoveBody(guid, *input.Path)); merr != nil {
			return a.observedOrErr(ctx, guid, merr)
		}
	}

	// (2) Rename when the CN differs (exact comparison: a casing
	// change renames to the planned casing, then converges).
	if input.Name != prior.Name {
		if _, rerr := a.runADGroupEnvelope(ctx, "rename", buildADGroupRenameBody(guid, input.Name)); rerr != nil {
			return a.observedOrErr(ctx, guid, rerr)
		}
	}

	// (3) Diff the scalars/clears, then resolve managed_by when the
	// diff deferred to identity resolution: resolution is split by
	// form (DN/GUID via Get-ADObject -Identity; SID/sAMAccountName
	// via an escaped Get-ADObject -LDAPFilter, because
	// Get-ADObject -Identity rejects SID and sAMAccountName
	// strings on the RSAT module — live-proven run 2612301832) and
	// returns the manager DN AD stores. Same object -> ignore the
	// diff; different object -> set the resolved DN. Either way
	// the configured spelling/form is echoed into the returned
	// state when the final observed DN denotes the resolved
	// object.
	paramLines, clears, resolveManagedBy := adGroupUpdateDiff(prior, input)
	resolvedManagedByDN := ""
	managedByResolved := false
	if resolveManagedBy {
		resolvedDN, rerr := a.resolveManagedByDN(ctx, input.ManagedBy)
		if rerr != nil {
			return a.observedOrErr(ctx, guid, asADGroupError(rerr))
		}
		resolvedManagedByDN = resolvedDN
		managedByResolved = true
		if !adGroupManagedByResolvedEqual(resolvedDN, prior.ManagedBy) {
			paramLines = append(paramLines, "$__params["+psQuote("ManagedBy")+"] = "+psQuote(resolvedDN))
		}
	}

	// (4) Changed scalars in one Set-ADGroup call, then a SEPARATE
	// -Clear call (a parameter and its -Clear cannot coexist in one
	// call). A refused scope conversion fails here with a typed
	// error and the observed state; it never replaces the group.
	if len(paramLines) > 0 {
		if _, serr := a.runADGroupEnvelope(ctx, "update", buildADGroupSetBody(guid, paramLines)); serr != nil {
			return a.observedOrErr(ctx, guid, serr)
		}
	}
	if len(clears) > 0 {
		if _, cerr := a.runADGroupEnvelope(ctx, "update_clear", buildADGroupClearBody(guid, clears)); cerr != nil {
			return a.observedOrErr(ctx, guid, cerr)
		}
	}

	final, rerr := a.readByIdentity(ctx, guid)
	if rerr != nil {
		return a.observedOrErr(ctx, guid, asADGroupError(rerr))
	}
	if managedByResolved && adGroupManagedByResolvedEqual(resolvedManagedByDN, final.ManagedBy) {
		final.ManagedBy = input.ManagedBy
	}
	return final, nil
}

// asADGroupError normalises an error from readByIdentity (already a
// *ADGroupError in practice) for observedOrErr's cause parameter.
func asADGroupError(err error) *ADGroupError {
	var aerr *ADGroupError
	if errors.As(err, &aerr) {
		return aerr
	}
	return NewADGroupError(ADGroupErrorUnknown, err.Error(), err, nil)
}

// Delete implements ADGroupClient.Delete. not_found is success.
func (a *ADGroupClientImpl) Delete(ctx context.Context, id string) error {
	identity := normalizeADGroupIdentity(id)
	if identity == "" {
		return NewADGroupError(ADGroupErrorInvalidInput,
			"an objectGUID identity is required to delete an Active Directory group", nil, nil)
	}
	_, aerr := a.runADGroupEnvelope(ctx, "delete", buildADGroupDeleteBody(identity))
	if aerr != nil {
		if errors.Is(aerr, ErrADGroupNotFound) {
			return nil
		}
		return aerr
	}
	return nil
}

// Import implements ADGroupClient.Import. A braced/unbraced GUID, a
// full DN, a sAMAccountName or a SID all resolve through the single
// Get-ADGroup -Identity lookup. A missing object surfaces as a typed
// not_found error (unlike Read, import must not silently succeed).
func (a *ADGroupClientImpl) Import(ctx context.Context, identity string) (*ADGroupState, error) {
	return a.readByIdentity(ctx, identity)
}
