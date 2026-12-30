// Package winclient: windows_ad_organizational_unit client (issue #532, ADR-0015).
//
// Every cmdlet runs one-shot under Windows PowerShell 5.1 through
// buildActiveDirectoryScript (active_directory.go): the $__AdCommon
// splat (-Server/-Credential) rides on every call, user-supplied
// scalars reach scripts only through psQuote, and output travels in
// the Emit-OK/Emit-Err envelope. The only stdin line is the provider
// active_directory service password, when a username is configured
// (consumed by the foundation prelude); this resource has no secret
// of its own, so neither password ever enters a script, the encoded
// command, a log or an error message.
//
// Create is a single script: target resolution (configured Path, or
// the domain root from Get-ADDomain), an escaped -LDAPFilter
// preflight scoped to that target, New-ADOrganizationalUnit with a
// splat (ProtectedFromAccidentalDeletion always explicit), and a
// re-read with the explicit property list (ProtectedFromAccidental-
// Deletion only comes back when requested in -Properties, lab-
// verified 2026-12-30).
//
// Update runs its phases in order: unprotect-for-move (only when a
// move is needed on a protected OU), move, rename, scalar Set, a
// separate -Clear, and finally the target protection value (re-
// protect after an unprotect-for-move, or set when it changes). A
// rename of a protected OU needs no unprotection (lab-verified
// 2026-12-30: Rename-ADObject succeeds on a protected OU, DN changes,
// GUID and protection unchanged). A failure after a phase applied
// returns the observed state with the classified error (ADR-0012);
// after an unprotect-for-move, a best-effort re-protect is attempted
// before the observed state is fetched, so the observed state
// reflects reality either way.
//
// Delete re-resolves the OU by GUID, refuses protected or non-empty
// OUs with dedicated typed kinds (never a recursive delete), and
// otherwise removes it with -Confirm:$false.
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Compile-time assertion: ADOrganizationalUnitClientImpl satisfies
// ADOrganizationalUnitClient.
var _ ADOrganizationalUnitClient = (*ADOrganizationalUnitClientImpl)(nil)

// ADOrganizationalUnitClient defines the contract for managing
// Active Directory organizational units over SSH (RSAT
// ActiveDirectory module, ADR-0015).
//
// Error conventions:
//
//   - Read returns (nil, nil) when the OU does not exist; the
//     resource Read handler MUST call resp.State.RemoveResource().
//   - Create and Update follow the ADR-0012 partial-failure
//     contract: on a failure after the object exists (or after part
//     of an update applied), they return the non-nil observed state
//     together with the classified error so the provider can persist
//     it (tainted) and reconcile on the next apply. A failure before
//     anything was applied returns nil state.
//   - Delete treats not_found as success (already gone) and refuses
//     protected/non-empty OUs with typed errors without attempting
//     a remove.
//   - Import surfaces a typed not_found (unlike Read, an import of a
//     missing OU must not silently succeed).
type ADOrganizationalUnitClient interface {
	// Create creates the OU: preflight (escaped -LDAPFilter lookup
	// scoped to the target parent), then
	// New-ADOrganizationalUnit -PassThru, then a re-read.
	Create(ctx context.Context, input ADOrganizationalUnitInput) (*ADOrganizationalUnitState, error)

	// Read retrieves the OU addressed by its objectGUID id.
	// Returns (nil, nil) when the OU does not exist.
	Read(ctx context.Context, id string) (*ADOrganizationalUnitState, error)

	// Update applies in-place changes in phase order
	// (unprotect-for-move, move, rename, Set-ADOU scalars, a
	// separate -Clear, target protection last), diffing input
	// against prior (observed) state.
	Update(ctx context.Context, id string, prior *ADOrganizationalUnitState, input ADOrganizationalUnitInput) (*ADOrganizationalUnitState, error)

	// Delete removes the OU via Remove-ADOrganizationalUnit
	// -Confirm:$false after protected/non-empty guards.
	// not_found is treated as success.
	Delete(ctx context.Context, id string) error

	// Import resolves an OU by objectGUID (braced or unbraced) or
	// distinguished name — a single
	// Get-ADOrganizationalUnit -Identity lookup serves both forms.
	Import(ctx context.Context, identity string) (*ADOrganizationalUnitState, error)
}

// ADOrganizationalUnitClientImpl is the PowerShell/SSH-backed
// ADOrganizationalUnitClient. It wraps the shared *Client and
// snapshots its Active Directory configuration, mirroring
// ADUserClientImpl.
type ADOrganizationalUnitClientImpl struct {
	c   *Client
	cfg ActiveDirectoryConfig
}

// NewWindowsADOrganizationalUnitClient constructs an
// ADOrganizationalUnitClientImpl wrapping the given SSH Client.
func NewWindowsADOrganizationalUnitClient(c *Client) *ADOrganizationalUnitClientImpl {
	impl := &ADOrganizationalUnitClientImpl{c: c}
	if c != nil {
		impl.cfg = c.cfg.ActiveDirectory
	}
	return impl
}

// ---------------------------------------------------------------------------
// PowerShell helpers shared by every windows_ad_organizational_unit script
// ---------------------------------------------------------------------------

// adOUPropertiesPS is the explicit Get-ADOrganizationalUnit
// -Properties list every read carries. The protection flag must be
// listed: without -Properties it reads back empty
// (lab-verified 2026-12-30).
const adOUPropertiesPS = "@('ObjectGUID','DistinguishedName','Name','Description','DisplayName','ManagedBy','StreetAddress','City','State','PostalCode','Country','ProtectedFromAccidentalDeletion')"

// adOUPropertiesProtectedPS is the reduced property list the delete
// script resolves the OU with (protection flag plus the DN the
// children probe and the remove need).
const adOUPropertiesProtectedPS = "@('ObjectGUID','DistinguishedName','ProtectedFromAccidentalDeletion')"

// adOUPsHelpers is prepended to every OU body. It defines the
// string-or-empty projection helper and Get-ADOUData, the
// normalised projection every read-shaped script emits. The street
// value is read from StreetAddress with a fallback to the LDAP
// attribute name Street: the OU class stores it in the LDAP
// "street" attribute (lab-verified), and either property spelling
// must surface the configured value.
const adOUPsHelpers = `
function Get-ADStr($v) {
  if ($null -eq $v) { return '' }
  return [string]$v
}
function Get-ADOUData($OU) {
  $__street = $OU.StreetAddress
  if ($null -eq $__street) { $__street = $OU.Street }
  return [ordered]@{
    object_guid  = $OU.ObjectGuid.ToString('D')
    distinguished_name = (Get-ADStr $OU.DistinguishedName)
    name         = (Get-ADStr $OU.Name)
    description  = (Get-ADStr $OU.Description)
    display_name = (Get-ADStr $OU.DisplayName)
    managed_by   = (Get-ADStr $OU.ManagedBy)
    street_address = (Get-ADStr $__street)
    city         = (Get-ADStr $OU.City)
    state        = (Get-ADStr $OU.State)
    postal_code  = (Get-ADStr $OU.PostalCode)
    country      = (Get-ADStr $OU.Country)
    protected_from_accidental_deletion = [bool]$OU.ProtectedFromAccidentalDeletion
  }
}
`

// ---------------------------------------------------------------------------
// Attribute table (LDAP mapping lab-verified 2026-12-30 on LAB-AD-01)
// ---------------------------------------------------------------------------

// adOUStringField binds one Optional+Computed plain-string attribute
// to its New-/Set-ADOrganizationalUnit parameter name and the LDAP
// display name used by Set-ADOrganizationalUnit -Clear. Note the
// street_address clear name is the LDAP attribute "street" (NOT
// "streetAddress" — that is the user-object attribute, ad_user).
type adOUStringField struct {
	get   func(*ADOrganizationalUnitInput) string
	prior func(*ADOrganizationalUnitState) string
	param string
	clear string
}

// adOUStringFields is the full plain-string attribute table.
var adOUStringFields = []adOUStringField{
	{func(i *ADOrganizationalUnitInput) string { return i.Description }, func(s *ADOrganizationalUnitState) string { return s.Description }, "Description", "description"},
	{func(i *ADOrganizationalUnitInput) string { return i.DisplayName }, func(s *ADOrganizationalUnitState) string { return s.DisplayName }, "DisplayName", "displayName"},
	{func(i *ADOrganizationalUnitInput) string { return i.ManagedBy }, func(s *ADOrganizationalUnitState) string { return s.ManagedBy }, "ManagedBy", "managedBy"},
	{func(i *ADOrganizationalUnitInput) string { return i.StreetAddress }, func(s *ADOrganizationalUnitState) string { return s.StreetAddress }, "StreetAddress", "street"},
	{func(i *ADOrganizationalUnitInput) string { return i.City }, func(s *ADOrganizationalUnitState) string { return s.City }, "City", "l"},
	{func(i *ADOrganizationalUnitInput) string { return i.State }, func(s *ADOrganizationalUnitState) string { return s.State }, "State", "st"},
	{func(i *ADOrganizationalUnitInput) string { return i.PostalCode }, func(s *ADOrganizationalUnitState) string { return s.PostalCode }, "PostalCode", "postalCode"},
	{func(i *ADOrganizationalUnitInput) string { return i.Country }, func(s *ADOrganizationalUnitState) string { return s.Country }, "Country", "c"},
}

// ---------------------------------------------------------------------------
// Envelope plumbing (mirrors ADUserClientImpl, typed here)
// ---------------------------------------------------------------------------

// mapADOUKind translates a PS-side kind string onto an
// ADOrganizationalUnitErrorKind. The foundation kinds pass through
// unchanged, as do the two destroy-specific kinds the delete script
// emits directly. Unknown values fall through to unknown.
func mapADOUKind(k string) ADOrganizationalUnitErrorKind {
	switch ADOrganizationalUnitErrorKind(k) {
	case ADOrganizationalUnitErrorNotFound,
		ADOrganizationalUnitErrorAlreadyExists,
		ADOrganizationalUnitErrorPermission,
		ADOrganizationalUnitErrorServerUnreachable,
		ADOrganizationalUnitErrorAuthentication,
		ADOrganizationalUnitErrorInvalidInput,
		ADOrganizationalUnitErrorModuleMissing,
		ADOrganizationalUnitErrorProtectedFromAccidentalDeletion,
		ADOrganizationalUnitErrorNonEmpty:
		return ADOrganizationalUnitErrorKind(k)
	default:
		return ADOrganizationalUnitErrorUnknown
	}
}

// adOUStdin composes the stdin document: the single line is the
// provider active_directory service password, but only when a
// username is configured (the foundation prelude consumes it in
// exactly that case). This resource carries no secret of its own,
// so there are never extra lines.
func (a *ADOrganizationalUnitClientImpl) adOUStdin() string {
	if a.cfg.Username != "" {
		return a.cfg.Password + "\n"
	}
	return ""
}

// runADOUDEnvelope executes body under the shared AD prelude through
// runEnvelope and maps the result onto *ADOrganizationalUnitError.
// Transport/timeout failures stay unknown.
func (a *ADOrganizationalUnitClientImpl) runADOUEnvelope(ctx context.Context, op, body string) (*Envelope, *ADOrganizationalUnitError) {
	script := buildActiveDirectoryScript(a.cfg, body)
	stdin := a.adOUStdin()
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
		op, script, stdin, baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage != EnvelopeStageRemote {
		return resp, NewADOrganizationalUnitError(ADOrganizationalUnitErrorUnknown, eerr.Message, eerr.Cause, eerr.Context)
	}
	return resp, NewADOrganizationalUnitError(mapADOUKind(eerr.RemoteKind), eerr.Message, nil, eerr.Context)
}

// ---------------------------------------------------------------------------
// Read payload parsing
// ---------------------------------------------------------------------------

// adOUPayload is the JSON shape emitted by Get-ADOUData.
type adOUPayload struct {
	ObjectGUID                      string `json:"object_guid"`
	DistinguishedName               string `json:"distinguished_name"`
	Name                            string `json:"name"`
	Description                     string `json:"description"`
	DisplayName                     string `json:"display_name"`
	ManagedBy                       string `json:"managed_by"`
	StreetAddress                   string `json:"street_address"`
	City                            string `json:"city"`
	State                           string `json:"state"`
	PostalCode                      string `json:"postal_code"`
	Country                         string `json:"country"`
	ProtectedFromAccidentalDeletion bool   `json:"protected_from_accidental_deletion"`
}

// parseADOrganizationalUnitPayload deserialises a Get-ADOUData
// payload into an ADOrganizationalUnitState. Normalisation: id is
// the unbraced lowercase objectGUID (reuses normalizeADUserGUID);
// path is the parent DN of distinguished_name (reuses
// adUserParentDN).
func parseADOrganizationalUnitPayload(op string, data json.RawMessage) (*ADOrganizationalUnitState, error) {
	var p adOUPayload
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, NewADOrganizationalUnitError(ADOrganizationalUnitErrorUnknown,
			fmt.Sprintf("decode AD organizational unit response for %q: %v", op, err), err, nil)
	}
	if strings.TrimSpace(p.ObjectGUID) == "" {
		return nil, NewADOrganizationalUnitError(ADOrganizationalUnitErrorUnknown,
			fmt.Sprintf("AD organizational unit response for %q has an empty object_guid", op), nil, nil)
	}

	return &ADOrganizationalUnitState{
		ID:                normalizeADUserGUID(p.ObjectGUID),
		DistinguishedName: p.DistinguishedName,
		Name:              p.Name,
		Path:              adUserParentDN(p.DistinguishedName),
		Description:       p.Description,
		DisplayName:       p.DisplayName,
		ManagedBy:         p.ManagedBy,
		StreetAddress:     p.StreetAddress,
		City:              p.City,
		State:             p.State,
		PostalCode:        p.PostalCode,
		Country:           p.Country,
		Protected:         p.ProtectedFromAccidentalDeletion,
	}, nil
}

// adOUBoolLit renders a PowerShell boolean literal ($true/$false).
func adOUBoolLit(b bool) string {
	return "$" + psBool(b)
}

// escapeADOUNameForDN escapes an OU name for use as an RDN value
// when a DN must be constructed in Go (the create-failure readback
// identity). RFC 4514 specials are backslash-escaped, as are a
// leading "#" or space and a trailing space. The provider schema
// already forbids most specials in name; this keeps direct
// winclient callers safe too.
func escapeADOUNameForDN(s string) string {
	runes := []rune(s)
	var b strings.Builder
	for i, r := range runes {
		switch {
		case strings.ContainsRune(",=+<>#;\"\\", r):
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == ' ' && (i == 0 || i == len(runes)-1):
			b.WriteString(`\ `)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// adOUConstructDN builds the presumed DN of an OU named name under
// parent path, for the create-failure readback. ok is false when no
// parent path is known (path not configured — the create script
// resolves the domain root host-side, and Go must not guess it), in
// which case Create returns error-only state.
func adOUConstructDN(name string, path *string) (string, bool) {
	if path == nil || strings.TrimSpace(*path) == "" || strings.TrimSpace(name) == "" {
		return "", false
	}
	return "OU=" + escapeADOUNameForDN(name) + "," + strings.TrimSpace(*path), true
}

// ---------------------------------------------------------------------------
// Script builders
// ---------------------------------------------------------------------------

// buildADOUCreateBody renders the preflight + New-ADOU script. The
// target parent is the configured Path, or the domain root resolved
// host-side via Get-ADDomain. The preflight is an escaped
// -LDAPFilter lookup scoped -SearchBase <target> -SearchScope
// OneLevel: a hit is already_exists (step create_preflight), a
// classified not_found is the go-ahead, any other failure is
// reported at the same step. New-ADOrganizationalUnit runs from a
// splat with -PassThru; Path is sent only when configured,
// non-empty plain strings are omitted, and
// ProtectedFromAccidentalDeletion is always explicit. The created
// object is re-read with the full property list and emitted.
func buildADOUCreateBody(input ADOrganizationalUnitInput) string {
	var b strings.Builder
	b.WriteString(adOUPsHelpers)

	filter := "(name=" + escapeLDAPFilterValue(input.Name) + ")"

	b.WriteString("$__targetPath = $null\n")
	if input.Path != nil && *input.Path != "" {
		fmt.Fprintf(&b, "$__targetPath = %s\n", psQuote(*input.Path))
	} else {
		b.WriteString("try { $__targetPath = (Get-ADDomain @__AdCommon -ErrorAction Stop).DistinguishedName } catch { Emit-Err (Classify-ActiveDirectory $_.Exception.Message) $_.Exception.Message @{ step = 'create_preflight' }; return }\n")
	}

	b.WriteString("$__existing = $null\n")
	fmt.Fprintf(&b, "try { $__existing = Get-ADOrganizationalUnit @__AdCommon -LDAPFilter %s -SearchBase $__targetPath -SearchScope OneLevel -ErrorAction Stop } catch {\n", psQuote(filter))
	b.WriteString("  $__k = Classify-ActiveDirectory $_.Exception.Message\n")
	b.WriteString("  if ($__k -ne 'not_found') { Emit-Err $__k $_.Exception.Message @{ step = 'create_preflight' }; return }\n")
	b.WriteString("}\n")
	b.WriteString("if ($null -ne $__existing) { Emit-Err 'already_exists' 'an organizational unit with the same name already exists under the target parent in Active Directory; use terraform import to bring it under management instead of creating a duplicate' @{ step = 'create_preflight' }; return }\n")

	fmt.Fprintf(&b, "$__params = @{ Name = %s; ProtectedFromAccidentalDeletion = %s; PassThru = $true; ErrorAction = 'Stop' }\n",
		psQuote(input.Name), adOUBoolLit(input.ProtectedFromAccidentalDeletion))
	addParam := func(param, lit string) {
		fmt.Fprintf(&b, "$__params[%s] = %s\n", psQuote(param), lit)
	}
	if input.Path != nil && *input.Path != "" {
		addParam("Path", psQuote(*input.Path))
	}
	for _, f := range adOUStringFields {
		if v := f.get(&input); v != "" {
			addParam(f.param, psQuote(v))
		}
	}

	b.WriteString("$__created = New-ADOrganizationalUnit @__AdCommon @__params\n")
	fmt.Fprintf(&b, "$__fresh = Get-ADOrganizationalUnit @__AdCommon -Identity $__created.ObjectGuid -Properties %s -ErrorAction Stop\n", adOUPropertiesPS)
	b.WriteString("Emit-OK (Get-ADOUData $__fresh)\n")
	return b.String()
}

// buildADOUReadBody renders the single Get-ADOU read with the
// explicit property list.
func buildADOUReadBody(identity string) string {
	return adOUPsHelpers + fmt.Sprintf(`
$__ou = Get-ADOrganizationalUnit @__AdCommon -Identity %s -Properties %s -ErrorAction Stop
Emit-OK (Get-ADOUData $__ou)
`, psQuote(identity), adOUPropertiesPS)
}

// buildADOUMoveBody renders Move-ADObject. The object is resolved
// fresh by GUID in the same script so the move never addresses a
// stale DN.
func buildADOUMoveBody(identity, targetPath string) string {
	return adOUPsHelpers + fmt.Sprintf(`
$__ou = Get-ADOrganizationalUnit @__AdCommon -Identity %s -ErrorAction Stop
Move-ADObject @__AdCommon -Identity $__ou.DistinguishedName -TargetPath %s -ErrorAction Stop
Emit-OK @{ moved = $true }
`, psQuote(identity), psQuote(targetPath))
}

// buildADOURenameBody renders Rename-ADObject by the freshly
// resolved DN (rename/move always address the object by GUID first,
// never by a stale planned DN).
func buildADOURenameBody(identity, newName string) string {
	return adOUPsHelpers + fmt.Sprintf(`
$__ou = Get-ADOrganizationalUnit @__AdCommon -Identity %s -ErrorAction Stop
Rename-ADObject @__AdCommon -Identity $__ou.DistinguishedName -NewName %s -ErrorAction Stop
Emit-OK @{ renamed = $true }
`, psQuote(identity), psQuote(newName))
}

// buildADOUSetBody renders the scalar Set-ADOrganizationalUnit call
// from pre-rendered parameter lines (each line is a Go-built
// `$__params[<ps-quoted param>] = <lit>` assignment; every literal
// passed through psQuote by the diff builder).
func buildADOUSetBody(identity string, paramLines []string) string {
	var b strings.Builder
	b.WriteString(adOUPsHelpers)
	b.WriteString("$__params = @{}\n")
	for _, line := range paramLines {
		b.WriteString(line)
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "if ($__params.Count -gt 0) { Set-ADOrganizationalUnit @__AdCommon -Identity %s @__params -ErrorAction Stop }\n", psQuote(identity))
	b.WriteString("Emit-OK @{ set = $true }\n")
	return b.String()
}

// buildADOUClearBody renders the separate -Clear
// Set-ADOrganizationalUnit call. A parameter and its -Clear cannot
// coexist in one call, hence the dedicated script. LDAP names are
// internal constants, still rendered through psQuoteList.
func buildADOUClearBody(identity string, clears []string) string {
	return adOUPsHelpers + fmt.Sprintf(`
Set-ADOrganizationalUnit @__AdCommon -Identity %s -Clear %s -ErrorAction Stop
Emit-OK @{ cleared = $true }
`, psQuote(identity), psQuoteList(clears))
}

// buildADOUProtectedBody renders the dedicated protection-toggle
// script. It is the unprotect_for_move phase when value is false
// (before a move of a protected OU) and the re-protect /
// protection-change phase when the update ends on the target value.
func buildADOUProtectedBody(identity string, value bool) string {
	return adOUPsHelpers + fmt.Sprintf(`
Set-ADOrganizationalUnit @__AdCommon -Identity %s -ProtectedFromAccidentalDeletion %s -ErrorAction Stop
Emit-OK @{ protected_set = $true }
`, psQuote(identity), adOUBoolLit(value))
}

// buildADOUDeleteBody renders the guarded delete: re-resolve by
// GUID with the protection flag, refuse a protected OU (kind
// protected_from_accidental_deletion, step delete_protected, no
// remove attempted), probe for a first child, refuse a non-empty
// OU (kind non_empty, step delete_non_empty), else
// Remove-ADOrganizationalUnit -Confirm:$false. There is
// deliberately no recursive removal path anywhere in this script:
// a non-empty OU must be emptied by its owner first.
func buildADOUDeleteBody(identity string) string {
	return adOUPsHelpers + fmt.Sprintf(`
$__ou = Get-ADOrganizationalUnit @__AdCommon -Identity %s -Properties %s -ErrorAction Stop
if ($__ou.ProtectedFromAccidentalDeletion) { Emit-Err 'protected_from_accidental_deletion' 'the organizational unit is protected from accidental deletion; set protected_from_accidental_deletion = false and apply first, then destroy' @{ step = 'delete_protected' }; return }
$__child = Get-ADObject @__AdCommon -SearchBase $__ou.DistinguishedName -SearchScope OneLevel -LDAPFilter '(objectClass=*)' -ErrorAction Stop | Select-Object -First 1
if ($null -ne $__child) { Emit-Err 'non_empty' 'the organizational unit still contains child objects; empty it (move or delete its children) before destroying it' @{ step = 'delete_non_empty' }; return }
Remove-ADOrganizationalUnit @__AdCommon -Identity $__ou.ObjectGuid -Confirm:$false -ErrorAction Stop
Emit-OK @{ deleted = $true }
`, psQuote(identity), adOUPropertiesProtectedPS)
}

// adOUUpdateDiff computes the Set-ADOU parameter lines and the
// -Clear LDAP names for an update, diffing input against prior
// observed state. Only changed values produce parameters; plain
// strings going non-empty -> "" produce clears. ProtectedFrom-
// AccidentalDeletion is excluded on purpose: the caller applies the
// target protection value in its own phase (unprotect-for-move /
// final set). ManagedBy is a DN: AD stores the escaped canonical
// form, so a spelling-only difference (bare "#" vs "\#") that
// ADUserDNSEqual proves equal must not re-send the parameter.
func adOUUpdateDiff(prior *ADOrganizationalUnitState, input ADOrganizationalUnitInput) (paramLines []string, clears []string) {
	addSet := func(param, lit string) {
		paramLines = append(paramLines, "$__params["+psQuote(param)+"] = "+lit)
	}
	for _, f := range adOUStringFields {
		iv, pv := f.get(&input), f.prior(prior)
		if iv == pv {
			continue
		}
		if f.param == "ManagedBy" && ADUserDNSEqual(iv, pv) {
			continue
		}
		if iv != "" {
			addSet(f.param, psQuote(iv))
		} else {
			clears = append(clears, f.clear)
		}
	}
	return paramLines, clears
}

// ---------------------------------------------------------------------------
// CRUD operations
// ---------------------------------------------------------------------------

// readByIdentity is the internal read: a single Get-ADOU with the
// explicit property list. A missing object surfaces as a typed
// not_found error (public Read and callers convert as needed).
func (a *ADOrganizationalUnitClientImpl) readByIdentity(ctx context.Context, identity string) (*ADOrganizationalUnitState, error) {
	identity = normalizeADUserIdentity(identity)
	if identity == "" {
		return nil, NewADOrganizationalUnitError(ADOrganizationalUnitErrorInvalidInput,
			"an objectGUID or distinguished name identity is required", nil, nil)
	}
	resp, aerr := a.runADOUEnvelope(ctx, "read", buildADOUReadBody(identity))
	if aerr != nil {
		return nil, aerr
	}
	return parseADOrganizationalUnitPayload("read", resp.Data)
}

// observedOrErr is the ADR-0012 partial-failure fetch: after a
// failed phase it re-reads the object by GUID and returns the
// observed state alongside the original classified error. When the
// fetch itself fails it returns nil state with the original error
// (the provider then stays error-only on the prior state). Unlike
// the windows_ad_user phased Create, there is no pre-failure
// observation to fall back to here: Create is a single script whose
// success payload is the observation, and Update's prior state
// lives in the provider layer, so no fallback parameter is carried.
func (a *ADOrganizationalUnitClientImpl) observedOrErr(ctx context.Context, identity string, cause *ADOrganizationalUnitError) (*ADOrganizationalUnitState, error) {
	if observed, rerr := a.readByIdentity(ctx, identity); rerr == nil && observed != nil {
		return observed, cause
	}
	return nil, cause
}

// Create implements ADOrganizationalUnitClient.Create.
func (a *ADOrganizationalUnitClientImpl) Create(ctx context.Context, input ADOrganizationalUnitInput) (*ADOrganizationalUnitState, error) {
	if input.Name == "" {
		return nil, NewADOrganizationalUnitError(ADOrganizationalUnitErrorInvalidInput,
			"name is required to create an Active Directory organizational unit", nil, nil)
	}

	resp, aerr := a.runADOUEnvelope(ctx, "create", buildADOUCreateBody(input))
	if aerr != nil {
		if errors.Is(aerr, ErrADOrganizationalUnitAlreadyExists) {
			// Preflight/race already_exists: error-only, nil
			// state (nothing new was created by this apply).
			return nil, aerr
		}
		// Any other create-envelope failure may still have
		// created the object (notably a failure of the bundled
		// post-New-ADOrganizationalUnit re-read). Per ADR-0012,
		// when a DN is constructible from the configured Path,
		// attempt a by-DN readback and return the observed state
		// with the classified error when the object exists. With
		// no configured Path the DN is not constructible in Go
		// (the script resolved the domain root host-side), so the
		// failure stays error-only documented as such; a failed
		// readback likewise falls back to error-only.
		if dn, ok := adOUConstructDN(input.Name, input.Path); ok {
			return a.observedOrErr(ctx, dn, aerr)
		}
		return nil, aerr
	}
	created, err := parseADOrganizationalUnitPayload("create", resp.Data)
	if err != nil {
		// The object was created (envelope succeeded) but its
		// payload is unusable: the same by-DN readback keeps the
		// caller from orphaning a live OU when a DN is
		// constructible.
		if dn, ok := adOUConstructDN(input.Name, input.Path); ok {
			return a.observedOrErr(ctx, dn, asADOUError(err))
		}
		return nil, asADOUError(err)
	}
	return created, nil
}

// Read implements ADOrganizationalUnitClient.Read. It returns
// (nil, nil) when the OU does not exist.
func (a *ADOrganizationalUnitClientImpl) Read(ctx context.Context, id string) (*ADOrganizationalUnitState, error) {
	st, err := a.readByIdentity(ctx, id)
	if err != nil {
		if errors.Is(err, ErrADOrganizationalUnitNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return st, nil
}

// Update implements ADOrganizationalUnitClient.Update. Phases run
// in order; the first failure stops the sequence and returns the
// observed state with the classified error (ADR-0012):
//
//  1. unprotect_for_move — only when a move is needed and the OU is
//     currently protected (prior.Protected). A rename alone never
//     unprotects (lab-verified: Rename-ADObject succeeds on a
//     protected OU).
//  2. move (Move-ADObject to the planned Path, DN-canonical
//     comparison against prior state).
//  3. rename (Rename-ADObject when Name changed).
//  4. scalar Set-ADOU with the changed plain-string parameters.
//  5. a separate -Clear Set-ADOU for emptied plain strings.
//  6. target protection: re-protect when step 1 lifted it and the
//     target is true (no-op when the target is false); set the
//     target value directly when step 1 never ran and it differs
//     from prior state. Protected is excluded from the step-4 diff.
//
// A failure in steps 2-5 after a step-1 unprotect with a true target
// makes a best-effort restore attempt (Set protection $true) before
// the observed-state fetch, so the persisted state reflects the
// restored protection whenever the restore applied. A failure of
// step 1 itself needs no restore (nothing was lifted yet); a failure
// of step 6 is reported against the observed state as-is.
func (a *ADOrganizationalUnitClientImpl) Update(ctx context.Context, id string, prior *ADOrganizationalUnitState, input ADOrganizationalUnitInput) (*ADOrganizationalUnitState, error) {
	if prior == nil {
		return nil, NewADOrganizationalUnitError(ADOrganizationalUnitErrorInvalidInput,
			"prior state is required to diff an Active Directory organizational unit update", nil,
			map[string]string{"id": id})
	}
	guid := normalizeADUserGUID(id)
	if guid == "" {
		guid = prior.ID
	}

	// The move comparison is DN-canonical (F19): AD returns the
	// escaped canonical form, so a spelling-only difference (bare
	// "#" vs "\#") must not move the object.
	moveNeeded := input.Path != nil && *input.Path != "" && !ADUserDNSEqual(*input.Path, prior.Path)

	unprotected := false
	// phaseFail handles a post-unprotect failure: best-effort
	// re-protect first (its own error is swallowed — the observed
	// re-read below is the evidence), then the observed state.
	phaseFail := func(cause *ADOrganizationalUnitError) (*ADOrganizationalUnitState, error) {
		if unprotected && input.ProtectedFromAccidentalDeletion {
			_, _ = a.runADOUEnvelope(ctx, "reprotect", buildADOUProtectedBody(guid, true))
		}
		return a.observedOrErr(ctx, guid, cause)
	}

	// (1) Unprotect-for-move (B1): only a move of a protected OU
	// needs the protection lifted first.
	if moveNeeded && prior.Protected {
		if _, uerr := a.runADOUEnvelope(ctx, "unprotect_for_move", buildADOUProtectedBody(guid, false)); uerr != nil {
			return a.observedOrErr(ctx, guid, uerr)
		}
		unprotected = true
	}

	// (2) Move.
	if moveNeeded {
		if _, merr := a.runADOUEnvelope(ctx, "move", buildADOUMoveBody(guid, *input.Path)); merr != nil {
			return phaseFail(merr)
		}
	}

	// (3) Rename (B2: no unprotection for rename — a protected OU
	// renames fine, GUID stable). Exact comparison: a casing change
	// renames to the planned casing, then converges.
	if input.Name != prior.Name {
		if _, rerr := a.runADOUEnvelope(ctx, "rename", buildADOURenameBody(guid, input.Name)); rerr != nil {
			return phaseFail(rerr)
		}
	}

	// (4) Changed scalars in one Set-ADOU call, then (5) a SEPARATE
	// -Clear call (a parameter and its -Clear cannot coexist in one
	// call).
	paramLines, clears := adOUUpdateDiff(prior, input)
	if len(paramLines) > 0 {
		if _, serr := a.runADOUEnvelope(ctx, "update", buildADOUSetBody(guid, paramLines)); serr != nil {
			return phaseFail(serr)
		}
	}
	if len(clears) > 0 {
		if _, cerr := a.runADOUEnvelope(ctx, "update_clear", buildADOUClearBody(guid, clears)); cerr != nil {
			return phaseFail(cerr)
		}
	}

	// (6) Target protection. Lifted-and-target-true re-protects;
	// lifted-and-target-false is already at target (no-op);
	// never-lifted sets the target only when it differs from
	// prior state.
	needProtect := false
	var protectValue bool
	op := "update_protected"
	if unprotected {
		if input.ProtectedFromAccidentalDeletion {
			needProtect, protectValue, op = true, true, "reprotect"
		}
	} else if input.ProtectedFromAccidentalDeletion != prior.Protected {
		needProtect, protectValue = true, input.ProtectedFromAccidentalDeletion
	}
	if needProtect {
		if _, perr := a.runADOUEnvelope(ctx, op, buildADOUProtectedBody(guid, protectValue)); perr != nil {
			return a.observedOrErr(ctx, guid, perr)
		}
	}

	final, rerr := a.readByIdentity(ctx, guid)
	if rerr != nil {
		return a.observedOrErr(ctx, guid, asADOUError(rerr))
	}
	return final, nil
}

// asADOUError normalises an error from readByIdentity (already a
// *ADOrganizationalUnitError in practice) for observedOrErr's cause
// parameter.
func asADOUError(err error) *ADOrganizationalUnitError {
	var aerr *ADOrganizationalUnitError
	if errors.As(err, &aerr) {
		return aerr
	}
	return NewADOrganizationalUnitError(ADOrganizationalUnitErrorUnknown, err.Error(), err, nil)
}

// Delete implements ADOrganizationalUnitClient.Delete. not_found is
// success; protected and non-empty OUs surface their dedicated
// typed kinds without any remove attempt.
func (a *ADOrganizationalUnitClientImpl) Delete(ctx context.Context, id string) error {
	identity := normalizeADUserIdentity(id)
	if identity == "" {
		return NewADOrganizationalUnitError(ADOrganizationalUnitErrorInvalidInput,
			"an objectGUID identity is required to delete an Active Directory organizational unit", nil, nil)
	}
	_, aerr := a.runADOUEnvelope(ctx, "delete", buildADOUDeleteBody(identity))
	if aerr != nil {
		if errors.Is(aerr, ErrADOrganizationalUnitNotFound) {
			return nil
		}
		return aerr
	}
	return nil
}

// Import implements ADOrganizationalUnitClient.Import. A
// braced/unbraced GUID or a full DN resolves through the single
// Get-ADOrganizationalUnit -Identity lookup. A missing object
// surfaces as a typed not_found error (unlike Read, import must not
// silently succeed).
func (a *ADOrganizationalUnitClientImpl) Import(ctx context.Context, identity string) (*ADOrganizationalUnitState, error) {
	return a.readByIdentity(ctx, identity)
}
