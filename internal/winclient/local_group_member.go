// Package winclient provides the PowerShell/SSH-backed implementation of
// ClientLocalGroupMember.
//
// Security invariants:
//   - All user-supplied strings are escaped via psQuote before interpolation
//     into PowerShell scripts; no raw string concatenation with user input.
//   - All scripts run via -EncodedCommand (UTF-16LE base64) through the
//     underlying Client; no shell metacharacters reach cmd.exe.
//   - No credentials are written to LocalGroupMemberError.Message or Context.
//
// Reused helpers from service.go / local_group.go (same package):
//   - psQuote             — single-quote PowerShell literal
//   - runEnvelope         — shared JSON envelope pipeline (envelope.go)
//   - runPowerShell       — package-level hook for testability
//   - psResponse          — parsed Emit-OK / Emit-Err JSON envelope (aliases Envelope)
//   - lgPsHeader          — PowerShell header with Emit-OK / Emit-Err / Classify-LG
//
// The three-tier orphaned-SID fallback for List (EC-6, ADR-LGM-5):
//
//	Tier 1 — Get-LocalGroupMember -SID (primary)
//	Tier 2 — Win32_GroupUser WMI (orphan-resilient)
//	Tier 3 — net localgroup (last resort text parsing)
//	All-fail — empty slice returned, no error (conservative)
package winclient

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// Compile-time assertion: LocalGroupMemberClient satisfies ClientLocalGroupMember.
var _ ClientLocalGroupMember = (*LocalGroupMemberClient)(nil)

// LocalGroupMemberClient is the PowerShell/SSH-backed ClientLocalGroupMember.
type LocalGroupMemberClient struct {
	c *Client
}

// NewLocalGroupMemberClient constructs a LocalGroupMemberClient wrapping the
// given SSH Client.
func NewLocalGroupMemberClient(c *Client) *LocalGroupMemberClient {
	return &LocalGroupMemberClient{c: c}
}

// ---------------------------------------------------------------------------
// mapLGMKind — kind string → LocalGroupMemberErrorKind
// ---------------------------------------------------------------------------

// mapLGMKind converts the kind string emitted by PowerShell error handling to
// the corresponding LocalGroupMemberErrorKind constant.
func mapLGMKind(k string) LocalGroupMemberErrorKind {
	switch k {
	case "group_not_found":
		return LocalGroupMemberErrorGroupNotFound
	case "member_already_exists":
		return LocalGroupMemberErrorAlreadyExists
	case "member_unresolvable":
		return LocalGroupMemberErrorUnresolvable
	case "member_not_found":
		return LocalGroupMemberErrorNotFound
	case "permission_denied":
		return LocalGroupMemberErrorPermission
	default:
		return LocalGroupMemberErrorUnknown
	}
}

// normalizePrincipalSource maps both the string enum name and the integer
// representation (PS 5.1 ConvertTo-Json) to the canonical string values
// expected by the schema validator.
//
// Windows enum values (Microsoft.PowerShell.Commands.LocalAccounts):
//
//	Local = 1, ActiveDirectory = 2, MicrosoftAccount = 4, AzureAD = 8
func normalizePrincipalSource(s string) string {
	switch s {
	case "Local", "1":
		return "Local"
	case "ActiveDirectory", "2":
		return "ActiveDirectory"
	case "MicrosoftAccount", "4":
		return "MicrosoftAccount"
	case "AzureAD", "8":
		return "AzureAD"
	case "Unknown", "0":
		return "Unknown"
	default:
		return "Unknown"
	}
}

// ---------------------------------------------------------------------------
// runLGMEnvelope — execute a script and parse the JSON envelope
// ---------------------------------------------------------------------------

// runLGMEnvelope executes script (prefixed with lgPsHeader) on the remote host
// and returns the parsed psResponse envelope through the shared runEnvelope
// helper (#198). op is the operation name and key is a diagnostic identifier
// used in error context.
//
// Transport / PS-level errors that bypass Emit-Err (non-zero exit, context
// cancellation) are translated into *LocalGroupMemberError with Kind=Unknown.
func (mc *LocalGroupMemberClient) runLGMEnvelope(ctx context.Context, op, key, script string) (*psResponse, error) {
	baseContext := map[string]string{"key": key, "host": mc.c.cfg.Host}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runPowerShell(ctx, mc.c, full)
		},
		op, lgPsHeader+"\n"+script, "", baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage != EnvelopeStageRemote {
		return nil, NewLocalGroupMemberError(LocalGroupMemberErrorUnknown, eerr.Message, eerr.Cause, eerr.Context)
	}
	return resp, NewLocalGroupMemberError(mapLGMKind(eerr.RemoteKind), eerr.Message, nil, eerr.Context)
}

// ---------------------------------------------------------------------------
// Get-LgmMembers — shared three-tier member projection (EC-6, ADR-LGM-5)
// ---------------------------------------------------------------------------

// lgmMembersPsFunction defines the Get-LgmMembers PowerShell function shared
// by ClientLocalGroupMember.List and LocalGroupClient.List (issue #298).
// It takes a group SID string and returns a hashtable:
//
//	@{ ok = $true; tier = 'primary'|'wmi'|'net_localgroup'|'all_failed'; members = @(...) }
//	@{ ok = $false; notFound = $true; message = <Get-LocalGroupMember error> }
//
// Tier 1 (Get-LocalGroupMember) captures the live ObjectClass and the raw
// Name (possibly empty for orphaned SIDs — the ""-to-SID coercion lives
// Go-side in ClientLocalGroupMember.List only). Tiers 2/3 cannot observe
// either and report ObjectClass 'Unknown' with a best-effort Name.
const lgmMembersPsFunction = `
function Get-LgmMembers([string]$GroupSID) {
    # ─── Tier 1: Get-LocalGroupMember ───────────────────────────────────────
    $t1Err = $null
    try {
        $rawM = @(Get-LocalGroupMember -SID $GroupSID -ErrorAction Stop)
        $members = @()
        foreach ($m in $rawM) {
            $sidVal = if ($m.SID.PSObject.Properties.Name -contains 'Value') {
                $m.SID.Value
            } else {
                [string]$m.SID
            }
            $srcStr  = try { $m.PrincipalSource.ToString() } catch { 'Unknown' }
            $ocStr   = try { $m.ObjectClass.ToString() } catch { 'Unknown' }
            if ([string]::IsNullOrEmpty($ocStr)) { $ocStr = 'Unknown' }
            $members += [ordered]@{ SID = $sidVal; Name = [string]$m.Name; PrincipalSource = $srcStr; ObjectClass = $ocStr }
        }
        return @{ ok = $true; tier = 'primary'; members = $members }
    } catch {
        $t1Err = $_
    }

    # Group-not-found: distinct from orphaned-SID failure (EC-5)
    if ($t1Err -and (
        $t1Err.FullyQualifiedErrorId -match 'GroupNotFound' -or
        $t1Err.Exception.Message     -match 'was not found'
    )) {
        return @{ ok = $false; notFound = $true; message = $t1Err.Exception.Message }
    }

    # ─── Tier 2: Win32_GroupUser WMI ────────────────────────────────────────
    try {
        $grpWMI = @(Get-WmiObject -Class Win32_Group |
                     Where-Object { $_.SID -eq $GroupSID })
        if ($grpWMI.Count -eq 0) { throw "SID $GroupSID not found in Win32_Group" }
        $grpPath = $grpWMI[0].__PATH
        $rels    = @(Get-WmiObject -Class Win32_GroupUser |
                      Where-Object { $_.GroupComponent -eq $grpPath })
        $members = @()
        foreach ($rel in $rels) {
            $pc = $rel.PartComponent
            if ($pc -match "\.Domain='([^']+)',Name='([^']+)'") {
                $dom = $Matches[1]; $nm = $Matches[2]
                $dn  = "$dom\$nm"
                $sid = $dn
                try {
                    $ntAcc = New-Object System.Security.Principal.NTAccount($dom, $nm)
                    $sid   = $ntAcc.Translate(
                                 [System.Security.Principal.SecurityIdentifier]).Value
                } catch {}
                $members += [ordered]@{
                    SID             = $sid
                    Name            = $dn
                    PrincipalSource = 'Unknown'
                    ObjectClass     = 'Unknown'
                }
            }
        }
        return @{ ok = $true; tier = 'wmi'; members = $members }
    } catch {}

    # ─── Tier 3: net localgroup ─────────────────────────────────────────────
    try {
        $grpName = ''
        try {
            $grpName = (Get-LocalGroup -SID $GroupSID -ErrorAction Stop).Name
        } catch {}
        if ($grpName -eq '') {
            $w = @(Get-WmiObject -Class Win32_Group |
                    Where-Object { $_.SID -eq $GroupSID })
            if ($w.Count -gt 0) { $grpName = $w[0].Name }
        }
        if ($grpName -eq '') { throw "Cannot resolve group name for SID $GroupSID" }

        $output  = & net localgroup $grpName 2>&1
        $members = @()
        $inSect  = $false
        foreach ($line in $output) {
            $s = [string]$line
            if ($s -match '^-+')                   { $inSect = $true;  continue }
            if ($s -match 'The command completed') { break }
            if (-not $inSect)                     { continue }
            $name = $s.Trim()
            if ($name -eq '')                     { continue }
            $sid = $name
            if (-not ($name -match '^S-\d')) {
                try {
                    $ntAcc = New-Object System.Security.Principal.NTAccount($name)
                    $sid   = $ntAcc.Translate(
                                 [System.Security.Principal.SecurityIdentifier]).Value
                } catch {}
            }
            $members += [ordered]@{
                SID             = $sid
                Name            = $name
                PrincipalSource = 'Unknown'
                ObjectClass     = 'Unknown'
            }
        }
        return @{ ok = $true; tier = 'net_localgroup'; members = $members }
    } catch {}

    # All tiers failed — conservative empty response (ADR-LGM-5)
    return @{ ok = $true; tier = 'all_failed'; members = @() }
}
`

// ---------------------------------------------------------------------------
// List — three-tier orphan-SID fallback (EC-6, ADR-LGM-5)
// ---------------------------------------------------------------------------

// lgmMember is the JSON shape of a single member entry in the List response.
type lgmMember struct {
	SID             string `json:"SID"`
	Name            string `json:"Name"`
	PrincipalSource string `json:"PrincipalSource"`
	ObjectClass     string `json:"ObjectClass"`
}

// lgmListData is the JSON shape of the data field in the List response.
type lgmListData struct {
	Tier    string      `json:"tier"`
	Members []lgmMember `json:"members"`
}

// List returns all current members of the group identified by groupSID.
//
// Implementation applies the three-tier orphan-SID fallback (EC-6, ADR-LGM-5):
//
//	Tier 1 — Get-LocalGroupMember -SID <groupSID> (primary)
//	Tier 2 — Win32_GroupUser WMI query (orphan-resilient)
//	Tier 3 — net localgroup text parsing (last resort)
//	All-fail — returns empty slice, no error (conservative, ADR-LGM-5)
//
// Returns (nil, ErrLocalGroupMemberGroupNotFound) when the group itself is
// absent (EC-5). Returns (nil, ErrLocalGroupMemberPermission) on AccessDenied.
func (mc *LocalGroupMemberClient) List(ctx context.Context, groupSID string) ([]*LocalGroupMemberState, error) {
	qSID := psQuote(groupSID)

	script := fmt.Sprintf(`
$gSID = %s
$res = Get-LgmMembers $gSID
if (-not $res.ok) {
    Emit-Err 'group_not_found' $res.message @{ group_sid = $gSID }
    return
}
Emit-OK @{ tier = $res.tier; members = $res.members }
`, qSID)

	resp, err := mc.runLGMEnvelope(ctx, "list", groupSID, lgmMembersPsFunction+"\n"+script)
	if err != nil {
		return nil, err
	}

	var data lgmListData
	if jerr := json.Unmarshal(resp.Data, &data); jerr != nil {
		return nil, NewLocalGroupMemberError(LocalGroupMemberErrorUnknown,
			"list: failed to parse member list JSON",
			jerr,
			map[string]string{"group_sid": groupSID, "host": mc.c.cfg.Host})
	}

	states := make([]*LocalGroupMemberState, 0, len(data.Members))
	for _, m := range data.Members {
		sid := m.SID
		name := m.Name
		if name == "" {
			name = sid
		}
		src := normalizePrincipalSource(m.PrincipalSource)
		oc := m.ObjectClass
		if oc == "" {
			oc = "Unknown"
		}
		states = append(states, &LocalGroupMemberState{
			GroupSID:        groupSID,
			MemberSID:       sid,
			MemberName:      name,
			PrincipalSource: src,
			ObjectClass:     oc,
		})
	}
	return states, nil
}

// ---------------------------------------------------------------------------
// Get — scan List output for matching member SID (EC-7)
// ---------------------------------------------------------------------------

// Get returns the observed state of the membership (groupSID, memberSID).
//
// Internally calls List (which applies the orphan fallback, EC-6) then scans
// the results for an entry whose MemberSID matches memberSID (strings.EqualFold,
// EC-7).
//
// Return semantics:
//
//	(*LocalGroupMemberState, nil) — membership exists and was read.
//	(nil, nil)                    — membership absent; group exists (EC-4 drift).
//	(nil, *LocalGroupMemberError{GroupNotFound}) — group absent (EC-5 drift).
func (mc *LocalGroupMemberClient) Get(ctx context.Context, groupSID string, memberSID string) (*LocalGroupMemberState, error) {
	members, err := mc.List(ctx, groupSID)
	if err != nil {
		return nil, err
	}
	for _, m := range members {
		if strings.EqualFold(m.MemberSID, memberSID) {
			return m, nil
		}
	}
	return nil, nil // membership absent
}

// ---------------------------------------------------------------------------
// resolveMemberSID — translate identity string to SID via NTAccount (EC-3)
// ---------------------------------------------------------------------------

// maxSIDSubAuthority is the maximum value of a SID subauthority (DWORD max,
// 2^32-1). Windows clamps larger subauthorities to this value when storing
// the SID instead of rejecting the Add, which persists a membership under a
// different SID than the operator supplied (F01). Such input must therefore
// be rejected before Add.
const maxSIDSubAuthority uint64 = 4294967295

// maxSIDIdentifierAuthority is the maximum SID identifier authority (2^48-1).
const maxSIDIdentifierAuthority uint64 = 281474976710655

// validateMemberSIDSyntax reports whether sid is a structurally valid SID
// string: S-<revision>-<identifierAuthority>-<subAuthority>... with each
// subauthority in [0, 4294967295].
//
// It rejects malformed structure (bad prefix, non-numeric fields, wrong
// subauthority count) and any subauthority above DWORD max, which Windows
// would otherwise silently clamp and store (F01). Pure Go-side check, no
// remote call; resolvability against the account database is probed
// separately by resolveMemberSID via a SecurityIdentifier round-trip.
func validateMemberSIDSyntax(sid string) error {
	parts := strings.Split(sid, "-")
	if len(parts) < 4 {
		return fmt.Errorf("SID must have at least 4 dash-separated parts (S-<revision>-<identifierAuthority>-<subAuthority...>")
	}
	if !strings.EqualFold(parts[0], "S") {
		return fmt.Errorf("SID must start with \"S-\"")
	}
	if parts[1] == "" {
		return fmt.Errorf("SID revision is empty")
	}
	if _, err := strconv.ParseUint(parts[1], 10, 8); err != nil {
		return fmt.Errorf("SID revision %q is not a number in [0, 255]", parts[1])
	}
	if parts[2] == "" {
		return fmt.Errorf("SID identifier authority is empty")
	}
	if strings.HasPrefix(parts[2], "0x") || strings.HasPrefix(parts[2], "0X") {
		hex := parts[2][2:]
		if len(hex) == 0 || len(hex) > 12 {
			return fmt.Errorf("SID identifier authority %q is not valid hex (0x + 1..12 digits)", parts[2])
		}
		for _, r := range hex {
			if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
				return fmt.Errorf("SID identifier authority %q is not valid hex (0x + 1..12 digits)", parts[2])
			}
		}
		auth, perr := strconv.ParseUint(hex, 16, 64)
		if perr != nil || auth > maxSIDIdentifierAuthority {
			return fmt.Errorf("SID identifier authority %q exceeds maximum %d", parts[2], maxSIDIdentifierAuthority)
		}
	} else {
		auth, perr := strconv.ParseUint(parts[2], 10, 64)
		if perr != nil || auth > maxSIDIdentifierAuthority {
			return fmt.Errorf("SID identifier authority %q is not a number in [0, %d]", parts[2], maxSIDIdentifierAuthority)
		}
	}
	subs := parts[3:]
	if len(subs) < 1 || len(subs) > 15 {
		return fmt.Errorf("SID must carry 1..15 subauthorities, got %d", len(subs))
	}
	for _, s := range subs {
		if s == "" {
			return fmt.Errorf("SID contains an empty subauthority")
		}
		for _, r := range s {
			if r < '0' || r > '9' {
				return fmt.Errorf("SID subauthority %q is not a decimal number", s)
			}
		}
		val, perr := strconv.ParseUint(s, 10, 64)
		if perr != nil || val > maxSIDSubAuthority {
			return fmt.Errorf("SID subauthority %q exceeds DWORD max (%d); Windows would clamp and store a different SID", s, maxSIDSubAuthority)
		}
	}
	return nil
}

// resolveMemberSID resolves a member identity string (DOMAIN\user, UPN,
// bare username) to a Windows SID string via NTAccount.Translate on the
// remote host.
//
// A member that is already a SID string (case-insensitive "S-" prefix) is
// validated Go-side for structure and DWORD range and then probed for
// existence on the target (SecurityIdentifier round-trip to NTAccount):
// a well-formed but unresolvable SID is rejected with
// ErrLocalGroupMemberUnresolvable (EC-3, F01) instead of being passed to
// Add, where Windows would clamp out-of-range subauthorities and store a
// different SID than the one supplied.
//
// On failure, returns ErrLocalGroupMemberUnresolvable with sub_type "local"
// or "domain" (EC-3, EC-10).
func (mc *LocalGroupMemberClient) resolveMemberSID(ctx context.Context, member string) (string, error) {
	if len(member) >= 2 && strings.EqualFold(member[:2], "S-") {
		if verr := validateMemberSIDSyntax(member); verr != nil {
			return "", NewLocalGroupMemberError(
				LocalGroupMemberErrorUnresolvable,
				fmt.Sprintf("member SID %q is not a valid SID: %s", member, verr.Error()),
				nil,
				map[string]string{"member": member, "sub_type": "local", "host": mc.c.cfg.Host},
			)
		}

		// Syntactically valid — probe existence on the target. An orphaned
		// or never-existent SID fails the SecurityIdentifier → NTAccount
		// translation with IdentityNotMappedException and is rejected here
		// (EC-3) instead of producing a phantom membership via Add (F01).
		qMember := psQuote(member)
		script := fmt.Sprintf(`
try {
    $sidStr = %s
    $sidObj = New-Object System.Security.Principal.SecurityIdentifier($sidStr)
    $null   = $sidObj.Translate([System.Security.Principal.NTAccount])
    Emit-OK @{ sid = $sidObj.Value }
} catch {
    $msg = $_.Exception.Message
    $sub = if ($msg -match '1355' -or $msg -match 'trusted' -or $msg -match 'domain') {
               'domain'
           } else {
               'local'
           }
    Emit-Err 'member_unresolvable' $msg @{ member = %s; sub_type = $sub }
}
`, qMember, qMember)

		resp, err := mc.runLGMEnvelope(ctx, "resolve_member_sid", member, script)
		if err != nil {
			return "", err
		}

		// Parse data: {"sid": "S-1-5-..."}
		var data struct {
			SID string `json:"sid"`
		}
		if jerr := json.Unmarshal(resp.Data, &data); jerr != nil || data.SID == "" {
			return "", NewLocalGroupMemberError(LocalGroupMemberErrorUnknown,
				"resolve_member_sid: unexpected response shape",
				jerr,
				map[string]string{"member": member, "host": mc.c.cfg.Host})
		}
		return data.SID, nil
	}

	qMember := psQuote(member)
	script := fmt.Sprintf(`
try {
    $m     = %s
    $ntAcc = New-Object System.Security.Principal.NTAccount($m)
    $sid   = $ntAcc.Translate([System.Security.Principal.SecurityIdentifier]).Value
    Emit-OK @{ sid = $sid }
} catch {
    $msg = $_.Exception.Message
    $sub = if ($msg -match '1355' -or $msg -match 'trusted' -or $msg -match 'domain') {
               'domain'
           } else {
               'local'
           }
    Emit-Err 'member_unresolvable' $msg @{ member = %s; sub_type = $sub }
}
`, qMember, qMember)

	resp, err := mc.runLGMEnvelope(ctx, "resolve_member_sid", member, script)
	if err != nil {
		return "", err
	}

	// Parse data: {"sid": "S-1-5-..."}
	var data struct {
		SID string `json:"sid"`
	}
	if jerr := json.Unmarshal(resp.Data, &data); jerr != nil || data.SID == "" {
		return "", NewLocalGroupMemberError(LocalGroupMemberErrorUnknown,
			"resolve_member_sid: unexpected response shape",
			jerr,
			map[string]string{"member": member, "host": mc.c.cfg.Host})
	}
	return data.SID, nil
}

// ---------------------------------------------------------------------------
// addMember — call Add-LocalGroupMember on the remote host
// ---------------------------------------------------------------------------

// addMember invokes Add-LocalGroupMember -SID <groupSID> -Member <member>
// on the remote host. It maps PowerShell exception patterns to typed
// LocalGroupMemberErrors. member is the identity string as supplied by the
// operator (not the resolved SID).
func (mc *LocalGroupMemberClient) addMember(ctx context.Context, groupSID, member string) error {
	qSID := psQuote(groupSID)
	qMember := psQuote(member)

	script := fmt.Sprintf(`
try {
    Add-LocalGroupMember -SID %s -Member %s -ErrorAction Stop
    Emit-OK @{ added = $true }
} catch {
    $msg  = $_.Exception.Message
    $fqei = $_.FullyQualifiedErrorId
    if ($fqei -match 'MemberExists' -or $msg -match 'already a member') {
        Emit-Err 'member_already_exists' $msg @{ member = %s }
    } elseif ($fqei -match 'GroupNotFound' -or $msg -match 'was not found') {
        Emit-Err 'group_not_found' $msg @{ group_sid = %s }
    } elseif ($fqei -match 'PrincipalNotFound' -or
              $msg  -match 'not found'          -or
              $msg  -match 'not recognized'     -or
              $msg  -match 'principal') {
        Emit-Err 'member_unresolvable' $msg @{ member = %s }
    } elseif ($fqei -match 'AccessDenied' -or $msg -match 'Access is denied') {
        Emit-Err 'permission_denied' $msg @{ member = %s; operation = 'add' }
    } else {
        Emit-Err 'unknown' $msg @{ member = %s; fqei = $fqei }
    }
}
`, qSID, qMember, qMember, qSID, qMember, qMember, qMember)

	_, err := mc.runLGMEnvelope(ctx, "add_member", groupSID+"/"+member, script)
	return err
}

// ---------------------------------------------------------------------------
// Add — pre-flight checks + Add-LocalGroupMember + Get (EC-1, EC-2, EC-3)
// ---------------------------------------------------------------------------

// Add adds a single member to the group identified by input.GroupSID.
//
// Pre-conditions (in order, per spec §operations.create):
//  1. SID resolution: non-SID identities are resolved via NTAccount.Translate;
//     SID strings are syntax/range-validated Go-side and probed for existence
//     on the target.  On failure → ErrLocalGroupMemberUnresolvable.
//  2. Pre-flight duplicate check via List.  Duplicate → ErrLocalGroupMemberAlreadyExists
//     with an import hint (EC-1, ADR-LGM-3).
//
// After Add-LocalGroupMember succeeds, calls Get to populate the computed
// attributes (MemberSID, MemberName, PrincipalSource) and returns the
// resulting *LocalGroupMemberState. A Get that comes back empty after a
// successful Add is treated as a hard ErrLocalGroupMemberUnresolvable (F01:
// Create must never persist an unverified membership) instead of falling
// back to a minimal state.
func (mc *LocalGroupMemberClient) Add(ctx context.Context, input LocalGroupMemberInput) (*LocalGroupMemberState, error) {
	// Step 1 — Resolve member SID for pre-flight (SID input: syntax/range
	// validation + existence probe; names: NTAccount translation).
	resolvedSID, err := mc.resolveMemberSID(ctx, input.Member)
	if err != nil {
		// Attach member + host context for EC-3 diagnostic.
		var lgme *LocalGroupMemberError
		if !IsLocalGroupMemberError(err, LocalGroupMemberErrorUnresolvable) {
			return nil, err
		}
		_ = lgme // type hint only
		return nil, err
	}

	// Step 2 — Pre-flight duplicate check (EC-1, ADR-LGM-3).
	members, listErr := mc.List(ctx, input.GroupSID)
	if listErr != nil {
		return nil, listErr
	}
	for _, m := range members {
		if strings.EqualFold(m.MemberSID, resolvedSID) {
			importHint := fmt.Sprintf(
				"Use: terraform import windows_local_group_member.<name> %q",
				input.GroupSID+"/"+resolvedSID,
			)
			return nil, NewLocalGroupMemberError(
				LocalGroupMemberErrorAlreadyExists,
				fmt.Sprintf(
					"member %q (SID: %s) is already a member of group %s on host %s. %s",
					input.Member, resolvedSID, input.GroupSID, mc.c.cfg.Host, importHint,
				),
				nil,
				map[string]string{
					"group_sid":  input.GroupSID,
					"member_sid": resolvedSID,
					"member":     input.Member,
					"host":       mc.c.cfg.Host,
				},
			)
		}
	}

	// Step 3 — Add-LocalGroupMember.
	if addErr := mc.addMember(ctx, input.GroupSID, input.Member); addErr != nil {
		return nil, addErr
	}

	// Step 4 — Read back the full state via Get to populate computed attrs.
	// A nil Get after a successful Add means the membership is not
	// observable under the resolved SID (F01: Windows clamped and stored a
	// different SID, or the Add did not persist). Failing closed here keeps
	// Create from persisting a phantom membership that evaporates at the
	// next refresh.
	state, getErr := mc.Get(ctx, input.GroupSID, resolvedSID)
	if getErr != nil {
		return nil, getErr
	}
	if state == nil {
		return nil, NewLocalGroupMemberError(
			LocalGroupMemberErrorUnresolvable,
			fmt.Sprintf(
				"add: member %q (SID: %s) was not found in group %s on host %s after Add-LocalGroupMember succeeded; refusing to persist an unverified membership",
				input.Member, resolvedSID, input.GroupSID, mc.c.cfg.Host,
			),
			nil,
			map[string]string{
				"group_sid":  input.GroupSID,
				"member_sid": resolvedSID,
				"member":     input.Member,
				"sub_type":   "local",
				"host":       mc.c.cfg.Host,
			},
		)
	}
	return state, nil
}

// ---------------------------------------------------------------------------
// Remove — idempotent delete via SID (ADR-LGM-2, EC-4, EC-5)
// ---------------------------------------------------------------------------

// Remove removes the member identified by memberSID from the group identified
// by groupSID.
//
// PowerShell call:
//
//	Remove-LocalGroupMember -SID <groupSID> -Member <memberSID>
//
// The -Member parameter receives the SID string directly (ADR-LGM-2), which
// is the only approach that succeeds for renamed accounts and orphaned AD SIDs.
//
// Idempotency:
//   - "Member not found" from Windows → treat as success (EC-4).
//   - GroupNotFound → treat as success; log occurs at resource layer (EC-5).
//
// Returns ErrLocalGroupMemberPermission on AccessDenied (EC-8).
func (mc *LocalGroupMemberClient) Remove(ctx context.Context, groupSID string, memberSID string) error {
	qSID := psQuote(groupSID)
	qMemberSID := psQuote(memberSID)

	script := fmt.Sprintf(`
try {
    Remove-LocalGroupMember -SID %s -Member %s -ErrorAction Stop
    Emit-OK @{ removed = $true }
} catch {
    $msg  = $_.Exception.Message
    $fqei = $_.FullyQualifiedErrorId
    if ($fqei -match 'GroupNotFound' -or $msg -match 'was not found') {
        Emit-OK @{ removed = $true; note = 'group_not_found' }
    } elseif ($fqei -match 'MemberNotFound' -or
              $msg  -match 'not a member'    -or
              $msg  -match 'could not be found') {
        Emit-OK @{ removed = $true; note = 'member_not_found' }
    } elseif ($fqei -match 'AccessDenied' -or $msg -match 'Access is denied') {
        Emit-Err 'permission_denied' $msg @{
            group_sid  = %s
            member_sid = %s
            operation  = 'remove'
        }
    } else {
        Emit-Err 'unknown' $msg @{
            group_sid  = %s
            member_sid = %s
            fqei       = $fqei
        }
    }
}
`, qSID, qMemberSID, qSID, qMemberSID, qSID, qMemberSID)

	_, err := mc.runLGMEnvelope(ctx, "remove", groupSID+"/"+memberSID, script)
	return err
}
