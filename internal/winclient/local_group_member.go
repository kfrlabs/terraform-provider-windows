// Package winclient provides the PowerShell/SSH-backed implementation of
// ClientLocalGroupMember.
//
// Security invariants:
//   - SID-typed arguments are syntax-validated Go-side before any dial
//     (#631, invalid_input), and the group SID is additionally
//     WQL-escaped host-side for the tier 2/3 -Filter literals.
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
//	Tier 2 — CIM REFERENCES OF Win32_GroupUser (orphan-resilient; the
//	         legacy WMI cmdlet is unavailable on PowerShell 7, so the
//	         dead WMI tiers were replaced by CIM in #561)
//	Tier 3 — net localgroup (last resort text parsing)
//	All-fail — enumeration_failed error (#561 supersedes the ADR-LGM-5
//	           conservative-empty collapse in this one respect: a total
//	           read failure is not a confirmed-empty group, and returning
//	           an empty list made Read remove state as if absent)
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
	case "enumeration_failed":
		return LocalGroupMemberErrorEnumerationFailed
	case "unsupported_on_domain_controller":
		return LocalGroupMemberErrorUnsupportedOnDC
	case "invalid_input":
		return LocalGroupMemberErrorInvalidInput
	case "last_administrator":
		return LocalGroupMemberErrorLastAdministrator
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

// runLGMEnvelope executes script (prefixed with lgPsHeader and the domain
// controller guard, #650) on the remote host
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
		op, lgPsHeader+"\n"+localAccountDCGuard("windows_local_group_member")+script, "", baseContext)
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
//	@{ ok = $true; tier = 'primary'|'cim'|'net_localgroup'|'all_failed'; members = @(...) }
//	@{ ok = $false; notFound = $true; message = <Get-LocalGroupMember error> }
//	@{ ok = $false; allFailed = $true; tier = 'all_failed'; message = <joined per-tier errors> }
//
// Tier 1 (Get-LocalGroupMember) captures the live ObjectClass and the raw
// Name (possibly empty for orphaned SIDs — the ""-to-SID coercion lives
// Go-side in ClientLocalGroupMember.List only). Tiers 2/3 cannot observe
// either and report ObjectClass 'Unknown' with a best-effort Name.
const lgmMembersPsFunction = `
function Get-LgmMembers([string]$GroupSID) {
    # WQL-escape the group SID for the single-quoted -Filter literals in
    # tiers 2/3 (#631): backslash first (it is the WQL escape character),
    # then the single quote, mirroring the Domain/Name escaping below.
    # A valid SID contains neither character, so this is a no-op for
    # legitimate SIDs; it keeps a malformed value a literal string even
    # if a future caller reaches these tiers unvalidated (the
    # windows_local_groups inventory feeds host SIDs here).
    $escGroupSID = ([string]$GroupSID).Replace('\','\\').Replace("'", "\'")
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

    # ─── Tier 2: CIM REFERENCES OF Win32_Group ──────────────────────────────
    # REFERENCES (unlike ASSOCIATORS, which returns endpoint instances)
    # returns the Win32_GroupUser association instances, whose
    # GroupComponent/PartComponent references allow orphan-resilient
    # parsing. The live CIM result shape on pwsh 5.1/7 hosts cannot be
    # proven by string pins; CI/lab verification remains pending.
    $t2Err = $null
    try {
        $grpCIM = @(Get-CimInstance -ClassName Win32_Group -Filter "SID='$escGroupSID'" -ErrorAction Stop)
        if ($grpCIM.Count -eq 0) { throw "SID $GroupSID not found in Win32_Group" }
        $grp      = $grpCIM[0]
        if ([string]::IsNullOrEmpty($grp.Domain) -or [string]::IsNullOrEmpty($grp.Name)) { throw "Win32_Group key property empty for SID $GroupSID" }
        $escDom   = ([string]$grp.Domain).Replace('\','\\').Replace('"','\"')
        $escName  = ([string]$grp.Name).Replace('\','\\').Replace('"','\"')
        $grpPath  = 'Win32_Group.Domain="{0}",Name="{1}"' -f $escDom, $escName
        $rels     = @(Get-CimInstance -Query "REFERENCES OF {$grpPath} WHERE ResultClass = Win32_GroupUser Role = GroupComponent" -ErrorAction Stop)
        $members = @()
        foreach ($rel in $rels) {
            # REFERENCES OF {$grpPath} scopes to this group in any role;
            # the Role filter keeps only rows where it is the
            # GroupComponent, restoring the pre-CIM WMI tier's client-side
            # GroupComponent/__PATH filter semantics server-side (a group
            # nested in another group must not appear as its own member).
            $pcRef = $rel.PartComponent
            $dom = $null; $nm = $null
            if ($pcRef -and $pcRef -isnot [string]) {
                $pcProps = @($pcRef.PSObject.Properties.Name)
                if ($pcProps -contains 'Domain' -and $pcProps -contains 'Name') {
                    $dom = [string]$pcRef.Domain
                    $nm  = [string]$pcRef.Name
                    if ([string]::IsNullOrEmpty($dom) -or [string]::IsNullOrEmpty($nm)) { $dom = $null; $nm = $null }
                }
            }
            if (-not $dom) {
                if (([string]$pcRef) -match '\.Domain=["'']([^"'']+)["''],Name=["'']([^"'']+)["'']') {
                    $dom = $Matches[1]; $nm = $Matches[2]
                }
            }
            if (-not $dom -or -not $nm) { throw "unparseable Win32_GroupUser reference: $([string]$pcRef)" }
            $dn  = "$dom\$nm"
            # A SID-shaped Name is an orphaned SID carried verbatim by CIM:
            # use it directly (Name = bare SID) and never fall back to
            # emitting the unresolved "DOMAIN\name" as the SID (#656).
            $sid = $null
            $memberName = $dn
            if ($nm -match '^S-\d+-\d+-\d+(-\d+)*$') {
                $sid = $nm
                $memberName = $nm
            } else {
                try {
                    $ntAcc = New-Object System.Security.Principal.NTAccount($dom, $nm)
                    $sid   = $ntAcc.Translate(
                                 [System.Security.Principal.SecurityIdentifier]).Value
                } catch {
                    throw "tier2(CIM): cannot translate member '$dn': $($_.Exception.Message)"
                }
            }
            $members += [ordered]@{
                SID             = $sid
                Name            = $memberName
                PrincipalSource = 'Unknown'
                ObjectClass     = 'Unknown'
            }
        }
        return @{ ok = $true; tier = 'cim'; members = $members }
    } catch {
        $t2Err = $_.Exception.Message
    }

    # ─── Tier 3: net localgroup ─────────────────────────────────────────────
    $t3Err = $null
    try {
        $grpName = ''
        try {
            $grpName = (Get-LocalGroup -SID $GroupSID -ErrorAction Stop).Name
        } catch {}
        if ($grpName -eq '') {
            $grpCIM = @(Get-CimInstance -ClassName Win32_Group -Filter "SID='$escGroupSID'" -ErrorAction Stop)
            if ($grpCIM.Count -gt 0) { $grpName = $grpCIM[0].Name }
        }
        if ($grpName -eq '') { throw "Cannot resolve group name for SID $GroupSID" }

        $output  = & net localgroup $grpName 2>&1
        $netExit = $LASTEXITCODE
        if ($netExit -ne 0) {
            $tail = (($output | Select-Object -Last 5) -join ' ')
            throw "net localgroup $grpName failed with exit code ${netExit}: $tail"
        }
        $members = @()
        $inSect  = $false
        $sawSeparator = $false
        $names = @()
        foreach ($line in $output) {
            $s = [string]$line
            if ($s -match '^-+') { $inSect = $true; $sawSeparator = $true; continue }
            if (-not $inSect)   { continue }
            $name = $s.Trim()
            if ($name -eq '')   { continue }
            $names += $name
        }
        if (-not $sawSeparator) { throw "net localgroup $grpName output contained no member separator line" }
        # Positional footer drop (#656; live LAB 203 capture): real net.exe
        # output has NO blank line between the last member (or the
        # separator, for an empty group) and the localized success
        # footer — blank lines occur only before the separator — so a
        # blank-line break would never fire and the footer would reach
        # Translate. This parse runs only on exit 0 (the $netExit check
        # above throws otherwise), and on exit 0 the footer is always
        # the last non-blank line, so drop it positionally instead of
        # matching its localized text. Skipping blanks above also
        # covers a blank-before-footer variant. Count 1 is the footer
        # alone (empty group): no members remain.
        if ($names.Count -eq 1) {
            $names = @()
        } elseif ($names.Count -gt 1) {
            $names = @($names[0..($names.Count - 2)])
        }
        foreach ($name in $names) {
            $sid = $name
            if (-not ($name -match '^S-\d+-\d+-\d+(-\d+)*$')) {
                try {
                    $ntAcc = New-Object System.Security.Principal.NTAccount($name)
                    $sid   = $ntAcc.Translate(
                                 [System.Security.Principal.SecurityIdentifier]).Value
                } catch {
                    throw "tier3(net localgroup): cannot translate member '$name': $($_.Exception.Message)"
                }
            }
            $members += [ordered]@{
                SID             = $sid
                Name            = $name
                PrincipalSource = 'Unknown'
                ObjectClass     = 'Unknown'
            }
        }
        return @{ ok = $true; tier = 'net_localgroup'; members = $members }
    } catch {
        $t3Err = $_.Exception.Message
    }

    # All tiers failed — total read failure, not a confirmed-empty group
    # (#561 supersedes the ADR-LGM-5 conservative-empty collapse here).
    $t1Msg  = if ($t1Err) { [string]$t1Err.Exception.Message } else { 'no error recorded' }
    $t2Msg  = if ($t2Err) { [string]$t2Err } else { 'no error recorded' }
    $t3Msg  = if ($t3Err) { [string]$t3Err } else { 'no error recorded' }
    $allMsg = "all member enumeration tiers failed for SID $GroupSID; tier1(Get-LocalGroupMember): $t1Msg; tier2(CIM): $t2Msg; tier3(net localgroup): $t3Msg"
    return @{ ok = $false; allFailed = $true; tier = 'all_failed'; message = $allMsg }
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
//	Tier 2 — CIM REFERENCES OF Win32_GroupUser query (orphan-resilient)
//	Tier 3 — net localgroup text parsing (last resort)
//	All-fail — enumeration_failed error carrying the per-tier messages
//	           (#561; supersedes ADR-LGM-5 conservative-empty)
//
// Returns (nil, ErrLocalGroupMemberGroupNotFound) when the group itself is
// absent (EC-5). Returns (nil, ErrLocalGroupMemberEnumerationFailed) when
// every tier fails (#561). Returns (nil, ErrLocalGroupMemberPermission) on
// AccessDenied. A malformed group SID is rejected Go-side with
// ErrLocalGroupMemberInvalidInput before any dial (#631): state- and
// import-derived SIDs land here, and tiers 2/3 interpolate the SID into
// WQL -Filter literals.
func (mc *LocalGroupMemberClient) List(ctx context.Context, groupSID string) ([]*LocalGroupMemberState, error) {
	if err := mc.validateLGMSIDArg("list", "group SID", groupSID,
		map[string]string{"group_sid": groupSID}); err != nil {
		return nil, err
	}

	qSID := psQuote(groupSID)

	script := fmt.Sprintf(`
$gSID = %s
$res = Get-LgmMembers $gSID
if ($res.ContainsKey('allFailed') -and $res.allFailed) {
    Emit-Err 'enumeration_failed' $res.message @{ group_sid = $gSID; tier = $res.tier; message = $res.message }
    return
}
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
		// Fail closed on a non-SID member SID (#656): tiers 2/3 used to
		// emit the unresolved name ("DOMAIN\user") as the SID when
		// Translate failed, which dropped the membership from state on
		// the next refresh. Surface enumeration_failed instead so prior
		// state is preserved.
		if verr := validateMemberSIDSyntax(m.SID); verr != nil {
			tier := data.Tier
			if tier == "" {
				tier = "unknown"
			}
			member := m.Name
			if member == "" {
				member = m.SID
			}
			return nil, NewLocalGroupMemberError(
				LocalGroupMemberErrorEnumerationFailed,
				fmt.Sprintf(
					"list: tier %q returned invalid member SID %q for member %q in group %s on host %s: %v; "+
						"the membership list cannot be trusted, so prior state is preserved — re-import any "+
						"windows_local_group_member resources previously dropped from state once enumeration succeeds",
					tier, m.SID, member, groupSID, mc.c.cfg.Host, verr,
				),
				nil,
				map[string]string{
					"group_sid":  groupSID,
					"tier":       tier,
					"member":     member,
					"member_sid": m.SID,
					"host":       mc.c.cfg.Host,
				},
			)
		}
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
//	(nil, *LocalGroupMemberError{EnumerationFailed}) — total read failure (#561).
//	(nil, *LocalGroupMemberError{InvalidInput}) — malformed group or
//	member SID, rejected before any dial (#631). Both SIDs arrive from
//	state/import here, so neither may reach the WQL tiers unvalidated.
func (mc *LocalGroupMemberClient) Get(ctx context.Context, groupSID string, memberSID string) (*LocalGroupMemberState, error) {
	if err := mc.validateLGMSIDArg("get", "group SID", groupSID,
		map[string]string{"group_sid": groupSID, "member_sid": memberSID}); err != nil {
		return nil, err
	}
	if err := mc.validateLGMSIDArg("get", "member SID", memberSID,
		map[string]string{"group_sid": groupSID, "member_sid": memberSID}); err != nil {
		return nil, err
	}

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

// validateLGMSIDArg validates one SID-typed argument (the group SID on
// every operation; the member SID on Get/Remove) against
// validateMemberSIDSyntax before any dial (#631). Reusing that helper
// keeps the accepted forms identical to the member-SID path: decimal
// SIDs of every authority (well-known, domain, service, capability),
// the hex identifier-authority form, either case for the "S" prefix,
// and DWORD-max subauthorities — while rejecting empty fields,
// non-numeric parts, over-range values, and anything carrying quotes
// or backslashes. errCtx carries the operation's diagnostic entries;
// host and operation are added here.
func (mc *LocalGroupMemberClient) validateLGMSIDArg(operation, param, sid string, errCtx map[string]string) error {
	if err := validateMemberSIDSyntax(sid); err != nil {
		ctx := make(map[string]string, len(errCtx)+2)
		for k, v := range errCtx {
			ctx[k] = v
		}
		ctx["operation"] = operation
		if mc.c != nil {
			ctx["host"] = mc.c.cfg.Host
		}
		return NewLocalGroupMemberError(
			LocalGroupMemberErrorInvalidInput,
			fmt.Sprintf("%s: %s %q is not a valid SID: %s", operation, param, sid, err),
			nil, ctx)
	}
	return nil
}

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
//  0. Group SID syntax validation Go-side (#631): malformed →
//     ErrLocalGroupMemberInvalidInput, before any dial.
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
	// Step 0 — Validate the group SID Go-side before any dial (#631), so
	// a malformed group SID is rejected even though member resolution
	// (next step) dials first for non-SID members. The member identity
	// itself is not validated as a SID here: names/UPNs are legitimate
	// input, and S-form members keep the resolveMemberSID syntax check
	// (member_unresolvable, F01).
	if err := mc.validateLGMSIDArg("add", "group SID", input.GroupSID,
		map[string]string{"group_sid": input.GroupSID, "member": input.Member}); err != nil {
		return nil, err
	}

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
// Returns ErrLocalGroupMemberPermission on AccessDenied (EC-8). A
// malformed group or member SID is rejected Go-side with
// ErrLocalGroupMemberInvalidInput before any dial (#631) instead of
// reaching Remove-LocalGroupMember psQuote-escaped but semantically
// bogus — both SIDs normally arrive from state here.
//
// Last-administrator guard (#645): when groupSID is the Administrators
// group (S-1-5-32-544) and unsafeAllowLastAdminRemoval is not set, the
// fail-closed guard runs first in the same script and refuses with
// ErrLocalGroupMemberLastAdministrator — before Remove-LocalGroupMember is
// emitted — when the member is the sole remaining enabled local
// administrator (documented counting rule on
// buildLastAdministratorGuardFragment). For any other group no guard runs
// and the opt-out has no effect.
func (mc *LocalGroupMemberClient) Remove(ctx context.Context, groupSID string, memberSID string, unsafeAllowLastAdminRemoval bool) error {
	if err := mc.validateLGMSIDArg("remove", "group SID", groupSID,
		map[string]string{"group_sid": groupSID, "member_sid": memberSID}); err != nil {
		return err
	}
	if err := mc.validateLGMSIDArg("remove", "member SID", memberSID,
		map[string]string{"group_sid": groupSID, "member_sid": memberSID}); err != nil {
		return err
	}

	qSID := psQuote(groupSID)
	qMemberSID := psQuote(memberSID)

	guard := ""
	if !unsafeAllowLastAdminRemoval && isAdministratorsGroupSID(groupSID) {
		guard = buildLastAdministratorGuardFragment(memberSID, "remove", "member from the Administrators group (S-1-5-32-544)", false, true)
	}

	script := guard + fmt.Sprintf(`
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
