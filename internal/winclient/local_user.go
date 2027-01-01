// Package winclient provides the PowerShell/SSH-backed implementation of
// LocalUserClient for managing Windows local user accounts.
//
// Security invariants:
//   - Passwords are NEVER interpolated into script bodies. They are injected
//     via stdin (runLUEnvelopeWithInput) and read by the PS script via
//     [Console]::In.ReadLine(). This prevents the plaintext from appearing in
//     SSH -EncodedCommand payloads, trace logs, or diagnostic output.
//   - All other user-supplied strings are escaped via psQuote (single-quoted
//     PowerShell literals with embedded quotes doubled).
//   - No secret appears in LocalUserError.Message or Context.
//
// Reused helpers from service.go (same package):
//   - psQuote            — safe single-quote escaping
//   - runEnvelope        — shared JSON envelope pipeline (envelope.go)
//   - runPowerShell       — package-level hook for testability
//   - psResponse          — parsed Emit-OK / Emit-Err JSON envelope (aliases Envelope)
package winclient

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Compile-time assertions: LocalUserClientImpl satisfies LocalUserClient and
// the read-only LocalUserLister inventory interface (issue #297).
var _ LocalUserClient = (*LocalUserClientImpl)(nil)
var _ LocalUserLister = (*LocalUserClientImpl)(nil)

// LocalUserClientImpl is the PowerShell/SSH-backed LocalUserClient.
type LocalUserClientImpl struct {
	c *Client
}

// NewLocalUserClient constructs a LocalUserClientImpl wrapping the given SSH Client.
func NewLocalUserClient(c *Client) *LocalUserClientImpl {
	return &LocalUserClientImpl{c: c}
}

// runPSInput is the package-level hook for stdin-based PowerShell execution.
// Tests can override this to inject fake responses without a real SSH connection.
var runPSInput = func(ctx context.Context, c *Client, script, stdin string) (string, string, error) {
	return c.RunPowerShellWithInput(ctx, script, stdin)
}

// localAccountDCGuardTemplate is the shared domain-controller refusal
// fragment prepended to the body of every windows_local_user /
// windows_local_group script (issue #546). On a domain controller
// (Win32_ComputerSystem DomainRole >= 4: BackupDomainController /
// PrimaryDomainController) the Microsoft.PowerShell.LocalAccounts cmdlets
// address the domain database, not local accounts, so every operation
// refuses fail-fast with unsupported_on_domain_controller — mirroring the
// inventory guard the List scripts already carried. There is no opt-out.
//
// The fragment lives in the script BODY, not in luPsHeader/lgPsHeader:
// the headers are prepended to internal helper scripts too (e.g.
// ResolveGroup, used by windows_local_group_member which is out of scope
// for #546), and a header guard would double-run in List (whose body
// carries this fragment) and guard those helpers undesirably.
// @@DC_LABEL@@ is replaced per resource/inventory via localAccountDCGuard.
const localAccountDCGuardTemplate = `
# DC guard: on a domain controller the LocalAccounts cmdlets address the
# domain database, not local accounts (issue #546).
$domainRole = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).DomainRole
if ($domainRole -ge 4) {
    Emit-Err 'unsupported_on_domain_controller' ("@@DC_LABEL@@ is not supported on a domain controller (DomainRole " + $domainRole + "); run against a member server or workstation instead") @{ domain_role = "$domainRole"; step = 'dc_guard' }
    return
}
`

// localAccountDCGuard renders localAccountDCGuardTemplate for label
// ("windows_local_user", "local user inventory", ...).
func localAccountDCGuard(label string) string {
	return strings.Replace(localAccountDCGuardTemplate, "@@DC_LABEL@@", label, 1)
}

// administratorsGroupSID is the well-known SID of BUILTIN\Administrators,
// the group whose last enabled local administrator (#645) the lockout guard
// protects.
const administratorsGroupSID = "S-1-5-32-544"

// isAdministratorsGroupSID reports whether sid is the well-known
// Administrators group SID (case-insensitive).
func isAdministratorsGroupSID(sid string) bool {
	return strings.EqualFold(sid, administratorsGroupSID)
}

// buildLastAdministratorGuardFragment renders the host-side
// last-administrator lockout guard (#645) shared by windows_local_user
// Delete/Disable and windows_local_group_member Remove (Administrators
// only). The fragment runs INSIDE the same script/envelope as the mutation,
// before the mutating cmdlet is emitted, so there is no check-then-apply
// gap within this script; an external concurrent session can still
// interleave between the guard evaluation and the mutation (the
// protection is same-script only, with no cross-session atomicity).
//
// Documented counting rule (mirrored in both resources'
// unsafe_allow_last_admin_removal schema descriptions):
//   - Every Administrators member is resolved with Get-LocalUser -SID.
//     Only members resolving to an ENABLED local account count as enabled
//     administrators — the built-in Administrator (RID 500) counts when it
//     is enabled, like any other local account. Counting is Enabled-only:
//     an expired or locked-out account that remains enabled still counts,
//     so an account expiry in the past is an unguarded disable-equivalent.
//   - Members that do not resolve to a local account (domain, AzureAD or
//     MicrosoftAccount principals, nested groups, orphaned SIDs) are
//     recorded as unresolved and NEVER counted as remaining administrators:
//     the guard cannot prove they keep local administration possible, so
//     counting them would fail open. Nested-group-mediated Administrators
//     membership is therefore outside the guard entirely, on BOTH sides:
//     a nested-group principal never counts as a remaining administrator,
//     and a nested-group (or nested-only) target is never treated as the
//     sole protected administrator either.
//   - The operation is refused fail-closed (kind last_administrator) when
//     the target is an enabled local administrator and no OTHER enabled
//     local administrator remains, when the Administrators membership
//     cannot be enumerated at all, and when the TARGET's own per-member
//     Get-LocalUser lookup fails with a non-not-found error (reason
//     target_lookup_failed — the target may be the sole enabled local
//     administrator whom the failed lookup hides, so proceeding would
//     fail open; non-target lookup failures stay merely unresolved). A
//     UserNotFound/not-found target lookup instead proceeds: the target
//     is not a local user (e.g. a domain or nested-group principal).
//     A group_not_found enumeration result skips the guard so the
//     mutation's existing idempotent group/member-not-found semantics
//     are preserved; that classification prefers the structured
//     FullyQualifiedErrorId/category fields and only falls back to a
//     group-specific "was not found" message (see the fragment).
//
// action/subject are Go-controlled literals interpolated only via psQuote.
// lookupTarget (windows_local_user only) distinguishes an already-absent
// target — the guard is skipped and the mutation keeps its idempotent
// not-found handling — from a target that exists but cannot be verified,
// which refuses fail-closed. groupMember selects the member_sid/member_name
// diagnostic context keys instead of sid/name; the in-loop
// target_lookup_failed refusal uses the same parameterized keys, which
// gives the windows_local_group_member path (lookupTarget=false) the same
// target protection as the windows_local_user pre-check.
func buildLastAdministratorGuardFragment(targetSID, action, subject string, lookupTarget, groupMember bool) string {
	qTargetSID := psQuote(targetSID)
	qAction := psQuote(action)
	qSubject := psQuote(subject)
	qAdminSID := psQuote(administratorsGroupSID)

	subjectCtxKeys := "sid = $__laTargetSID; name = $__laTargetName;"
	if groupMember {
		subjectCtxKeys = "member_sid = $__laTargetSID; member_name = $__laTargetName;"
	}

	core := fmt.Sprintf(`
# Last-administrator guard (#645): refuse fail-closed before the mutation
# below when the target is the sole remaining enabled local administrator.
# Only Administrators members resolving via Get-LocalUser to an enabled
# local account count; domain/AzureAD/MicrosoftAccount principals, nested
# groups and orphaned SIDs are unresolved and never counted as remaining
# administrators. Unenumerable membership also fails closed, as does a
# non-not-found Get-LocalUser failure for the target itself
# (target_lookup_failed); a UserNotFound target is not a local user and
# proceeds. Same-script guard only: an external concurrent session can
# still interleave between this check and the mutation below.
$__laTargetSID = %s
$__laAction = %s
$__laSubject = %s
$__laAdminSID = %s
$__laTargetName = $__laTargetSID
$__laEnabledSIDs = @()
$__laNameBySID = @{}
$__laUnresolved = @()
$__laEnumError = $null
$__laGroupMissing = $false
$__laMembers = @()
try {
    $__laMembers = @(Get-LocalGroupMember -SID $__laAdminSID -ErrorAction Stop)
} catch {
    # Narrowed group-missing classification: prefer the locale-independent
    # structured fields (FullyQualifiedErrorId / error category). The
    # message fallback now requires BOTH 'group' and 'was not found', so a
    # generic "... was not found" enumeration error (e.g. an RPC/member
    # lookup failure) no longer skips the guard fail-open; it refuses
    # fail-closed as enumeration_failed instead.
    $__laEnumFqei = [string]$_.FullyQualifiedErrorId
    $__laEnumCategory = try { [string]$_.CategoryInfo.Category } catch { '' }
    $__laEnumMsg = [string]$_.Exception.Message
    if ($__laEnumFqei -match 'GroupNotFound' -or $__laEnumCategory -eq 'ObjectNotFound' -or ($__laEnumMsg -match 'group' -and $__laEnumMsg -match 'was not found')) {
        $__laGroupMissing = $true
    } else {
        $__laEnumError = $__laEnumMsg
    }
}
if (-not $__laGroupMissing) {
    if ($null -ne $__laEnumError) {
        Emit-Err 'last_administrator' ("refusing to " + $__laAction + " " + $__laSubject + " '" + $__laTargetName + "' (SID: " + $__laTargetSID + "): the enabled administrators of the Administrators group (S-1-5-32-544) could not be determined (" + $__laEnumError + "), refusing fail-closed. Set unsafe_allow_last_admin_removal = true to proceed anyway — for a destroy, first persist the opt-out with an intervening terraform apply, then destroy. Nothing was applied.") @{ %s group_sid = $__laAdminSID; group_name = 'Administrators'; step = 'last_admin_guard'; reason = 'enumeration_failed'; enabled_administrator_count = ''; remaining_enabled_administrators = ''; unresolved_member_count = ''; unresolved_members = ''; opt_out = 'unsafe_allow_last_admin_removal' }
        return
    }
    foreach ($__laM in $__laMembers) {
        $__laMSID = if ($__laM.SID.PSObject.Properties.Name -contains 'Value') { [string]$__laM.SID.Value } else { [string]$__laM.SID }
        $__laU = $null
        $__laLookupErr = $null
        $__laLookupFqei = ''
        $__laLookupCategory = ''
        try { $__laU = Get-LocalUser -SID $__laMSID -ErrorAction Stop } catch {
            $__laU = $null
            $__laLookupErr = [string]$_.Exception.Message
            $__laLookupFqei = [string]$_.FullyQualifiedErrorId
            $__laLookupCategory = try { [string]$_.CategoryInfo.Category } catch { '' }
        }
        if ($null -ne $__laU) {
            if ($__laU.Enabled) {
                $__laEnabledSIDs += $__laMSID
                $__laNameBySID[$__laMSID] = [string]$__laU.Name
            }
        } elseif ($__laMSID -eq $__laTargetSID -and $null -ne $__laLookupErr -and $__laLookupFqei -notmatch 'UserNotFound' -and $__laLookupCategory -ne 'ObjectNotFound' -and $__laLookupErr -notmatch 'was not found') {
            # Target lookup failed with a non-not-found error (#645 review
            # F1): the target may be the sole enabled local administrator
            # the failed lookup hides, so fail closed (target_lookup_failed,
            # same context shape as the windows_local_user pre-check,
            # parameterized member_sid/member_name for LGM) instead of
            # silently leaving the target uncounted and proceeding.
            # UserNotFound/not-found target failures fall through to the
            # unresolved branch below and proceed: the target is not a
            # local user (domain/group principal). Non-target failures
            # likewise stay unresolved and are never counted.
            $__laTargetName = try { [string]$__laM.Name } catch { $__laTargetSID }
            if ($__laTargetName -eq '') { $__laTargetName = $__laTargetSID }
            Emit-Err 'last_administrator' ("refusing to " + $__laAction + " " + $__laSubject + " '" + $__laTargetName + "' (SID: " + $__laTargetSID + "): the target account could not be verified as a local user in the Administrators group (S-1-5-32-544) (" + $__laLookupErr + "), refusing fail-closed. Set unsafe_allow_last_admin_removal = true to proceed anyway — for a destroy, first persist the opt-out with an intervening terraform apply, then destroy. Nothing was applied.") @{ %s group_sid = $__laAdminSID; group_name = 'Administrators'; step = 'last_admin_guard'; reason = 'target_lookup_failed'; enabled_administrator_count = ''; remaining_enabled_administrators = ''; unresolved_member_count = ''; unresolved_members = ''; opt_out = 'unsafe_allow_last_admin_removal' }
            return
        } else {
            $__laSrc = try { [string]$__laM.PrincipalSource } catch { 'Unknown' }
            $__laOC = try { [string]$__laM.ObjectClass } catch { 'Unknown' }
            $__laUnresolved += ($__laMSID + ' (' + [string]$__laM.Name + ', ' + $__laSrc + ', ' + $__laOC + ')')
        }
    }
    $__laRemaining = 0
    $__laTargetInE = $false
    foreach ($__laESID in $__laEnabledSIDs) {
        if ($__laESID -eq $__laTargetSID) {
            $__laTargetInE = $true
            $__laTargetName = [string]$__laNameBySID[$__laESID]
        } else {
            $__laRemaining++
        }
    }
    if ($__laTargetInE -and $__laRemaining -eq 0) {
        Emit-Err 'last_administrator' ("refusing to " + $__laAction + " " + $__laSubject + " '" + $__laTargetName + "' (SID: " + $__laTargetSID + "): it is the sole remaining enabled local administrator of the Administrators group (S-1-5-32-544); proceeding would leave the host with no enabled local administrator and lock out local administration. Set unsafe_allow_last_admin_removal = true to proceed anyway — for a destroy, first persist the opt-out with an intervening terraform apply, then destroy. Nothing was applied.") @{ %s group_sid = $__laAdminSID; group_name = 'Administrators'; step = 'last_admin_guard'; reason = 'sole_enabled_administrator'; enabled_administrator_count = [string]$__laEnabledSIDs.Count; remaining_enabled_administrators = '0'; unresolved_member_count = [string]$__laUnresolved.Count; unresolved_members = ($__laUnresolved -join '; '); opt_out = 'unsafe_allow_last_admin_removal' }
        return
    }
}
`, qTargetSID, qAction, qSubject, qAdminSID, subjectCtxKeys, subjectCtxKeys, subjectCtxKeys)

	if !lookupTarget {
		return core
	}

	// windows_local_user pre-check: an absent target skips the guard (the
	// mutation below keeps its idempotent not-found handling); a target
	// that exists but cannot be verified refuses fail-closed.
	wrapper := fmt.Sprintf(`
# Last-administrator guard pre-check (#645): distinguish an already-absent
# target (guard skipped; mutation handles it idempotently) from a target
# that cannot be verified (fail closed).
$__laTargetOK = $true
try { $null = Get-LocalUser -SID %s -ErrorAction Stop } catch {
    $__laPreMsg = [string]$_.Exception.Message
    $__laPreCategory = try { [string]$_.CategoryInfo.Category } catch { '' }
    if ($_.FullyQualifiedErrorId -match 'UserNotFound' -or $__laPreCategory -eq 'ObjectNotFound' -or $__laPreMsg -match 'was not found') {
        $__laTargetOK = $false
    } else {
        Emit-Err 'last_administrator' ("refusing to " + %s + " " + %s + " '" + %s + "' (SID: " + %s + "): the target account could not be verified as a local user in the Administrators group (S-1-5-32-544) (" + $__laPreMsg + "), refusing fail-closed. Set unsafe_allow_last_admin_removal = true to proceed anyway — for a destroy, first persist the opt-out with an intervening terraform apply, then destroy. Nothing was applied.") @{ sid = %s; name = %s; group_sid = 'S-1-5-32-544'; group_name = 'Administrators'; step = 'last_admin_guard'; reason = 'target_lookup_failed'; enabled_administrator_count = ''; remaining_enabled_administrators = ''; unresolved_member_count = ''; unresolved_members = ''; opt_out = 'unsafe_allow_last_admin_removal' }
        return
    }
}
if ($__laTargetOK) {
`, qTargetSID, qAction, qSubject, qTargetSID, qTargetSID, qTargetSID, qTargetSID)
	return wrapper + core + "\n}\n"
}

// ---------------------------------------------------------------------------
// PowerShell header — Emit-OK, Emit-Err, Classify-LU, Format-PSDate, Get-UserData
// ---------------------------------------------------------------------------

// luPsHeader is prepended to every local-user script. It defines:
//
//   - Emit-OK / Emit-Err : JSON envelope emitters.
//   - Classify-LU        : maps PowerShell LocalAccounts exception identifiers
//     to LocalUserErrorKind strings for locale-independent error handling.
//   - Format-PSDate      : normalises DateTimeOffset/DateTime to RFC3339 or $null.
//   - Get-UserData       : builds the normalised JSON hashtable from a LocalUser object.
//
// NOTE: this constant uses a Go raw string (backtick-delimited). PowerShell
// backtick escape sequences (`n, `t) MUST NOT appear in this body.
const luPsHeader = psEnvelopePrelude + luPsHeaderRemainder

// luPsHeaderRemainder Classify-LU, Format-PSDate and user helpers stay here; envelope emitters come from the prelude.
const luPsHeaderRemainder = `
function Classify-LU([string]$Msg, [string]$FQEI) {
  if ($Msg -match 'sole remaining enabled local administrator' -or $Msg -match 'last_administrator') { return 'last_administrator' }
  if ($FQEI -match 'UserNotFound' -or $Msg -match 'was not found') { return 'not_found' }
  if ($FQEI -match 'UserExists' -or $Msg -match 'already exists') { return 'already_exists' }
  if ($FQEI -match 'UserNameExists' -or $Msg -match 'not unique') { return 'rename_conflict' }
  if ($FQEI -match 'AccessDenied' -or $Msg -match 'Access is denied') { return 'permission_denied' }
  if ($FQEI -match 'InvalidPassword' -or $Msg -match 'password' -or $Msg -match 'Password' -or $Msg -match 'complexity' -or $Msg -match 'minimum length') { return 'password_policy' }
  if ($FQEI -match 'InvalidName' -or $Msg -match 'invalid.*name') { return 'invalid_name' }
  if ($FQEI -match 'ParameterArgumentValidationError|ParameterBinding' -or $Msg -match 'Cannot validate argument') { return 'invalid_parameter' }
  return 'unknown'
}

function Format-PSDate($dt) {
  if ($null -eq $dt) { return $null }
  $d = $null
  if ($dt -is [DateTimeOffset]) { $d = $dt.UtcDateTime }
  elseif ($dt -is [DateTime]) { $d = $dt.ToUniversalTime() }
  else { return $null }
  if ($d.Year -le 1 -or $d.Year -ge 9999) { return $null }
  return $d.ToString('yyyy-MM-ddTHH:mm:ssZ')
}

# Get-PasswordNeverExpires derives the "password never expires" flag.
#
# The LocalUser object returned by Get-LocalUser exposes no such property --
# it is a cmdlet parameter only, never a member of the returned object -- so
# reading it off $User always yields $null, which ConvertTo-Json serialises as
# false regardless of what was written.
#
# The authoritative source is the ADS_UF_DONT_EXPIRE_PASSWD (0x10000) bit of
# the account's UserFlags: exactly the bit the cmdlet parameter toggles. Fall
# back to $User.PasswordExpires (null iff the password does not expire) when
# the ADSI lookup is unavailable.
function Get-PasswordNeverExpires($User) {
  try {
    $adsi = [ADSI]('WinNT://./' + $User.Name + ',user')
    return [bool]([int]$adsi.UserFlags.Value -band 0x10000)
  } catch {
    return ($null -eq $User.PasswordExpires)
  }
}

function Get-UserData($User) {
  return [ordered]@{
    Name                  = $User.Name
    FullName              = if ($null -eq $User.FullName) { '' } else { $User.FullName }
    Description           = if ($null -eq $User.Description) { '' } else { $User.Description }
    Enabled               = $User.Enabled
    PasswordNeverExpires  = (Get-PasswordNeverExpires $User)
    UserMayChangePassword = $User.UserMayChangePassword
    AccountExpires        = (Format-PSDate $User.AccountExpires)
    LastLogon             = (Format-PSDate $User.LastLogon)
    PasswordLastSet       = (Format-PSDate $User.PasswordLastSet)
    PrincipalSource       = [string]$User.PrincipalSource
    SID                   = $User.SID.Value
  }
}
`

// ---------------------------------------------------------------------------
// psLocalUser — JSON shape of the normalised user hashtable
// ---------------------------------------------------------------------------

// psLocalUser is the Go-side representation of the JSON hashtable produced by
// Get-UserData in the PowerShell scripts. All dates are RFC3339 strings or null.
type psLocalUser struct {
	Name                  string  `json:"Name"`
	FullName              string  `json:"FullName"`
	Description           string  `json:"Description"`
	Enabled               bool    `json:"Enabled"`
	PasswordNeverExpires  bool    `json:"PasswordNeverExpires"`
	UserMayChangePassword bool    `json:"UserMayChangePassword"` // positive form; inverted for TF
	AccountExpires        *string `json:"AccountExpires"`        // null ⇒ never expires
	LastLogon             *string `json:"LastLogon"`             // null ⇒ never logged on
	PasswordLastSet       *string `json:"PasswordLastSet"`       // null ⇒ not set
	PrincipalSource       string  `json:"PrincipalSource"`
	SID                   string  `json:"SID"`
}

// ---------------------------------------------------------------------------
// mapLUKind / parseUserData — helpers
// ---------------------------------------------------------------------------

// mapLUKind converts a PS-emitted kind string to a LocalUserErrorKind constant.
func mapLUKind(k string) LocalUserErrorKind {
	switch k {
	case "not_found":
		return LocalUserErrorNotFound
	case "already_exists":
		return LocalUserErrorAlreadyExists
	case "builtin_account":
		return LocalUserErrorBuiltinAccount
	case "rename_conflict":
		return LocalUserErrorRenameConflict
	case "password_policy":
		return LocalUserErrorPasswordPolicy
	case "permission_denied":
		return LocalUserErrorPermission
	case "invalid_name":
		return LocalUserErrorInvalidName
	case "invalid_parameter":
		return LocalUserErrorInvalidParameter
	case "unsupported_on_domain_controller":
		return LocalUserErrorUnsupportedOnDC
	case "last_administrator":
		return LocalUserErrorLastAdministrator
	default:
		return LocalUserErrorUnknown
	}
}

// parseUserData deserialises the Data field of a psResponse into a *UserState.
func parseUserData(op string, data json.RawMessage) (*UserState, error) {
	var u psLocalUser
	if err := json.Unmarshal(data, &u); err != nil {
		return nil, NewLocalUserError(LocalUserErrorUnknown,
			fmt.Sprintf("failed to parse LocalUser JSON from %q", op), err, nil)
	}
	if u.SID == "" {
		return nil, NewLocalUserError(LocalUserErrorUnknown,
			fmt.Sprintf("LocalUser JSON from %q has empty SID", op), nil, nil)
	}

	st := &UserState{
		Name:                     u.Name,
		FullName:                 u.FullName,
		Description:              u.Description,
		Enabled:                  u.Enabled,
		PasswordNeverExpires:     u.PasswordNeverExpires,
		UserMayNotChangePassword: !u.UserMayChangePassword, // invert: Windows positive → TF negative
		SID:                      u.SID,
		PrincipalSource:          u.PrincipalSource,
	}

	// AccountExpires: null ⇒ account never expires.
	if u.AccountExpires != nil {
		st.AccountExpires = *u.AccountExpires
		st.AccountNeverExpires = false
	} else {
		st.AccountExpires = ""
		st.AccountNeverExpires = true
	}

	// LastLogon: null ⇒ empty string (never logged on).
	if u.LastLogon != nil {
		st.LastLogon = *u.LastLogon
	}

	// PasswordLastSet: null ⇒ empty string (not yet set).
	if u.PasswordLastSet != nil {
		st.PasswordLastSet = *u.PasswordLastSet
	}

	return st, nil
}

// ---------------------------------------------------------------------------
// runLUEnvelope / runLUEnvelopeWithInput — execute + parse JSON envelope
// ---------------------------------------------------------------------------

// runLUEnvelope executes script (prefixed with luPsHeader) and parses the
// Emit-OK / Emit-Err JSON envelope through the shared runEnvelope helper
// (#198). op is a diagnostic label; key is the primary identifier (SID or
// name) used in error context.
func (lc *LocalUserClientImpl) runLUEnvelope(ctx context.Context, op, key, script string) (*psResponse, error) {
	baseContext := map[string]string{"key": key, "host": lc.c.cfg.Host}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runPowerShell(ctx, lc.c, full)
		},
		op, luPsHeader+"\n"+script, "", baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage != EnvelopeStageRemote {
		return nil, NewLocalUserError(LocalUserErrorUnknown, eerr.Message, eerr.Cause, eerr.Context)
	}
	return resp, NewLocalUserError(mapLUKind(eerr.RemoteKind), eerr.Message, nil, eerr.Context)
}

// runLUEnvelopeWithInput executes script (prefixed with luPsHeader) with the
// given stdin string (used for password injection) and parses the JSON
// envelope through the shared runEnvelope helper (#198).
// The stdin value is NEVER included in error context or logs.
func (lc *LocalUserClientImpl) runLUEnvelopeWithInput(ctx context.Context, op, key, script, stdin string) (*psResponse, error) {
	baseContext := map[string]string{"key": key, "host": lc.c.cfg.Host}
	resp, eerr := runEnvelope(ctx,
		func(ctx context.Context, full, stdin string) (string, string, error) {
			return runPSInput(ctx, lc.c, full, stdin)
		},
		op, luPsHeader+"\n"+script, stdin, baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage != EnvelopeStageRemote {
		return nil, NewLocalUserError(LocalUserErrorUnknown, eerr.Message, eerr.Cause, eerr.Context)
	}
	return resp, NewLocalUserError(mapLUKind(eerr.RemoteKind), eerr.Message, nil, eerr.Context)
}

// parseLUEnvelope extracts the last JSON line from stdout and unmarshals the
// Emit-OK / Emit-Err envelope. Returns a *LocalUserError on failure.
//
// Retained as a unit-test seam (see local_user_client_impl_test.go); the
// production Create/Read/Update/Delete paths parse through the shared
// runEnvelope helper via runLUEnvelope/runLUEnvelopeWithInput above.
func (lc *LocalUserClientImpl) parseLUEnvelope(op, key, stdout, stderr string) error {
	line := extractLastJSONLine(stdout)
	if line == "" {
		return NewLocalUserError(LocalUserErrorUnknown,
			fmt.Sprintf("no JSON envelope returned from %q", op), nil,
			map[string]string{
				"operation": op, "key": key, "host": lc.c.cfg.Host,
				"stderr": truncate(stderr, 2048),
				"stdout": truncate(stdout, 2048),
			})
	}

	var resp psResponse
	if jerr := json.Unmarshal([]byte(line), &resp); jerr != nil {
		return NewLocalUserError(LocalUserErrorUnknown,
			fmt.Sprintf("invalid JSON envelope from %q", op), jerr,
			map[string]string{
				"operation": op, "key": key, "host": lc.c.cfg.Host,
				"stdout": truncate(stdout, 2048),
			})
	}

	if !resp.OK {
		kind := mapLUKind(resp.Kind)
		ctxMap := resp.Context
		if ctxMap == nil {
			ctxMap = map[string]string{}
		}
		ctxMap["operation"] = op
		ctxMap["key"] = key
		ctxMap["host"] = lc.c.cfg.Host
		return NewLocalUserError(kind, resp.Message, nil, ctxMap)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Create — EC-1 pre-flight + module guard (ADR-LU-1)
// ---------------------------------------------------------------------------

// Create creates a new Windows local user account.
//
// Steps:
//  1. Module availability guard.
//  2. Pre-flight name collision check (EC-1).
//  3. Read password from stdin inside the PS script (ADR-LU-3).
//  4. Call New-LocalUser with all applicable parameters.
//  5. Re-read the account via Get-LocalUser -SID to get the full state.
func (lc *LocalUserClientImpl) Create(ctx context.Context, input UserInput, password string) (*UserState, error) {
	if strings.ContainsAny(password, "\r\n") {
		return nil, NewLocalUserError(LocalUserErrorInvalidParameter,
			"password must not contain carriage return or line feed characters: secrets are read with ReadLine().",
			nil, map[string]string{"key": input.Name})
	}
	qName := psQuote(input.Name)
	qFullName := psQuote(input.FullName)
	qDesc := psQuote(input.Description)

	// Build optional splatting additions.
	var optParts strings.Builder
	if input.FullName != "" {
		optParts.WriteString("\n    $params['FullName'] = " + qFullName)
	}
	if input.Description != "" {
		optParts.WriteString("\n    $params['Description'] = " + qDesc)
	}
	if input.AccountNeverExpires {
		optParts.WriteString("\n    $params['AccountNeverExpires'] = $true")
	} else if input.AccountExpires != "" {
		optParts.WriteString("\n    $params['AccountExpires'] = [DateTimeOffset]::Parse(" + psQuote(input.AccountExpires) + ").UtcDateTime")
	}
	// New-LocalUser accepts PasswordNeverExpires, UserMayNotChangePassword and
	// Disabled as switches, so the account is created in its final shape by a
	// single NetUserAdd. Earlier revisions split these across follow-up
	// Set-LocalUser / Disable-LocalUser calls because password_never_expires
	// always read back as false; that was a read-side defect (see
	// Get-PasswordNeverExpires in luPsHeader), not a write-order conflict.
	if input.PasswordNeverExpires {
		optParts.WriteString("\n    $params['PasswordNeverExpires'] = $true")
	}
	if input.UserMayNotChangePassword {
		optParts.WriteString("\n    $params['UserMayNotChangePassword'] = $true")
	}
	if !input.Enabled {
		optParts.WriteString("\n    $params['Disabled'] = $true")
	}

	script := localAccountDCGuard("windows_local_user") + fmt.Sprintf(`
# Module guard
if (-not (Get-Command New-LocalUser -ErrorAction SilentlyContinue)) {
    Emit-Err 'unknown' 'Microsoft.PowerShell.LocalAccounts module not available; requires Windows Server 2016 / Windows 10 or later' @{}
    return
}

# Pre-flight: name collision check (EC-1). The already_exists message
# references the runtime $existing identity rather than interpolating the
# Go-side input: names may legally contain $ and backticks, which
# PowerShell would expand inside a double-quoted string.
try {
    $existing = Get-LocalUser -Name %s -ErrorAction Stop
    Emit-Err 'already_exists' ("local user '" + $existing.Name + "' already exists on this host (SID: " + $existing.SID.Value + "); use 'terraform import' to bring it under management instead of creating a duplicate") @{ sid = $existing.SID.Value; name = $existing.Name }
    return
} catch {
    $fq = $_.FullyQualifiedErrorId
    if ($fq -notmatch 'UserNotFound' -and $_.Exception.Message -notmatch 'was not found') {
        $kind = Classify-LU $_.Exception.Message $fq
        Emit-Err $kind $_.Exception.Message @{ name = %s; step = 'preflight_read' }
        return
    }
}

# Read password from stdin (plaintext never in script body, ADR-LU-3)
$PlainPassword = [Console]::In.ReadLine()
$SecurePassword = ConvertTo-SecureString -String $PlainPassword -AsPlainText -Force

# Create user
try {
    $params = @{ Name = %s; Password = $SecurePassword; ErrorAction = 'Stop' }%s
    $user = New-LocalUser @params
    $freshUser = Get-LocalUser -SID $user.SID.Value -ErrorAction Stop
    $data = Get-UserData $freshUser
    Emit-OK $data
} catch {
    $kind = Classify-LU $_.Exception.Message $_.FullyQualifiedErrorId
    Emit-Err $kind $_.Exception.Message @{ name = %s; step = 'new_local_user' }
}
`,
		qName, qName,
		qName, optParts.String(),
		qName)

	// Inject password via stdin (never appears in script body or logs).
	resp, err := lc.runLUEnvelopeWithInput(ctx, "create", input.Name, script, password+"\n")
	if err != nil {
		return nil, err
	}
	return parseUserData("create", resp.Data)
}

// ---------------------------------------------------------------------------
// Read — EC-3 (UserNotFound → nil, nil)
// ---------------------------------------------------------------------------

// Read retrieves the current state of the user identified by sid.
// Returns (nil, nil) when the user does not exist (EC-3 drift detection).
func (lc *LocalUserClientImpl) Read(ctx context.Context, sid string) (*UserState, error) {
	qSID := psQuote(sid)

	script := localAccountDCGuard("windows_local_user") + fmt.Sprintf(`
try {
    $user = Get-LocalUser -SID %s -ErrorAction Stop
    $data = Get-UserData $user
    Emit-OK $data
} catch {
    $kind = Classify-LU $_.Exception.Message $_.FullyQualifiedErrorId
    Emit-Err $kind $_.Exception.Message @{ sid = %s; step = 'get_local_user' }
}
`, qSID, qSID)

	resp, err := lc.runLUEnvelope(ctx, "read", sid, script)
	if err != nil {
		// EC-3: user disappeared outside Terraform — not an error.
		if IsLocalUserError(err, LocalUserErrorNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return parseUserData("read", resp.Data)
}

// ---------------------------------------------------------------------------
// Update — Set-LocalUser scalar attributes
// ---------------------------------------------------------------------------

// Update applies scalar attribute changes to the user identified by sid via
// Set-LocalUser. Does NOT handle renames (use Rename), passwords (use SetPassword),
// or enabled state (use Enable/Disable).
//
// PasswordNeverExpires and UserMayChangePassword are always passed as
// explicit booleans (Set-LocalUser accepts $true/$false for these) in the
// same splatted invocation as the other scalars.
//
// Set-LocalUser exposes the positive -UserMayChangePassword switch, unlike
// New-LocalUser's negative -UserMayNotChangePassword; input.UserMayNotChangePassword
// is inverted here to match.
func (lc *LocalUserClientImpl) Update(ctx context.Context, sid string, input UserInput) (*UserState, error) {
	qSID := psQuote(sid)
	qFullName := psQuote(input.FullName)
	qDesc := psQuote(input.Description)

	pne := "$false"
	if input.PasswordNeverExpires {
		pne = "$true"
	}
	umcp := "$true"
	if input.UserMayNotChangePassword {
		umcp = "$false"
	}

	var expiryBlock string
	if input.AccountNeverExpires {
		expiryBlock = "$params['AccountNeverExpires'] = $true"
	} else if input.AccountExpires != "" {
		expiryBlock = "$params['AccountExpires'] = [DateTimeOffset]::Parse(" + psQuote(input.AccountExpires) + ").UtcDateTime"
	} else {
		expiryBlock = "# account expiry: no change requested"
	}

	script := localAccountDCGuard("windows_local_user") + fmt.Sprintf(`
try {
    $params = @{
        SID = %s
        FullName = %s
        Description = %s
        PasswordNeverExpires = %s
        UserMayChangePassword = %s
        ErrorAction = 'Stop'
    }
    %s
    Set-LocalUser @params
    $user = Get-LocalUser -SID %s -ErrorAction Stop
    $data = Get-UserData $user
    Emit-OK $data
} catch {
    $kind = Classify-LU $_.Exception.Message $_.FullyQualifiedErrorId
    Emit-Err $kind $_.Exception.Message @{ sid = %s; step = 'set_local_user' }
}
`, qSID, qFullName, qDesc, pne, umcp, expiryBlock, qSID, qSID)

	resp, err := lc.runLUEnvelope(ctx, "update", sid, script)
	if err != nil {
		return nil, err
	}
	return parseUserData("update", resp.Data)
}

// ---------------------------------------------------------------------------
// Rename — Rename-LocalUser -SID (EC-5)
// ---------------------------------------------------------------------------

// Rename renames the user via Rename-LocalUser -SID -NewName.
// The SID is unchanged; must be called BEFORE Update in the same apply.
func (lc *LocalUserClientImpl) Rename(ctx context.Context, sid, newName string) error {
	qSID := psQuote(sid)
	qName := psQuote(newName)

	script := localAccountDCGuard("windows_local_user") + fmt.Sprintf(`
try {
    Rename-LocalUser -SID %s -NewName %s -ErrorAction Stop
    Emit-OK @{ renamed = $true }
} catch {
    $kind = Classify-LU $_.Exception.Message $_.FullyQualifiedErrorId
    Emit-Err $kind $_.Exception.Message @{ sid = %s; new_name = %s; step = 'rename_local_user' }
}
`, qSID, qName, qSID, qName)

	_, err := lc.runLUEnvelope(ctx, "rename", sid, script)
	return err
}

// ---------------------------------------------------------------------------
// SetPassword — password via stdin (EC-6, ADR-LU-3)
// ---------------------------------------------------------------------------

// SetPassword rotates the account password via Set-LocalUser -SID -Password.
// The password plaintext is injected via stdin and NEVER appears in the script
// body, SSH trace logs, or diagnostic output (ADR-LU-3, EC-6).
func (lc *LocalUserClientImpl) SetPassword(ctx context.Context, sid, password string) error {
	if strings.ContainsAny(password, "\r\n") {
		return NewLocalUserError(LocalUserErrorInvalidParameter,
			"password must not contain carriage return or line feed characters: secrets are read with ReadLine().",
			nil, map[string]string{"key": sid})
	}
	qSID := psQuote(sid)

	script := localAccountDCGuard("windows_local_user") + fmt.Sprintf(`
# Read password from stdin (plaintext never in script body, ADR-LU-3)
$PlainPassword = [Console]::In.ReadLine()
$SecurePassword = ConvertTo-SecureString -String $PlainPassword -AsPlainText -Force
try {
    Set-LocalUser -SID %s -Password $SecurePassword -ErrorAction Stop
    Emit-OK @{ password_set = $true }
} catch {
    $kind = Classify-LU $_.Exception.Message $_.FullyQualifiedErrorId
    Emit-Err $kind $_.Exception.Message @{ sid = %s; step = 'set_password' }
}
`, qSID, qSID)

	_, err := lc.runLUEnvelopeWithInput(ctx, "set_password", sid, script, password+"\n")
	return err
}

// ---------------------------------------------------------------------------
// Enable / Disable
// ---------------------------------------------------------------------------

// Enable enables the account via Enable-LocalUser -SID.
func (lc *LocalUserClientImpl) Enable(ctx context.Context, sid string) error {
	qSID := psQuote(sid)
	script := localAccountDCGuard("windows_local_user") + fmt.Sprintf(`
try {
    Enable-LocalUser -SID %s -ErrorAction Stop
    Emit-OK @{ enabled = $true }
} catch {
    $kind = Classify-LU $_.Exception.Message $_.FullyQualifiedErrorId
    Emit-Err $kind $_.Exception.Message @{ sid = %s; step = 'enable_local_user' }
}
`, qSID, qSID)
	_, err := lc.runLUEnvelope(ctx, "enable", sid, script)
	return err
}

// Disable disables the account via Disable-LocalUser -SID.
//
// Unless unsafeAllowLastAdminRemoval is set, the fail-closed
// last-administrator guard (#645) runs first in the same script: disabling
// the sole remaining enabled local administrator — including the built-in
// Administrator (RID 500) when it is the last enabled administrator — is
// refused with ErrLocalUserLastAdministrator before Disable-LocalUser is
// emitted. When another enabled local administrator remains, the disable
// proceeds (per the documented counting rule on
// buildLastAdministratorGuardFragment); there is no RID-based refusal on
// this path.
func (lc *LocalUserClientImpl) Disable(ctx context.Context, sid string, unsafeAllowLastAdminRemoval bool) error {
	qSID := psQuote(sid)
	guard := ""
	if !unsafeAllowLastAdminRemoval {
		guard = buildLastAdministratorGuardFragment(sid, "disable", "local user", true, false)
	}
	script := localAccountDCGuard("windows_local_user") + guard + fmt.Sprintf(`
try {
    Disable-LocalUser -SID %s -ErrorAction Stop
    Emit-OK @{ disabled = $true }
} catch {
    $kind = Classify-LU $_.Exception.Message $_.FullyQualifiedErrorId
    Emit-Err $kind $_.Exception.Message @{ sid = %s; step = 'disable_local_user' }
}
`, qSID, qSID)
	_, err := lc.runLUEnvelope(ctx, "disable", sid, script)
	return err
}

// ---------------------------------------------------------------------------
// Delete — EC-2 built-in RID guard + Remove-LocalUser
// ---------------------------------------------------------------------------

// Delete removes the Windows local user identified by sid.
//
// Pre-flight: if the SID's RID (last numeric component) is 500, 501, 503, or
// 504 (built-in accounts Administrator / Guest / DefaultAccount /
// WDAGUtilityAccount), returns ErrLocalUserBuiltinAccount immediately without
// calling Remove-LocalUser (EC-2, ADR-LU-2). This check is immune to renames
// and is NOT bypassed by unsafeAllowLastAdminRemoval: the opt-out lifts only
// the last-administrator guard below, never the built-in refusal (existing
// EC-2 contract; a built-in account is removed from management with
// `terraform state rm`, not deleted).
//
// Unless unsafeAllowLastAdminRemoval is set, the fail-closed
// last-administrator guard (#645) then runs in the same script before
// Remove-LocalUser and refuses with ErrLocalUserLastAdministrator when the
// user is the sole remaining enabled local administrator.
func (lc *LocalUserClientImpl) Delete(ctx context.Context, sid string, unsafeAllowLastAdminRemoval bool) error {
	// EC-2: built-in RID guard.
	parts := strings.Split(sid, "-")
	if len(parts) > 0 {
		rid := parts[len(parts)-1]
		switch rid {
		case "500", "501", "503", "504":
			name := sid
			if us, readErr := lc.Read(ctx, sid); readErr == nil && us != nil {
				name = us.Name
			}
			return NewLocalUserError(LocalUserErrorBuiltinAccount,
				fmt.Sprintf(
					"cannot destroy built-in local user %q (SID: %s, RID: %s); "+
						"use 'terraform state rm' to remove this resource from state "+
						"without deleting the account",
					name, sid, rid,
				),
				nil, map[string]string{"sid": sid, "name": name, "rid": rid},
			)
		}
	}

	qSID := psQuote(sid)
	guard := ""
	if !unsafeAllowLastAdminRemoval {
		guard = buildLastAdministratorGuardFragment(sid, "delete", "local user", true, false)
	}
	script := localAccountDCGuard("windows_local_user") + guard + fmt.Sprintf(`
try {
    Remove-LocalUser -SID %s -ErrorAction Stop
    Emit-OK @{ deleted = $true }
} catch {
    $kind = Classify-LU $_.Exception.Message $_.FullyQualifiedErrorId
    if ($kind -eq 'not_found') {
        Emit-OK @{ deleted = $true; note = 'already_absent' }
        return
    }
    Emit-Err $kind $_.Exception.Message @{ sid = %s; step = 'remove_local_user' }
}
`, qSID, qSID)

	_, err := lc.runLUEnvelope(ctx, "delete", sid, script)
	return err
}

// ---------------------------------------------------------------------------
// ImportByName / ImportBySID — EC-11
// ---------------------------------------------------------------------------

// ImportByName resolves a local user by SAM name (non-SID import path).
// Returns ErrLocalUserNotFound when no user with the given name exists.
func (lc *LocalUserClientImpl) ImportByName(ctx context.Context, name string) (*UserState, error) {
	qName := psQuote(name)
	script := localAccountDCGuard("windows_local_user") + fmt.Sprintf(`
try {
    $user = Get-LocalUser -Name %s -ErrorAction Stop
    $data = Get-UserData $user
    Emit-OK $data
} catch {
    $kind = Classify-LU $_.Exception.Message $_.FullyQualifiedErrorId
    Emit-Err $kind $_.Exception.Message @{ name = %s; step = 'import_by_name' }
}
`, qName, qName)

	resp, err := lc.runLUEnvelope(ctx, "import_by_name", name, script)
	if err != nil {
		return nil, err
	}
	return parseUserData("import_by_name", resp.Data)
}

// ImportBySID resolves a local user by SID string (SID import path).
// Returns ErrLocalUserNotFound when no user with the given SID exists.
func (lc *LocalUserClientImpl) ImportBySID(ctx context.Context, sid string) (*UserState, error) {
	qSID := psQuote(sid)
	script := localAccountDCGuard("windows_local_user") + fmt.Sprintf(`
try {
    $user = Get-LocalUser -SID %s -ErrorAction Stop
    $data = Get-UserData $user
    Emit-OK $data
} catch {
    $kind = Classify-LU $_.Exception.Message $_.FullyQualifiedErrorId
    Emit-Err $kind $_.Exception.Message @{ sid = %s; step = 'import_by_sid' }
}
`, qSID, qSID)

	resp, err := lc.runLUEnvelope(ctx, "import_by_sid", sid, script)
	if err != nil {
		return nil, err
	}
	return parseUserData("import_by_sid", resp.Data)
}

// ---------------------------------------------------------------------------
// List — read-only inventory for windows_local_users (issue #297)
// ---------------------------------------------------------------------------

// IsBuiltinLocalUserSID reports whether sid belongs to a built-in account:
// the RID (trailing numeric component after the last '-') is below 1000
// (Administrator 500, Guest 501, DefaultAccount 503, WDAGUtilityAccount
// 504, ...). A non-numeric trailing component is not built-in.
func IsBuiltinLocalUserSID(sid string) bool {
	rid := sid
	if i := strings.LastIndex(sid, "-"); i >= 0 {
		rid = sid[i+1:]
	}
	n, err := strconv.Atoi(rid)
	if err != nil {
		return false
	}
	return n < 1000
}

// buildLocalUserListScript renders the inventory script: the domain
// controller guard FIRST (LocalAccounts addresses the domain database on a
// DC, not local users), then the same LocalAccounts module-availability
// check Create uses (probing Get-LocalUser, the cmdlet List needs, with the
// identical message), then Get-LocalUser over all accounts projected through
// the shared Get-UserData hashtable — the exact projection Read uses.
func buildLocalUserListScript() string {
	return localAccountDCGuard("local user inventory") + `
# Module guard (same check and message as Create; probes the cmdlet List uses).
if (-not (Get-Command Get-LocalUser -ErrorAction SilentlyContinue)) {
    Emit-Err 'unknown' 'Microsoft.PowerShell.LocalAccounts module not available; requires Windows Server 2016 / Windows 10 or later' @{}
    return
}

try {
    $users = Get-LocalUser -ErrorAction Stop
    if ($null -eq $users) { $data = @() } else { $data = @($users | ForEach-Object { Get-UserData $_ }) }
    Emit-OK $data
} catch {
    $kind = Classify-LU $_.Exception.Message $_.FullyQualifiedErrorId
    Emit-Err $kind $_.Exception.Message @{ step = 'list_local_users' }
}
`
}

// List returns every local user account in a single round-trip, filtered
// Go-side and sorted by name (case-insensitive). An empty inventory match is
// valid (empty slice, nil error). Filters are validated before any host
// call; an invalid filter never reaches the host.
//
// NOTE (issue #297): per the ADR-0009 standalone rule a sibling collection
// would normally get a new <r>.go file pair, but List reuses the exact
// per-user JSON projection of Read (the Get-UserData hashtable in luPsHeader
// plus parseUserData), so it lives in this file to keep the two projections
// adjacent. The Read/Create/Update/Delete/Import scripts are left
// byte-identical; only this List block and mapLUKind are new.
func (lc *LocalUserClientImpl) List(ctx context.Context, filter LocalUserFilter) ([]UserState, error) {
	var nameRe *regexp.Regexp
	if strings.TrimSpace(filter.NameRegex) != "" {
		var err error
		nameRe, err = regexp.Compile(filter.NameRegex)
		if err != nil {
			return nil, NewLocalUserError(LocalUserErrorInvalidParameter,
				fmt.Sprintf("name_regex %q is not a valid regular expression: %v", filter.NameRegex, err), nil,
				map[string]string{"name_regex": filter.NameRegex})
		}
	}

	resp, err := lc.runLUEnvelope(ctx, "list", "", buildLocalUserListScript())
	if err != nil {
		return nil, err
	}
	var raws []json.RawMessage
	if jerr := json.Unmarshal(resp.Data, &raws); jerr != nil {
		return nil, NewLocalUserError(LocalUserErrorUnknown,
			"failed to parse LocalUser list JSON", jerr,
			map[string]string{"host": lc.c.cfg.Host})
	}
	out := make([]UserState, 0, len(raws))
	for _, raw := range raws {
		us, perr := parseUserData("list", raw)
		if perr != nil {
			return nil, perr
		}
		if nameRe != nil && !nameRe.MatchString(us.Name) {
			continue
		}
		if filter.Enabled != nil && us.Enabled != *filter.Enabled {
			continue
		}
		if !filter.IncludeBuiltin && IsBuiltinLocalUserSID(us.SID) {
			continue
		}
		out = append(out, *us)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}
