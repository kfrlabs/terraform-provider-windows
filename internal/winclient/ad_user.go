// Package winclient: windows_ad_user client (issue #534, ADR-0015).
//
// Every cmdlet runs one-shot under Windows PowerShell 5.1 through
// buildActiveDirectoryScript (active_directory.go): the $__AdCommon
// splat (-Server/-Credential) rides on every call, user-supplied
// scalars reach scripts only through psQuote, and output travels in
// the Emit-OK/Emit-Err envelope. When a user password is set, the
// stdin line order is [provider active_directory service password,
// only when configured and consumed by the foundation prelude] then
// [user password_wo]; neither plaintext ever enters a script, the
// encoded command, a log or an error message.
//
// Create follows the phased flow of the spec: preflight (sAMAccountName
// -Identity lookup plus an escaped -LDAPFilter UPN lookup) and
// New-ADUser -Enabled:$false WITHOUT -Password in one script, then an
// optional Set-ADAccountPassword -Reset phase fed on stdin, then a
// Set-ADUser finalize phase applying the planned Enabled and
// ChangePasswordAtLogon values, then a final read. A failure in any
// phase after the object exists returns the observed state together
// with the classified error (ADR-0012): the account stays disabled
// because the finalize phase never ran.
//
// Update applies changes in the ADR-0015 order — password rotation,
// move, rename, Set-ADUser scalars, an expiration $null set and a
// SEPARATE -Clear call, and ChangePasswordAtLogon last — diffing the
// desired input against the prior observed state in Go so only
// changed parameters are sent.
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Compile-time assertion: ADUserClientImpl satisfies ADUserClient.
var _ ADUserClient = (*ADUserClientImpl)(nil)

// ADUserClient defines the contract for managing Active Directory
// user objects over SSH (RSAT ActiveDirectory module, ADR-0015).
//
// Error conventions:
//
//   - Read returns (nil, nil) when the user does not exist; the
//     resource Read handler MUST call resp.State.RemoveResource().
//   - Create and Update follow the ADR-0012 partial-failure
//     contract: on a failure after the object exists (or after
//     part of an update applied), they return the non-nil observed
//     state together with the classified error so the provider can
//     persist it (tainted) and reconcile on the next apply. A
//     failure before anything was applied returns nil state.
//   - Delete treats not_found as success (already gone).
//   - Password arguments are plaintext destined only for stdin on
//     the target host; "" means "no password phase" (the password
//     was not configured, or no rotation is due).
type ADUserClient interface {
	// Create creates the user (New-ADUser phased flow: preflight,
	// create disabled without -Password, optional password reset,
	// finalize enabled/change-password flags).
	Create(ctx context.Context, input ADUserInput, password string) (*ADUserState, error)

	// Read retrieves the user addressed by its objectGUID id.
	// Returns (nil, nil) when the user does not exist.
	Read(ctx context.Context, id string) (*ADUserState, error)

	// Update applies in-place changes in the ADR-0015 order
	// (password rotation, move, rename, Set-ADUser scalars, an
	// expiration $null set plus a separate -Clear call,
	// ChangePasswordAtLogon last), diffing input against prior
	// (observed) state. password is non-empty only when a rotation
	// is due; the provider guarantees it is present whenever
	// password_wo_version changed.
	Update(ctx context.Context, id string, prior *ADUserState, input ADUserInput, password string) (*ADUserState, error)

	// Delete removes the user via Remove-ADUser -Confirm:$false.
	// not_found is treated as success.
	Delete(ctx context.Context, id string) error

	// Import resolves a user by objectGUID (braced or unbraced),
	// distinguished name or sAMAccountName — a single
	// Get-ADUser -Identity lookup serves all three forms.
	Import(ctx context.Context, identity string) (*ADUserState, error)
}

// ADUserClientImpl is the PowerShell/SSH-backed ADUserClient. It
// wraps the shared *Client and snapshots its Active Directory
// configuration, mirroring ActiveDirectoryClientImpl.
type ADUserClientImpl struct {
	c   *Client
	cfg ActiveDirectoryConfig
}

// NewWindowsADUserClient constructs an ADUserClientImpl wrapping
// the given SSH Client.
func NewWindowsADUserClient(c *Client) *ADUserClientImpl {
	impl := &ADUserClientImpl{c: c}
	if c != nil {
		impl.cfg = c.cfg.ActiveDirectory
	}
	return impl
}

// ---------------------------------------------------------------------------
// PowerShell helpers shared by every windows_ad_user script
// ---------------------------------------------------------------------------

// adUserPropertiesPS is the explicit Get-ADUser -Properties list the
// spec mandates: the default property set is insufficient (issue
// #534). PasswordLastSet rides along as internal read data for the
// change_password_at_logon derivation; it is never a Terraform
// attribute.
const adUserPropertiesPS = "@('ObjectGUID','SID','DistinguishedName','Name','SamAccountName','UserPrincipalName','GivenName','Surname','Initials','OtherName','DisplayName','Description','Enabled','AccountExpirationDate','PasswordLastSet','CannotChangePassword','PasswordNeverExpires','PasswordNotRequired','SmartcardLogonRequired','AccountNotDelegated','Title','Department','Division','Company','Organization','Office','EmployeeID','EmployeeNumber','Manager','EmailAddress','OfficePhone','MobilePhone','HomePhone','Fax','HomePage','StreetAddress','POBox','City','State','PostalCode','Country','HomeDirectory','HomeDrive','ProfilePath','ScriptPath','LogonWorkstations')"

// adUserPsHelpers is prepended to every windows_ad_user body. It
// defines Format-ADDateTime (DateTime/DateTimeOffset -> canonical
// RFC3339 UTC seconds, $null for null/control sentinels), the
// string-or-empty projection helper, the password-phase classifier
// (domain password-policy rejections map to password_policy before
// the foundation classifier sees them) and Get-ADUserData, the
// normalised projection every read-shaped script emits.
//
// change_password_at_logon is derived here from pwdLastSet == 0: the
// flag is true iff PasswordLastSet is $null or carries the 1601
// sentinel (or DateTime.MinValue) the module surfaces for
// pwdLastSet = 0. This derivation MUST be confirmed on LAB-AD-01
// against a must-change user (spec settled point 2).
//
// NOTE: this constant uses a Go raw string; PowerShell backtick
// escapes must not appear in the body.
const adUserPsHelpers = `
function Format-ADDateTime($dt) {
  if ($null -eq $dt) { return $null }
  $d = $null
  if ($dt -is [DateTimeOffset]) { $d = $dt.UtcDateTime }
  elseif ($dt -is [DateTime]) { $d = $dt.ToUniversalTime() }
  else { return $null }
  if ($d.Year -le 1 -or $d.Year -ge 9999) { return $null }
  return $d.ToString('yyyy-MM-ddTHH:mm:ssZ')
}
function Get-ADStr($v) {
  if ($null -eq $v) { return '' }
  return [string]$v
}
function Classify-ADUserPassword([string]$Msg) {
  if ($Msg -match 'password does not meet|does not meet.*password|password complexity|complexity.*password|minimum password|password.*length|password history|password policy|policy.*password|password.*expired|too short|not long enough') { return 'password_policy' }
  return (Classify-ActiveDirectory $Msg)
}
function Get-ADUserData($User) {
  $pls = $User.PasswordLastSet
  $plsStr = $null
  $mustChange = $true
  if ($null -ne $pls) {
    $plsYear = 0
    try { $plsYear = [int]$pls.Year } catch { $plsYear = 0 }
    if ($plsYear -gt 1601) {
      $mustChange = $false
      $plsStr = Format-ADDateTime $pls
    }
  }
  $lws = $null
  if ($null -ne $User.LogonWorkstations) {
    if ($User.LogonWorkstations -is [string]) {
      if ([string]$User.LogonWorkstations -ne '') { $lws = @(([string]$User.LogonWorkstations) -split ',') }
    } else { $lws = @($User.LogonWorkstations) }
  }
  return [ordered]@{
    object_guid               = $User.ObjectGuid.ToString('D')
    distinguished_name        = (Get-ADStr $User.DistinguishedName)
    sid                       = (Get-ADStr $User.SID.Value)
    name                      = (Get-ADStr $User.Name)
    sam_account_name          = (Get-ADStr $User.SamAccountName)
    user_principal_name       = (Get-ADStr $User.UserPrincipalName)
    given_name                = (Get-ADStr $User.GivenName)
    surname                   = (Get-ADStr $User.Surname)
    initials                  = (Get-ADStr $User.Initials)
    other_name                = (Get-ADStr $User.OtherName)
    display_name              = (Get-ADStr $User.DisplayName)
    description               = (Get-ADStr $User.Description)
    enabled                   = [bool]$User.Enabled
    account_expiration_date   = (Format-ADDateTime $User.AccountExpirationDate)
    password_last_set         = $plsStr
    change_password_at_logon  = $mustChange
    cannot_change_password    = [bool]$User.CannotChangePassword
    password_never_expires    = [bool]$User.PasswordNeverExpires
    password_not_required     = [bool]$User.PasswordNotRequired
    smartcard_logon_required  = [bool]$User.SmartcardLogonRequired
    account_not_delegated     = [bool]$User.AccountNotDelegated
    title                     = (Get-ADStr $User.Title)
    department                = (Get-ADStr $User.Department)
    division                  = (Get-ADStr $User.Division)
    company                   = (Get-ADStr $User.Company)
    organization              = (Get-ADStr $User.Organization)
    office                    = (Get-ADStr $User.Office)
    employee_id               = (Get-ADStr $User.EmployeeID)
    employee_number           = (Get-ADStr $User.EmployeeNumber)
    manager                   = (Get-ADStr $User.Manager)
    email_address             = (Get-ADStr $User.EmailAddress)
    office_phone              = (Get-ADStr $User.OfficePhone)
    mobile_phone              = (Get-ADStr $User.MobilePhone)
    home_phone                = (Get-ADStr $User.HomePhone)
    fax                       = (Get-ADStr $User.Fax)
    home_page                 = (Get-ADStr $User.HomePage)
    street_address            = (Get-ADStr $User.StreetAddress)
    po_box                    = (Get-ADStr $User.POBox)
    city                      = (Get-ADStr $User.City)
    state                     = (Get-ADStr $User.State)
    postal_code               = (Get-ADStr $User.PostalCode)
    country                   = (Get-ADStr $User.Country)
    home_directory            = (Get-ADStr $User.HomeDirectory)
    home_drive                = (Get-ADStr $User.HomeDrive)
    profile_path              = (Get-ADStr $User.ProfilePath)
    script_path               = (Get-ADStr $User.ScriptPath)
    logon_workstations        = $lws
  }
}
`

// ---------------------------------------------------------------------------
// Attribute tables (plain strings, account flags)
// ---------------------------------------------------------------------------

// adUserStringField binds one Optional+Computed plain-string
// attribute to its New-/Set-ADUser parameter name and the LDAP
// display name used by Set-ADUser -Clear (spec clearing contract).
type adUserStringField struct {
	get   func(*ADUserInput) string
	prior func(*ADUserState) string
	param string
	clear string
}

// adUserStringFields is the full plain-string attribute table.
var adUserStringFields = []adUserStringField{
	{func(i *ADUserInput) string { return i.GivenName }, func(s *ADUserState) string { return s.GivenName }, "GivenName", "givenName"},
	{func(i *ADUserInput) string { return i.Surname }, func(s *ADUserState) string { return s.Surname }, "Surname", "sn"},
	{func(i *ADUserInput) string { return i.Initials }, func(s *ADUserState) string { return s.Initials }, "Initials", "initials"},
	{func(i *ADUserInput) string { return i.OtherName }, func(s *ADUserState) string { return s.OtherName }, "OtherName", "middleName"},
	{func(i *ADUserInput) string { return i.Description }, func(s *ADUserState) string { return s.Description }, "Description", "description"},
	{func(i *ADUserInput) string { return i.Title }, func(s *ADUserState) string { return s.Title }, "Title", "title"},
	{func(i *ADUserInput) string { return i.Department }, func(s *ADUserState) string { return s.Department }, "Department", "department"},
	{func(i *ADUserInput) string { return i.Division }, func(s *ADUserState) string { return s.Division }, "Division", "division"},
	{func(i *ADUserInput) string { return i.Company }, func(s *ADUserState) string { return s.Company }, "Company", "company"},
	{func(i *ADUserInput) string { return i.Organization }, func(s *ADUserState) string { return s.Organization }, "Organization", "o"},
	{func(i *ADUserInput) string { return i.Office }, func(s *ADUserState) string { return s.Office }, "Office", "physicalDeliveryOfficeName"},
	{func(i *ADUserInput) string { return i.EmployeeID }, func(s *ADUserState) string { return s.EmployeeID }, "EmployeeID", "employeeID"},
	{func(i *ADUserInput) string { return i.EmployeeNumber }, func(s *ADUserState) string { return s.EmployeeNumber }, "EmployeeNumber", "employeeNumber"},
	{func(i *ADUserInput) string { return i.Manager }, func(s *ADUserState) string { return s.Manager }, "Manager", "manager"},
	{func(i *ADUserInput) string { return i.EmailAddress }, func(s *ADUserState) string { return s.EmailAddress }, "EmailAddress", "mail"},
	{func(i *ADUserInput) string { return i.OfficePhone }, func(s *ADUserState) string { return s.OfficePhone }, "OfficePhone", "telephoneNumber"},
	{func(i *ADUserInput) string { return i.MobilePhone }, func(s *ADUserState) string { return s.MobilePhone }, "MobilePhone", "mobile"},
	{func(i *ADUserInput) string { return i.HomePhone }, func(s *ADUserState) string { return s.HomePhone }, "HomePhone", "homePhone"},
	{func(i *ADUserInput) string { return i.Fax }, func(s *ADUserState) string { return s.Fax }, "Fax", "facsimileTelephoneNumber"},
	{func(i *ADUserInput) string { return i.HomePage }, func(s *ADUserState) string { return s.HomePage }, "HomePage", "wWWHomePage"},
	{func(i *ADUserInput) string { return i.StreetAddress }, func(s *ADUserState) string { return s.StreetAddress }, "StreetAddress", "streetAddress"},
	{func(i *ADUserInput) string { return i.POBox }, func(s *ADUserState) string { return s.POBox }, "POBox", "postOfficeBox"},
	{func(i *ADUserInput) string { return i.City }, func(s *ADUserState) string { return s.City }, "City", "l"},
	{func(i *ADUserInput) string { return i.State }, func(s *ADUserState) string { return s.State }, "State", "st"},
	{func(i *ADUserInput) string { return i.PostalCode }, func(s *ADUserState) string { return s.PostalCode }, "PostalCode", "postalCode"},
	{func(i *ADUserInput) string { return i.Country }, func(s *ADUserState) string { return s.Country }, "Country", "c"},
	{func(i *ADUserInput) string { return i.HomeDirectory }, func(s *ADUserState) string { return s.HomeDirectory }, "HomeDirectory", "homeDirectory"},
	{func(i *ADUserInput) string { return i.HomeDrive }, func(s *ADUserState) string { return s.HomeDrive }, "HomeDrive", "homeDrive"},
	{func(i *ADUserInput) string { return i.ProfilePath }, func(s *ADUserState) string { return s.ProfilePath }, "ProfilePath", "profilePath"},
	{func(i *ADUserInput) string { return i.ScriptPath }, func(s *ADUserState) string { return s.ScriptPath }, "ScriptPath", "scriptPath"},
}

// adUserBoolField binds one account-flag attribute to its
// New-/Set-ADUser parameter name (cmdlet spelling, e.g.
// SmartcardLogonRequired).
type adUserBoolField struct {
	get   func(*ADUserInput) bool
	prior func(*ADUserState) bool
	param string
}

// adUserBoolFields is the full account-flag table. Enabled and
// ChangePasswordAtLogon are handled separately (phased semantics).
var adUserBoolFields = []adUserBoolField{
	{func(i *ADUserInput) bool { return i.CannotChangePassword }, func(s *ADUserState) bool { return s.CannotChangePassword }, "CannotChangePassword"},
	{func(i *ADUserInput) bool { return i.PasswordNeverExpires }, func(s *ADUserState) bool { return s.PasswordNeverExpires }, "PasswordNeverExpires"},
	{func(i *ADUserInput) bool { return i.PasswordNotRequired }, func(s *ADUserState) bool { return s.PasswordNotRequired }, "PasswordNotRequired"},
	{func(i *ADUserInput) bool { return i.SmartcardLogonRequired }, func(s *ADUserState) bool { return s.SmartcardLogonRequired }, "SmartcardLogonRequired"},
	{func(i *ADUserInput) bool { return i.AccountNotDelegated }, func(s *ADUserState) bool { return s.AccountNotDelegated }, "AccountNotDelegated"},
}

// ---------------------------------------------------------------------------
// Envelope plumbing (mirrors ActiveDirectoryClientImpl, typed here)
// ---------------------------------------------------------------------------

// mapADUserKind translates a PS-side kind string onto an
// ADUserErrorKind. The foundation kinds pass through unchanged; the
// resource-specific password_policy kind (emitted only by
// Classify-ADUserPassword in the password phase) is added. Unknown
// values fall through to unknown.
func mapADUserKind(k string) ADUserErrorKind {
	switch ADUserErrorKind(k) {
	case ADUserErrorNotFound,
		ADUserErrorAlreadyExists,
		ADUserErrorPermission,
		ADUserErrorServerUnreachable,
		ADUserErrorAuthentication,
		ADUserErrorInvalidInput,
		ADUserErrorModuleMissing,
		ADUserErrorPasswordPolicy:
		return ADUserErrorKind(k)
	default:
		return ADUserErrorUnknown
	}
}

// adUserStdin composes the stdin document: line 1 is the provider
// active_directory service password, but only when a username is
// configured (the foundation prelude consumes it in exactly that
// case); any extra lines follow, read by the script body in order
// (the user password_wo). Neither plaintext ever enters the script.
func (a *ADUserClientImpl) adUserStdin(extraLines ...string) string {
	var b strings.Builder
	if a.cfg.Username != "" {
		b.WriteString(a.cfg.Password)
		b.WriteString("\n")
	}
	for _, line := range extraLines {
		b.WriteString(line)
		b.WriteString("\n")
	}
	return b.String()
}

// runADUserEnvelope executes body under the shared AD prelude
// through runEnvelope and maps the result onto *ADUserError.
// Transport/timeout failures stay unknown.
func (a *ADUserClientImpl) runADUserEnvelope(ctx context.Context, op, body, stdin string) (*Envelope, *ADUserError) {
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
		op, script, stdin, baseContext)
	if eerr == nil {
		return resp, nil
	}
	if eerr.Stage != EnvelopeStageRemote {
		return resp, NewADUserError(ADUserErrorUnknown, eerr.Message, eerr.Cause, eerr.Context)
	}
	return resp, NewADUserError(mapADUserKind(eerr.RemoteKind), eerr.Message, nil, eerr.Context)
}

// ---------------------------------------------------------------------------
// Read payload parsing
// ---------------------------------------------------------------------------

// adUserPayload is the JSON shape emitted by Get-ADUserData.
type adUserPayload struct {
	ObjectGUID             string          `json:"object_guid"`
	DistinguishedName      string          `json:"distinguished_name"`
	SID                    string          `json:"sid"`
	Name                   string          `json:"name"`
	SamAccountName         string          `json:"sam_account_name"`
	UserPrincipalName      string          `json:"user_principal_name"`
	GivenName              string          `json:"given_name"`
	Surname                string          `json:"surname"`
	Initials               string          `json:"initials"`
	OtherName              string          `json:"other_name"`
	DisplayName            string          `json:"display_name"`
	Description            string          `json:"description"`
	Enabled                bool            `json:"enabled"`
	AccountExpirationDate  *string         `json:"account_expiration_date"`
	PasswordLastSet        *string         `json:"password_last_set"`
	ChangePasswordAtLogon  bool            `json:"change_password_at_logon"`
	CannotChangePassword   bool            `json:"cannot_change_password"`
	PasswordNeverExpires   bool            `json:"password_never_expires"`
	PasswordNotRequired    bool            `json:"password_not_required"`
	SmartcardLogonRequired bool            `json:"smartcard_logon_required"`
	AccountNotDelegated    bool            `json:"account_not_delegated"`
	Title                  string          `json:"title"`
	Department             string          `json:"department"`
	Division               string          `json:"division"`
	Company                string          `json:"company"`
	Organization           string          `json:"organization"`
	Office                 string          `json:"office"`
	EmployeeID             string          `json:"employee_id"`
	EmployeeNumber         string          `json:"employee_number"`
	Manager                string          `json:"manager"`
	EmailAddress           string          `json:"email_address"`
	OfficePhone            string          `json:"office_phone"`
	MobilePhone            string          `json:"mobile_phone"`
	HomePhone              string          `json:"home_phone"`
	Fax                    string          `json:"fax"`
	HomePage               string          `json:"home_page"`
	StreetAddress          string          `json:"street_address"`
	POBox                  string          `json:"po_box"`
	City                   string          `json:"city"`
	State                  string          `json:"state"`
	PostalCode             string          `json:"postal_code"`
	Country                string          `json:"country"`
	HomeDirectory          string          `json:"home_directory"`
	HomeDrive              string          `json:"home_drive"`
	ProfilePath            string          `json:"profile_path"`
	ScriptPath             string          `json:"script_path"`
	LogonWorkstations      json.RawMessage `json:"logon_workstations"`
}

// parseADUserPayload deserialises a Get-ADUserData payload into an
// ADUserState. Normalisation (spec read notes): id is the unbraced
// lowercase objectGUID; account_expiration_date null means never
// expires (stored as ""); change_password_at_logon is re-derived
// Go-side from the normalised PasswordLastSet ("" iff pwdLastSet ==
// 0) so the derivation holds even if the PS projection changes;
// path is the parent DN of distinguished_name.
func parseADUserPayload(op string, data json.RawMessage) (*ADUserState, error) {
	var p adUserPayload
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, NewADUserError(ADUserErrorUnknown,
			fmt.Sprintf("decode AD user response for %q: %v", op, err), err, nil)
	}
	if strings.TrimSpace(p.ObjectGUID) == "" {
		return nil, NewADUserError(ADUserErrorUnknown,
			fmt.Sprintf("AD user response for %q has an empty object_guid", op), nil, nil)
	}

	st := &ADUserState{
		ID:                     normalizeADUserGUID(p.ObjectGUID),
		DistinguishedName:      p.DistinguishedName,
		SID:                    p.SID,
		Name:                   p.Name,
		SamAccountName:         p.SamAccountName,
		UserPrincipalName:      p.UserPrincipalName,
		Path:                   adUserParentDN(p.DistinguishedName),
		GivenName:              p.GivenName,
		Surname:                p.Surname,
		Initials:               p.Initials,
		OtherName:              p.OtherName,
		DisplayName:            p.DisplayName,
		Description:            p.Description,
		Enabled:                p.Enabled,
		CannotChangePassword:   p.CannotChangePassword,
		PasswordNeverExpires:   p.PasswordNeverExpires,
		PasswordNotRequired:    p.PasswordNotRequired,
		SmartcardLogonRequired: p.SmartcardLogonRequired,
		AccountNotDelegated:    p.AccountNotDelegated,
		Title:                  p.Title,
		Department:             p.Department,
		Division:               p.Division,
		Company:                p.Company,
		Organization:           p.Organization,
		Office:                 p.Office,
		EmployeeID:             p.EmployeeID,
		EmployeeNumber:         p.EmployeeNumber,
		Manager:                p.Manager,
		EmailAddress:           p.EmailAddress,
		OfficePhone:            p.OfficePhone,
		MobilePhone:            p.MobilePhone,
		HomePhone:              p.HomePhone,
		Fax:                    p.Fax,
		HomePage:               p.HomePage,
		StreetAddress:          p.StreetAddress,
		POBox:                  p.POBox,
		City:                   p.City,
		State:                  p.State,
		PostalCode:             p.PostalCode,
		Country:                p.Country,
		HomeDirectory:          p.HomeDirectory,
		HomeDrive:              p.HomeDrive,
		ProfilePath:            p.ProfilePath,
		ScriptPath:             p.ScriptPath,
	}
	if p.AccountExpirationDate != nil {
		st.AccountExpirationDate = *p.AccountExpirationDate
	}
	if p.PasswordLastSet != nil {
		st.PasswordLastSet = *p.PasswordLastSet
	}
	// Authoritative derivation (spec settled point 2): the flag is
	// true iff pwdLastSet == 0, which the projection normalises to
	// an empty PasswordLastSet. The PS-emitted flag is advisory.
	st.ChangePasswordAtLogon = st.PasswordLastSet == ""

	// logon_workstations: userWorkStations is a single
	// comma-separated string in AD; the PS projection splits it
	// into an array, but PS5 ConvertTo-Json may unwrap a
	// single-element array into a bare string. Accept an array, a
	// comma-joined string, and a single string alike. null /
	// empty means unrestricted (nil).
	st.LogonWorkstations = parseADUserLogonWorkstations(p.LogonWorkstations)
	return st, nil
}

// parseADUserLogonWorkstations decodes the logon_workstations JSON
// payload: either an array of workstation names (each element may
// itself be comma-joined) or a bare comma-separated string (the
// PS5 single-element unwrap). Empty entries are dropped; a null,
// empty or unparseable payload yields nil (unrestricted).
func parseADUserLogonWorkstations(raw json.RawMessage) []string {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var out []string
	appendParts := func(s string) {
		for _, part := range strings.Split(s, ",") {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
	}
	var arr []string
	if err := json.Unmarshal(raw, &arr); err == nil {
		for _, elem := range arr {
			appendParts(elem)
		}
		return out
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		appendParts(single)
	}
	return out
}

// adUserGUIDRegex recognises a bare GUID (hex groups, hyphenated),
// used to lowercase GUID import identities without touching DNs or
// sAMAccountNames.
var adUserGUIDRegex = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// normalizeADUserGUID strips optional braces and lowercases a GUID
// identity; a non-GUID value is returned trimmed, unchanged.
func normalizeADUserGUID(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") && len(s) >= 2 {
		s = s[1 : len(s)-1]
	}
	if adUserGUIDRegex.MatchString(s) {
		return strings.ToLower(s)
	}
	return s
}

// normalizeADUserIdentity prepares an import/read identity: braced
// or bare GUIDs are normalised to the unbraced lowercase form the
// state id uses; DNs and sAMAccountNames pass through trimmed.
func normalizeADUserIdentity(s string) string {
	return normalizeADUserGUID(s)
}

// adUserParentDN derives the parent DN of dn by stripping exactly
// the first RDN, respecting backslash-escaped commas (an OU named
// "Sales\, EMEA"). A DN with no unescaped comma has no parent ("").
func adUserParentDN(dn string) string {
	for i := 0; i < len(dn); i++ {
		if dn[i] == '\\' {
			i++
			continue
		}
		if dn[i] == ',' {
			return strings.TrimLeft(dn[i+1:], " ")
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// Distinguished-name canonicalisation (F19)
//
// Active Directory accepts DN-valued inputs (path/manager) in
// unescaped form — a bare "#" or ";" in an RDN value, spaces after
// the "," separators — but always returns the escaped canonical form
// ("\#Hash", "OU (A \#B)") on read. Comparing DN strings byte-wise
// therefore reports a spurious diff (and, at the provider layer, a
// Terraform "inconsistent result after apply") for spellings that
// denote the very same DN. CanonicalADUserDN reduces a DN to a
// canonical equality form so ADUserDNSEqual can recognise those
// spellings as equal; the provider layer uses the same helper to
// preserve the configured spelling in state when the read-back DN is
// canonically equal to it (spelling-preserving echo, F19 mechanism B).
// ---------------------------------------------------------------------------

// adUserDNComponent is one parsed attribute-value assertion of a DN.
type adUserDNComponent struct {
	attr  string // upper-cased attribute type
	value string // unescaped value (unescaped outer spaces trimmed)
}

// CanonicalADUserDN returns the canonical equality form of dn and
// whether dn parsed as a DN at all. The canonical form upper-cases
// attribute types and case-folds values (AD compares DirectoryString
// values case-insensitively), sorts the components of multi-valued
// RDNs ("+" joins, whose order carries no meaning), escapes the
// RFC 4519 special characters (`,` `=` `+` `<` `>` `#` `;` `\` `"`,
// plus a leading or trailing space) inside values, and renders
// control characters as hex escapes. Unescaped leading/trailing
// spaces in a value token (separator whitespace, e.g. "OU=X, DC=lab")
// are dropped; escaped spaces ("\ ") are value content and survive.
// "\XX" hex escapes decode to the byte they name, so AD's hex form
// for control characters compares equal to the literal character.
// An empty DN or a component without "=" or with an empty value
// reports ok=false; callers fall back to exact string comparison.
func CanonicalADUserDN(dn string) (string, bool) {
	rdns, ok := parseADUserDN(dn)
	if !ok {
		return "", false
	}
	parts := make([]string, len(rdns))
	for i, rdn := range rdns {
		comps := make([]string, len(rdn))
		for j, av := range rdn {
			comps[j] = av.attr + "=" + escapeADUserDNValue(av.value)
		}
		sort.Strings(comps)
		parts[i] = strings.Join(comps, "+")
	}
	return strings.Join(parts, ","), true
}

// ADUserDNSEqual reports whether DNs a and b denote the same
// distinguished name under Active Directory equality: exact matches
// always qualify; otherwise both sides are reduced with
// CanonicalADUserDN and compared. An unparseable DN compares
// strictly (exact only), so a malformed value never silently matches
// a different one. Empty strings are equal only to each other.
func ADUserDNSEqual(a, b string) bool {
	if a == b {
		return true
	}
	if a == "" || b == "" {
		return false
	}
	ca, oka := CanonicalADUserDN(a)
	cb, okb := CanonicalADUserDN(b)
	if !oka || !okb {
		return false
	}
	return ca == cb
}

// parseADUserDN splits dn into RDNs of attribute-value assertions.
// Separators are unescaped "," (RDN), "+" (multi-valued component)
// and the first unescaped "=" of each component; a backslash escapes
// the following character for splitting purposes.
func parseADUserDN(dn string) ([][]adUserDNComponent, bool) {
	if dn == "" {
		return nil, false
	}
	rdnRaws := splitADUserDN(dn, ',')
	rdns := make([][]adUserDNComponent, 0, len(rdnRaws))
	for _, rdnRaw := range rdnRaws {
		compRaws := splitADUserDN(rdnRaw, '+')
		rdn := make([]adUserDNComponent, 0, len(compRaws))
		for _, compRaw := range compRaws {
			eq := indexUnescapedADUserDN(compRaw, '=')
			if eq < 0 {
				return nil, false
			}
			attr := strings.ToUpper(strings.TrimSpace(compRaw[:eq]))
			if attr == "" {
				return nil, false
			}
			value, ok := decodeADUserDNValue(compRaw[eq+1:])
			if !ok || value == "" {
				return nil, false
			}
			rdn = append(rdn, adUserDNComponent{attr: attr, value: value})
		}
		rdns = append(rdns, rdn)
	}
	return rdns, true
}

// splitADUserDN splits s on every unescaped sep. A backslash shields
// the next byte from separator recognition (hex escapes "\2C" shield
// only the "2", which is sufficient: neither hex digit is a
// separator). Multi-byte runes never contain ASCII separator bytes.
func splitADUserDN(s string, sep byte) []string {
	var parts []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == sep {
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	return append(parts, s[start:])
}

// indexUnescapedADUserDN returns the index of the first unescaped
// target byte in s, or -1.
func indexUnescapedADUserDN(s string, target byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == target {
			return i
		}
	}
	return -1
}

// decodeADUserDNValue unescapes one raw RDN value token. Unescaped
// leading/trailing spaces are separator whitespace and are dropped;
// an escaped space ("\ ", or the hex form "\20") is content and is
// kept. "\XX" (two hex digits) decodes to that byte — the RFC 4519
// hexstring form AD uses for control characters — so consecutive
// hex escapes reassemble multi-byte UTF-8 sequences. A dangling
// trailing backslash is a parse failure, as are reassembled bytes
// that are not valid UTF-8 (e.g. a lone "\FF"): callers then fall
// back to strict exact comparison instead of lossily folding
// distinct invalid bytes to U+FFFD and falsely equating them.
func decodeADUserDNValue(raw string) (string, bool) {
	start := 0
	for start < len(raw) && raw[start] == ' ' {
		start++
	}
	end := len(raw)
	for end > start && raw[end-1] == ' ' {
		// A trailing space is escaped (content) when preceded by an
		// odd run of backslashes.
		n := 0
		for i := end - 2; i >= start && raw[i] == '\\'; i-- {
			n++
		}
		if n%2 == 1 {
			break
		}
		end--
	}
	tok := raw[start:end]
	var b []byte
	for i := 0; i < len(tok); {
		if tok[i] != '\\' {
			b = append(b, tok[i])
			i++
			continue
		}
		if i+1 >= len(tok) {
			return "", false
		}
		if i+2 < len(tok) && isADUserHexDigit(tok[i+1]) && isADUserHexDigit(tok[i+2]) {
			// Both digits passed isADUserHexDigit, so each nibble is
			// in 0..15 by construction and hi*16+lo is in 0..255.
			// Check the bounds explicitly before the byte conversion
			// so the range proof is in code, not just in prose.
			hi := adUserHexValue(tok[i+1])
			lo := adUserHexValue(tok[i+2])
			if hi < 0 || hi > 0x0f || lo < 0 || lo > 0x0f {
				return "", false
			}
			v := hi*16 + lo
			if v < 0 || v > 0xff {
				return "", false
			}
			b = append(b, byte(v))
			i += 3
			continue
		}
		// Escaped character: copy its first byte now; any remaining
		// bytes of a multi-byte rune follow as ordinary bytes.
		b = append(b, tok[i+1])
		i += 2
	}
	if !utf8.Valid(b) {
		return "", false
	}
	return string(b), true
}

// escapeADUserDNValue renders a decoded RDN value in canonical form:
// case-folded, RFC 4519 specials backslash-escaped, control
// characters hex-escaped, and a leading/trailing space escaped (an
// unescaped outer space would be dropped as separator whitespace by
// decodeADUserDNValue).
func escapeADUserDNValue(v string) string {
	v = strings.ToUpper(v)
	runes := []rune(v)
	var sb strings.Builder
	for i, r := range runes {
		switch {
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&sb, "\\%02x", r)
		case strings.ContainsRune(",=+<>#;\"\\", r):
			sb.WriteByte('\\')
			sb.WriteRune(r)
		case r == ' ' && (i == 0 || i == len(runes)-1):
			sb.WriteString(`\ `)
		default:
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

// isADUserHexDigit reports whether c is an ASCII hex digit.
func isADUserHexDigit(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}

// adUserHexValue returns the numeric value of a hex digit byte.
func adUserHexValue(c byte) int {
	switch {
	case '0' <= c && c <= '9':
		return int(c - '0')
	case 'a' <= c && c <= 'f':
		return int(c-'a') + 10
	default:
		return int(c-'A') + 10
	}
}

// escapeLDAPFilterValue escapes a value for safe interpolation into
// an LDAP search filter (RFC 4515): backslash, *, ( and ) are
// hex-escaped, as is NUL. Used only inside a psQuoted -LDAPFilter
// argument — never for -Filter interpolation.
var ldapFilterEscaper = strings.NewReplacer(
	"\\", `\5c`,
	"*", `\2a`,
	"(", `\28`,
	")", `\29`,
	"\x00", `\00`,
)

func escapeLDAPFilterValue(s string) string {
	return ldapFilterEscaper.Replace(s)
}

// adUserStringSlicesEqual reports element-wise equality (order is
// significant: AD stores the list verbatim).
func adUserStringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// validateADUserPassword rejects passwords containing CR/LF: they
// are read back with one ReadLine() on the host, so an embedded
// line break would truncate the secret (provider validators enforce
// the same rule at plan time; this is the winclient backstop).
func validateADUserPassword(password string) error {
	if strings.ContainsAny(password, "\r\n") {
		return NewADUserError(ADUserErrorInvalidInput,
			"password must not contain carriage return or line feed characters: secrets are read with ReadLine() on the target host",
			nil, nil)
	}
	return nil
}

// adUserBoolLit renders a PowerShell boolean literal ($true/$false).
func adUserBoolLit(b bool) string {
	return "$" + psBool(b)
}

// ---------------------------------------------------------------------------
// Script builders
// ---------------------------------------------------------------------------

// buildADUserCreateBody renders the preflight + New-ADUser script:
// sam preflight by -Identity, optional UPN preflight by escaped
// -LDAPFilter, then New-ADUser always -Enabled:$false and WITHOUT
// -Password (the password phase is separate so its policy outcome
// is deterministic). Empty-string parameters are omitted. New-ADUser
// runs with -PassThru so the created object (and its ObjectGuid) is
// available; on success the freshly created object is re-read with
// the full property list and emitted.
func buildADUserCreateBody(input ADUserInput) string {
	var b strings.Builder
	b.WriteString(adUserPsHelpers)

	b.WriteString("$__existing = $null\n")
	fmt.Fprintf(&b, "try { $__existing = Get-ADUser @__AdCommon -Identity %s -ErrorAction Stop } catch {\n", psQuote(input.SamAccountName))
	b.WriteString("  $__k = Classify-ActiveDirectory $_.Exception.Message\n")
	b.WriteString("  if ($__k -ne 'not_found') { Emit-Err $__k $_.Exception.Message @{ step = 'preflight_sam' }; return }\n")
	b.WriteString("}\n")
	b.WriteString("if ($null -ne $__existing) { Emit-Err 'already_exists' 'a user with the same sAMAccountName already exists in Active Directory; use terraform import to bring it under management instead of creating a duplicate' @{ step = 'preflight_sam' }; return }\n")

	if input.UserPrincipalName != nil && *input.UserPrincipalName != "" {
		filter := "(userPrincipalName=" + escapeLDAPFilterValue(*input.UserPrincipalName) + ")"
		b.WriteString("$__byUpn = $null\n")
		fmt.Fprintf(&b, "try { $__byUpn = Get-ADUser @__AdCommon -LDAPFilter %s -ErrorAction Stop } catch {\n", psQuote(filter))
		b.WriteString("  $__k = Classify-ActiveDirectory $_.Exception.Message\n")
		b.WriteString("  if ($__k -ne 'not_found') { Emit-Err $__k $_.Exception.Message @{ step = 'preflight_upn' }; return }\n")
		b.WriteString("}\n")
		b.WriteString("if ($null -ne $__byUpn) { Emit-Err 'already_exists' 'a user with the same userPrincipalName already exists in Active Directory; use terraform import to bring it under management instead of creating a duplicate' @{ step = 'preflight_upn' }; return }\n")
	}

	fmt.Fprintf(&b, "$__params = @{ Name = %s; SamAccountName = %s; Enabled = $false; PassThru = $true; ErrorAction = 'Stop' }\n",
		psQuote(input.Name), psQuote(input.SamAccountName))
	addParam := func(param, lit string) {
		fmt.Fprintf(&b, "$__params[%s] = %s\n", psQuote(param), lit)
	}
	if input.Path != nil && *input.Path != "" {
		addParam("Path", psQuote(*input.Path))
	}
	if input.UserPrincipalName != nil && *input.UserPrincipalName != "" {
		addParam("UserPrincipalName", psQuote(*input.UserPrincipalName))
	}
	if input.DisplayName != nil && *input.DisplayName != "" {
		addParam("DisplayName", psQuote(*input.DisplayName))
	}
	for _, f := range adUserStringFields {
		if v := f.get(&input); v != "" {
			addParam(f.param, psQuote(v))
		}
	}
	for _, f := range adUserBoolFields {
		if f.get(&input) {
			addParam(f.param, adUserBoolLit(true))
		}
	}
	if input.AccountExpirationDate != nil && *input.AccountExpirationDate != "" {
		addParam("AccountExpirationDate", "[DateTimeOffset]::Parse("+psQuote(*input.AccountExpirationDate)+").UtcDateTime")
	}
	if len(input.LogonWorkstations) > 0 {
		// -LogonWorkstations takes a single comma-separated string
		// (userWorkStations), not a string array.
		addParam("LogonWorkstations", psQuote(strings.Join(input.LogonWorkstations, ",")))
	}

	b.WriteString("$__created = New-ADUser @__AdCommon @__params\n")
	fmt.Fprintf(&b, "$__fresh = Get-ADUser @__AdCommon -Identity $__created.ObjectGuid -Properties %s -ErrorAction Stop\n", adUserPropertiesPS)
	b.WriteString("Emit-OK (Get-ADUserData $__fresh)\n")
	return b.String()
}

// buildADUserPasswordBody renders the stdin-fed password phase: the
// user password is the next stdin line after any foundation service
// password, converted to SecureString, and applied with
// Set-ADAccountPassword -Reset. Policy rejections classify as
// password_policy via Classify-ADUserPassword.
func buildADUserPasswordBody(identity string) string {
	return adUserPsHelpers + fmt.Sprintf(`
$__userPlain = [Console]::In.ReadLine()
if ($null -eq $__userPlain) { $__userPlain = '' }
$__secure = ConvertTo-SecureString $__userPlain -AsPlainText -Force
Remove-Variable __userPlain
try {
  Set-ADAccountPassword @__AdCommon -Identity %s -Reset -NewPassword $__secure -ErrorAction Stop
} catch {
  Emit-Err (Classify-ADUserPassword $_.Exception.Message) $_.Exception.Message @{ step = 'set_password' }
  return
}
Emit-OK @{ password_set = $true }
`, psQuote(identity))
}

// buildADUserFinalizeBody renders the create finalize phase:
// Set-ADUser applying the planned Enabled value and, when known,
// ChangePasswordAtLogon — after any password reset, so a reset
// password is not left must-change unless configured.
func buildADUserFinalizeBody(identity string, input ADUserInput) string {
	clause := ""
	if input.ChangePasswordAtLogon != nil {
		clause = " -ChangePasswordAtLogon " + adUserBoolLit(*input.ChangePasswordAtLogon)
	}
	return adUserPsHelpers + fmt.Sprintf(`
Set-ADUser @__AdCommon -Identity %s -Enabled %s%s -ErrorAction Stop
Emit-OK @{ finalized = $true }
`, psQuote(identity), adUserBoolLit(input.Enabled), clause)
}

// buildADUserReadBody renders the single Get-ADUser read with the
// explicit property list.
func buildADUserReadBody(identity string) string {
	return adUserPsHelpers + fmt.Sprintf(`
$__u = Get-ADUser @__AdCommon -Identity %s -Properties %s -ErrorAction Stop
Emit-OK (Get-ADUserData $__u)
`, psQuote(identity), adUserPropertiesPS)
}

// buildADUserMoveBody renders Move-ADObject. The object is resolved
// fresh by GUID in the same script so the move never addresses a
// stale DN.
func buildADUserMoveBody(identity, targetPath string) string {
	return adUserPsHelpers + fmt.Sprintf(`
$__u = Get-ADUser @__AdCommon -Identity %s -ErrorAction Stop
Move-ADObject @__AdCommon -Identity $__u.DistinguishedName -TargetPath %s -ErrorAction Stop
Emit-OK @{ moved = $true }
`, psQuote(identity), psQuote(targetPath))
}

// buildADUserRenameBody renders Rename-ADObject by the freshly
// resolved DN (rename/move always address the object by GUID first,
// never by a stale planned DN).
func buildADUserRenameBody(identity, newName string) string {
	return adUserPsHelpers + fmt.Sprintf(`
$__u = Get-ADUser @__AdCommon -Identity %s -ErrorAction Stop
Rename-ADObject @__AdCommon -Identity $__u.DistinguishedName -NewName %s -ErrorAction Stop
Emit-OK @{ renamed = $true }
`, psQuote(identity), psQuote(newName))
}

// buildADUserSetBody renders the scalar Set-ADUser call from
// pre-rendered parameter lines (each line is a Go-built
// `$__params[<ps-quoted param>] = <lit>` assignment; every literal
// passed through psQuote/psQuoteList/psBool by the diff builder).
func buildADUserSetBody(identity string, paramLines []string) string {
	var b strings.Builder
	b.WriteString(adUserPsHelpers)
	b.WriteString("$__params = @{}\n")
	for _, line := range paramLines {
		b.WriteString(line)
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "if ($__params.Count -gt 0) { Set-ADUser @__AdCommon -Identity %s @__params -ErrorAction Stop }\n", psQuote(identity))
	b.WriteString("Emit-OK @{ set = $true }\n")
	return b.String()
}

// buildADUserClearBody renders the separate -Clear Set-ADUser call.
// A parameter and its -Clear cannot coexist in one call, hence the
// dedicated script. LDAP names are internal constants, still
// rendered through psQuoteList.
func buildADUserClearBody(identity string, clears []string) string {
	return adUserPsHelpers + fmt.Sprintf(`
Set-ADUser @__AdCommon -Identity %s -Clear %s -ErrorAction Stop
Emit-OK @{ cleared = $true }
`, psQuote(identity), psQuoteList(clears))
}

// buildADUserClearExpirationBody renders the dedicated
// Set-ADUser -AccountExpirationDate $null call used when the
// expiration goes value -> empty. accountExpires cannot be deleted:
// -Clear accountExpires fails with an illegal-modify error, while
// the explicit $null set succeeds (live-verified on LAB-AD-01). This
// is deliberately an explicit parameter rather than a
// $__params['AccountExpirationDate'] = $null splat entry: no builder
// in this file sends a $null splat value, so splat-null binding for
// this parameter is unproven, whereas the explicit form is the
// proven syntax and mirrors buildADUserChangePasswordAtLogonBody.
func buildADUserClearExpirationBody(identity string) string {
	return adUserPsHelpers + fmt.Sprintf(`
Set-ADUser @__AdCommon -Identity %s -AccountExpirationDate $null -ErrorAction Stop
Emit-OK @{ expiration_cleared = $true }
`, psQuote(identity))
}

// buildADUserChangePasswordAtLogonBody renders the trailing
// ChangePasswordAtLogon Set-ADUser call (update phase 5, always
// after any same-apply password reset and after -Clear).
func buildADUserChangePasswordAtLogonBody(identity string, value bool) string {
	return adUserPsHelpers + fmt.Sprintf(`
Set-ADUser @__AdCommon -Identity %s -ChangePasswordAtLogon %s -ErrorAction Stop
Emit-OK @{ change_password_at_logon_set = $true }
`, psQuote(identity), adUserBoolLit(value))
}

// buildADUserDeleteBody renders Remove-ADUser -Confirm:$false.
func buildADUserDeleteBody(identity string) string {
	return adUserPsHelpers + fmt.Sprintf(`
Remove-ADUser @__AdCommon -Identity %s -Confirm:$false -ErrorAction Stop
Emit-OK @{ deleted = $true }
`, psQuote(identity))
}

// adUserUpdateDiff computes the Set-ADUser parameter lines and the
// -Clear LDAP names for an update, diffing input against prior
// observed state. Only changed values produce parameters; plain
// strings going non-empty -> "" produce clears; logon workstations
// going value -> null produces a clear. Account expiration going
// value -> empty is reported separately as clearExpiration (the
// caller sends -AccountExpirationDate $null in a dedicated phase):
// accountExpires is not a deletable LDAP attribute, so it must
// never enter the -Clear list.
func adUserUpdateDiff(prior *ADUserState, input ADUserInput) (paramLines []string, clears []string, clearExpiration bool) {
	addSet := func(param, lit string) {
		paramLines = append(paramLines, "$__params["+psQuote(param)+"] = "+lit)
	}

	if input.SamAccountName != prior.SamAccountName {
		addSet("SamAccountName", psQuote(input.SamAccountName))
	}
	if input.UserPrincipalName != nil && *input.UserPrincipalName != "" && *input.UserPrincipalName != prior.UserPrincipalName {
		addSet("UserPrincipalName", psQuote(*input.UserPrincipalName))
	}
	if input.DisplayName != nil && *input.DisplayName != "" && *input.DisplayName != prior.DisplayName {
		addSet("DisplayName", psQuote(*input.DisplayName))
	}
	if input.Enabled != prior.Enabled {
		addSet("Enabled", adUserBoolLit(input.Enabled))
	}
	for _, f := range adUserBoolFields {
		if f.get(&input) != f.prior(prior) {
			addSet(f.param, adUserBoolLit(f.get(&input)))
		}
	}

	expVal := ""
	if input.AccountExpirationDate != nil {
		expVal = *input.AccountExpirationDate
	}
	if expVal != prior.AccountExpirationDate {
		if expVal != "" {
			addSet("AccountExpirationDate", "[DateTimeOffset]::Parse("+psQuote(expVal)+").UtcDateTime")
		} else {
			clearExpiration = true
		}
	}

	for _, f := range adUserStringFields {
		iv, pv := f.get(&input), f.prior(prior)
		if iv == pv {
			continue
		}
		// Manager is a DN: AD returns it in escaped canonical form,
		// so a spelling-only difference (bare "#" vs "\#") must not
		// re-send Set-ADUser -Manager (F19).
		if f.param == "Manager" && ADUserDNSEqual(iv, pv) {
			continue
		}
		if iv != "" {
			addSet(f.param, psQuote(iv))
		} else {
			clears = append(clears, f.clear)
		}
	}

	if input.LogonWorkstations != nil {
		if !adUserStringSlicesEqual(input.LogonWorkstations, prior.LogonWorkstations) {
			// -LogonWorkstations takes a single comma-separated
			// string (userWorkStations), not a string array.
			addSet("LogonWorkstations", psQuote(strings.Join(input.LogonWorkstations, ",")))
		}
	} else if len(prior.LogonWorkstations) > 0 {
		clears = append(clears, "userWorkStations")
	}

	return paramLines, clears, clearExpiration
}

// ---------------------------------------------------------------------------
// CRUD operations
// ---------------------------------------------------------------------------

// readByIdentity is the internal read: a single Get-ADUser with the
// explicit property list. A missing object surfaces as a typed
// not_found error (public Read and callers convert as needed).
func (a *ADUserClientImpl) readByIdentity(ctx context.Context, identity string) (*ADUserState, error) {
	identity = normalizeADUserIdentity(identity)
	if identity == "" {
		return nil, NewADUserError(ADUserErrorInvalidInput,
			"an objectGUID, distinguished name or sAMAccountName identity is required", nil, nil)
	}
	resp, aerr := a.runADUserEnvelope(ctx, "read", buildADUserReadBody(identity), a.adUserStdin())
	if aerr != nil {
		return nil, aerr
	}
	return parseADUserPayload("read", resp.Data)
}

// observedOrErr is the ADR-0012 partial-failure fetch: after a
// failed phase it re-reads the object by GUID and returns the
// observed state alongside the original classified error. When the
// fetch itself fails it falls back to the pre-failure observation
// (which may be nil for Update, where the provider then stays
// error-only on the prior state).
func (a *ADUserClientImpl) observedOrErr(ctx context.Context, identity string, fallback *ADUserState, cause *ADUserError) (*ADUserState, error) {
	if observed, rerr := a.readByIdentity(ctx, identity); rerr == nil && observed != nil {
		return observed, cause
	}
	if fallback != nil {
		return fallback, cause
	}
	return nil, cause
}

// Create implements ADUserClient.Create.
func (a *ADUserClientImpl) Create(ctx context.Context, input ADUserInput, password string) (*ADUserState, error) {
	if err := validateADUserPassword(password); err != nil {
		return nil, err
	}
	if input.Name == "" || input.SamAccountName == "" {
		return nil, NewADUserError(ADUserErrorInvalidInput,
			"name and sam_account_name are required to create an Active Directory user", nil, nil)
	}

	resp, aerr := a.runADUserEnvelope(ctx, "create", buildADUserCreateBody(input), a.adUserStdin())
	if aerr != nil {
		if errors.Is(aerr, ErrADUserAlreadyExists) {
			// Preflight/race already_exists: error-only, nil
			// state (nothing new was created by this apply).
			return nil, aerr
		}
		// Any other create-envelope failure may still have
		// created the object (notably a failure of the bundled
		// post-New-ADUser re-read). Per ADR-0012, attempt a
		// by-sAMAccountName readback and return the observed
		// state with the classified error when the object
		// exists; a failed readback (object never created,
		// target unreachable) falls back to error-only.
		return a.observedOrErr(ctx, input.SamAccountName, nil, aerr)
	}
	created, err := parseADUserPayload("create", resp.Data)
	if err != nil {
		// The object was created (envelope succeeded) but its
		// payload is unusable: the same observed-state readback
		// keeps the caller from orphaning a live account.
		return a.observedOrErr(ctx, input.SamAccountName, nil, asADUserError(err))
	}

	// Password phase (separate so a policy rejection is
	// deterministic). On failure the account MUST stay disabled:
	// the finalize phase below is skipped.
	if password != "" {
		if _, perr := a.runADUserEnvelope(ctx, "set_password", buildADUserPasswordBody(created.ID), a.adUserStdin(password)); perr != nil {
			return a.observedOrErr(ctx, created.ID, created, perr)
		}
	}

	if _, ferr := a.runADUserEnvelope(ctx, "finalize", buildADUserFinalizeBody(created.ID, input), a.adUserStdin()); ferr != nil {
		return a.observedOrErr(ctx, created.ID, created, ferr)
	}

	final, rerr := a.readByIdentity(ctx, created.ID)
	if rerr != nil {
		// The object exists and the phases applied; persist the
		// last trustworthy observation with the error (ADR-0012).
		return created, rerr
	}
	return final, nil
}

// Read implements ADUserClient.Read. It returns (nil, nil) when the
// user does not exist.
func (a *ADUserClientImpl) Read(ctx context.Context, id string) (*ADUserState, error) {
	st, err := a.readByIdentity(ctx, id)
	if err != nil {
		if errors.Is(err, ErrADUserNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return st, nil
}

// Update implements ADUserClient.Update. Phases run in the spec
// order; the first failure stops the sequence and returns the
// observed state with the classified error (ADR-0012).
func (a *ADUserClientImpl) Update(ctx context.Context, id string, prior *ADUserState, input ADUserInput, password string) (*ADUserState, error) {
	if prior == nil {
		return nil, NewADUserError(ADUserErrorInvalidInput,
			"prior state is required to diff an Active Directory user update", nil,
			map[string]string{"id": id})
	}
	if err := validateADUserPassword(password); err != nil {
		return nil, err
	}
	guid := normalizeADUserGUID(id)
	if guid == "" {
		guid = prior.ID
	}

	// (1) Password rotation, only when the provider determined one
	// is due (password non-empty) — before any other mutation so a
	// policy rejection leaves the rest of the update unapplied.
	if password != "" {
		if _, perr := a.runADUserEnvelope(ctx, "set_password", buildADUserPasswordBody(guid), a.adUserStdin(password)); perr != nil {
			return a.observedOrErr(ctx, guid, nil, perr)
		}
	}

	// (2) Move when the planned path differs from prior state. The
	// comparison is DN-canonical (F19): AD returns the escaped
	// canonical form, so a spelling-only difference (bare "#" vs
	// "\#") must not move the object.
	if input.Path != nil && *input.Path != "" && !ADUserDNSEqual(*input.Path, prior.Path) {
		if _, merr := a.runADUserEnvelope(ctx, "move", buildADUserMoveBody(guid, *input.Path), a.adUserStdin()); merr != nil {
			return a.observedOrErr(ctx, guid, nil, merr)
		}
	}

	// (3) Rename when the CN differs (exact comparison: a casing
	// change renames to the planned casing, then converges).
	if input.Name != prior.Name {
		if _, rerr := a.runADUserEnvelope(ctx, "rename", buildADUserRenameBody(guid, input.Name), a.adUserStdin()); rerr != nil {
			return a.observedOrErr(ctx, guid, nil, rerr)
		}
	}

	// (4) Changed scalars/flags in one Set-ADUser call, then the
	// dedicated expiration $null set when the expiration was
	// removed (accountExpires is not deletable via -Clear), then a
	// SEPARATE -Clear call (a parameter and its -Clear cannot
	// coexist in one call).
	paramLines, clears, clearExpiration := adUserUpdateDiff(prior, input)
	if len(paramLines) > 0 {
		if _, serr := a.runADUserEnvelope(ctx, "update", buildADUserSetBody(guid, paramLines), a.adUserStdin()); serr != nil {
			return a.observedOrErr(ctx, guid, nil, serr)
		}
	}
	if clearExpiration {
		if _, cerr := a.runADUserEnvelope(ctx, "update_clear_expiration", buildADUserClearExpirationBody(guid), a.adUserStdin()); cerr != nil {
			return a.observedOrErr(ctx, guid, nil, cerr)
		}
	}
	if len(clears) > 0 {
		if _, cerr := a.runADUserEnvelope(ctx, "update_clear", buildADUserClearBody(guid, clears), a.adUserStdin()); cerr != nil {
			return a.observedOrErr(ctx, guid, nil, cerr)
		}
	}

	// (5) ChangePasswordAtLogon last, when the planned known value
	// differs from prior state — or whenever a password rotation
	// ran this apply: the reset clears pwdLastSet, so the observed
	// flag no longer matches prior state and the planned value
	// must be re-sent even when planned == prior (e.g. prior=true,
	// planned=true with a same-apply rotation).
	if input.ChangePasswordAtLogon != nil && (password != "" || *input.ChangePasswordAtLogon != prior.ChangePasswordAtLogon) {
		if _, cerr := a.runADUserEnvelope(ctx, "update_change_password_at_logon", buildADUserChangePasswordAtLogonBody(guid, *input.ChangePasswordAtLogon), a.adUserStdin()); cerr != nil {
			return a.observedOrErr(ctx, guid, nil, cerr)
		}
	}

	final, rerr := a.readByIdentity(ctx, guid)
	if rerr != nil {
		return a.observedOrErr(ctx, guid, nil, asADUserError(rerr))
	}
	return final, nil
}

// asADUserError normalises an error from readByIdentity (already a
// *ADUserError in practice) for observedOrErr's cause parameter.
func asADUserError(err error) *ADUserError {
	var aerr *ADUserError
	if errors.As(err, &aerr) {
		return aerr
	}
	return NewADUserError(ADUserErrorUnknown, err.Error(), err, nil)
}

// Delete implements ADUserClient.Delete. not_found is success.
func (a *ADUserClientImpl) Delete(ctx context.Context, id string) error {
	identity := normalizeADUserIdentity(id)
	if identity == "" {
		return NewADUserError(ADUserErrorInvalidInput,
			"an objectGUID identity is required to delete an Active Directory user", nil, nil)
	}
	_, aerr := a.runADUserEnvelope(ctx, "delete", buildADUserDeleteBody(identity), a.adUserStdin())
	if aerr != nil {
		if errors.Is(aerr, ErrADUserNotFound) {
			return nil
		}
		return aerr
	}
	return nil
}

// Import implements ADUserClient.Import. A braced/unbraced GUID, a
// full DN, or a sAMAccountName all resolve through the single
// Get-ADUser -Identity lookup. A missing object surfaces as a typed
// not_found error (unlike Read, import must not silently succeed).
func (a *ADUserClientImpl) Import(ctx context.Context, identity string) (*ADUserState, error) {
	return a.readByIdentity(ctx, identity)
}
