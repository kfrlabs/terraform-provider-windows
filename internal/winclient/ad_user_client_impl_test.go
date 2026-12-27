// Package winclient — unit tests for ADUserClientImpl (windows_ad_user).
//
// Tests stub the package-level runActiveDirectoryPowerShell hook (see
// active_directory_test.go: stubADRun / adOKEnvelope / adErrEnvelope) so no
// real SSH connection is required. The queue stub records every script+stdin
// pair and replays canned envelopes in order, which is what the phased
// Create/Update flows need (preflight+create, password, finalize, read).
//
// Coverage focus: payload parsing (GUID normalisation, parent-DN derivation,
// pwdLastSet -> change_password_at_logon derivation), script builders
// (psQuote-only interpolation, password never in script, escaped LDAPFilter),
// adUserUpdateDiff (set vs -Clear), and the ADR-0012 partial-failure contract
// (non-nil observed state + classified error, password phase not finalized).
package winclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const adUserTestGUID = "a1b2c3d4-1111-2222-3333-444455556666"
const adUserTestUserPassword = "UserSecret!sentinel-9xQ"

func adUserStrPtr(s string) *string { return &s }
func adUserBoolPtr(b bool) *bool    { return &b }

func newADUserTestClient(t *testing.T, adCfg ActiveDirectoryConfig) *ADUserClientImpl {
	t.Helper()
	c, err := New(Config{
		Host:                  "winad01",
		Username:              "u",
		Password:              "p",
		Timeout:               30 * time.Second,
		InsecureIgnoreHostKey: BoolPtr(true),
		ActiveDirectory:       adCfg,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return NewWindowsADUserClient(c)
}

// adUserPayloadData returns the JSON shape emitted by Get-ADUserData.
func adUserPayloadData() map[string]any {
	return map[string]any{
		"object_guid":              "{A1B2C3D4-1111-2222-3333-444455556666}",
		"distinguished_name":       "CN=Jane Doe,OU=People,DC=lab,DC=priv",
		"sid":                      "S-1-5-21-111-222-333-1105",
		"name":                     "Jane Doe",
		"sam_account_name":         "jdoe",
		"user_principal_name":      "jdoe@lab.priv",
		"given_name":               "Jane",
		"surname":                  "Doe",
		"initials":                 "Q",
		"other_name":               "Quinn",
		"display_name":             "Jane Doe",
		"description":              "old desc",
		"enabled":                  false,
		"account_expiration_date":  nil,
		"password_last_set":        "2026-01-02T03:04:05Z",
		"change_password_at_logon": true, // advisory only; Go re-derives
		"cannot_change_password":   true,
		"password_never_expires":   false,
		"password_not_required":    false,
		"smartcard_logon_required": true,
		"account_not_delegated":    false,
		"title":                    "Manager",
		"department":               "Engineering",
		"division":                 "Platform",
		"company":                  "Example Inc",
		"organization":             "Example Org",
		"office":                   "Room 1",
		"employee_id":              "E100",
		"employee_number":          "42",
		"manager":                  "CN=Boss,OU=People,DC=lab,DC=priv",
		"email_address":            "jdoe@lab.priv",
		"office_phone":             "111",
		"mobile_phone":             "222",
		"home_phone":               "333",
		"fax":                      "444",
		"home_page":                "https://example.test/jdoe",
		"street_address":           "1 Main St",
		"po_box":                   "PO 9",
		"city":                     "Cityville",
		"state":                    "ST",
		"postal_code":              "12345",
		"country":                  "FR",
		"home_directory":           `\\srv\jdoe`,
		"home_drive":               "H:",
		"profile_path":             `\\srv\profiles\jdoe`,
		"script_path":              "logon.bat",
		"logon_workstations":       nil,
	}
}

func adUserPayloadWith(overrides map[string]any) map[string]any {
	m := adUserPayloadData()
	for k, v := range overrides {
		m[k] = v
	}
	return m
}

func adUserSampleInput() ADUserInput {
	return ADUserInput{
		Name:                   "Jane Doe",
		SamAccountName:         "jdoe",
		UserPrincipalName:      adUserStrPtr("jdoe@lab.priv"),
		Path:                   adUserStrPtr("OU=People,DC=lab,DC=priv"),
		GivenName:              "Jane",
		Surname:                "Doe",
		Initials:               "Q",
		OtherName:              "Quinn",
		DisplayName:            adUserStrPtr("Jane Doe"),
		Description:            "old desc",
		Enabled:                false,
		CannotChangePassword:   true,
		SmartcardLogonRequired: true,
		Title:                  "Manager",
		Department:             "Engineering",
		Country:                "FR",
		HomeDrive:              "H:",
	}
}

func adUserSampleState() *ADUserState {
	raw, _ := json.Marshal(adUserPayloadData())
	st, err := parseADUserPayload("test", json.RawMessage(raw))
	if err != nil {
		panic(err)
	}
	return st
}

// adUserInputFromState builds a desired input identical to st (no diff),
// with pointer fields set only for non-empty values. Tests then mutate it.
func adUserInputFromState(st *ADUserState) ADUserInput {
	in := ADUserInput{
		Name:                   st.Name,
		SamAccountName:         st.SamAccountName,
		GivenName:              st.GivenName,
		Surname:                st.Surname,
		Initials:               st.Initials,
		OtherName:              st.OtherName,
		Description:            st.Description,
		Enabled:                st.Enabled,
		CannotChangePassword:   st.CannotChangePassword,
		PasswordNeverExpires:   st.PasswordNeverExpires,
		PasswordNotRequired:    st.PasswordNotRequired,
		SmartcardLogonRequired: st.SmartcardLogonRequired,
		AccountNotDelegated:    st.AccountNotDelegated,
		Title:                  st.Title,
		Department:             st.Department,
		Division:               st.Division,
		Company:                st.Company,
		Organization:           st.Organization,
		Office:                 st.Office,
		EmployeeID:             st.EmployeeID,
		EmployeeNumber:         st.EmployeeNumber,
		Manager:                st.Manager,
		EmailAddress:           st.EmailAddress,
		OfficePhone:            st.OfficePhone,
		MobilePhone:            st.MobilePhone,
		HomePhone:              st.HomePhone,
		Fax:                    st.Fax,
		HomePage:               st.HomePage,
		StreetAddress:          st.StreetAddress,
		POBox:                  st.POBox,
		City:                   st.City,
		State:                  st.State,
		PostalCode:             st.PostalCode,
		Country:                st.Country,
		HomeDirectory:          st.HomeDirectory,
		HomeDrive:              st.HomeDrive,
		ProfilePath:            st.ProfilePath,
		ScriptPath:             st.ScriptPath,
		LogonWorkstations:      st.LogonWorkstations,
	}
	if st.UserPrincipalName != "" {
		in.UserPrincipalName = adUserStrPtr(st.UserPrincipalName)
	}
	if st.Path != "" {
		in.Path = adUserStrPtr(st.Path)
	}
	if st.DisplayName != "" {
		in.DisplayName = adUserStrPtr(st.DisplayName)
	}
	if st.AccountExpirationDate != "" {
		in.AccountExpirationDate = adUserStrPtr(st.AccountExpirationDate)
	}
	in.ChangePasswordAtLogon = adUserBoolPtr(st.ChangePasswordAtLogon)
	return in
}

// --- queued runner stub ----------------------------------------------------

type adUserStubCall struct {
	script string
	stdin  string
}

type adUserStubResponse struct {
	stdout string
	stderr string
	err    error
}

type adUserQueueStub struct {
	calls     []adUserStubCall
	responses []adUserStubResponse
}

func (s *adUserQueueStub) run(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
	idx := len(s.calls)
	s.calls = append(s.calls, adUserStubCall{script: script, stdin: stdin})
	if idx >= len(s.responses) {
		return "", "", fmt.Errorf("ad_user stub: unexpected call #%d (script prefix %.80q)", idx, script)
	}
	r := s.responses[idx]
	return r.stdout, r.stderr, r.err
}

// stubADUserQueue installs the queue stub for the duration of the test.
func stubADUserQueue(t *testing.T, responses ...adUserStubResponse) *adUserQueueStub {
	t.Helper()
	stub := &adUserQueueStub{responses: responses}
	t.Cleanup(stubADRun(stub.run))
	return stub
}

func adUserOKResp(t *testing.T, data any) adUserStubResponse {
	t.Helper()
	return adUserStubResponse{stdout: adOKEnvelope(t, data)}
}

func adUserErrResp(t *testing.T, kind, msg string) adUserStubResponse {
	t.Helper()
	return adUserStubResponse{stdout: adErrEnvelope(t, kind, msg)}
}

// ---------------------------------------------------------------------------
// Error type / kind mapping
// ---------------------------------------------------------------------------

func TestADUserError_ErrorIsAndSentinels(t *testing.T) {
	cause := errors.New("transport-fail")
	e := NewADUserError(ADUserErrorPermission, "access denied", cause,
		map[string]string{"host": "winad01"})
	if !errors.Is(e, cause) {
		t.Error("Unwrap() must return cause")
	}
	if !errors.Is(e, ErrADUserPermission) {
		t.Error("errors.Is(ErrADUserPermission) must be true")
	}
	if errors.Is(e, ErrADUserNotFound) {
		t.Error("errors.Is across kinds must be false")
	}
	if !IsADUserError(e, ADUserErrorPermission) {
		t.Error("IsADUserError matching kind must be true")
	}
	if IsADUserError(errors.New("plain"), ADUserErrorPermission) {
		t.Error("IsADUserError on plain error must be false")
	}
	msg := e.Error()
	if !strings.Contains(msg, "permission_denied") || !strings.Contains(msg, "access denied") {
		t.Errorf("Error() = %q, want kind and message", msg)
	}
	// No-cause variant must not leak "<nil>".
	e2 := NewADUserError(ADUserErrorNotFound, "gone", nil, nil)
	if strings.Contains(e2.Error(), "<nil>") {
		t.Errorf("no-cause Error() leaks <nil>: %q", e2.Error())
	}
	// Resource key is wired on every error.
	var rerr *ResourceError
	if !errors.As(e, &rerr) || rerr.Resource != "windows_ad_user" {
		t.Errorf("resource = %+v, want windows_ad_user", rerr)
	}
}

func TestADUserErrorSentinelKinds(t *testing.T) {
	pairs := []struct {
		s    *ADUserError
		kind ADUserErrorKind
	}{
		{ErrADUserNotFound, ADUserErrorNotFound},
		{ErrADUserAlreadyExists, ADUserErrorAlreadyExists},
		{ErrADUserPermission, ADUserErrorPermission},
		{ErrADUserServerUnreachable, ADUserErrorServerUnreachable},
		{ErrADUserAuthentication, ADUserErrorAuthentication},
		{ErrADUserInvalidInput, ADUserErrorInvalidInput},
		{ErrADUserModuleMissing, ADUserErrorModuleMissing},
		{ErrADUserPasswordPolicy, ADUserErrorPasswordPolicy},
		{ErrADUserUnknown, ADUserErrorUnknown},
	}
	for _, p := range pairs {
		if p.s.Kind != string(p.kind) || p.s.Resource != "windows_ad_user" {
			t.Errorf("sentinel = %+v, want kind %q resource windows_ad_user", p.s, p.kind)
		}
	}
}

func TestMapADUserKind(t *testing.T) {
	cases := map[string]ADUserErrorKind{
		"not_found":             ADUserErrorNotFound,
		"already_exists":        ADUserErrorAlreadyExists,
		"permission_denied":     ADUserErrorPermission,
		"server_unreachable":    ADUserErrorServerUnreachable,
		"authentication_failed": ADUserErrorAuthentication,
		"invalid_input":         ADUserErrorInvalidInput,
		"module_missing":        ADUserErrorModuleMissing,
		"password_policy":       ADUserErrorPasswordPolicy,
		"unknown":               ADUserErrorUnknown,
		"":                      ADUserErrorUnknown,
		"totally_unknown":       ADUserErrorUnknown,
	}
	for in, want := range cases {
		if got := mapADUserKind(in); got != want {
			t.Errorf("mapADUserKind(%q) = %q, want %q", in, got, want)
		}
	}
}

// ---------------------------------------------------------------------------
// Payload parsing / normalisation helpers
// ---------------------------------------------------------------------------

func TestParseADUserPayload_HappyPath(t *testing.T) {
	st := adUserSampleState()
	if st.ID != adUserTestGUID {
		t.Errorf("ID = %q, want unbraced lowercase %q", st.ID, adUserTestGUID)
	}
	if st.Path != "OU=People,DC=lab,DC=priv" {
		t.Errorf("Path = %q", st.Path)
	}
	if st.DistinguishedName != "CN=Jane Doe,OU=People,DC=lab,DC=priv" {
		t.Errorf("DistinguishedName = %q", st.DistinguishedName)
	}
	if st.SID != "S-1-5-21-111-222-333-1105" || st.SamAccountName != "jdoe" {
		t.Errorf("SID/Sam = %q/%q", st.SID, st.SamAccountName)
	}
	if st.AccountExpirationDate != "" {
		t.Errorf("null expiry must normalise to \"\", got %q", st.AccountExpirationDate)
	}
	// password_last_set non-null -> derivation false, even though the
	// PS-emitted advisory flag in the sample payload is true.
	if st.ChangePasswordAtLogon {
		t.Error("ChangePasswordAtLogon must be false when PasswordLastSet is a real timestamp")
	}
	if st.PasswordLastSet != "2026-01-02T03:04:05Z" {
		t.Errorf("PasswordLastSet = %q", st.PasswordLastSet)
	}
	if st.LogonWorkstations != nil {
		t.Errorf("null logon_workstations must be nil, got %v", st.LogonWorkstations)
	}
	if st.Title != "Manager" || st.Manager == "" || st.Country != "FR" || st.HomeDrive != "H:" {
		t.Errorf("org/profile mapping wrong: %+v", st)
	}
}

func TestParseADUserPayload_ChangePasswordAtLogonDerivation(t *testing.T) {
	// pwdLastSet == 0 surfaces as null PasswordLastSet -> must-change true,
	// regardless of the advisory PS flag (here false).
	raw, _ := json.Marshal(adUserPayloadWith(map[string]any{
		"password_last_set":        nil,
		"change_password_at_logon": false,
	}))
	st, err := parseADUserPayload("read", json.RawMessage(raw))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !st.ChangePasswordAtLogon {
		t.Error("null PasswordLastSet (pwdLastSet=0) must derive change_password_at_logon=true")
	}
	if st.PasswordLastSet != "" {
		t.Errorf("PasswordLastSet = %q, want empty", st.PasswordLastSet)
	}
}

func TestParseADUserPayload_ExpiryAndLogonWorkstationsShapes(t *testing.T) {
	raw, _ := json.Marshal(adUserPayloadWith(map[string]any{
		"account_expiration_date": "2099-01-01T00:00:00Z",
		"logon_workstations":      []string{"WS01", "WS02"},
	}))
	st, err := parseADUserPayload("read", json.RawMessage(raw))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if st.AccountExpirationDate != "2099-01-01T00:00:00Z" {
		t.Errorf("expiry = %q", st.AccountExpirationDate)
	}
	if len(st.LogonWorkstations) != 2 || st.LogonWorkstations[1] != "WS02" {
		t.Errorf("logon_workstations = %v", st.LogonWorkstations)
	}

	// userWorkStations is a comma-separated string in AD: a bare
	// comma-joined string splits into entries.
	raw, _ = json.Marshal(adUserPayloadWith(map[string]any{"logon_workstations": "WS01,WS02"}))
	st, err = parseADUserPayload("read", json.RawMessage(raw))
	if err != nil || len(st.LogonWorkstations) != 2 || st.LogonWorkstations[0] != "WS01" || st.LogonWorkstations[1] != "WS02" {
		t.Errorf("comma-string logon_workstations = %v, err %v", st.LogonWorkstations, err)
	}

	// PS5 ConvertTo-Json unwraps a single-element array into a bare string.
	raw, _ = json.Marshal(adUserPayloadWith(map[string]any{"logon_workstations": "WS01"}))
	st, err = parseADUserPayload("read", json.RawMessage(raw))
	if err != nil || len(st.LogonWorkstations) != 1 || st.LogonWorkstations[0] != "WS01" {
		t.Errorf("single-string logon_workstations = %v, err %v", st.LogonWorkstations, err)
	}

	// Empty array means unrestricted (nil).
	raw, _ = json.Marshal(adUserPayloadWith(map[string]any{"logon_workstations": []string{}}))
	st, err = parseADUserPayload("read", json.RawMessage(raw))
	if err != nil || st.LogonWorkstations != nil {
		t.Errorf("empty logon_workstations = %v, err %v, want nil", st.LogonWorkstations, err)
	}
}

func TestParseADUserPayload_Errors(t *testing.T) {
	if _, err := parseADUserPayload("read", json.RawMessage(`{not-json`)); err == nil {
		t.Error("invalid JSON must error")
	} else if !IsADUserError(err, ADUserErrorUnknown) {
		t.Errorf("invalid JSON kind = %v, want unknown", err)
	}
	raw, _ := json.Marshal(map[string]any{"object_guid": "  ", "name": "x"})
	if _, err := parseADUserPayload("read", json.RawMessage(raw)); err == nil {
		t.Error("empty object_guid must error")
	} else if !IsADUserError(err, ADUserErrorUnknown) {
		t.Errorf("empty object_guid kind = %v, want unknown", err)
	}
}

func TestNormalizeADUserGUIDAndIdentity(t *testing.T) {
	cases := map[string]string{
		"{A1B2C3D4-1111-2222-3333-444455556666}": adUserTestGUID,
		"A1B2C3D4-1111-2222-3333-444455556666":   adUserTestGUID,
		"  " + adUserTestGUID + "  ":             adUserTestGUID,
		"jdoe":                                   "jdoe",
		`CN=Jane Doe,OU=People,DC=lab,DC=priv`:   `CN=Jane Doe,OU=People,DC=lab,DC=priv`,
		"":                                       "",
	}
	for in, want := range cases {
		if got := normalizeADUserGUID(in); got != want {
			t.Errorf("normalizeADUserGUID(%q) = %q, want %q", in, got, want)
		}
		if got := normalizeADUserIdentity(in); got != want {
			t.Errorf("normalizeADUserIdentity(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestADUserParentDN(t *testing.T) {
	cases := map[string]string{
		"CN=Jane Doe,OU=People,DC=lab,DC=priv":         "OU=People,DC=lab,DC=priv",
		`CN=Doe\, John,OU=Sales\, EMEA,DC=lab,DC=priv`: `OU=Sales\, EMEA,DC=lab,DC=priv`,
		"CN=Jane Doe, DC=lab":                          "DC=lab",
		"CN=Jane Doe":                                  "",
		"":                                             "",
	}
	for in, want := range cases {
		if got := adUserParentDN(in); got != want {
			t.Errorf("adUserParentDN(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestADUserDNsEqual pins the F19 DN equality rules: AD accepts
// unescaped DN spellings (bare "#", spaces after separators) but
// returns the escaped canonical form, so canonical-equal spellings
// must compare equal while genuinely different DNs never do.
func TestADUserDNsEqual(t *testing.T) {
	equal := [][2]string{
		// Bare "#" (user spelling) vs escaped "\#" (AD read-back).
		{`OU=tfacc-OU (A #B),DC=lab,DC=priv`, `OU=tfacc-OU (A \#B),DC=lab,DC=priv`},
		{`CN=mgr #Hash,CN=Users,DC=lab,DC=priv`, `CN=mgr \#Hash,CN=Users,DC=lab,DC=priv`},
		// Escaped-comma manager CN, both directions of respelling.
		{`CN=Doe\, John,DC=lab,DC=priv`, `CN=Doe\, John, DC=lab, DC=priv`},
		// Spaces after "," separators and around "=" are not content.
		{`OU=People, DC=lab, DC=priv`, `OU=People,DC=lab,DC=priv`},
		{`OU = People , DC = lab`, `OU=People,DC=lab`},
		// Attribute names and DirectoryString values are case-insensitive.
		{`ou=people,dc=LAB,dc=Priv`, `OU=People,DC=lab,DC=priv`},
		// Hex escapes decode to the byte they name.
		{`CN=A\2CB,DC=lab`, `CN=A\,B,DC=lab`},
		{`CN=#Hash,DC=lab`, `CN=\23Hash,DC=lab`},
		{`CN=\ Lead,DC=lab`, `CN=\20Lead,DC=lab`},
		{`CN=A\\B,DC=lab`, `CN=A\5cB,DC=lab`},
		// Valid multi-byte UTF-8 hex escapes decode to the rune they name.
		{`CN=\C3\A9,DC=lab`, "CN=é,DC=lab"},
		// Multi-valued RDN component order carries no meaning.
		{`CN=X+OU=Y,DC=lab`, `OU=Y+CN=X,DC=lab`},
		// Identical strings, including identical unparseable ones.
		{`OU=People,DC=lab`, `OU=People,DC=lab`},
		{"not a dn", "not a dn"},
		{"", ""},
	}
	for _, tc := range equal {
		if !ADUserDNsEqual(tc[0], tc[1]) {
			t.Errorf("ADUserDNsEqual(%q, %q) = false, want true", tc[0], tc[1])
		}
	}
	unequal := [][2]string{
		{`OU=tfacc-OU (A #B),DC=lab,DC=priv`, `OU=tfacc-OU (A \#C),DC=lab,DC=priv`},
		{`OU=People,DC=lab,DC=priv`, `OU=Other,DC=lab,DC=priv`},
		{`OU=People,DC=lab,DC=priv`, `OU=People,DC=other,DC=priv`},
		// An unescaped comma splits RDNs: "Doe, John" is a different DN.
		{`CN=Doe\, John,DC=lab`, `CN=Doe, John,DC=lab`},
		// An escaped trailing space is content; dropping it differs.
		{`CN=X\ ,DC=lab`, `CN=X,DC=lab`},
		// An escaped leading space is content; dropping it differs.
		{`CN=\ Lead,DC=lab`, `CN=Lead,DC=lab`},
		// Hex escapes reassembling to invalid UTF-8 never fold:
		// distinct invalid bytes differ, and neither equals U+FFFD.
		{`CN=\FF,DC=lab`, `CN=\FE,DC=lab`},
		{`CN=\FF,DC=lab`, "CN=\ufffd,DC=lab"},
		{"", `OU=People,DC=lab`},
		{`OU=People,DC=lab`, ""},
		// Unparseable values fall back to strict comparison.
		{"not a dn", "also not a dn"},
		{`OU=,DC=lab`, `OU=x,DC=lab`},
		{`CN=Doe\`, `CN=Doe`},
	}
	for _, tc := range unequal {
		if ADUserDNsEqual(tc[0], tc[1]) {
			t.Errorf("ADUserDNsEqual(%q, %q) = true, want false", tc[0], tc[1])
		}
	}
}

func TestCanonicalADUserDN(t *testing.T) {
	cases := map[string]string{
		`OU=tfacc-OU (A #B),DC=lab,DC=priv`: `OU=TFACC-OU (A \#B),DC=LAB,DC=PRIV`,
		`CN=Doe\, John,DC=lab`:              `CN=DOE\, JOHN,DC=LAB`,
		`ou=people, dc=lab`:                 `OU=PEOPLE,DC=LAB`,
		`CN=\ Lead \ ,DC=lab`:               `CN=\ LEAD \ ,DC=LAB`,
		`OU=Y+CN=X,DC=lab`:                  `CN=X+OU=Y,DC=LAB`,
	}
	for in, want := range cases {
		got, ok := CanonicalADUserDN(in)
		if !ok {
			t.Errorf("CanonicalADUserDN(%q) not ok, want %q", in, want)
			continue
		}
		if got != want {
			t.Errorf("CanonicalADUserDN(%q) = %q, want %q", in, got, want)
		}
		// The canonical form is a fixed point.
		if again, ok := CanonicalADUserDN(got); !ok || again != got {
			t.Errorf("CanonicalADUserDN(%q) not idempotent: %q ok=%v", got, again, ok)
		}
	}
	for _, bad := range []string{"", "no-equals-here", "OU=,DC=lab", "=value,DC=lab", `CN=Doe\`} {
		if got, ok := CanonicalADUserDN(bad); ok {
			t.Errorf("CanonicalADUserDN(%q) = %q ok=true, want ok=false", bad, got)
		}
	}
}

// TestADUserUpdate_CanonicalSpellingsOnlyReads pins the winclient
// half of F19: input DNs that are canonically equal to prior state
// (unescaped user spelling vs escaped AD spelling) must trigger no
// move and no Set-ADUser manager parameter — the final read is the
// only remote call.
func TestADUserUpdate_CanonicalSpellingsOnlyReads(t *testing.T) {
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	prior := adUserSampleState()
	prior.Path = `OU=tfacc-OU (A \#B),DC=lab,DC=priv`
	prior.Manager = `CN=Doe\, John mgr \#Hash,CN=Users,DC=lab,DC=priv`
	in := adUserInputFromState(prior)
	in.Path = adUserStrPtr(`OU=tfacc-OU (A #B), DC=lab, DC=priv`)
	in.Manager = `CN=Doe\, John mgr #Hash,CN=Users,DC=lab,DC=priv`

	stub := stubADUserQueue(t, adUserOKResp(t, adUserPayloadData()))
	if _, err := impl.Update(context.Background(), prior.ID, prior, in, ""); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if len(stub.calls) != 1 {
		t.Fatalf("calls = %d, want 1 (final read only; no move, no manager set)", len(stub.calls))
	}
	if !strings.Contains(stub.calls[0].script, "Get-ADUserData") {
		t.Error("the single call must be the final read")
	}
}

// TestADUserUpdate_DifferentManagerSendsPlannedSpelling is the
// counterpart of TestADUserUpdate_CanonicalSpellingsOnlyReads: a
// genuinely different manager DN must produce exactly one Set-ADUser
// call carrying the manager (via the $__params splat), rendered
// from the psQuote'd PLANNED spelling — here proved by a single
// quote in the planned CN, which psQuote must double. The path is
// only a canonical respelling of prior state, so no move may fire.
func TestADUserUpdate_DifferentManagerSendsPlannedSpelling(t *testing.T) {
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	prior := adUserSampleState()
	prior.Path = `OU=tfacc-OU (A \#B),DC=lab,DC=priv`
	prior.Manager = `CN=Old Boss,CN=Users,DC=lab,DC=priv`
	in := adUserInputFromState(prior)
	in.Path = adUserStrPtr(`OU=tfacc-OU (A #B), DC=lab, DC=priv`) // canonical-equal: no move
	plannedManager := `CN=O'Brien Boss,CN=Users,DC=lab,DC=priv`
	in.Manager = plannedManager // genuinely different DN

	stub := stubADUserQueue(t,
		adUserOKResp(t, map[string]any{"set": true}), // manager Set-ADUser
		adUserOKResp(t, adUserPayloadData()),         // final read
	)
	if _, err := impl.Update(context.Background(), prior.ID, prior, in, ""); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if len(stub.calls) != 2 {
		t.Fatalf("calls = %d, want 2 (manager set, final read; no move)", len(stub.calls))
	}
	managerSets := 0
	for i, c := range stub.calls {
		if strings.Contains(c.script, "Move-ADObject") {
			t.Errorf("call %d must not move: path is only canonically respelled", i)
		}
		if strings.Contains(c.script, "$__params['Manager']") {
			managerSets++
			if !strings.Contains(c.script, "Set-ADUser") {
				t.Errorf("call %d carries Manager but is not a Set-ADUser call", i)
			}
			if want := "$__params['Manager'] = " + psQuote(plannedManager); !strings.Contains(c.script, want) {
				t.Errorf("call %d must carry psQuote'd planned manager %s", i, want)
			}
			if strings.Contains(c.script, plannedManager) {
				t.Errorf("call %d carries the raw planned manager unquoted", i)
			}
		}
	}
	if managerSets != 1 {
		t.Fatalf("manager Set-ADUser calls = %d, want exactly 1", managerSets)
	}
	if !strings.Contains(stub.calls[1].script, "Get-ADUserData") {
		t.Error("the second call must be the final read")
	}
}

func TestEscapeLDAPFilterValue(t *testing.T) {
	if got, want := escapeLDAPFilterValue("a*b(c)d\\e\x00f"), `a\2ab\28c\29d\5ce\00f`; got != want {
		t.Errorf("escapeLDAPFilterValue = %q, want %q", got, want)
	}
	if got := escapeLDAPFilterValue("plain@lab.priv"); got != "plain@lab.priv" {
		t.Errorf("plain value changed: %q", got)
	}
}

func TestADUserStringSlicesEqualAndBoolLitAndPasswordValidation(t *testing.T) {
	if !adUserStringSlicesEqual([]string{"a", "b"}, []string{"a", "b"}) {
		t.Error("equal slices must match")
	}
	if !adUserStringSlicesEqual(nil, []string{}) {
		t.Error("nil and empty must compare equal (both unrestricted)")
	}
	if adUserStringSlicesEqual([]string{"a"}, []string{"a", "b"}) {
		t.Error("different lengths must differ")
	}
	if adUserStringSlicesEqual([]string{"a", "b"}, []string{"a", "c"}) {
		t.Error("different elements must differ")
	}
	if adUserBoolLit(true) != "$true" || adUserBoolLit(false) != "$false" {
		t.Errorf("bool lits = %q/%q", adUserBoolLit(true), adUserBoolLit(false))
	}
	if err := validateADUserPassword("fine"); err != nil {
		t.Errorf("plain password rejected: %v", err)
	}
	for _, bad := range []string{"a\nb", "a\rb"} {
		err := validateADUserPassword(bad)
		if !IsADUserError(err, ADUserErrorInvalidInput) {
			t.Errorf("password %q: err = %v, want invalid_input", bad, err)
		}
		if err != nil && strings.Contains(err.Error(), bad) {
			t.Error("validation error must not echo the password")
		}
	}
}

func TestADUserStdinComposition(t *testing.T) {
	// No AD credential: only the extra (user password) lines are streamed.
	plain := &ADUserClientImpl{}
	if got := plain.adUserStdin(); got != "" {
		t.Errorf("empty stdin = %q, want \"\"", got)
	}
	if got := plain.adUserStdin(adUserTestUserPassword); got != adUserTestUserPassword+"\n" {
		t.Errorf("user-pw stdin = %q", got)
	}
	// With an AD service credential: its password is line 1 (consumed by
	// the foundation prelude), the user password follows as line 2.
	withCred := &ADUserClientImpl{cfg: ActiveDirectoryConfig{Username: `EXAMPLE\svc`, Password: adTestPassword}}
	if got, want := withCred.adUserStdin(adUserTestUserPassword), adTestPassword+"\n"+adUserTestUserPassword+"\n"; got != want {
		t.Errorf("stdin order = %q, want %q", got, want)
	}
	if got := withCred.adUserStdin(); got != adTestPassword+"\n" {
		t.Errorf("service-only stdin = %q", got)
	}
}

// ---------------------------------------------------------------------------
// Script builders
// ---------------------------------------------------------------------------

func TestBuildADUserCreateBody(t *testing.T) {
	in := adUserSampleInput()
	in.AccountExpirationDate = adUserStrPtr("2099-01-01T00:00:00Z")
	in.LogonWorkstations = []string{"WS01", "WS02"}
	body := buildADUserCreateBody(in)

	for _, want := range []string{
		"preflight_sam", "preflight_upn", "already_exists",
		"-LDAPFilter", "(userPrincipalName=jdoe@lab.priv)",
		"Enabled = $false", // never created enabled
		"Name = 'Jane Doe'",
		"SamAccountName = 'jdoe'",
		"$__params['GivenName'] = 'Jane'",
		"$__params['AccountExpirationDate'] = [DateTimeOffset]::Parse('2099-01-01T00:00:00Z').UtcDateTime",
		"$__params['LogonWorkstations'] = 'WS01,WS02'",
		"PassThru = $true", // New-ADUser must return the created object
		"New-ADUser @__AdCommon @__params",
		"$__created.ObjectGuid", // re-read addresses the PassThru output by GUID
		"Get-ADUserData $__fresh",
		adUserPropertiesPS,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("create body missing %q", want)
		}
	}
	// The password phase is separate: no -Password on New-ADUser at all.
	if strings.Contains(body, "-Password") {
		t.Error("create body must not pass -Password to New-ADUser")
	}
	// Empty plain strings are omitted, not sent as ''.
	if strings.Contains(body, "$__params['Fax']") {
		t.Error("create body must omit empty-string parameters")
	}
}

func TestBuildADUserCreateBody_NoUPNOmitsLDAPFilterAndEscapesInjection(t *testing.T) {
	evil := "x'; Remove-Item C:\\important; '"
	in := adUserSampleInput()
	in.Name = evil
	in.UserPrincipalName = nil
	body := buildADUserCreateBody(in)
	if strings.Contains(body, "-LDAPFilter") {
		t.Error("no UPN configured: LDAPFilter preflight must be omitted")
	}
	if !strings.Contains(body, psQuote(evil)) {
		t.Errorf("evil name must appear only psQuoted; body snippet missing %s", psQuote(evil))
	}
	if strings.Contains(body, "'x';") {
		t.Error("evil name broke out of the single-quoted literal")
	}
	// A UPN containing LDAP metacharacters is hex-escaped inside the filter.
	in2 := adUserSampleInput()
	in2.UserPrincipalName = adUserStrPtr("a*b@lab.priv")
	body2 := buildADUserCreateBody(in2)
	if !strings.Contains(body2, `(userPrincipalName=a\2ab@lab.priv)`) {
		t.Error("UPN LDAPFilter value was not RFC4515-escaped")
	}
}

func TestBuildADUserPhaseBodies(t *testing.T) {
	pwBody := buildADUserPasswordBody(adUserTestGUID)
	for _, want := range []string{
		"[Console]::In.ReadLine()", "ConvertTo-SecureString",
		"Set-ADAccountPassword @__AdCommon -Identity '" + adUserTestGUID + "' -Reset -NewPassword $__secure",
		"Classify-ADUserPassword", "step = 'set_password'",
	} {
		if !strings.Contains(pwBody, want) {
			t.Errorf("password body missing %q", want)
		}
	}
	if strings.Contains(pwBody, adUserTestUserPassword) {
		t.Error("password body contains the plaintext password")
	}

	in := adUserSampleInput()
	lbl := true
	in.ChangePasswordAtLogon = &lbl
	fin := buildADUserFinalizeBody(adUserTestGUID, in)
	if !strings.Contains(fin, "-Enabled $false -ChangePasswordAtLogon $true") || !strings.Contains(fin, "finalized = $true") {
		t.Errorf("finalize body wrong: %q", fin)
	}
	in.ChangePasswordAtLogon = nil
	fin = buildADUserFinalizeBody(adUserTestGUID, in)
	if strings.Contains(fin, "-ChangePasswordAtLogon") {
		t.Error("nil ChangePasswordAtLogon must not be sent in finalize")
	}

	read := buildADUserReadBody(adUserTestGUID)
	for _, prop := range []string{"ObjectGUID", "PasswordLastSet", "SamAccountName", "LogonWorkstations"} {
		if !strings.Contains(read, prop) {
			t.Errorf("read body properties missing %q", prop)
		}
	}

	move := buildADUserMoveBody(adUserTestGUID, "OU=Other,DC=lab,DC=priv")
	if !strings.Contains(move, "Move-ADObject @__AdCommon -Identity $__u.DistinguishedName -TargetPath 'OU=Other,DC=lab,DC=priv'") {
		t.Error("move body must resolve DN by GUID first, then move")
	}
	rename := buildADUserRenameBody(adUserTestGUID, "Jane Smith")
	if !strings.Contains(rename, "Rename-ADObject @__AdCommon -Identity $__u.DistinguishedName -NewName 'Jane Smith'") {
		t.Error("rename body must resolve DN by GUID first, then rename")
	}

	set := buildADUserSetBody(adUserTestGUID, []string{"$__params['Title'] = 'Boss'"})
	if !strings.Contains(set, "if ($__params.Count -gt 0) { Set-ADUser @__AdCommon -Identity '"+adUserTestGUID+"' @__params") {
		t.Error("set body missing guarded Set-ADUser")
	}
	clearBody := buildADUserClearBody(adUserTestGUID, []string{"title", "givenName"})
	if !strings.Contains(clearBody, "-Clear @('title','givenName')") {
		t.Errorf("clear body wrong: %q", clearBody)
	}
	expClearBody := buildADUserClearExpirationBody(adUserTestGUID)
	if !strings.Contains(expClearBody, "Set-ADUser @__AdCommon -Identity '"+adUserTestGUID+"' -AccountExpirationDate $null -ErrorAction Stop") {
		t.Errorf("clear-expiration body wrong: %q", expClearBody)
	}
	if strings.Contains(expClearBody, "accountExpires") || strings.Contains(expClearBody, "-Clear") {
		t.Errorf("clear-expiration body must set $null explicitly, never -Clear accountExpires: %q", expClearBody)
	}
	cpl := buildADUserChangePasswordAtLogonBody(adUserTestGUID, true)
	if !strings.Contains(cpl, "-ChangePasswordAtLogon $true") {
		t.Error("change-password-at-logon body wrong")
	}
	del := buildADUserDeleteBody(adUserTestGUID)
	if !strings.Contains(del, "Remove-ADUser @__AdCommon -Identity '"+adUserTestGUID+"' -Confirm:$false") {
		t.Error("delete body must use -Confirm:$false")
	}
	// Shared helpers carry the pwdLastSet derivation and split the
	// comma-separated userWorkStations string.
	for _, want := range []string{"function Format-ADDateTime", "function Get-ADUserData", "1601", "password_last_set", "-split ','"} {
		if !strings.Contains(adUserPsHelpers, want) {
			t.Errorf("adUserPsHelpers missing %q", want)
		}
	}
}

func TestADUserUpdateDiff(t *testing.T) {
	prior := adUserSampleState()

	// Identical input: no params, no clears.
	params, clears, clearExpiration := adUserUpdateDiff(prior, adUserInputFromState(prior))
	if len(params) != 0 || len(clears) != 0 || clearExpiration {
		t.Errorf("no-change diff = params %v clears %v clearExpiration %t, want all empty/false", params, clears, clearExpiration)
	}

	// Changed scalars/flags produce params; emptied strings produce clears.
	in := adUserInputFromState(prior)
	in.SamAccountName = "jdoe2"
	in.UserPrincipalName = adUserStrPtr("jane@lab.priv")
	in.DisplayName = adUserStrPtr("Jane Q Doe")
	in.Enabled = true
	in.PasswordNeverExpires = true
	in.Description = "new desc"
	in.Title = "" // was "Manager" -> -Clear title
	in.AccountExpirationDate = adUserStrPtr("2099-01-01T00:00:00Z")
	in.LogonWorkstations = []string{"WS9", "WS10"}
	params, clears, clearExpiration = adUserUpdateDiff(prior, in)
	if clearExpiration {
		t.Error("setting a new expiration must not request the $null clear phase")
	}
	joined := strings.Join(params, "\n")
	for _, want := range []string{
		"$__params['SamAccountName'] = 'jdoe2'",
		"$__params['UserPrincipalName'] = 'jane@lab.priv'",
		"$__params['DisplayName'] = 'Jane Q Doe'",
		"$__params['Enabled'] = $true",
		"$__params['PasswordNeverExpires'] = $true",
		"$__params['Description'] = 'new desc'",
		"[DateTimeOffset]::Parse('2099-01-01T00:00:00Z')",
		"$__params['LogonWorkstations'] = 'WS9,WS10'",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("diff params missing %q in:\n%s", want, joined)
		}
	}
	if len(clears) != 1 || clears[0] != "title" {
		t.Errorf("clears = %v, want [title]", clears)
	}

	// Clearing expiry and logon workstations (value -> null).
	// Expiration removal must NOT produce an accountExpires -Clear
	// (not deletable in AD); it requests the dedicated
	// -AccountExpirationDate $null phase instead. The sibling
	// userWorkStations clear is unchanged.
	prior2 := adUserSampleState()
	prior2.AccountExpirationDate = "2099-01-01T00:00:00Z"
	prior2.LogonWorkstations = []string{"WS01"}
	in2 := adUserInputFromState(prior2)
	in2.AccountExpirationDate = nil
	in2.LogonWorkstations = nil
	params, clears, clearExpiration = adUserUpdateDiff(prior2, in2)
	if !clearExpiration {
		t.Error("expiration value->empty must request the $null expiration phase")
	}
	if len(params) != 0 {
		t.Errorf("params = %v, want none (expiration phase + clears only)", params)
	}
	if len(clears) != 1 || clears[0] != "userWorkStations" {
		t.Errorf("clears = %v, want [userWorkStations] with no accountExpires", clears)
	}
	for _, c := range clears {
		if c == "accountExpires" {
			t.Errorf("clears = %v, must never contain accountExpires", clears)
		}
	}

	// LDAP display names for the remaining corrected clears:
	// otherName -> middleName, organization -> o, office ->
	// physicalDeliveryOfficeName.
	in4 := adUserInputFromState(prior)
	in4.OtherName = ""
	in4.Organization = ""
	in4.Office = ""
	_, clears, _ = adUserUpdateDiff(prior, in4)
	for _, want := range []string{"middleName", "o", "physicalDeliveryOfficeName"} {
		found := false
		for _, c := range clears {
			if c == want {
				found = true
			}
		}
		if !found {
			t.Errorf("clears = %v, want %q present", clears, want)
		}
	}

	// Nil UPN/DisplayName (not configured) never produces a param, even
	// though prior holds values.
	in3 := adUserInputFromState(prior)
	in3.UserPrincipalName = nil
	in3.DisplayName = nil
	params, _, _ = adUserUpdateDiff(prior, in3)
	if joined := strings.Join(params, "\n"); strings.Contains(joined, "UserPrincipalName") || strings.Contains(joined, "DisplayName") {
		t.Errorf("unconfigured UPN/DisplayName must not diff:\n%s", joined)
	}
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

func TestADUserCreate_HappyPathWithPassword(t *testing.T) {
	adCfg := ActiveDirectoryConfig{Server: "dc01.lab.priv", Username: `EXAMPLE\svc`, Password: adTestPassword}
	impl := newADUserTestClient(t, adCfg)
	stub := stubADUserQueue(t,
		adUserOKResp(t, adUserPayloadData()),                                // create
		adUserOKResp(t, map[string]any{"password_set": true}),               // password
		adUserOKResp(t, map[string]any{"finalized": true}),                  // finalize
		adUserOKResp(t, adUserPayloadWith(map[string]any{"enabled": true})), // final read
	)
	in := adUserSampleInput()
	in.Enabled = true
	st, err := impl.Create(context.Background(), in, adUserTestUserPassword)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if st == nil || st.ID != adUserTestGUID || !st.Enabled {
		t.Fatalf("state = %+v", st)
	}
	if len(stub.calls) != 4 {
		t.Fatalf("calls = %d, want 4 (create, password, finalize, read)", len(stub.calls))
	}
	if !strings.Contains(stub.calls[0].script, "New-ADUser @__AdCommon @__params") {
		t.Error("call 0 must be the create script")
	}
	if !strings.Contains(stub.calls[1].script, "Set-ADAccountPassword") {
		t.Error("call 1 must be the password script")
	}
	// stdin line order: [AD service password, user password].
	if want := adTestPassword + "\n" + adUserTestUserPassword + "\n"; stub.calls[1].stdin != want {
		t.Errorf("password stdin = %q, want %q", stub.calls[1].stdin, want)
	}
	if !strings.Contains(stub.calls[2].script, "finalized = $true") {
		t.Error("call 2 must be the finalize script")
	}
	// No script may carry either plaintext secret.
	for i, c := range stub.calls {
		if strings.Contains(c.script, adUserTestUserPassword) || strings.Contains(c.script, adTestPassword) {
			t.Errorf("call %d script leaks a password plaintext", i)
		}
	}
	// AD server context rides the envelope errors, not the scripts: the
	// server is psQuoted into $__AdServer by the foundation header.
	if !strings.Contains(stub.calls[0].script, "$__AdServer = 'dc01.lab.priv'") {
		t.Error("create script missing $__AdServer from the AD header")
	}
}

func TestADUserCreate_HappyPathWithoutPassword(t *testing.T) {
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	stub := stubADUserQueue(t,
		adUserOKResp(t, adUserPayloadData()),
		adUserOKResp(t, map[string]any{"finalized": true}),
		adUserOKResp(t, adUserPayloadData()),
	)
	st, err := impl.Create(context.Background(), adUserSampleInput(), "")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if st == nil || st.ID != adUserTestGUID {
		t.Fatalf("state = %+v", st)
	}
	if len(stub.calls) != 3 {
		t.Fatalf("calls = %d, want 3 (create, finalize, read — no password phase)", len(stub.calls))
	}
	for _, c := range stub.calls {
		if strings.Contains(c.script, "Set-ADAccountPassword") {
			t.Error("password phase ran without a configured password")
		}
		if c.stdin != "" {
			t.Errorf("stdin = %q, want empty without AD credential or user password", c.stdin)
		}
	}
}

func TestADUserCreate_InvalidInputNoRemoteCall(t *testing.T) {
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	stub := stubADUserQueue(t) // any call would be unexpected

	in := adUserSampleInput()
	in.Name = ""
	if _, err := impl.Create(context.Background(), in, ""); !IsADUserError(err, ADUserErrorInvalidInput) {
		t.Errorf("empty name err = %v, want invalid_input", err)
	}
	in = adUserSampleInput()
	in.SamAccountName = ""
	if _, err := impl.Create(context.Background(), in, ""); !IsADUserError(err, ADUserErrorInvalidInput) {
		t.Errorf("empty sam err = %v, want invalid_input", err)
	}
	if _, err := impl.Create(context.Background(), adUserSampleInput(), "a\nb"); !IsADUserError(err, ADUserErrorInvalidInput) {
		t.Errorf("newline password err = %v, want invalid_input", err)
	}
	if len(stub.calls) != 0 {
		t.Errorf("invalid input made %d remote calls, want 0", len(stub.calls))
	}
}

func TestADUserCreate_PreflightAlreadyExistsAndTransport(t *testing.T) {
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	stubADUserQueue(t, adUserErrResp(t, "already_exists", "a user with the same sAMAccountName already exists"))
	st, err := impl.Create(context.Background(), adUserSampleInput(), "")
	if st != nil {
		t.Errorf("already_exists must return nil state, got %+v", st)
	}
	if !errors.Is(err, ErrADUserAlreadyExists) {
		t.Errorf("err = %v, want already_exists", err)
	}

	impl2 := newADUserTestClient(t, ActiveDirectoryConfig{})
	stubADUserQueue(t, adUserStubResponse{err: errors.New("dial boom"), stderr: "ssh down"})
	st, err = impl2.Create(context.Background(), adUserSampleInput(), "")
	if st != nil || !IsADUserError(err, ADUserErrorUnknown) {
		t.Errorf("transport: state %v err %v, want nil + unknown", st, err)
	}
}

func TestADUserCreate_PasswordPolicyPartialFailure(t *testing.T) {
	// ADR-0012: New-ADUser already created the (disabled) account when the
	// password phase is rejected. The client must return the observed state
	// with the classified error and must NOT run the finalize phase (the
	// account stays disabled).
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	stub := stubADUserQueue(t,
		adUserOKResp(t, adUserPayloadData()),
		adUserErrResp(t, "password_policy", "password does not meet the length policy"),
		adUserOKResp(t, adUserPayloadData()), // observed-state re-read
	)
	in := adUserSampleInput()
	in.Enabled = true // finalize would enable it — must be skipped
	st, err := impl.Create(context.Background(), in, adUserTestUserPassword)
	if !errors.Is(err, ErrADUserPasswordPolicy) {
		t.Fatalf("err = %v, want password_policy", err)
	}
	if st == nil || st.ID != adUserTestGUID || st.Enabled {
		t.Fatalf("partial state = %+v, want observed disabled account", st)
	}
	if len(stub.calls) != 3 {
		t.Fatalf("calls = %d, want 3 (create, password, observed read)", len(stub.calls))
	}
	if strings.Contains(stub.calls[2].script, "finalized") {
		t.Error("finalize ran after a password-policy rejection")
	}
}

func TestADUserCreate_FinalizeFailureReturnsObserved(t *testing.T) {
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	stubADUserQueue(t,
		adUserOKResp(t, adUserPayloadData()),
		adUserErrResp(t, "permission_denied", "access is denied"),
		adUserOKResp(t, adUserPayloadData()),
	)
	st, err := impl.Create(context.Background(), adUserSampleInput(), "")
	if !errors.Is(err, ErrADUserPermission) {
		t.Fatalf("err = %v, want permission_denied", err)
	}
	if st == nil || st.ID != adUserTestGUID {
		t.Fatalf("state = %+v, want observed created account", st)
	}
}

func TestADUserCreate_FinalReadFailureReturnsCreated(t *testing.T) {
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	stubADUserQueue(t,
		adUserOKResp(t, adUserPayloadData()),
		adUserOKResp(t, map[string]any{"finalized": true}),
		adUserErrResp(t, "server_unreachable", "The server is not operational"),
	)
	st, err := impl.Create(context.Background(), adUserSampleInput(), "")
	if !errors.Is(err, ErrADUserServerUnreachable) {
		t.Fatalf("err = %v, want server_unreachable", err)
	}
	if st == nil || st.ID != adUserTestGUID {
		t.Fatalf("state = %+v, want last trustworthy (created) observation", st)
	}
}

func TestADUserCreate_EnvelopeFailureReadbackReturnsObserved(t *testing.T) {
	// The create script bundles New-ADUser with a re-read; when that
	// envelope fails but the object was created, Create must fall
	// back to a by-sAMAccountName readback and return the observed
	// state with the classified error (ADR-0012), not nil state.
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	stub := stubADUserQueue(t,
		adUserErrResp(t, "server_unreachable", "The server is not operational"), // create envelope
		adUserOKResp(t, adUserPayloadData()),                                    // by-sAM readback
	)
	st, err := impl.Create(context.Background(), adUserSampleInput(), "")
	if !errors.Is(err, ErrADUserServerUnreachable) {
		t.Fatalf("err = %v, want server_unreachable", err)
	}
	if st == nil || st.ID != adUserTestGUID {
		t.Fatalf("state = %+v, want observed created account from readback", st)
	}
	if len(stub.calls) != 2 {
		t.Fatalf("calls = %d, want 2 (create, readback)", len(stub.calls))
	}
	if !strings.Contains(stub.calls[1].script, "'jdoe'") {
		t.Error("readback must look up by sAMAccountName")
	}
}

func TestADUserCreate_MalformedPayload(t *testing.T) {
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	stubADUserQueue(t, adUserOKResp(t, map[string]any{"object_guid": ""}))
	st, err := impl.Create(context.Background(), adUserSampleInput(), "")
	if st != nil || !IsADUserError(err, ADUserErrorUnknown) {
		t.Errorf("state %v err %v, want nil + unknown", st, err)
	}
}

// ---------------------------------------------------------------------------
// Read / Import
// ---------------------------------------------------------------------------

func TestADUserRead_HappyAndNotFound(t *testing.T) {
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	stubADUserQueue(t, adUserOKResp(t, adUserPayloadData()))
	st, err := impl.Read(context.Background(), "{A1B2C3D4-1111-2222-3333-444455556666}")
	if err != nil || st == nil || st.ID != adUserTestGUID {
		t.Fatalf("Read braced GUID: state %+v err %v", st, err)
	}

	impl2 := newADUserTestClient(t, ActiveDirectoryConfig{})
	stubADUserQueue(t, adUserErrResp(t, "not_found", "cannot find an object with identity"))
	st, err = impl2.Read(context.Background(), adUserTestGUID)
	if st != nil || err != nil {
		t.Errorf("not_found Read = (%v, %v), want (nil, nil)", st, err)
	}
}

func TestADUserRead_Errors(t *testing.T) {
	// Empty identity: invalid_input, no remote call.
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	stub := stubADUserQueue(t)
	if _, err := impl.Read(context.Background(), "  "); !IsADUserError(err, ADUserErrorInvalidInput) {
		t.Errorf("empty id err = %v, want invalid_input", err)
	}
	if len(stub.calls) != 0 {
		t.Errorf("empty id made %d calls", len(stub.calls))
	}

	// Transport error -> unknown.
	impl2 := newADUserTestClient(t, ActiveDirectoryConfig{})
	stubADUserQueue(t, adUserStubResponse{err: errors.New("dial boom")})
	if _, err := impl2.Read(context.Background(), adUserTestGUID); !IsADUserError(err, ADUserErrorUnknown) {
		t.Errorf("transport err = %v, want unknown", err)
	}

	// No envelope at all -> unknown.
	impl3 := newADUserTestClient(t, ActiveDirectoryConfig{})
	stubADUserQueue(t, adUserStubResponse{stdout: "just some noise\n"})
	if _, err := impl3.Read(context.Background(), adUserTestGUID); !IsADUserError(err, ADUserErrorUnknown) {
		t.Errorf("no-envelope err = %v, want unknown", err)
	}

	// Truncated JSON envelope -> unknown.
	impl4 := newADUserTestClient(t, ActiveDirectoryConfig{})
	stubADUserQueue(t, adUserStubResponse{stdout: "{\"ok\": tru\n"})
	if _, err := impl4.Read(context.Background(), adUserTestGUID); !IsADUserError(err, ADUserErrorUnknown) {
		t.Errorf("invalid-json err = %v, want unknown", err)
	}

	// Cancelled context -> unknown (timeout stage maps to unknown).
	impl5 := newADUserTestClient(t, ActiveDirectoryConfig{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	stubADUserQueue(t, adUserStubResponse{err: context.Canceled})
	if _, err := impl5.Read(ctx, adUserTestGUID); !IsADUserError(err, ADUserErrorUnknown) {
		t.Errorf("cancelled err = %v, want unknown", err)
	}

	// Remote module_missing passes through typed.
	impl6 := newADUserTestClient(t, ActiveDirectoryConfig{})
	stubADUserQueue(t, adUserErrResp(t, "module_missing", "__AD_MODULE_MISSING__: RSAT not installed"))
	if _, err := impl6.Read(context.Background(), adUserTestGUID); !errors.Is(err, ErrADUserModuleMissing) {
		t.Errorf("module_missing err = %v", err)
	}
}

func TestADUserImport_FormsAndErrors(t *testing.T) {
	// Braced uppercase GUID normalises before lookup and in state.
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	stub := stubADUserQueue(t, adUserOKResp(t, adUserPayloadData()))
	st, err := impl.Import(context.Background(), "{A1B2C3D4-1111-2222-3333-444455556666}")
	if err != nil || st == nil || st.ID != adUserTestGUID {
		t.Fatalf("Import GUID: %+v err %v", st, err)
	}
	if !strings.Contains(stub.calls[0].script, "'"+adUserTestGUID+"'") {
		t.Error("import script must use the normalised unbraced lowercase GUID")
	}

	// sAMAccountName and DN pass through (trimmed) as -Identity.
	for _, identity := range []string{"jdoe", `CN=Jane Doe,OU=People,DC=lab,DC=priv`} {
		implN := newADUserTestClient(t, ActiveDirectoryConfig{})
		stubN := stubADUserQueue(t, adUserOKResp(t, adUserPayloadData()))
		if _, err := implN.Import(context.Background(), "  "+identity+"  "); err != nil {
			t.Fatalf("Import %q: %v", identity, err)
		}
		if !strings.Contains(stubN.calls[0].script, psQuote(identity)) {
			t.Errorf("import script for %q missing quoted identity", identity)
		}
	}

	// Not-found on import is an error (unlike Read).
	impl2 := newADUserTestClient(t, ActiveDirectoryConfig{})
	stubADUserQueue(t, adUserErrResp(t, "not_found", "cannot find an object"))
	st, err = impl2.Import(context.Background(), "ghost")
	if st != nil || !errors.Is(err, ErrADUserNotFound) {
		t.Errorf("import not_found = (%v, %v), want (nil, not_found)", st, err)
	}

	// Empty identity: invalid_input, no call.
	impl3 := newADUserTestClient(t, ActiveDirectoryConfig{})
	stub3 := stubADUserQueue(t)
	if _, err := impl3.Import(context.Background(), ""); !IsADUserError(err, ADUserErrorInvalidInput) {
		t.Errorf("empty import err = %v, want invalid_input", err)
	}
	if len(stub3.calls) != 0 {
		t.Errorf("empty import made %d calls", len(stub3.calls))
	}
}

func TestADUserNilClientReadWithStub(t *testing.T) {
	// A nil underlying *Client must not panic in the envelope plumbing
	// (context building guards a.c != nil).
	impl := NewWindowsADUserClient(nil)
	stubADUserQueue(t, adUserOKResp(t, adUserPayloadData()))
	st, err := impl.Read(context.Background(), adUserTestGUID)
	if err != nil || st == nil || st.ID != adUserTestGUID {
		t.Fatalf("nil-client Read: %+v err %v", st, err)
	}
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

func TestADUserUpdate_HappyPathOrder(t *testing.T) {
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	prior := adUserSampleState() // Enabled=false, ChangePasswordAtLogon=false (derived)
	stub := stubADUserQueue(t,
		adUserOKResp(t, map[string]any{"password_set": true}),                 // 1 password
		adUserOKResp(t, map[string]any{"moved": true}),                        // 2 move
		adUserOKResp(t, map[string]any{"renamed": true}),                      // 3 rename
		adUserOKResp(t, map[string]any{"set": true}),                          // 4 set scalars
		adUserOKResp(t, map[string]any{"cleared": true}),                      // 4b clear
		adUserOKResp(t, map[string]any{"change_password_at_logon_set": true}), // 5 must-change last
		adUserOKResp(t, adUserPayloadWith(map[string]any{ // final read
			"sam_account_name": "jdoe2", "name": "Jane Smith", "enabled": true,
		})),
	)
	in := adUserInputFromState(prior)
	in.SamAccountName = "jdoe2"
	in.Enabled = true
	in.Name = "Jane Smith"                            // rename
	in.Path = adUserStrPtr("OU=Other,DC=lab,DC=priv") // move
	in.Description = "new desc"                       // set
	in.Title = ""                                     // clear (prior "Manager")
	in.ChangePasswordAtLogon = adUserBoolPtr(true)    // trailing phase

	st, err := impl.Update(context.Background(), prior.ID, prior, in, adUserTestUserPassword)
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if st == nil || st.SamAccountName != "jdoe2" || !st.Enabled {
		t.Fatalf("state = %+v", st)
	}
	if len(stub.calls) != 7 {
		t.Fatalf("calls = %d, want 7", len(stub.calls))
	}
	// Phase order is asserted by call index: rotation first, then move,
	// rename, set, clear, change-password-at-logon last, final read.
	markers := []string{"Set-ADAccountPassword", "Move-ADObject", "Rename-ADObject", "$__params['SamAccountName']", "-Clear @('title')", "-ChangePasswordAtLogon $true", "Get-ADUserData"}
	for i, m := range markers {
		if !strings.Contains(stub.calls[i].script, m) {
			t.Errorf("call %d missing marker %q", i, m)
		}
	}
	// Password stdin only on the rotation call, and never in any script.
	if stub.calls[0].stdin != adUserTestUserPassword+"\n" {
		t.Errorf("rotation stdin = %q", stub.calls[0].stdin)
	}
	for i, c := range stub.calls {
		if strings.Contains(c.script, adUserTestUserPassword) {
			t.Errorf("call %d script leaks the user password", i)
		}
		if i > 0 && strings.Contains(c.stdin, adUserTestUserPassword) {
			t.Errorf("call %d stdin unexpectedly carries the user password", i)
		}
	}
}

// TestADUserUpdate_ClearExpirationUsesNullSet pins F03: removing the
// expiration sends the dedicated -AccountExpirationDate $null phase
// (never -Clear accountExpires, which AD rejects as an illegal
// modify), while a sibling emptied string still goes through the
// separate -Clear call unchanged.
func TestADUserUpdate_ClearExpirationUsesNullSet(t *testing.T) {
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	prior := adUserSampleState()
	prior.AccountExpirationDate = "2099-01-01T00:00:00Z"
	stub := stubADUserQueue(t,
		adUserOKResp(t, map[string]any{"expiration_cleared": true}), // $null set
		adUserOKResp(t, map[string]any{"cleared": true}),            // sibling -Clear title
		adUserOKResp(t, adUserPayloadData()),                        // final read (never expires)
	)
	in := adUserInputFromState(prior)
	in.AccountExpirationDate = nil // value -> empty: $null set, no accountExpires clear
	in.Title = ""                  // sibling clear, unchanged

	st, err := impl.Update(context.Background(), prior.ID, prior, in, "")
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if st == nil || st.AccountExpirationDate != "" {
		t.Fatalf("state = %+v, want never-expires", st)
	}
	if len(stub.calls) != 3 {
		t.Fatalf("calls = %d, want 3 ($null set, -Clear title, final read)", len(stub.calls))
	}
	if !strings.Contains(stub.calls[0].script, "-AccountExpirationDate $null") {
		t.Errorf("call 0 must be the explicit $null expiration set")
	}
	if !strings.Contains(stub.calls[1].script, "-Clear @('title')") {
		t.Errorf("call 1 must be the sibling -Clear for title")
	}
	for i, c := range stub.calls {
		if strings.Contains(c.script, "accountExpires") {
			t.Errorf("call %d must never mention accountExpires", i)
		}
	}
}

func TestADUserUpdate_RotationResendsChangePasswordAtLogon(t *testing.T) {
	// prior=true, planned=true, with a same-apply password rotation:
	// the reset clears pwdLastSet, so the trailing
	// ChangePasswordAtLogon phase must still be sent even though
	// planned == prior.
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	prior := adUserSampleState()
	prior.ChangePasswordAtLogon = true
	stub := stubADUserQueue(t,
		adUserOKResp(t, map[string]any{"password_set": true}),                 // rotation
		adUserOKResp(t, map[string]any{"change_password_at_logon_set": true}), // trailing phase
		adUserOKResp(t, adUserPayloadData()),                                  // final read
	)
	in := adUserInputFromState(prior) // ChangePasswordAtLogon = true, no other diffs
	st, err := impl.Update(context.Background(), prior.ID, prior, in, adUserTestUserPassword)
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if st == nil || st.ID != adUserTestGUID {
		t.Fatalf("state = %+v", st)
	}
	if len(stub.calls) != 3 {
		t.Fatalf("calls = %d, want 3 (rotation, ChangePasswordAtLogon, read)", len(stub.calls))
	}
	if !strings.Contains(stub.calls[1].script, "-ChangePasswordAtLogon $true") {
		t.Errorf("call 1 must re-send ChangePasswordAtLogon after rotation, got: %s", stub.calls[1].script)
	}
}

func TestADUserUpdate_NoChangeOnlyReads(t *testing.T) {
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	prior := adUserSampleState()
	stub := stubADUserQueue(t, adUserOKResp(t, adUserPayloadData()))
	st, err := impl.Update(context.Background(), prior.ID, prior, adUserInputFromState(prior), "")
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if st == nil || st.ID != adUserTestGUID {
		t.Fatalf("state = %+v", st)
	}
	if len(stub.calls) != 1 {
		t.Fatalf("calls = %d, want 1 (final read only)", len(stub.calls))
	}
	if !strings.Contains(stub.calls[0].script, "Get-ADUserData") {
		t.Error("the single call must be the final read")
	}
}

func TestADUserUpdate_InvalidPreconditions(t *testing.T) {
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	stub := stubADUserQueue(t)
	prior := adUserSampleState()
	if _, err := impl.Update(context.Background(), prior.ID, nil, adUserInputFromState(prior), ""); !IsADUserError(err, ADUserErrorInvalidInput) {
		t.Errorf("nil prior err = %v, want invalid_input", err)
	}
	if _, err := impl.Update(context.Background(), prior.ID, prior, adUserInputFromState(prior), "a\rb"); !IsADUserError(err, ADUserErrorInvalidInput) {
		t.Errorf("newline password err = %v, want invalid_input", err)
	}
	if len(stub.calls) != 0 {
		t.Errorf("precondition failures made %d calls, want 0", len(stub.calls))
	}
}

func TestADUserUpdate_PasswordFailureStopsAndReturnsObserved(t *testing.T) {
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	prior := adUserSampleState()
	stub := stubADUserQueue(t,
		adUserErrResp(t, "password_policy", "password complexity policy rejection"),
		adUserOKResp(t, adUserPayloadData()), // observed re-read
	)
	in := adUserInputFromState(prior)
	in.Description = "must not be applied"
	st, err := impl.Update(context.Background(), prior.ID, prior, in, adUserTestUserPassword)
	if !errors.Is(err, ErrADUserPasswordPolicy) {
		t.Fatalf("err = %v, want password_policy", err)
	}
	if st == nil || st.Description != "old desc" {
		t.Fatalf("observed state = %+v, want pre-rotation observation", st)
	}
	if len(stub.calls) != 2 {
		t.Fatalf("calls = %d, want 2 (password, observed read)", len(stub.calls))
	}
}

func TestADUserUpdate_MoveFailureWithFailingObservedRead(t *testing.T) {
	// When the observed-state re-read also fails (and there is no fallback
	// observation on Update), the client returns nil state with the
	// original classified error — the provider then stays error-only.
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	prior := adUserSampleState()
	stubADUserQueue(t,
		adUserErrResp(t, "permission_denied", "access is denied"),
		adUserErrResp(t, "server_unreachable", "The server is not operational"),
	)
	in := adUserInputFromState(prior)
	in.Path = adUserStrPtr("OU=Other,DC=lab,DC=priv")
	st, err := impl.Update(context.Background(), prior.ID, prior, in, "")
	if st != nil {
		t.Errorf("state = %+v, want nil", st)
	}
	if !errors.Is(err, ErrADUserPermission) {
		t.Errorf("err = %v, want original move permission_denied", err)
	}
}

func TestADUserUpdate_ClearExpirationFailureStopsBeforeClear(t *testing.T) {
	// F03: the dedicated -AccountExpirationDate $null phase runs
	// before the separate -Clear phase. When it fails, the sequence
	// must stop there (no -Clear call), return the observed state,
	// and surface the classified expiration-phase error.
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	prior := adUserSampleState()
	prior.AccountExpirationDate = "2099-01-01T00:00:00Z"
	prior.LogonWorkstations = []string{"WS01"}
	stub := stubADUserQueue(t,
		adUserErrResp(t, "permission_denied", "access is denied"), // clear-expiration phase
		adUserOKResp(t, adUserPayloadData()),                      // observed re-read
	)
	in := adUserInputFromState(prior)
	in.AccountExpirationDate = nil // value -> empty: $null phase
	in.LogonWorkstations = nil     // value -> empty: sibling -Clear phase must not run
	st, err := impl.Update(context.Background(), prior.ID, prior, in, "")
	if !errors.Is(err, ErrADUserPermission) {
		t.Fatalf("err = %v, want permission_denied from the clear-expiration phase", err)
	}
	if st == nil || st.ID != adUserTestGUID {
		t.Fatalf("state = %+v, want observed state", st)
	}
	if len(stub.calls) != 2 {
		t.Fatalf("calls = %d, want 2 (clear-expiration, observed read)", len(stub.calls))
	}
	if !strings.Contains(stub.calls[0].script, "-AccountExpirationDate $null") {
		t.Errorf("call 0 must be the clear-expiration phase, got: %s", stub.calls[0].script)
	}
	if !strings.Contains(stub.calls[1].script, "Get-ADUserData") {
		t.Errorf("call 1 must be the observed re-read, got: %s", stub.calls[1].script)
	}
	for i, c := range stub.calls {
		if strings.Contains(c.script, "-Clear @(") {
			t.Errorf("call %d sent -Clear after the clear-expiration failure: %s", i, c.script)
		}
	}
}

func TestADUserUpdate_FinalReadFailureReturnsObserved(t *testing.T) {
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	prior := adUserSampleState()
	stubADUserQueue(t,
		adUserOKResp(t, map[string]any{"set": true}),
		adUserErrResp(t, "server_unreachable", "The server is not operational"), // final read
		adUserOKResp(t, adUserPayloadData()),                                    // observedOrErr re-read
	)
	in := adUserInputFromState(prior)
	in.Description = "applied"
	st, err := impl.Update(context.Background(), prior.ID, prior, in, "")
	if !errors.Is(err, ErrADUserServerUnreachable) {
		t.Fatalf("err = %v, want server_unreachable from the final read", err)
	}
	if st == nil || st.ID != adUserTestGUID {
		t.Fatalf("state = %+v, want observed state", st)
	}
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

func TestADUserDelete(t *testing.T) {
	impl := newADUserTestClient(t, ActiveDirectoryConfig{})
	stub := stubADUserQueue(t, adUserOKResp(t, map[string]any{"deleted": true}))
	if err := impl.Delete(context.Background(), adUserTestGUID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if len(stub.calls) != 1 || !strings.Contains(stub.calls[0].script, "-Confirm:$false") {
		t.Fatalf("calls = %d, want one Remove-ADUser -Confirm:$false", len(stub.calls))
	}

	// not_found on delete is success (already gone).
	impl2 := newADUserTestClient(t, ActiveDirectoryConfig{})
	stubADUserQueue(t, adUserErrResp(t, "not_found", "cannot find an object"))
	if err := impl2.Delete(context.Background(), adUserTestGUID); err != nil {
		t.Errorf("delete not_found err = %v, want nil", err)
	}

	// Other typed errors surface.
	impl3 := newADUserTestClient(t, ActiveDirectoryConfig{})
	stubADUserQueue(t, adUserErrResp(t, "authentication_failed", "logon failure"))
	if err := impl3.Delete(context.Background(), adUserTestGUID); !errors.Is(err, ErrADUserAuthentication) {
		t.Errorf("delete auth err = %v, want authentication_failed", err)
	}

	// Empty identity: invalid_input, no call.
	impl4 := newADUserTestClient(t, ActiveDirectoryConfig{})
	stub4 := stubADUserQueue(t)
	if err := impl4.Delete(context.Background(), " "); !IsADUserError(err, ADUserErrorInvalidInput) {
		t.Errorf("empty delete err = %v, want invalid_input", err)
	}
	if len(stub4.calls) != 0 {
		t.Errorf("empty delete made %d calls", len(stub4.calls))
	}
}
