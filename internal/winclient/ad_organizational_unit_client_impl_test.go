// Package winclient — unit tests for ADOrganizationalUnitClientImpl
// (windows_ad_organizational_unit, issue #532).
//
// Tests stub the package-level runActiveDirectoryPowerShell hook (see
// active_directory_test.go: stubADRun / adOKEnvelope / adErrEnvelope) so
// no real SSH connection is required. The queue stub records every
// script+stdin pair and replays canned envelopes in order, which is
// what the phased Update flow needs (unprotect-for-move, move, rename,
// set, clear, re-protect, final read).
//
// Coverage focus: payload parsing (GUID normalisation, parent-DN
// derivation), script builders (psQuote-only interpolation, escaped
// LDAPFilter preflight, -Clear separated, street LDAP clear name,
// -Confirm:$false, never recursive), adOUUpdateDiff (set vs -Clear,
// canonical ManagedBy), the B1 unprotect/move/re-protect phase order
// plus the B2 rename-on-protected path, the ADR-0012 partial-failure
// contract per phase, and the destroy-specific typed kinds.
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

const adOUTestGUID = "b2c3d4e5-2222-3333-4444-555566667777"

func adOUTestStrPtr(s string) *string { return &s }

func newADOrganizationalUnitTestClient(t *testing.T, adCfg ActiveDirectoryConfig) *ADOrganizationalUnitClientImpl {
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
	return NewWindowsADOrganizationalUnitClient(c)
}

// adOUPayloadData returns the JSON shape emitted by Get-ADOUData.
func adOUPayloadData() map[string]any {
	return map[string]any{
		"object_guid":                        "{B2C3D4E5-2222-3333-4444-555566667777}",
		"distinguished_name":                 "OU=Sales,OU=People,DC=lab,DC=priv",
		"name":                               "Sales",
		"description":                        "old desc",
		"display_name":                       "Sales Display",
		"managed_by":                         "CN=Boss,OU=People,DC=lab,DC=priv",
		"street_address":                     "1 Main St",
		"city":                               "Cityville",
		"state":                              "ST",
		"postal_code":                        "12345",
		"country":                            "FR",
		"protected_from_accidental_deletion": true,
	}
}

func adOUPayloadWith(overrides map[string]any) map[string]any {
	m := adOUPayloadData()
	for k, v := range overrides {
		m[k] = v
	}
	return m
}

func adOUSampleInput() ADOrganizationalUnitInput {
	return ADOrganizationalUnitInput{
		Name:                            "Sales",
		Path:                            adOUTestStrPtr("OU=People,DC=lab,DC=priv"),
		Description:                     "old desc",
		DisplayName:                     "Sales Display",
		ManagedBy:                       "CN=Boss,OU=People,DC=lab,DC=priv",
		StreetAddress:                   "1 Main St",
		City:                            "Cityville",
		PostalCode:                      "12345",
		Country:                         "FR",
		ProtectedFromAccidentalDeletion: true,
	}
}

func adOUSampleState() *ADOrganizationalUnitState {
	raw, _ := json.Marshal(adOUPayloadData())
	st, err := parseADOrganizationalUnitPayload("test", json.RawMessage(raw))
	if err != nil {
		panic(err)
	}
	return st
}

// adOUInputFromState builds a desired input identical to st (no diff).
// Tests then mutate it.
func adOUInputFromState(st *ADOrganizationalUnitState) ADOrganizationalUnitInput {
	in := ADOrganizationalUnitInput{
		Name:                            st.Name,
		Description:                     st.Description,
		DisplayName:                     st.DisplayName,
		ManagedBy:                       st.ManagedBy,
		StreetAddress:                   st.StreetAddress,
		City:                            st.City,
		State:                           st.State,
		PostalCode:                      st.PostalCode,
		Country:                         st.Country,
		ProtectedFromAccidentalDeletion: st.Protected,
	}
	if st.Path != "" {
		in.Path = adOUTestStrPtr(st.Path)
	}
	return in
}

// --- queued runner stub ----------------------------------------------------

type adOUStubCall struct {
	script string
	stdin  string
}

type adOUStubResponse struct {
	stdout string
	stderr string
	err    error
}

type adOUQueueStub struct {
	calls     []adOUStubCall
	responses []adOUStubResponse
}

func (s *adOUQueueStub) run(_ context.Context, _ *Client, script, stdin string) (string, string, error) {
	idx := len(s.calls)
	s.calls = append(s.calls, adOUStubCall{script: script, stdin: stdin})
	if idx >= len(s.responses) {
		return "", "", fmt.Errorf("ad_ou stub: unexpected call #%d (script prefix %.80q)", idx, script)
	}
	r := s.responses[idx]
	return r.stdout, r.stderr, r.err
}

// stubADOUQueue installs the queue stub for the duration of the test.
func stubADOUQueue(t *testing.T, responses ...adOUStubResponse) *adOUQueueStub {
	t.Helper()
	stub := &adOUQueueStub{responses: responses}
	t.Cleanup(stubADRun(stub.run))
	return stub
}

func adOUOKResp(t *testing.T, data any) adOUStubResponse {
	t.Helper()
	return adOUStubResponse{stdout: adOKEnvelope(t, data)}
}

func adOUErrResp(t *testing.T, kind, msg string) adOUStubResponse {
	t.Helper()
	return adOUStubResponse{stdout: adErrEnvelope(t, kind, msg)}
}

// ---------------------------------------------------------------------------
// Error type / kind mapping
// ---------------------------------------------------------------------------

func TestADOrganizationalUnitError_ErrorIsAndSentinels(t *testing.T) {
	cause := errors.New("transport-fail")
	e := NewADOrganizationalUnitError(ADOrganizationalUnitErrorProtectedFromAccidentalDeletion,
		"protected", cause, map[string]string{"host": "winad01"})
	if !errors.Is(e, cause) {
		t.Error("Unwrap() must return cause")
	}
	if !errors.Is(e, ErrADOrganizationalUnitProtectedFromAccidentalDeletion) {
		t.Error("errors.Is(ErrADOrganizationalUnitProtectedFromAccidentalDeletion) must be true")
	}
	if !errors.Is(e, ErrADOrganizationalUnitProtectedFromAccidentalDeletion) ||
		errors.Is(e, ErrADOrganizationalUnitNonEmpty) {
		t.Error("kind matching must be exact per kind")
	}
	if !IsADOrganizationalUnitError(e, ADOrganizationalUnitErrorProtectedFromAccidentalDeletion) {
		t.Error("IsADOrganizationalUnitError matching kind must be true")
	}
	if IsADOrganizationalUnitError(errors.New("plain"), ADOrganizationalUnitErrorProtectedFromAccidentalDeletion) {
		t.Error("IsADOrganizationalUnitError on plain error must be false")
	}
	msg := e.Error()
	if !strings.Contains(msg, "protected_from_accidental_deletion") || !strings.Contains(msg, "protected") {
		t.Errorf("Error() = %q, want kind and message", msg)
	}
	e2 := NewADOrganizationalUnitError(ADOrganizationalUnitErrorNotFound, "gone", nil, nil)
	if strings.Contains(e2.Error(), "<nil>") {
		t.Errorf("no-cause Error() leaks <nil>: %q", e2.Error())
	}
	var rerr *ResourceError
	if !errors.As(e, &rerr) || rerr.Resource != "windows_ad_organizational_unit" {
		t.Errorf("resource = %+v, want windows_ad_organizational_unit", rerr)
	}
}

func TestADOrganizationalUnitErrorSentinelKinds(t *testing.T) {
	pairs := []struct {
		s    *ADOrganizationalUnitError
		kind ADOrganizationalUnitErrorKind
	}{
		{ErrADOrganizationalUnitNotFound, ADOrganizationalUnitErrorNotFound},
		{ErrADOrganizationalUnitAlreadyExists, ADOrganizationalUnitErrorAlreadyExists},
		{ErrADOrganizationalUnitPermission, ADOrganizationalUnitErrorPermission},
		{ErrADOrganizationalUnitServerUnreachable, ADOrganizationalUnitErrorServerUnreachable},
		{ErrADOrganizationalUnitAuthentication, ADOrganizationalUnitErrorAuthentication},
		{ErrADOrganizationalUnitInvalidInput, ADOrganizationalUnitErrorInvalidInput},
		{ErrADOrganizationalUnitModuleMissing, ADOrganizationalUnitErrorModuleMissing},
		{ErrADOrganizationalUnitProtectedFromAccidentalDeletion, ADOrganizationalUnitErrorProtectedFromAccidentalDeletion},
		{ErrADOrganizationalUnitNonEmpty, ADOrganizationalUnitErrorNonEmpty},
		{ErrADOrganizationalUnitUnknown, ADOrganizationalUnitErrorUnknown},
	}
	for _, p := range pairs {
		if p.s.Kind != string(p.kind) || p.s.Resource != "windows_ad_organizational_unit" {
			t.Errorf("sentinel = %+v, want kind %q resource windows_ad_organizational_unit", p.s, p.kind)
		}
	}
}

func TestMapADOrganizationalUnitKind(t *testing.T) {
	cases := map[string]ADOrganizationalUnitErrorKind{
		"not_found":                          ADOrganizationalUnitErrorNotFound,
		"already_exists":                     ADOrganizationalUnitErrorAlreadyExists,
		"permission_denied":                  ADOrganizationalUnitErrorPermission,
		"server_unreachable":                 ADOrganizationalUnitErrorServerUnreachable,
		"authentication_failed":              ADOrganizationalUnitErrorAuthentication,
		"invalid_input":                      ADOrganizationalUnitErrorInvalidInput,
		"module_missing":                     ADOrganizationalUnitErrorModuleMissing,
		"protected_from_accidental_deletion": ADOrganizationalUnitErrorProtectedFromAccidentalDeletion,
		"non_empty":                          ADOrganizationalUnitErrorNonEmpty,
		"unknown":                            ADOrganizationalUnitErrorUnknown,
		"":                                   ADOrganizationalUnitErrorUnknown,
		"totally_unknown":                    ADOrganizationalUnitErrorUnknown,
	}
	for in, want := range cases {
		if got := mapADOUKind(in); got != want {
			t.Errorf("mapADOUKind(%q) = %q, want %q", in, got, want)
		}
	}
}

// ---------------------------------------------------------------------------
// Payload parsing
// ---------------------------------------------------------------------------

func TestParseADOrganizationalUnitPayload_HappyPath(t *testing.T) {
	st := adOUSampleState()
	if st.ID != adOUTestGUID {
		t.Errorf("ID = %q, want unbraced lowercase %q", st.ID, adOUTestGUID)
	}
	if st.DistinguishedName != "OU=Sales,OU=People,DC=lab,DC=priv" {
		t.Errorf("DistinguishedName = %q", st.DistinguishedName)
	}
	if st.Path != "OU=People,DC=lab,DC=priv" {
		t.Errorf("Path (parent DN) = %q", st.Path)
	}
	if st.Name != "Sales" || st.Description != "old desc" || st.DisplayName != "Sales Display" ||
		st.ManagedBy != "CN=Boss,OU=People,DC=lab,DC=priv" || st.StreetAddress != "1 Main St" ||
		st.City != "Cityville" || st.State != "ST" || st.PostalCode != "12345" || st.Country != "FR" {
		t.Errorf("field mapping wrong: %+v", st)
	}
	if !st.Protected {
		t.Error("Protected must be true from the payload")
	}

	// Escaped comma in the RDN: parent-DN derivation must respect it.
	raw, _ := json.Marshal(adOUPayloadWith(map[string]any{
		"distinguished_name": `OU=Sales\, EMEA,OU=People,DC=lab,DC=priv`,
	}))
	st2, err := parseADOrganizationalUnitPayload("read", json.RawMessage(raw))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if st2.Path != "OU=People,DC=lab,DC=priv" {
		t.Errorf("escaped-comma Path = %q", st2.Path)
	}
}

func TestParseADOrganizationalUnitPayload_Errors(t *testing.T) {
	if _, err := parseADOrganizationalUnitPayload("read", json.RawMessage(`{not-json`)); err == nil {
		t.Error("invalid JSON must error")
	} else if !IsADOrganizationalUnitError(err, ADOrganizationalUnitErrorUnknown) {
		t.Errorf("invalid JSON kind = %v, want unknown", err)
	}
	raw, _ := json.Marshal(map[string]any{"object_guid": "  ", "name": "x"})
	if _, err := parseADOrganizationalUnitPayload("read", json.RawMessage(raw)); err == nil {
		t.Error("empty object_guid must error")
	} else if !IsADOrganizationalUnitError(err, ADOrganizationalUnitErrorUnknown) {
		t.Errorf("empty object_guid kind = %v, want unknown", err)
	}
}

func TestADOUConstructDN(t *testing.T) {
	if dn, ok := adOUConstructDN("Sales", nil); ok || dn != "" {
		t.Errorf("nil path: (%q, %v), want no DN", dn, ok)
	}
	if dn, ok := adOUConstructDN("Sales", adOUTestStrPtr("  ")); ok || dn != "" {
		t.Errorf("blank path: (%q, %v), want no DN", dn, ok)
	}
	if dn, ok := adOUConstructDN("", adOUTestStrPtr("DC=lab,DC=priv")); ok || dn != "" {
		t.Errorf("blank name: (%q, %v), want no DN", dn, ok)
	}
	dn, ok := adOUConstructDN("Sales", adOUTestStrPtr("OU=People,DC=lab,DC=priv"))
	if !ok || dn != "OU=Sales,OU=People,DC=lab,DC=priv" {
		t.Errorf("DN = %q ok=%v", dn, ok)
	}
	// Specials in the name are DN-escaped.
	dn, ok = adOUConstructDN("A,B#C", adOUTestStrPtr("DC=lab,DC=priv"))
	if !ok || dn != `OU=A\,B\#C,DC=lab,DC=priv` {
		t.Errorf("escaped DN = %q ok=%v", dn, ok)
	}
}

func TestADOUStdinComposition(t *testing.T) {
	plain := &ADOrganizationalUnitClientImpl{}
	if got := plain.adOUStdin(); got != "" {
		t.Errorf("empty stdin = %q, want \"\"", got)
	}
	withCred := &ADOrganizationalUnitClientImpl{cfg: ActiveDirectoryConfig{Username: `EXAMPLE\svc`, Password: adTestPassword}}
	if got, want := withCred.adOUStdin(), adTestPassword+"\n"; got != want {
		t.Errorf("service-only stdin = %q, want %q", got, want)
	}
}

// ---------------------------------------------------------------------------
// Script builders
// ---------------------------------------------------------------------------

func TestBuildADOUCreateBody_WithPath(t *testing.T) {
	body := buildADOUCreateBody(adOUSampleInput())
	for _, want := range []string{
		"create_preflight",
		"-LDAPFilter '(name=Sales)'",
		"-SearchBase $__targetPath",
		"-SearchScope OneLevel",
		"$__targetPath = 'OU=People,DC=lab,DC=priv'",
		"already_exists",
		"Name = 'Sales'",
		"ProtectedFromAccidentalDeletion = $true", // always explicit
		"PassThru = $true",                        // re-read addresses the created object by GUID
		"$__params['Path'] = 'OU=People,DC=lab,DC=priv'",
		"$__params['Description'] = 'old desc'",
		"$__params['StreetAddress'] = '1 Main St'",
		"New-ADOrganizationalUnit @__AdCommon @__params",
		"$__created.ObjectGuid",
		"ProtectedFromAccidentalDeletion", // in the re-read -Properties list
		adOUPropertiesPS,
		"Get-ADOUData $__fresh",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("create body missing %q", want)
		}
	}
	// Empty plain strings are omitted, not sent as ''.
	if strings.Contains(body, "$__params['State']") {
		t.Error("create body must omit empty-string parameters")
	}
	if strings.Contains(body, "-Recursive") {
		t.Error("create body must never be recursive")
	}
}

func TestBuildADOUCreateBody_NoPathAndInjection(t *testing.T) {
	// No Path configured: target resolves host-side from the domain
	// root, and the Path splat entry is not sent (AD defaults).
	in := adOUSampleInput()
	in.Path = nil
	in.ProtectedFromAccidentalDeletion = false
	body := buildADOUCreateBody(in)
	for _, want := range []string{
		"(Get-ADDomain @__AdCommon -ErrorAction Stop).DistinguishedName",
		"ProtectedFromAccidentalDeletion = $false",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("no-path create body missing %q", want)
		}
	}
	if strings.Contains(body, "$__params['Path']") {
		t.Error("unconfigured Path must be omitted from the create splat")
	}

	// Injection: the name is only ever psQuoted, and LDAP
	// metacharacters are hex-escaped inside the preflight filter.
	evil := "x'; Remove-Item C:\\important; '"
	in2 := adOUSampleInput()
	in2.Name = evil
	body2 := buildADOUCreateBody(in2)
	if !strings.Contains(body2, psQuote(evil)) {
		t.Errorf("evil name must appear only psQuoted; missing %s", psQuote(evil))
	}
	if strings.Contains(body2, "'x';") {
		t.Error("evil name broke out of the single-quoted literal")
	}
	in3 := adOUSampleInput()
	in3.Name = "a*b(c)"
	body3 := buildADOUCreateBody(in3)
	if !strings.Contains(body3, `(name=a\2ab\28c\29)`) {
		t.Error("preflight filter value was not RFC4515-escaped")
	}
}

func TestBuildADOUPhaseBodies(t *testing.T) {
	read := buildADOUReadBody(adOUTestGUID)
	for _, prop := range []string{"ObjectGUID", "DistinguishedName", "ManagedBy", "StreetAddress", "ProtectedFromAccidentalDeletion"} {
		if !strings.Contains(read, prop) {
			t.Errorf("read body properties missing %q", prop)
		}
	}
	if !strings.Contains(read, "Get-ADOrganizationalUnit @__AdCommon -Identity '"+adOUTestGUID+"'") {
		t.Error("read body must look up by the psQuoted identity")
	}

	move := buildADOUMoveBody(adOUTestGUID, "OU=Other,DC=lab,DC=priv")
	if !strings.Contains(move, "Move-ADObject @__AdCommon -Identity $__ou.DistinguishedName -TargetPath 'OU=Other,DC=lab,DC=priv'") {
		t.Error("move body must resolve DN by GUID first, then move")
	}
	if !strings.Contains(move, "Get-ADOrganizationalUnit @__AdCommon -Identity '"+adOUTestGUID+"'") {
		t.Error("move body must re-resolve the OU by GUID in the same script")
	}

	rename := buildADOURenameBody(adOUTestGUID, "Sales EMEA")
	if !strings.Contains(rename, "Rename-ADObject @__AdCommon -Identity $__ou.DistinguishedName -NewName 'Sales EMEA'") {
		t.Error("rename body must resolve DN by GUID first, then rename")
	}

	set := buildADOUSetBody(adOUTestGUID, []string{"$__params['City'] = 'Lyon'"})
	if !strings.Contains(set, "if ($__params.Count -gt 0) { Set-ADOrganizationalUnit @__AdCommon -Identity '"+adOUTestGUID+"' @__params") {
		t.Error("set body missing guarded Set-ADOrganizationalUnit")
	}

	clearBody := buildADOUClearBody(adOUTestGUID, []string{"street", "l", "c"})
	if !strings.Contains(clearBody, "-Clear @('street','l','c')") {
		t.Errorf("clear body wrong: %q", clearBody)
	}
	// The street_address clear name is the LDAP "street" attribute —
	// never the user-object "streetAddress" (ad_user table).
	if strings.Contains(clearBody, "'streetAddress'") {
		t.Error("clear body must use LDAP 'street', never 'streetAddress'")
	}

	unprotect := buildADOUProtectedBody(adOUTestGUID, false)
	if !strings.Contains(unprotect, "Set-ADOrganizationalUnit @__AdCommon -Identity '"+adOUTestGUID+"' -ProtectedFromAccidentalDeletion $false") {
		t.Error("unprotect body wrong")
	}
	protect := buildADOUProtectedBody(adOUTestGUID, true)
	if !strings.Contains(protect, "-ProtectedFromAccidentalDeletion $true") {
		t.Error("protect body wrong")
	}

	del := buildADOUDeleteBody(adOUTestGUID)
	for _, want := range []string{
		"Get-ADOrganizationalUnit @__AdCommon -Identity '" + adOUTestGUID + "'",
		adOUPropertiesProtectedPS,
		"protected_from_accidental_deletion",
		"delete_protected",
		"set protected_from_accidental_deletion = false and apply first",
		"Get-ADObject @__AdCommon -SearchBase $__ou.DistinguishedName -SearchScope OneLevel -LDAPFilter '(objectClass=*)'",
		"non_empty",
		"delete_non_empty",
		"Remove-ADOrganizationalUnit @__AdCommon -Identity $__ou.ObjectGuid -Confirm:$false",
	} {
		if !strings.Contains(del, want) {
			t.Errorf("delete body missing %q", want)
		}
	}
	// Guard order is the runtime contract: the protected and
	// non-empty Emit-Err returns precede the remove, so a refused
	// delete never reaches it. And no builder may ever be recursive.
	if strings.Index(del, "delete_protected") > strings.Index(del, "Remove-ADOrganizationalUnit") ||
		strings.Index(del, "delete_non_empty") > strings.Index(del, "Remove-ADOrganizationalUnit") {
		t.Error("delete guards must precede the remove in the script")
	}
	allBodies := []string{
		buildADOUCreateBody(adOUSampleInput()), read, move, rename, set,
		clearBody, unprotect, protect, del,
	}
	for i, b := range allBodies {
		if strings.Contains(b, "-Recursive") {
			t.Errorf("builder %d must never contain -Recursive", i)
		}
	}
	// Shared helper carries the street fallback and the projection.
	for _, want := range []string{"function Get-ADOUData", "$OU.StreetAddress", "$OU.Street", "protected_from_accidental_deletion"} {
		if !strings.Contains(adOUPsHelpers, want) {
			t.Errorf("adOUPsHelpers missing %q", want)
		}
	}
}

func TestADOUUpdateDiff(t *testing.T) {
	prior := adOUSampleState()

	// Identical input: no params, no clears.
	params, clears := adOUUpdateDiff(prior, adOUInputFromState(prior))
	if len(params) != 0 || len(clears) != 0 {
		t.Errorf("no-change diff = params %v clears %v, want both empty", params, clears)
	}

	// Changed scalars produce params; emptied strings produce clears
	// with the lab-verified LDAP names (street, not streetAddress).
	in := adOUInputFromState(prior)
	in.Description = "new desc"
	in.StreetAddress = "2 Side St"
	in.City = ""                               // was "Cityville" -> -Clear l
	in.Country = ""                            // was "FR" -> -Clear c
	in.ManagedBy = ""                          // was set -> -Clear managedBy
	in.ProtectedFromAccidentalDeletion = false // excluded from the generic diff
	params, clears = adOUUpdateDiff(prior, in)
	joined := strings.Join(params, "\n")
	for _, want := range []string{
		"$__params['Description'] = 'new desc'",
		"$__params['StreetAddress'] = '2 Side St'",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("diff params missing %q in:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "ProtectedFromAccidentalDeletion") {
		t.Error("protection must be excluded from the generic scalar diff")
	}
	wantClears := map[string]bool{"l": true, "c": true, "managedBy": true}
	if len(clears) != len(wantClears) {
		t.Fatalf("clears = %v, want exactly %v", clears, wantClears)
	}
	for _, c := range clears {
		if !wantClears[c] {
			t.Errorf("unexpected clear %q in %v", c, clears)
		}
		if c == "streetAddress" {
			t.Error("clears must never contain streetAddress (user-object LDAP name)")
		}
	}

	// Clearing the street address uses the LDAP "street" name.
	in2 := adOUInputFromState(prior)
	in2.StreetAddress = ""
	_, clears2 := adOUUpdateDiff(prior, in2)
	if len(clears2) != 1 || clears2[0] != "street" {
		t.Errorf("street clear = %v, want [street]", clears2)
	}

	// ManagedBy canonical-equal spelling (bare "#" vs escaped "\#")
	// must not re-send the parameter (F19, mirrors Manager).
	prior2 := adOUSampleState()
	prior2.ManagedBy = `CN=Doe\, John mgr \#Hash,CN=Users,DC=lab,DC=priv`
	in3 := adOUInputFromState(prior2)
	in3.ManagedBy = `CN=Doe\, John mgr #Hash,CN=Users,DC=lab,DC=priv`
	params3, clears3 := adOUUpdateDiff(prior2, in3)
	if len(params3) != 0 || len(clears3) != 0 {
		t.Errorf("canonical-equal ManagedBy must not diff: params %v clears %v", params3, clears3)
	}
	// A genuinely different ManagedBy DN is sent (psQuoted).
	in3.ManagedBy = `CN=O'Brien Boss,CN=Users,DC=lab,DC=priv`
	params3, _ = adOUUpdateDiff(prior2, in3)
	if want := "$__params['ManagedBy'] = " + psQuote(in3.ManagedBy); !strings.Contains(strings.Join(params3, "\n"), want) {
		t.Errorf("different ManagedBy missing %q in %v", want, params3)
	}
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

func TestADOrganizationalUnitCreate_HappyPath(t *testing.T) {
	adCfg := ActiveDirectoryConfig{Server: "dc01.lab.priv", Username: `EXAMPLE\svc`, Password: adTestPassword}
	impl := newADOrganizationalUnitTestClient(t, adCfg)
	stub := stubADOUQueue(t, adOUOKResp(t, adOUPayloadData()))

	st, err := impl.Create(context.Background(), adOUSampleInput())
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if st == nil || st.ID != adOUTestGUID || !st.Protected {
		t.Fatalf("state = %+v", st)
	}
	if len(stub.calls) != 1 {
		t.Fatalf("calls = %d, want 1 (single create script)", len(stub.calls))
	}
	if !strings.Contains(stub.calls[0].script, "New-ADOrganizationalUnit @__AdCommon @__params") {
		t.Error("the single call must be the create script")
	}
	// stdin is exactly the foundation service-password line.
	if want := adTestPassword + "\n"; stub.calls[0].stdin != want {
		t.Errorf("stdin = %q, want %q", stub.calls[0].stdin, want)
	}
	if strings.Contains(stub.calls[0].script, adTestPassword) {
		t.Error("create script leaks the service password plaintext")
	}
	if !strings.Contains(stub.calls[0].script, "$__AdServer = 'dc01.lab.priv'") {
		t.Error("create script missing $__AdServer from the AD header")
	}
}

func TestADOrganizationalUnitCreate_InvalidInputNoRemoteCall(t *testing.T) {
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	stub := stubADOUQueue(t)
	in := adOUSampleInput()
	in.Name = ""
	if _, err := impl.Create(context.Background(), in); !IsADOrganizationalUnitError(err, ADOrganizationalUnitErrorInvalidInput) {
		t.Errorf("empty name err = %v, want invalid_input", err)
	}
	if len(stub.calls) != 0 {
		t.Errorf("invalid input made %d remote calls, want 0", len(stub.calls))
	}
}

func TestADOrganizationalUnitCreate_PreflightAlreadyExists(t *testing.T) {
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	stub := stubADOUQueue(t, adOUErrResp(t, "already_exists", "an organizational unit with the same name already exists"))
	st, err := impl.Create(context.Background(), adOUSampleInput())
	if st != nil {
		t.Errorf("already_exists must return nil state, got %+v", st)
	}
	if !errors.Is(err, ErrADOrganizationalUnitAlreadyExists) {
		t.Errorf("err = %v, want already_exists", err)
	}
	if len(stub.calls) != 1 {
		t.Errorf("calls = %d, want 1 (no readback on already_exists)", len(stub.calls))
	}
}

func TestADOrganizationalUnitCreate_EnvelopeFailureReadbackReturnsObserved(t *testing.T) {
	// The create script bundles New + re-read; when that envelope
	// fails but the object was created, Create must fall back to a
	// by-DN readback (DN constructible from the configured Path)
	// and return the observed state with the classified error
	// (ADR-0012), not nil state.
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	stub := stubADOUQueue(t,
		adOUErrResp(t, "server_unreachable", "The server is not operational"), // create envelope
		adOUOKResp(t, adOUPayloadData()),                                      // by-DN readback
	)
	st, err := impl.Create(context.Background(), adOUSampleInput())
	if !errors.Is(err, ErrADOrganizationalUnitServerUnreachable) {
		t.Fatalf("err = %v, want server_unreachable", err)
	}
	if st == nil || st.ID != adOUTestGUID {
		t.Fatalf("state = %+v, want observed created OU from readback", st)
	}
	if len(stub.calls) != 2 {
		t.Fatalf("calls = %d, want 2 (create, readback)", len(stub.calls))
	}
	wantDN := psQuote("OU=Sales,OU=People,DC=lab,DC=priv")
	if !strings.Contains(stub.calls[1].script, wantDN) {
		t.Errorf("readback must look up by the constructed DN %s", wantDN)
	}
}

func TestADOrganizationalUnitCreate_EnvelopeFailureNoPathErrorOnly(t *testing.T) {
	// Without a configured Path no DN is constructible in Go (the
	// script resolved the domain root host-side), so the failure
	// stays error-only with no readback attempt.
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	stub := stubADOUQueue(t, adOUErrResp(t, "server_unreachable", "The server is not operational"))
	in := adOUSampleInput()
	in.Path = nil
	st, err := impl.Create(context.Background(), in)
	if st != nil || !errors.Is(err, ErrADOrganizationalUnitServerUnreachable) {
		t.Errorf("state %v err %v, want nil + server_unreachable", st, err)
	}
	if len(stub.calls) != 1 {
		t.Errorf("calls = %d, want 1 (no readback without a constructible DN)", len(stub.calls))
	}
}

func TestADOrganizationalUnitCreate_MalformedPayload(t *testing.T) {
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	stubADOUQueue(t, adOUOKResp(t, map[string]any{"object_guid": ""}))
	in := adOUSampleInput()
	in.Path = nil // error-only: no DN constructible
	st, err := impl.Create(context.Background(), in)
	if st != nil || !IsADOrganizationalUnitError(err, ADOrganizationalUnitErrorUnknown) {
		t.Errorf("state %v err %v, want nil + unknown", st, err)
	}
}

// ---------------------------------------------------------------------------
// Read / Import
// ---------------------------------------------------------------------------

func TestADOrganizationalUnitRead_HappyAndNotFound(t *testing.T) {
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	stub := stubADOUQueue(t, adOUOKResp(t, adOUPayloadData()))
	st, err := impl.Read(context.Background(), "{B2C3D4E5-2222-3333-4444-555566667777}")
	if err != nil || st == nil || st.ID != adOUTestGUID {
		t.Fatalf("Read braced GUID: state %+v err %v", st, err)
	}
	if !strings.Contains(stub.calls[0].script, "'"+adOUTestGUID+"'") {
		t.Error("read script must use the normalised unbraced lowercase GUID")
	}

	impl2 := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	stubADOUQueue(t, adOUErrResp(t, "not_found", "cannot find an object with identity"))
	st, err = impl2.Read(context.Background(), adOUTestGUID)
	if st != nil || err != nil {
		t.Errorf("not_found Read = (%v, %v), want (nil, nil)", st, err)
	}
}

func TestADOrganizationalUnitRead_Errors(t *testing.T) {
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	stub := stubADOUQueue(t)
	if _, err := impl.Read(context.Background(), "  "); !IsADOrganizationalUnitError(err, ADOrganizationalUnitErrorInvalidInput) {
		t.Errorf("empty id err = %v, want invalid_input", err)
	}
	if len(stub.calls) != 0 {
		t.Errorf("empty id made %d calls", len(stub.calls))
	}

	impl2 := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	stubADOUQueue(t, adOUErrResp(t, "module_missing", "__AD_MODULE_MISSING__: RSAT not installed"))
	if _, err := impl2.Read(context.Background(), adOUTestGUID); !errors.Is(err, ErrADOrganizationalUnitModuleMissing) {
		t.Errorf("module_missing err = %v", err)
	}
}

func TestADOrganizationalUnitImport_FormsAndErrors(t *testing.T) {
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	stub := stubADOUQueue(t, adOUOKResp(t, adOUPayloadData()))
	st, err := impl.Import(context.Background(), "{B2C3D4E5-2222-3333-4444-555566667777}")
	if err != nil || st == nil || st.ID != adOUTestGUID {
		t.Fatalf("Import GUID: %+v err %v", st, err)
	}
	if !strings.Contains(stub.calls[0].script, "'"+adOUTestGUID+"'") {
		t.Error("import script must use the normalised unbraced lowercase GUID")
	}

	implDN := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	stubDN := stubADOUQueue(t, adOUOKResp(t, adOUPayloadData()))
	dn := "OU=Sales,OU=People,DC=lab,DC=priv"
	if _, err := implDN.Import(context.Background(), "  "+dn+"  "); err != nil {
		t.Fatalf("Import DN: %v", err)
	}
	if !strings.Contains(stubDN.calls[0].script, psQuote(dn)) {
		t.Errorf("import script for DN missing quoted identity")
	}

	// Not-found on import is an error (unlike Read).
	impl2 := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	stubADOUQueue(t, adOUErrResp(t, "not_found", "cannot find an object"))
	st, err = impl2.Import(context.Background(), "OU=Ghost,DC=lab,DC=priv")
	if st != nil || !errors.Is(err, ErrADOrganizationalUnitNotFound) {
		t.Errorf("import not_found = (%v, %v), want (nil, not_found)", st, err)
	}

	impl3 := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	stub3 := stubADOUQueue(t)
	if _, err := impl3.Import(context.Background(), ""); !IsADOrganizationalUnitError(err, ADOrganizationalUnitErrorInvalidInput) {
		t.Errorf("empty import err = %v, want invalid_input", err)
	}
	if len(stub3.calls) != 0 {
		t.Errorf("empty import made %d calls", len(stub3.calls))
	}
}

func TestADOrganizationalUnitNilClientReadWithStub(t *testing.T) {
	impl := NewWindowsADOrganizationalUnitClient(nil)
	stubADOUQueue(t, adOUOKResp(t, adOUPayloadData()))
	st, err := impl.Read(context.Background(), adOUTestGUID)
	if err != nil || st == nil || st.ID != adOUTestGUID {
		t.Fatalf("nil-client Read: %+v err %v", st, err)
	}
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

// TestADOrganizationalUnitUpdate_ProtectedMovePhaseOrder pins B1:
// moving a protected OU unprotects first ($false), moves, renames,
// sets scalars, clears separately, then re-protects ($true) when the
// target is true — in that exact call order — before the final read.
func TestADOrganizationalUnitUpdate_ProtectedMovePhaseOrder(t *testing.T) {
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	prior := adOUSampleState() // Protected=true, Path=OU=People,...
	stub := stubADOUQueue(t,
		adOUOKResp(t, map[string]any{"protected_set": true}), // 1 unprotect_for_move
		adOUOKResp(t, map[string]any{"moved": true}),         // 2 move
		adOUOKResp(t, map[string]any{"renamed": true}),       // 3 rename
		adOUOKResp(t, map[string]any{"set": true}),           // 4 set scalars
		adOUOKResp(t, map[string]any{"cleared": true}),       // 5 clear
		adOUOKResp(t, map[string]any{"protected_set": true}), // 6 re-protect
		adOUOKResp(t, adOUPayloadWith(map[string]any{ // final read
			"name": "Sales EMEA", "distinguished_name": "OU=Sales EMEA,OU=Other,DC=lab,DC=priv",
			"description": "new desc", "city": "",
		})),
	)
	in := adOUInputFromState(prior)
	in.Path = adOUTestStrPtr("OU=Other,DC=lab,DC=priv") // move (protected)
	in.Name = "Sales EMEA"                              // simultaneous rename
	in.Description = "new desc"                         // set
	in.City = ""                                        // clear (prior set)
	// target protection stays true

	st, err := impl.Update(context.Background(), prior.ID, prior, in)
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if st == nil || st.Name != "Sales EMEA" || st.Path != "OU=Other,DC=lab,DC=priv" || !st.Protected {
		t.Fatalf("state = %+v", st)
	}
	if len(stub.calls) != 7 {
		t.Fatalf("calls = %d, want 7", len(stub.calls))
	}
	markers := []string{
		"-ProtectedFromAccidentalDeletion $false", // unprotect_for_move
		"Move-ADObject",
		"Rename-ADObject",
		"$__params['Description'] = 'new desc'",
		"-Clear @('l')",
		"-ProtectedFromAccidentalDeletion $true", // re-protect
		"Get-ADOUData",                           // final read
	}
	for i, m := range markers {
		if !strings.Contains(stub.calls[i].script, m) {
			t.Errorf("call %d missing marker %q", i, m)
		}
	}
}

// TestADOrganizationalUnitUpdate_RenameOnlyProtectedNoUnprotect pins
// B2 (lab-verified): renaming a protected OU needs no unprotection.
func TestADOrganizationalUnitUpdate_RenameOnlyProtectedNoUnprotect(t *testing.T) {
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	prior := adOUSampleState() // Protected=true
	stub := stubADOUQueue(t,
		adOUOKResp(t, map[string]any{"renamed": true}),
		adOUOKResp(t, adOUPayloadWith(map[string]any{
			"name": "Sales EMEA", "distinguished_name": "OU=Sales EMEA,OU=People,DC=lab,DC=priv",
		})),
	)
	in := adOUInputFromState(prior)
	in.Name = "Sales EMEA" // rename only; target protection stays true

	st, err := impl.Update(context.Background(), prior.ID, prior, in)
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if st == nil || st.Name != "Sales EMEA" || !st.Protected {
		t.Fatalf("state = %+v", st)
	}
	if len(stub.calls) != 2 {
		t.Fatalf("calls = %d, want 2 (rename, final read — no unprotect, no re-protect)", len(stub.calls))
	}
	for i, c := range stub.calls {
		if strings.Contains(c.script, "-ProtectedFromAccidentalDeletion $") {
			t.Errorf("call %d must not touch protection on a rename-only protected update", i)
		}
	}
	if !strings.Contains(stub.calls[0].script, "Rename-ADObject") {
		t.Error("call 0 must be the rename")
	}
}

// TestADOrganizationalUnitUpdate_CanonicalSpellingsOnlyReads pins the
// F19 half for OU: input DNs canonically equal to prior state (path
// and managed_by) trigger no move and no ManagedBy set — the final
// read is the only remote call, even on a protected OU.
func TestADOrganizationalUnitUpdate_CanonicalSpellingsOnlyReads(t *testing.T) {
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	prior := adOUSampleState() // Protected=true
	prior.Path = `OU=tfacc-OU (A \#B),DC=lab,DC=priv`
	prior.ManagedBy = `CN=Doe\, John mgr \#Hash,CN=Users,DC=lab,DC=priv`
	in := adOUInputFromState(prior)
	in.Path = adOUTestStrPtr(`OU=tfacc-OU (A #B), DC=lab, DC=priv`)
	in.ManagedBy = `CN=Doe\, John mgr #Hash,CN=Users,DC=lab,DC=priv`

	stub := stubADOUQueue(t, adOUOKResp(t, adOUPayloadData()))
	if _, err := impl.Update(context.Background(), prior.ID, prior, in); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if len(stub.calls) != 1 {
		t.Fatalf("calls = %d, want 1 (final read only; no unprotect, move or set)", len(stub.calls))
	}
	if !strings.Contains(stub.calls[0].script, "Get-ADOUData") {
		t.Error("the single call must be the final read")
	}
}

func TestADOrganizationalUnitUpdate_ProtectionTargetChangeWithoutMove(t *testing.T) {
	// true -> false with no move: a single protection set, no
	// unprotect_for_move/move/rename machinery.
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	prior := adOUSampleState() // Protected=true
	stub := stubADOUQueue(t,
		adOUOKResp(t, map[string]any{"protected_set": true}),
		adOUOKResp(t, adOUPayloadWith(map[string]any{"protected_from_accidental_deletion": false})),
	)
	in := adOUInputFromState(prior)
	in.ProtectedFromAccidentalDeletion = false

	st, err := impl.Update(context.Background(), prior.ID, prior, in)
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if st == nil || st.Protected {
		t.Fatalf("state = %+v, want unprotected", st)
	}
	if len(stub.calls) != 2 || !strings.Contains(stub.calls[0].script, "-ProtectedFromAccidentalDeletion $false") {
		t.Fatalf("calls = %d, want 2 (protection set, final read)", len(stub.calls))
	}

	// false -> true with no move: same single-set shape.
	impl2 := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	prior2 := adOUSampleState()
	prior2.Protected = false
	stub2 := stubADOUQueue(t,
		adOUOKResp(t, map[string]any{"protected_set": true}),
		adOUOKResp(t, adOUPayloadData()),
	)
	in2 := adOUInputFromState(prior2)
	in2.ProtectedFromAccidentalDeletion = true
	st2, err := impl2.Update(context.Background(), prior2.ID, prior2, in2)
	if err != nil || st2 == nil || !st2.Protected {
		t.Fatalf("false->true: state %+v err %v", st2, err)
	}
	if len(stub2.calls) != 2 || !strings.Contains(stub2.calls[0].script, "-ProtectedFromAccidentalDeletion $true") {
		t.Fatalf("calls = %d, want 2 (protection set, final read)", len(stub2.calls))
	}
}

func TestADOrganizationalUnitUpdate_MoveOfProtectedToUnprotectedTarget(t *testing.T) {
	// Lifted-and-target-false is a no-op at the end: unprotect, move,
	// final read — no re-protect call.
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	prior := adOUSampleState() // Protected=true
	stub := stubADOUQueue(t,
		adOUOKResp(t, map[string]any{"protected_set": true}), // unprotect_for_move
		adOUOKResp(t, map[string]any{"moved": true}),
		adOUOKResp(t, adOUPayloadWith(map[string]any{
			"protected_from_accidental_deletion": false,
			"distinguished_name":                 "OU=Sales,OU=Other,DC=lab,DC=priv",
		})),
	)
	in := adOUInputFromState(prior)
	in.Path = adOUTestStrPtr("OU=Other,DC=lab,DC=priv")
	in.ProtectedFromAccidentalDeletion = false

	st, err := impl.Update(context.Background(), prior.ID, prior, in)
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if st == nil || st.Protected {
		t.Fatalf("state = %+v, want moved + unprotected", st)
	}
	if len(stub.calls) != 3 {
		t.Fatalf("calls = %d, want 3 (unprotect, move, read — no re-protect)", len(stub.calls))
	}
	for i, c := range stub.calls {
		if strings.Contains(c.script, "-ProtectedFromAccidentalDeletion $true") {
			t.Errorf("call %d must not re-protect when the target is false", i)
		}
	}
}

func TestADOrganizationalUnitUpdate_NoChangeOnlyReads(t *testing.T) {
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	prior := adOUSampleState()
	stub := stubADOUQueue(t, adOUOKResp(t, adOUPayloadData()))
	st, err := impl.Update(context.Background(), prior.ID, prior, adOUInputFromState(prior))
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if st == nil || st.ID != adOUTestGUID {
		t.Fatalf("state = %+v", st)
	}
	if len(stub.calls) != 1 {
		t.Fatalf("calls = %d, want 1 (final read only)", len(stub.calls))
	}
}

func TestADOrganizationalUnitUpdate_InvalidPreconditions(t *testing.T) {
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	stub := stubADOUQueue(t)
	prior := adOUSampleState()
	if _, err := impl.Update(context.Background(), prior.ID, nil, adOUInputFromState(prior)); !IsADOrganizationalUnitError(err, ADOrganizationalUnitErrorInvalidInput) {
		t.Errorf("nil prior err = %v, want invalid_input", err)
	}
	if len(stub.calls) != 0 {
		t.Errorf("precondition failure made %d calls, want 0", len(stub.calls))
	}
}

// --- per-phase partial failures (ADR-0012): each returns the
// observed state together with the classified phase error. ---

func TestADOrganizationalUnitUpdate_UnprotectFailureStopsBeforeMove(t *testing.T) {
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	prior := adOUSampleState() // Protected=true
	stub := stubADOUQueue(t,
		adOUErrResp(t, "permission_denied", "access is denied"), // unprotect_for_move
		adOUOKResp(t, adOUPayloadData()),                        // observed re-read
	)
	in := adOUInputFromState(prior)
	in.Path = adOUTestStrPtr("OU=Other,DC=lab,DC=priv")

	st, err := impl.Update(context.Background(), prior.ID, prior, in)
	if !errors.Is(err, ErrADOrganizationalUnitPermission) {
		t.Fatalf("err = %v, want permission_denied from unprotect_for_move", err)
	}
	if st == nil || st.ID != adOUTestGUID || !st.Protected {
		t.Fatalf("state = %+v, want observed still-protected OU", st)
	}
	if len(stub.calls) != 2 {
		t.Fatalf("calls = %d, want 2 (unprotect, observed read)", len(stub.calls))
	}
	for i, c := range stub.calls {
		if strings.Contains(c.script, "Move-ADObject") {
			t.Errorf("call %d moved after a failed unprotect", i)
		}
	}
}

func TestADOrganizationalUnitUpdate_MoveFailureAfterUnprotectRestoresProtection(t *testing.T) {
	// B1 failure leg: the move fails after the protection was
	// lifted and the target is true — a best-effort re-protect must
	// run BEFORE the observed re-read, and the observed state (with
	// the original move error) is what comes back.
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	prior := adOUSampleState() // Protected=true
	stub := stubADOUQueue(t,
		adOUOKResp(t, map[string]any{"protected_set": true}),    // unprotect_for_move
		adOUErrResp(t, "permission_denied", "access is denied"), // move fails
		adOUOKResp(t, map[string]any{"protected_set": true}),    // best-effort restore
		adOUOKResp(t, adOUPayloadData()),                        // observed re-read (protected restored)
	)
	in := adOUInputFromState(prior)
	in.Path = adOUTestStrPtr("OU=Other,DC=lab,DC=priv")
	in.Description = "must not be applied"

	st, err := impl.Update(context.Background(), prior.ID, prior, in)
	if !errors.Is(err, ErrADOrganizationalUnitPermission) {
		t.Fatalf("err = %v, want the original move permission_denied", err)
	}
	if st == nil || st.ID != adOUTestGUID || !st.Protected || st.Description != "old desc" {
		t.Fatalf("state = %+v, want observed pre-move OU with protection restored", st)
	}
	if len(stub.calls) != 4 {
		t.Fatalf("calls = %d, want 4 (unprotect, move, restore, observed read)", len(stub.calls))
	}
	if !strings.Contains(stub.calls[2].script, "-ProtectedFromAccidentalDeletion $true") {
		t.Errorf("call 2 must be the best-effort re-protect, got: %s", stub.calls[2].script)
	}
	if !strings.Contains(stub.calls[3].script, "Get-ADOUData") {
		t.Error("call 3 must be the observed re-read")
	}
}

func TestADOrganizationalUnitUpdate_RenameFailureReturnsObserved(t *testing.T) {
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	prior := adOUSampleState()
	stub := stubADOUQueue(t,
		adOUErrResp(t, "permission_denied", "access is denied"), // rename
		adOUOKResp(t, adOUPayloadData()),                        // observed re-read
	)
	in := adOUInputFromState(prior)
	in.Name = "Sales EMEA"
	in.Description = "must not be applied"

	st, err := impl.Update(context.Background(), prior.ID, prior, in)
	if !errors.Is(err, ErrADOrganizationalUnitPermission) {
		t.Fatalf("err = %v, want permission_denied from rename", err)
	}
	if st == nil || st.Name != "Sales" {
		t.Fatalf("state = %+v, want observed pre-rename OU", st)
	}
	if len(stub.calls) != 2 {
		t.Fatalf("calls = %d, want 2 (rename, observed read)", len(stub.calls))
	}
}

func TestADOrganizationalUnitUpdate_SetFailureReturnsObserved(t *testing.T) {
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	prior := adOUSampleState()
	stub := stubADOUQueue(t,
		adOUErrResp(t, "permission_denied", "access is denied"), // scalar set
		adOUOKResp(t, adOUPayloadData()),                        // observed re-read
	)
	in := adOUInputFromState(prior)
	in.Description = "new desc"
	in.City = "" // sibling clear must not run after the set failure

	st, err := impl.Update(context.Background(), prior.ID, prior, in)
	if !errors.Is(err, ErrADOrganizationalUnitPermission) {
		t.Fatalf("err = %v, want permission_denied from the set phase", err)
	}
	if st == nil || st.Description != "old desc" {
		t.Fatalf("state = %+v, want observed pre-set OU", st)
	}
	if len(stub.calls) != 2 {
		t.Fatalf("calls = %d, want 2 (set, observed read)", len(stub.calls))
	}
	for i, c := range stub.calls {
		if strings.Contains(c.script, "-Clear @(") {
			t.Errorf("call %d sent -Clear after the set failure", i)
		}
	}
}

func TestADOrganizationalUnitUpdate_ClearFailureReturnsObserved(t *testing.T) {
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	prior := adOUSampleState()
	stub := stubADOUQueue(t,
		adOUOKResp(t, map[string]any{"set": true}),                                // set applies
		adOUErrResp(t, "server_unreachable", "not operational"),                   // clear fails
		adOUOKResp(t, adOUPayloadWith(map[string]any{"description": "new desc"})), // observed
	)
	in := adOUInputFromState(prior)
	in.Description = "new desc"
	in.City = ""

	st, err := impl.Update(context.Background(), prior.ID, prior, in)
	if !errors.Is(err, ErrADOrganizationalUnitServerUnreachable) {
		t.Fatalf("err = %v, want server_unreachable from the clear phase", err)
	}
	if st == nil || st.Description != "new desc" {
		t.Fatalf("state = %+v, want observed post-set OU", st)
	}
	if len(stub.calls) != 3 {
		t.Fatalf("calls = %d, want 3 (set, clear, observed read)", len(stub.calls))
	}
}

func TestADOrganizationalUnitUpdate_ReprotectFailureReturnsObserved(t *testing.T) {
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	prior := adOUSampleState() // Protected=true, target stays true
	stub := stubADOUQueue(t,
		adOUOKResp(t, map[string]any{"protected_set": true}),    // unprotect_for_move
		adOUOKResp(t, map[string]any{"moved": true}),            // move
		adOUErrResp(t, "permission_denied", "access is denied"), // re-protect fails
		adOUOKResp(t, adOUPayloadWith(map[string]any{ // observed: moved, still unprotected
			"protected_from_accidental_deletion": false,
			"distinguished_name":                 "OU=Sales,OU=Other,DC=lab,DC=priv",
		})),
	)
	in := adOUInputFromState(prior)
	in.Path = adOUTestStrPtr("OU=Other,DC=lab,DC=priv")

	st, err := impl.Update(context.Background(), prior.ID, prior, in)
	if !errors.Is(err, ErrADOrganizationalUnitPermission) {
		t.Fatalf("err = %v, want permission_denied from the re-protect phase", err)
	}
	if st == nil || st.Protected || st.Path != "OU=Other,DC=lab,DC=priv" {
		t.Fatalf("state = %+v, want observed moved-but-unprotected OU", st)
	}
	if len(stub.calls) != 4 {
		t.Fatalf("calls = %d, want 4 (unprotect, move, re-protect, observed read)", len(stub.calls))
	}
}

func TestADOrganizationalUnitUpdate_FinalReadFailureReturnsObserved(t *testing.T) {
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	prior := adOUSampleState()
	stubADOUQueue(t,
		adOUOKResp(t, map[string]any{"set": true}),
		adOUErrResp(t, "server_unreachable", "The server is not operational"),    // final read
		adOUOKResp(t, adOUPayloadWith(map[string]any{"description": "applied"})), // observedOrErr re-read
	)
	in := adOUInputFromState(prior)
	in.Description = "applied"

	st, err := impl.Update(context.Background(), prior.ID, prior, in)
	if !errors.Is(err, ErrADOrganizationalUnitServerUnreachable) {
		t.Fatalf("err = %v, want server_unreachable from the final read", err)
	}
	if st == nil || st.ID != adOUTestGUID {
		t.Fatalf("state = %+v, want observed state", st)
	}
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

func TestADOrganizationalUnitDelete_HappyAndGuards(t *testing.T) {
	// Happy path: one script, guarded remove with -Confirm:$false,
	// never recursive.
	impl := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	stub := stubADOUQueue(t, adOUOKResp(t, map[string]any{"deleted": true}))
	if err := impl.Delete(context.Background(), adOUTestGUID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if len(stub.calls) != 1 {
		t.Fatalf("calls = %d, want 1", len(stub.calls))
	}
	script := stub.calls[0].script
	if !strings.Contains(script, "Remove-ADOrganizationalUnit @__AdCommon -Identity $__ou.ObjectGuid -Confirm:$false") {
		t.Error("delete must remove by the GUID-resolved object with -Confirm:$false")
	}
	if strings.Contains(script, "-Recursive") {
		t.Error("delete must never be recursive")
	}

	// Protected OU: the dedicated kind surfaces; the script's
	// delete_protected guard (with its early return) precedes the
	// remove, so no remove is attempted at runtime.
	impl2 := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	stub2 := stubADOUQueue(t, adOUErrResp(t, "protected_from_accidental_deletion",
		"the organizational unit is protected from accidental deletion; set protected_from_accidental_deletion = false and apply first, then destroy"))
	err := impl2.Delete(context.Background(), adOUTestGUID)
	if !errors.Is(err, ErrADOrganizationalUnitProtectedFromAccidentalDeletion) {
		t.Errorf("protected delete err = %v, want ErrADOrganizationalUnitProtectedFromAccidentalDeletion", err)
	}
	if !strings.Contains(err.Error(), "protected_from_accidental_deletion = false") {
		t.Errorf("protected delete message must be actionable, got: %v", err)
	}
	delScript := stub2.calls[0].script
	if strings.Index(delScript, "delete_protected") > strings.Index(delScript, "Remove-ADOrganizationalUnit") {
		t.Error("protected guard must precede (and return before) the remove")
	}

	// Non-empty OU: the non_empty kind surfaces the same way.
	impl3 := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	stub3 := stubADOUQueue(t, adOUErrResp(t, "non_empty",
		"the organizational unit still contains child objects; empty it before destroying it"))
	err = impl3.Delete(context.Background(), adOUTestGUID)
	if !errors.Is(err, ErrADOrganizationalUnitNonEmpty) {
		t.Errorf("non-empty delete err = %v, want ErrADOrganizationalUnitNonEmpty", err)
	}
	delScript3 := stub3.calls[0].script
	if strings.Index(delScript3, "delete_non_empty") > strings.Index(delScript3, "Remove-ADOrganizationalUnit") {
		t.Error("non-empty guard must precede (and return before) the remove")
	}
	if strings.Contains(delScript3, "-Recursive") {
		t.Error("non-empty delete path must never become recursive")
	}

	// not_found on delete is success (already gone).
	impl4 := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	stubADOUQueue(t, adOUErrResp(t, "not_found", "cannot find an object"))
	if err := impl4.Delete(context.Background(), adOUTestGUID); err != nil {
		t.Errorf("delete not_found err = %v, want nil", err)
	}

	// Other typed errors surface.
	impl5 := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	stubADOUQueue(t, adOUErrResp(t, "authentication_failed", "logon failure"))
	if err := impl5.Delete(context.Background(), adOUTestGUID); !errors.Is(err, ErrADOrganizationalUnitAuthentication) {
		t.Errorf("delete auth err = %v, want authentication_failed", err)
	}

	// Empty identity: invalid_input, no call.
	impl6 := newADOrganizationalUnitTestClient(t, ActiveDirectoryConfig{})
	stub6 := stubADOUQueue(t)
	if err := impl6.Delete(context.Background(), " "); !IsADOrganizationalUnitError(err, ADOrganizationalUnitErrorInvalidInput) {
		t.Errorf("empty delete err = %v, want invalid_input", err)
	}
	if len(stub6.calls) != 0 {
		t.Errorf("empty delete made %d calls", len(stub6.calls))
	}
}
